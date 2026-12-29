#!/usr/bin/env python3
"""Fixture tests for scripts/render_site.py covering success and fail-closed scenarios."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import render_site  # noqa: E402

CERT_HEX = (
    "4aab0a281286e5364a7ceb71bf4d9a0d6a0e5181ecf64a9d1e13bcbf2cf37311"
)
WRONG_CERT_HEX = (
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


def make_inspection(
    *,
    package_name: str = "com.serstkov.jsbreathing",
    version_code: int = 1,
    version_name: str = "1.0.0",
    min_sdk: int = 30,
    is_debuggable: bool = False,
    verified: bool = True,
    v2_verified: bool = True,
    v3_verified: bool = True,
    signer_digests: tuple[str, ...] = (CERT_HEX,),
) -> render_site.ApkInspectionResult:
    return render_site.ApkInspectionResult(
        badging=render_site.ApkBadgingInfo(
            package_name=package_name,
            version_code=version_code,
            version_name=version_name,
            min_sdk=min_sdk,
            is_debuggable=is_debuggable,
        ),
        signature=render_site.ApkSignatureInfo(
            verified=verified,
            v2_verified=v2_verified,
            v3_verified=v3_verified,
            signer_sha256_digests=signer_digests,
        ),
    )


def build_release_fixture(
    tag: str,
    *,
    apk_bytes: bytes,
    published_at: str = "2026-12-28T12:00:00Z",
    body: str = "## Features\n- Guided breathing sessions\n- Cold exposure timer",
    draft: bool = False,
    prerelease: bool = False,
    repo: str = "serstkov/JSBreathing",
    slug: str = "jsbreathing",
    include_apk_asset: bool = True,
    include_checksum_asset: bool = True,
    apk_url_override: str | None = None,
    checksum_url_override: str | None = None,
    html_url_override: str | None = None,
    apk_size_override: int | None = None,
) -> tuple[dict, str]:
    apk_name = f"{slug}-{tag}.apk"
    sha_name = f"{apk_name}.sha256"
    digest = hashlib.sha256(apk_bytes).hexdigest()
    sha_bytes = f"{digest}  {apk_name}\n".encode("utf-8")

    assets: list[dict] = []
    if include_apk_asset:
        assets.append(
            {
                "name": apk_name,
                "size": apk_size_override if apk_size_override is not None else len(apk_bytes),
                "browser_download_url": apk_url_override
                or f"https://github.com/{repo}/releases/download/{tag}/{apk_name}",
            }
        )
    if include_checksum_asset:
        assets.append(
            {
                "name": sha_name,
                "size": len(sha_bytes),
                "browser_download_url": checksum_url_override
                or f"https://github.com/{repo}/releases/download/{tag}/{sha_name}",
            }
        )

    entry = {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "published_at": published_at,
        "html_url": html_url_override or f"https://github.com/{repo}/releases/tag/{tag}",
        "body": body,
        "assets": assets,
    }
    return entry, digest


class RenderSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.config_path = REPO_ROOT / "site" / "app-config.json"
        self.template_path = REPO_ROOT / "site" / "index.template.html"
        self.styles_path = REPO_ROOT / "site" / "styles.css"
        self.privacy_dir = REPO_ROOT / "privacy"
        self.output_dir = self.tmp_dir / "dist"
        self.assets_dir = self.tmp_dir / "assets"
        self.assets_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_release_assets(
        self,
        tag: str,
        apk_bytes: bytes,
        *,
        checksum_override: str | None = None,
        write_apk: bool = True,
        write_checksum: bool = True,
    ) -> str:
        tag_dir = self.assets_dir / tag
        tag_dir.mkdir(parents=True, exist_ok=True)
        apk_name = f"jsbreathing-{tag}.apk"
        digest = hashlib.sha256(apk_bytes).hexdigest()
        if write_apk:
            (tag_dir / apk_name).write_bytes(apk_bytes)
        if write_checksum:
            content = (
                checksum_override
                if checksum_override is not None
                else f"{digest}  {apk_name}\n"
            )
            (tag_dir / f"{apk_name}.sha256").write_text(content, encoding="utf-8")
        return digest

    def _write_releases_json(self, entries: list[dict]) -> Path:
        path = self.tmp_dir / "releases.json"
        path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        return path

    def test_no_release_state_disables_downloads_and_omits_release_json(self) -> None:
        # Pre-seed a stale release.json to verify clean output replacement.
        self.output_dir.mkdir(parents=True, exist_ok=True)
        (self.output_dir / "release.json").write_text("{}", encoding="utf-8")

        payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=None,
            assets_dir=None,
            output_dir=self.output_dir,
        )

        self.assertIsNone(payload)
        self.assertTrue((self.output_dir / "index.html").is_file())
        self.assertTrue((self.output_dir / "styles.css").is_file())
        self.assertTrue((self.output_dir / ".nojekyll").is_file())
        self.assertFalse((self.output_dir / "release.json").exists())

        # Privacy policy preserved byte-for-byte.
        self.assertEqual(
            (self.output_dir / "privacy" / "index.html").read_bytes(),
            (self.privacy_dir / "index.html").read_bytes(),
        )

        html_out = (self.output_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("First release coming soon", html_out)
        self.assertNotIn("btn-download", html_out)
        self.assertNotIn("<script>", html_out)
        self.assertIn('href="privacy/"', html_out)
        self.assertIn("How to install on Android 11+", html_out)
        self.assertIn('viewBox="-210 -210 420 420"', html_out)

    def test_only_draft_and_prerelease_keeps_no_release_state(self) -> None:
        draft_entry, _ = build_release_fixture(
            "v1.0.0", apk_bytes=b"draft-apk", draft=True
        )
        pre_entry, _ = build_release_fixture(
            "v1.0.0-rc.1", apk_bytes=b"pre-apk", prerelease=True
        )
        releases_path = self._write_releases_json([draft_entry, pre_entry])

        payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=releases_path,
            assets_dir=None,
            output_dir=self.output_dir,
        )
        self.assertIsNone(payload)
        self.assertFalse((self.output_dir / "release.json").exists())

    def test_single_verified_release_renders_page_and_release_json_contract(self) -> None:
        apk_bytes = b"verified-release-apk-v1-0-0"
        entry, digest = build_release_fixture(
            "v1.0.0",
            apk_bytes=apk_bytes,
            body="## Features\n- Guided breathing\n- Cold timer\n\n## Bug Fixes\n- Fixed audio focus",
        )
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=releases_path,
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=1, version_name="1.0.0"),
        )

        self.assertIsNotNone(payload)
        expected_payload = {
            "versionCode": 1,
            "version": "v1.0.0",
            "releaseDate": "2026-12-28T12:00:00Z",
            "releaseNotes": "Features\n- Guided breathing\n- Cold timer\n\nBug Fixes\n- Fixed audio focus",
            "apkUrl": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk",
            "apkSizeBytes": len(apk_bytes),
            "sha256": digest,
            "releaseUrl": "https://github.com/serstkov/JSBreathing/releases/tag/v1.0.0",
        }
        self.assertEqual(payload, expected_payload)

        written_json = json.loads((self.output_dir / "release.json").read_text(encoding="utf-8"))
        self.assertEqual(written_json, expected_payload)
        self.assertIs(type(written_json["versionCode"]), int)
        self.assertIs(type(written_json["apkSizeBytes"]), int)

        html_out = (self.output_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("Download APK (v1.0.0)", html_out)
        self.assertIn(digest, html_out)
        self.assertIn("Copy SHA-256", html_out)
        self.assertIn("v1.0.0 (build 1)", html_out)
        self.assertIn("com.serstkov.jsbreathing", html_out)
        self.assertIn("<h4>Features</h4>", html_out)
        self.assertIn("<li>Guided breathing</li>", html_out)
        self.assertEqual(
            (self.output_dir / "privacy" / "index.html").read_bytes(),
            (self.privacy_dir / "index.html").read_bytes(),
        )

    def test_multiple_releases_sorted_by_semver_descending(self) -> None:
        apk_v1 = b"apk-v1-0-0"
        apk_v12 = b"apk-v1-2-0-payload"
        apk_v11 = b"apk-v1-1-0-payload"

        # Intentionally out of order by published_at and list order.
        e1, _ = build_release_fixture(
            "v1.0.0", apk_bytes=apk_v1, published_at="2026-12-30T10:00:00Z", body="Initial release"
        )
        e12, digest12 = build_release_fixture(
            "v1.2.0", apk_bytes=apk_v12, published_at="2026-12-28T10:00:00Z", body="Latest release"
        )
        e11, _ = build_release_fixture(
            "v1.1.0", apk_bytes=apk_v11, published_at="2026-12-29T10:00:00Z", body="Middle release"
        )
        draft_v2, _ = build_release_fixture("v2.0.0", apk_bytes=b"draft", draft=True)

        self._write_release_assets("v1.0.0", apk_v1, write_apk=False)
        self._write_release_assets("v1.1.0", apk_v11, write_apk=False)
        self._write_release_assets("v1.2.0", apk_v12, write_apk=True)
        releases_path = self._write_releases_json([e1, draft_v2, e11, e12])

        payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=releases_path,
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=3, version_name="1.2.0"),
        )
        assert payload is not None
        self.assertEqual(payload["version"], "v1.2.0")
        self.assertEqual(payload["versionCode"], 3)
        self.assertEqual(payload["sha256"], digest12)

        html_out = (self.output_dir / "index.html").read_text(encoding="utf-8")
        pos_12 = html_out.index("<strong>v1.2.0</strong>")
        pos_11 = html_out.index("<strong>v1.1.0</strong>")
        pos_10 = html_out.index("<strong>v1.0.0</strong>")
        self.assertLess(pos_12, pos_11)
        self.assertLess(pos_11, pos_10)
        self.assertNotIn("v2.0.0", html_out)

    def test_html_injection_and_template_injection_in_notes_are_escaped(self) -> None:
        apk_bytes = b"safe-apk-bytes"
        malicious_body = (
            "## <script>alert(1)</script>\n"
            "- <img src=x onerror=alert(2)> & \"quotes\" 'single'\n"
            "- [Click me](javascript:alert(3))\n"
            "- Literal placeholder {{APP_NAME}} stays untouched"
        )
        entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes, body=malicious_body)
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=releases_path,
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=1, version_name="1.0.0"),
        )

        html_out = (self.output_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertNotIn("<img src=x", html_out)
        self.assertNotIn("javascript:alert", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", html_out)
        self.assertIn("Literal placeholder {{APP_NAME}} stays untouched", html_out)

    def test_missing_apk_or_checksum_asset_fails_closed(self) -> None:
        apk_bytes = b"some-apk"
        for missing_kwargs in (
            {"include_apk_asset": False},
            {"include_checksum_asset": False},
        ):
            with self.subTest(missing_kwargs=missing_kwargs):
                entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes, **missing_kwargs)
                self._write_release_assets("v1.0.0", apk_bytes)
                releases_path = self._write_releases_json([entry])
                with self.assertRaises(render_site.RenderError):
                    render_site.render_site(
                        config_path=self.config_path,
                        template_path=self.template_path,
                        styles_path=self.styles_path,
                        privacy_dir=self.privacy_dir,
                        releases_json_path=releases_path,
                        assets_dir=self.assets_dir,
                        output_dir=self.output_dir,
                        apk_inspector=lambda _p, _bt: make_inspection(),
                    )

    def test_bad_digest_and_size_mismatch_fail_closed(self) -> None:
        apk_bytes = b"real-apk-contents"
        entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes)
        releases_path = self._write_releases_json([entry])

        # Wrong SHA-256 in checksum file.
        self._write_release_assets(
            "v1.0.0",
            apk_bytes,
            checksum_override=("0" * 64) + "  jsbreathing-v1.0.0.apk\n",
        )
        with self.assertRaisesRegex(render_site.RenderError, "SHA-256 mismatch"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=releases_path,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=lambda _p, _bt: make_inspection(),
            )

        # Wrong filename inside checksum file.
        self._write_release_assets(
            "v1.0.0",
            apk_bytes,
            checksum_override=f"{hashlib.sha256(apk_bytes).hexdigest()}  other.apk\n",
        )
        with self.assertRaisesRegex(render_site.RenderError, "targets 'other.apk'"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=releases_path,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=lambda _p, _bt: make_inspection(),
            )

        # Size mismatch between release metadata and downloaded APK.
        bad_size_entry, _ = build_release_fixture(
            "v1.0.0", apk_bytes=apk_bytes, apk_size_override=len(apk_bytes) + 10
        )
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([bad_size_entry])
        with self.assertRaisesRegex(render_site.RenderError, "APK size mismatch"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=releases_path,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=lambda _p, _bt: make_inspection(),
            )

    def test_invalid_version_tags_fail_closed(self) -> None:
        for bad_tag in ("1.0.0", "v1.0", "v01.0.0", "v1.0.0-beta.1", "latest"):
            with self.subTest(bad_tag=bad_tag):
                entry, _ = build_release_fixture(bad_tag, apk_bytes=b"abc")
                releases_path = self._write_releases_json([entry])
                with self.assertRaisesRegex(render_site.RenderError, "Invalid release version"):
                    render_site.render_site(
                        config_path=self.config_path,
                        template_path=self.template_path,
                        styles_path=self.styles_path,
                        privacy_dir=self.privacy_dir,
                        releases_json_path=releases_path,
                        assets_dir=self.assets_dir,
                        output_dir=self.output_dir,
                        apk_inspector=lambda _p, _bt: make_inspection(),
                    )

    def test_untrusted_links_fail_closed(self) -> None:
        apk_bytes = b"apk-bytes"
        self._write_release_assets("v1.0.0", apk_bytes)
        bad_cases = [
            {"apk_url_override": "javascript:alert(1)"},
            {"apk_url_override": "http://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk"},
            {"apk_url_override": "https://github.com/other/repo/releases/download/v1.0.0/jsbreathing-v1.0.0.apk"},
            {"html_url_override": "https://evil.example.com/releases/tag/v1.0.0"},
            {"checksum_url_override": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk.sha256?x=1"},
        ]
        for overrides in bad_cases:
            with self.subTest(overrides=overrides):
                entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes, **overrides)
                releases_path = self._write_releases_json([entry])
                with self.assertRaises(render_site.RenderError):
                    render_site.render_site(
                        config_path=self.config_path,
                        template_path=self.template_path,
                        styles_path=self.styles_path,
                        privacy_dir=self.privacy_dir,
                        releases_json_path=releases_path,
                        assets_dir=self.assets_dir,
                        output_dir=self.output_dir,
                        apk_inspector=lambda _p, _bt: make_inspection(),
                    )

    def test_unresolved_or_malformed_template_placeholders_fail_closed(self) -> None:
        base_template = self.template_path.read_text(encoding="utf-8")

        bad_unknown = self.tmp_dir / "bad_unknown.html"
        bad_unknown.write_text(base_template + "\n<p>{{UNEXPECTED_TOKEN}}</p>", encoding="utf-8")
        with self.assertRaisesRegex(render_site.RenderError, "unknown/unresolved placeholder"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=bad_unknown,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=None,
                assets_dir=None,
                output_dir=self.output_dir,
            )

        bad_unclosed = self.tmp_dir / "bad_unclosed.html"
        bad_unclosed.write_text(base_template + "\n<p>{{UNCLOSED</p>", encoding="utf-8")
        with self.assertRaisesRegex(render_site.RenderError, "malformed or unclosed"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=bad_unclosed,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=None,
                assets_dir=None,
                output_dir=self.output_dir,
            )

    def test_apk_identity_and_signature_mismatches_fail_closed(self) -> None:
        apk_bytes = b"apk-v1"
        entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes)
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        bad_inspections = [
            ("wrong package", make_inspection(package_name="com.example.debug")),
            ("wrong versionName", make_inspection(version_name="1.0.1")),
            ("wrong minSdk", make_inspection(min_sdk=29)),
            ("debuggable", make_inspection(is_debuggable=True)),
            ("not verified", make_inspection(verified=False)),
            ("v1 only", make_inspection(v2_verified=False, v3_verified=False)),
            ("wrong cert", make_inspection(signer_digests=(WRONG_CERT_HEX,))),
        ]
        for label, bad_result in bad_inspections:
            with self.subTest(case=label):
                with self.assertRaises(render_site.RenderError):
                    render_site.render_site(
                        config_path=self.config_path,
                        template_path=self.template_path,
                        styles_path=self.styles_path,
                        privacy_dir=self.privacy_dir,
                        releases_json_path=releases_path,
                        assets_dir=self.assets_dir,
                        output_dir=self.output_dir,
                        apk_inspector=lambda _p, _bt, r=bad_result: r,
                    )

    def test_downgrade_and_duplicate_version_byte_change_fail_closed(self) -> None:
        apk_v11 = b"verified-apk-v1-1-0"
        digest_v11 = hashlib.sha256(apk_v11).hexdigest()
        baseline_path = self.tmp_dir / "current-release.json"
        baseline_path.write_text(
            json.dumps(
                {
                    "versionCode": 2,
                    "version": "v1.1.0",
                    "releaseDate": "2026-12-28T12:00:00Z",
                    "releaseNotes": "Published notes",
                    "apkUrl": "https://github.com/serstkov/JSBreathing/releases/download/v1.1.0/jsbreathing-v1.1.0.apk",
                    "apkSizeBytes": len(apk_v11),
                    "sha256": digest_v11,
                    "releaseUrl": "https://github.com/serstkov/JSBreathing/releases/tag/v1.1.0",
                }
            ),
            encoding="utf-8",
        )

        # 1. Downgrade to no-release state fails closed.
        empty_releases = self._write_releases_json([])
        with self.assertRaisesRegex(render_site.RenderError, "no-release state"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=empty_releases,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                current_release_json_path=baseline_path,
            )

        # 2. Downgrade to older semver v1.0.0 fails closed.
        apk_v10 = b"apk-v1-0-0"
        e10, _ = build_release_fixture("v1.0.0", apk_bytes=apk_v10)
        self._write_release_assets("v1.0.0", apk_v10)
        with self.assertRaisesRegex(render_site.RenderError, "version downgrade"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=self._write_releases_json([e10]),
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                current_release_json_path=baseline_path,
                apk_inspector=lambda _p, _bt: make_inspection(version_code=1, version_name="1.0.0"),
            )

        # 3. Higher semver v1.2.0 with non-increasing versionCode fails closed.
        apk_v12 = b"apk-v1-2-0"
        e12, _ = build_release_fixture("v1.2.0", apk_bytes=apk_v12)
        self._write_release_assets("v1.2.0", apk_v12)
        with self.assertRaisesRegex(render_site.RenderError, "strictly higher versionCode"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=self._write_releases_json([e12]),
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                current_release_json_path=baseline_path,
                apk_inspector=lambda _p, _bt: make_inspection(version_code=2, version_name="1.2.0"),
            )

        # 4. Same version v1.1.0 with different APK bytes fails closed.
        tampered_v11 = b"DIFFERENT-v1-1-0-pk"
        e11_bad, _ = build_release_fixture("v1.1.0", apk_bytes=tampered_v11)
        self._write_release_assets("v1.1.0", tampered_v11)
        with self.assertRaisesRegex(render_site.RenderError, "different APK SHA-256"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=self._write_releases_json([e11_bad]),
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                current_release_json_path=baseline_path,
                apk_inspector=lambda _p, _bt: make_inspection(version_code=2, version_name="1.1.0"),
            )

        # 5. Same version v1.1.0 with identical bytes (e.g. manual redeploy / edited notes) succeeds.
        e11_ok, _ = build_release_fixture(
            "v1.1.0", apk_bytes=apk_v11, body="Updated public release notes"
        )
        self._write_release_assets("v1.1.0", apk_v11)
        redeploy_payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=self._write_releases_json([e11_ok]),
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            current_release_json_path=baseline_path,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=2, version_name="1.1.0"),
        )
        assert redeploy_payload is not None
        self.assertEqual(redeploy_payload["versionCode"], 2)
        self.assertEqual(redeploy_payload["sha256"], digest_v11)
        self.assertEqual(redeploy_payload["releaseNotes"], "Updated public release notes")

        # 6. Higher version v1.2.0 with higher versionCode 3 succeeds.
        upgrade_payload = render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=self._write_releases_json([e12]),
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            current_release_json_path=baseline_path,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=3, version_name="1.2.0"),
        )
        assert upgrade_payload is not None
        self.assertEqual(upgrade_payload["version"], "v1.2.0")
        self.assertEqual(upgrade_payload["versionCode"], 3)

    def test_cli_end_to_end_with_stub_android_build_tools(self) -> None:
        bt_dir = self.tmp_dir / "build-tools-stub"
        bt_dir.mkdir(parents=True, exist_ok=True)

        aapt2_stub = bt_dir / "aapt2"
        aapt2_stub.write_text(
            "#!/bin/sh\n"
            "echo \"package: name='com.serstkov.jsbreathing' versionCode='7' versionName='1.3.0'\"\n"
            "echo \"sdkVersion:'30'\"\n",
            encoding="utf-8",
        )
        apksigner_stub = bt_dir / "apksigner"
        apksigner_stub.write_text(
            "#!/bin/sh\n"
            "echo \"Verifies\"\n"
            "echo \"Verified using v2 scheme (APK Signature Scheme v2): true\"\n"
            "echo \"Verified using v3 scheme (APK Signature Scheme v3): true\"\n"
            "echo \"Number of signers: 1\"\n"
            f"echo \"Signer #1 certificate SHA-256 digest: {CERT_HEX}\"\n",
            encoding="utf-8",
        )
        for tool in (aapt2_stub, apksigner_stub):
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)

        apk_bytes = b"cli-e2e-signed-apk"
        entry, digest = build_release_fixture("v1.3.0", apk_bytes=apk_bytes)
        self._write_release_assets("v1.3.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        exit_code = render_site.main(
            [
                "--config",
                str(self.config_path),
                "--template",
                str(self.template_path),
                "--styles",
                str(self.styles_path),
                "--privacy-dir",
                str(self.privacy_dir),
                "--releases-json",
                str(releases_path),
                "--assets-dir",
                str(self.assets_dir),
                "--build-tools-dir",
                str(bt_dir),
                "--output-dir",
                str(self.output_dir),
            ]
        )
        self.assertEqual(exit_code, 0)
        written = json.loads((self.output_dir / "release.json").read_text(encoding="utf-8"))
        self.assertEqual(written["version"], "v1.3.0")
        self.assertEqual(written["versionCode"], 7)
        self.assertEqual(written["sha256"], digest)

    def test_private_key_block_in_notes_fails_closed(self) -> None:
        apk_bytes = b"apk-bytes"
        entry, _ = build_release_fixture(
            "v1.0.0",
            apk_bytes=apk_bytes,
            body="Oops -----BEGIN RSA PRIVATE KEY-----\nsecret",
        )
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])
        with self.assertRaisesRegex(render_site.RenderError, "private key block"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=releases_path,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=lambda _p, _bt: make_inspection(),
            )

    def test_failed_render_preserves_existing_output_directory(self) -> None:
        render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=None,
            assets_dir=None,
            output_dir=self.output_dir,
        )
        original_html = (self.output_dir / "index.html").read_text(encoding="utf-8")

        bad_entry, _ = build_release_fixture("v1.0.0", apk_bytes=b"bad", include_apk_asset=False)
        releases_path = self._write_releases_json([bad_entry])
        with self.assertRaises(render_site.RenderError):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=releases_path,
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
            )

        self.assertEqual((self.output_dir / "index.html").read_text(encoding="utf-8"), original_html)
        self.assertFalse((self.output_dir / "release.json").exists())

    def test_duplicate_versions_and_non_descending_version_codes_fail_closed(self) -> None:
        apk_a = b"apk-a"
        apk_b = b"apk-b-longer"
        e1, _ = build_release_fixture("v1.0.0", apk_bytes=apk_a)
        e1_dup, _ = build_release_fixture("v1.0.0", apk_bytes=apk_a)
        self._write_release_assets("v1.0.0", apk_a)
        with self.assertRaisesRegex(render_site.RenderError, "Duplicate published release"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=self._write_releases_json([e1, e1_dup]),
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=lambda _p, _bt: make_inspection(),
            )

        # Two versions where both APKs are present, but newer version has lower/equal versionCode.
        e2, _ = build_release_fixture("v1.1.0", apk_bytes=apk_b)
        self._write_release_assets("v1.1.0", apk_b)

        def bad_inspector(apk_path: Path, _bt: Path | None) -> render_site.ApkInspectionResult:
            if "v1.1.0" in apk_path.name:
                return make_inspection(version_code=2, version_name="1.1.0")
            return make_inspection(version_code=2, version_name="1.0.0")

        with self.assertRaisesRegex(render_site.RenderError, "strictly higher versionCode"):
            render_site.render_site(
                config_path=self.config_path,
                template_path=self.template_path,
                styles_path=self.styles_path,
                privacy_dir=self.privacy_dir,
                releases_json_path=self._write_releases_json([e1, e2]),
                assets_dir=self.assets_dir,
                output_dir=self.output_dir,
                apk_inspector=bad_inspector,
            )

    def test_parse_apksigner_output_supports_bt36_and_bt37_and_rejects_untrusted(self) -> None:
        cert_colon = ":".join(CERT_HEX[i : i + 2].upper() for i in range(0, 64, 2))
        bt37_real_v2 = "\n".join(
            [
                "Verifies",
                "Verified using v1 scheme (JAR signing): false",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Verified using v3 scheme (APK Signature Scheme v3): false",
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): false",
                "Verified using v3.2 scheme (APK Signature Scheme v3.2): false",
                "Verified using v4 scheme (APK Signature Scheme v4): false",
                "Verified for SourceStamp: false",
                "Number of signers: 1",
                "V2 Signer: certificate DN: CN=JSBreathing",
                f"V2 Signer: certificate SHA-256 digest: {CERT_HEX}",
                "V2 Signer: certificate SHA-1 digest: cee1293c9107432e6d0f066667de707551d76ff8",
                "V2 Signer: certificate MD5 digest: c22b9d6c12d107dfd5d077042c048fd2",
                "V2 Signer: key algorithm: RSA",
                "V2 Signer: key size (bits): 4096",
                f"V2 Signer: public key SHA-256 digest: {WRONG_CERT_HEX}",
                "V2 Signer: public key SHA-1 digest: cc53be6cdbf6bdb5c0d9023444b6aab759314922",
                "V2 Signer: public key MD5 digest: 654aa1b0d79408a519dca9aa131709b8",
                f"Source Stamp Signer: certificate SHA-256 digest: {WRONG_CERT_HEX}",
            ]
        )
        bt36_real_v2 = "\n".join(
            [
                "Verifies",
                "Verified using v1 scheme (JAR signing): false",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Verified using v3 scheme (APK Signature Scheme v3): false",
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): false",
                "Verified using v4 scheme (APK Signature Scheme v4): false",
                "Verified for SourceStamp: false",
                "Number of signers: 1",
                "Signer #1 certificate DN: CN=JSBreathing",
                f"Signer #1 certificate SHA-256 digest: {CERT_HEX}",
                f"Signer #1 public key SHA-256 digest: {WRONG_CERT_HEX}",
                f"Source Stamp Signer certificate SHA-256 digest: {WRONG_CERT_HEX}",
                f"SourceStamp certificate SHA-256 digest: {WRONG_CERT_HEX}",
            ]
        )
        bt37_v30 = "\n".join(
            [
                "Verifies",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Verified using v3 scheme (APK Signature Scheme v3): true",
                "Number of signers: 1",
                "V3.0 Signer: certificate DN: CN=JSBreathing",
                f"V3.0 Signer: certificate SHA-256 digest: {CERT_HEX}",
                f"V3.0 Signer: public key SHA-256 digest: {WRONG_CERT_HEX}",
            ]
        )
        bt37_v31_scoped = "\n".join(
            [
                "Verifies",
                "Verified using v2 scheme (APK Signature Scheme v2): false",
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): true",
                "Number of signers: 1",
                (
                    "V3.1 Signer (minSdkVersion=33 (dev release=true), maxSdkVersion=2147483647): "
                    f"certificate SHA-256 digest: {cert_colon}"
                ),
            ]
        )
        bt36_scoped = "\n".join(
            [
                "Verifies",
                "Verified using v3.2 scheme (APK Signature Scheme v3.2): true",
                "Number of signers: 1",
                f"  Signer #1 (minSdk=30, maxSdk=36) certificate SHA-256 digest: {cert_colon}",
            ]
        )

        for label, stdout in (
            ("build-tools 37.0.0 V2 Signer", bt37_real_v2),
            ("build-tools 36.0.0 Signer #1", bt36_real_v2),
            ("build-tools 37.0.0 V3.0 Signer", bt37_v30),
            ("build-tools 37.0.0 V3.1 scoped with dev release", bt37_v31_scoped),
            ("build-tools 36.0.0 indexed SDK-scoped", bt36_scoped),
        ):
            with self.subTest(label=label):
                sig = render_site.parse_apksigner_output(stdout)
                self.assertTrue(sig.verified)
                self.assertTrue(sig.v2_verified or sig.v3_verified)
                self.assertEqual(sig.signer_sha256_digests, (CERT_HEX,))

        # V1-only in 37.0.0 format still fails v2/v3 validation in validate_apk_inspection.
        bt37_v1_only = "\n".join(
            [
                "Verifies",
                "Verified using v1 scheme (JAR signing): true",
                "Verified using v2 scheme (APK Signature Scheme v2): false",
                "Verified using v3 scheme (APK Signature Scheme v3): false",
                "Number of signers: 1",
                f"V1 Signer: certificate SHA-256 digest: {CERT_HEX}",
            ]
        )
        v1_sig = render_site.parse_apksigner_output(bt37_v1_only)
        self.assertFalse(v1_sig.v2_verified)
        self.assertFalse(v1_sig.v3_verified)
        config = render_site.load_app_config(self.config_path)
        with self.assertRaisesRegex(render_site.RenderError, "Scheme v2 or v3"):
            render_site.validate_apk_inspection(
                render_site.ApkInspectionResult(
                    badging=make_inspection().badging,
                    signature=v1_sig,
                ),
                config=config,
                version_tag="v1.0.0",
            )

        # Public key digest and Source Stamp Signer digest MUST NOT satisfy signer cert check.
        public_key_and_stamp_only = "\n".join(
            [
                "Verifies",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Number of signers: 1",
                "V2 Signer: certificate DN: CN=RedactedDNValue",
                f"V2 Signer: public key SHA-256 digest: {CERT_HEX}",
                f"Source Stamp Signer: certificate SHA-256 digest: {CERT_HEX}",
                f"SourceStamp certificate SHA-256 digest: {CERT_HEX}",
            ]
        )
        with self.assertRaises(render_site.RenderError) as ctx:
            render_site.parse_apksigner_output(public_key_and_stamp_only)
        err_msg = str(ctx.exception)
        self.assertIn("count=1, parsed=0", err_msg)
        self.assertIn("Sanitized apksigner output:", err_msg)
        self.assertIn("V2 Signer: public key SHA-256 digest: <hex len=64", err_msg)
        self.assertNotIn("RedactedDNValue", err_msg)
        self.assertNotIn(CERT_HEX, err_msg)

        # Multiple signers in 37.0.0 format must fail closed.
        multi_signer_bt37 = "\n".join(
            [
                "Verifies",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Number of signers: 2",
                f"V2 Signer #1: certificate SHA-256 digest: {CERT_HEX}",
                f"V2 Signer #2: certificate SHA-256 digest: {WRONG_CERT_HEX}",
            ]
        )
        with self.assertRaisesRegex(render_site.RenderError, "count=2, parsed=2"):
            render_site.parse_apksigner_output(multi_signer_bt37)

        # Rotated multi-block output (count=1 but 2 signer digests) must fail closed.
        rotated_multi_bt37 = "\n".join(
            [
                "Verifies",
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): true",
                "Number of signers: 1",
                f"V3.1 Signer (minSdkVersion=33, maxSdkVersion=2147483647): certificate SHA-256 digest: {CERT_HEX}",
                f"V3.0 Signer (minSdkVersion=28, maxSdkVersion=32): certificate SHA-256 digest: {WRONG_CERT_HEX}",
            ]
        )
        with self.assertRaisesRegex(render_site.RenderError, "count=1, parsed=2"):
            render_site.parse_apksigner_output(rotated_multi_bt37)

        # Missing, duplicate, or malformed Number of signers declarations fail closed.
        for label, bad_stdout in (
            (
                "missing count",
                f"Verifies\nVerified using v2 scheme (APK Signature Scheme v2): true\nV2 Signer: certificate SHA-256 digest: {CERT_HEX}\n",
            ),
            (
                "duplicate count",
                f"Verifies\nNumber of signers: 1\nNumber of signers: 1\nV2 Signer: certificate SHA-256 digest: {CERT_HEX}\n",
            ),
            (
                "malformed count",
                f"Verifies\nNumber of signers: one\nV2 Signer: certificate SHA-256 digest: {CERT_HEX}\n",
            ),
        ):
            with self.subTest(bad_count=label):
                with self.assertRaises(render_site.RenderError):
                    render_site.parse_apksigner_output(bad_stdout)

    def test_find_android_build_tools_pinning_and_preference(self) -> None:
        sdk_root = self.tmp_dir / "sdk"
        bt36 = sdk_root / "build-tools" / "36.0.0"
        bt37 = sdk_root / "build-tools" / "37.0.0"
        for d in (bt36, bt37):
            d.mkdir(parents=True, exist_ok=True)
            (d / "aapt2").write_text("", encoding="utf-8")
            (d / "apksigner").write_text("", encoding="utf-8")

        # Default discovery prefers pinned 36.0.0 over newer 37.0.0.
        self.assertEqual(
            render_site.find_android_build_tools(sdk_roots=[str(sdk_root)]),
            bt36,
        )

        # Explicit required_version selects exact matching version.
        self.assertEqual(
            render_site.find_android_build_tools(
                required_version="37.0.0", sdk_roots=[str(sdk_root)]
            ),
            bt37,
        )

        # Mismatched explicit_dir vs required_version fails closed.
        with self.assertRaisesRegex(render_site.RenderError, "does not match required version"):
            render_site.find_android_build_tools(
                explicit_dir=bt37, required_version="36.0.0"
            )

        # Missing required_version fails closed even when another version exists.
        with self.assertRaisesRegex(render_site.RenderError, "35.0.0"):
            render_site.find_android_build_tools(
                required_version="35.0.0", sdk_roots=[str(sdk_root)]
            )

        # Invalid required_version fails closed.
        for bad_ver in ("", "  ", "../36.0.0", "36.0.0/sub"):
            with self.subTest(bad_ver=bad_ver):
                with self.assertRaisesRegex(render_site.RenderError, "Invalid Android SDK build-tools version"):
                    render_site.find_android_build_tools(
                        required_version=bad_ver, sdk_roots=[str(sdk_root)]
                    )

    def test_cli_end_to_end_with_bt37_format_and_pinned_version(self) -> None:
        bt_dir = self.tmp_dir / "sdk" / "build-tools" / "37.0.0"
        bt_dir.mkdir(parents=True, exist_ok=True)
        args_log = self.tmp_dir / "apksigner_args.txt"

        aapt2_stub = bt_dir / "aapt2"
        aapt2_stub.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"version\" ]; then\n"
            "  echo \"Android Asset Packaging Tool (aapt) 2.21\" >&2\n"
            "  exit 0\n"
            "fi\n"
            "echo \"package: name='com.serstkov.jsbreathing' versionCode='1' versionName='1.0.0'\"\n"
            "echo \"minSdkVersion:'30'\"\n",
            encoding="utf-8",
        )
        apksigner_stub = bt_dir / "apksigner"
        apksigner_stub.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"version\" ]; then\n"
            "  echo \"WARNING: Java native access warning\" >&2\n"
            "  echo \"0.9\"\n"
            "  exit 0\n"
            "fi\n"
            f"printf '%s\\n' \"$@\" > \"{args_log}\"\n"
            "echo \"Verifies\"\n"
            "echo \"Verified using v1 scheme (JAR signing): false\"\n"
            "echo \"Verified using v2 scheme (APK Signature Scheme v2): true\"\n"
            "echo \"Verified using v3 scheme (APK Signature Scheme v3): false\"\n"
            "echo \"Verified using v3.1 scheme (APK Signature Scheme v3.1): false\"\n"
            "echo \"Verified using v3.2 scheme (APK Signature Scheme v3.2): false\"\n"
            "echo \"Verified using v4 scheme (APK Signature Scheme v4): false\"\n"
            "echo \"Verified for SourceStamp: false\"\n"
            "echo \"Number of signers: 1\"\n"
            "echo \"V2 Signer: certificate DN: CN=JSBreathing\"\n"
            f"echo \"V2 Signer: certificate SHA-256 digest: {CERT_HEX}\"\n"
            f"echo \"V2 Signer: public key SHA-256 digest: {WRONG_CERT_HEX}\"\n",
            encoding="utf-8",
        )
        for tool in (aapt2_stub, apksigner_stub):
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)

        apk_bytes = b"bt37-signed-apk-bytes"
        entry, digest = build_release_fixture("v1.0.0", apk_bytes=apk_bytes)
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        exit_code = render_site.main(
            [
                "--config",
                str(self.config_path),
                "--template",
                str(self.template_path),
                "--styles",
                str(self.styles_path),
                "--privacy-dir",
                str(self.privacy_dir),
                "--releases-json",
                str(releases_path),
                "--assets-dir",
                str(self.assets_dir),
                "--build-tools-dir",
                str(bt_dir),
                "--build-tools-version",
                "37.0.0",
                "--output-dir",
                str(self.output_dir),
            ]
        )
        self.assertEqual(exit_code, 0)
        recorded_args = args_log.read_text(encoding="utf-8").splitlines()
        self.assertIn("--min-sdk-version", recorded_args)
        idx = recorded_args.index("--min-sdk-version")
        self.assertEqual(recorded_args[idx + 1], "30")

        written = json.loads((self.output_dir / "release.json").read_text(encoding="utf-8"))
        self.assertEqual(written["version"], "v1.0.0")
        self.assertEqual(written["versionCode"], 1)
        self.assertEqual(written["sha256"], digest)

    def test_pages_workflow_pins_build_tools_36_0_0(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
        self.assertIn('ANDROID_BUILD_TOOLS_VERSION: "36.0.0"', workflow)
        self.assertIn("--build-tools-version", workflow)
        self.assertNotIn("sort -V -r", workflow)

    def test_released_download_panel_includes_collapsed_apk_install_disclosure(self) -> None:
        apk_bytes = b"kan95-signed-apk-bytes"
        entry, _ = build_release_fixture("v1.0.0", apk_bytes=apk_bytes)
        self._write_release_assets("v1.0.0", apk_bytes)
        releases_path = self._write_releases_json([entry])

        render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=releases_path,
            assets_dir=self.assets_dir,
            output_dir=self.output_dir,
            apk_inspector=lambda _p, _bt: make_inspection(version_code=1, version_name="1.0.0"),
        )

        index_html = (self.output_dir / "index.html").read_text(encoding="utf-8")

        # Native collapsed details/summary immediately below download-actions and before apk-meta.
        actions_idx = index_html.index('<div class="download-actions">')
        disclosure_idx = index_html.index('<details class="install-help">')
        meta_idx = index_html.index('<dl class="apk-meta">')
        self.assertLess(actions_idx, disclosure_idx)
        self.assertLess(disclosure_idx, meta_idx)
        self.assertNotIn('<details class="install-help" open', index_html)

        # Exact agreed wording and subtle accessible shield icon.
        expected_snippets = [
            "<summary>First time installing an APK?</summary>",
            "An APK is an Android installation file. Because this app is downloaded directly rather than through Google Play, Android may require additional permission.",
            "<li>Download the APK and open the downloaded file.</li>",
            "<li>If prompted, tap Settings and enable <strong>Allow from this source</strong> for your browser or file manager.</li>",
            "<li>Return to the installer and tap Install.</li>",
            "<strong>Your security matters</strong>",
            "<li>Download JSBreathing only from this official website.</li>",
            "<li>Keep Google Play Protect enabled.</li>",
            "<li>Do not ignore malware or harmful app warnings.</li>",
            "<li>Turn off the installation permission again once the app is installed.</li>",
            'class="install-help-shield"',
            'aria-hidden="true"',
        ]
        for snippet in expected_snippets:
            self.assertIn(snippet, index_html)

        # Footer avoids duplicating the "An APK is an Android installation file." sentence.
        footer_html = index_html[index_html.index("<footer>") :]
        self.assertNotIn("An APK is an Android installation file.", footer_html)
        self.assertIn("First time installing an APK?", footer_html)

    def test_prerelease_state_omits_download_panel_disclosure_and_keeps_footer_faq(self) -> None:
        render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=None,
            assets_dir=None,
            output_dir=self.output_dir,
        )

        index_html = (self.output_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('<details class="install-help">', index_html)
        footer_html = index_html[index_html.index("<footer>") :]
        self.assertIn("An APK is an Android installation file.", footer_html)

    def test_refreshed_hero_and_feature_descriptions_render_in_three_columns(self) -> None:
        render_site.render_site(
            config_path=self.config_path,
            template_path=self.template_path,
            styles_path=self.styles_path,
            privacy_dir=self.privacy_dir,
            releases_json_path=None,
            assets_dir=None,
            output_dir=self.output_dir,
        )

        index_html = (self.output_dir / "index.html").read_text(encoding="utf-8")
        expected_snippets = [
            "Find your rhythm through guided breathing, cold exposure and mindful daily practice.",
            "<small>01 / Breathe</small>",
            "<h2>Find your rhythm</h2>",
            "Personalise your breathing pace, rounds, voice guidance and background music. Optional Christian guidance brings Bible verses into your practice.",
            "<small>02 / Cold</small>",
            "<h2>Embrace the cold</h2>",
            "Time your cold showers and ice baths, and track your progress over time.",
            "<small>03 / Progress</small>",
            "<h2>Build consistency</h2>",
            "Explore your session history, take on weekly challenges and optionally sync your progress across devices with Google Drive.",
        ]
        for snippet in expected_snippets:
            self.assertIn(snippet, index_html)

        features_section = index_html[
            index_html.index('<section class="features"') : index_html.index("</section>", index_html.index('<section class="features"'))
        ]
        self.assertEqual(features_section.count("<article>"), 3)


if __name__ == "__main__":
    unittest.main()
