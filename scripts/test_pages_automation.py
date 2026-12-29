#!/usr/bin/env python3
"""Offline regression tests for KAN-44 automatic GitHub Pages deployment.

Covers:
- Separation of release event detection from trusted main-based deployment (tag-ref fix)
- Concurrent duplicate event coalescing and live release-content deduplication
- Genuine subsequent release-note edits (latest and historical releases)
- Manual recovery and intentional website redeployment with unchanged release metadata
- Security boundaries, least privileges, pinned actions, and draft/prerelease exclusion
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import fetch_releases  # noqa: E402
import render_site  # noqa: E402
from test_render_site import (  # noqa: E402
    CERT_HEX,
    build_release_fixture,
)

SHA_PINNED_USES_RE = re.compile(r"^\s*uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})\b")
ANY_USES_RE = re.compile(r"^\s*uses:\s+(.+)$")


class _FakeResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._stream = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_args) -> None:
        return None


def _parse_github_output(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


class WorkflowSecurityAndStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.trigger_path = REPO_ROOT / ".github" / "workflows" / "release-pages-trigger.yml"
        self.pages_path = REPO_ROOT / ".github" / "workflows" / "pages.yml"
        self.trigger_text = self.trigger_path.read_text(encoding="utf-8")
        self.pages_text = self.pages_path.read_text(encoding="utf-8")

    def test_pages_workflow_separates_release_trigger_and_deploys_only_from_main(self) -> None:
        # Regression for runs 52367804753 and 52367805039: pages.yml must never run on tag refs
        # via `on: release`, push, tag creation, or pull_request.
        on_section = self.pages_text.split("\npermissions:", 1)[0]
        self.assertIn("workflow_run:", on_section)
        self.assertIn('workflows: ["Detect Release for Pages"]', on_section)
        self.assertIn("types: [completed]", on_section)
        self.assertIn("workflow_dispatch:", on_section)
        self.assertNotRegex(on_section, r"(?m)^\s+release:")
        self.assertNotRegex(on_section, r"(?m)^\s+push:")
        self.assertNotRegex(on_section, r"(?m)^\s+create:")
        self.assertNotRegex(on_section, r"(?m)^\s+pull_request:")

        # Strict main-branch enforcement and full workflow_run security boundary validation.
        required_guards = [
            "github.repository == 'serstkov/JSBreathing'",
            "github.ref == 'refs/heads/main'",
            "github.event_name == 'workflow_dispatch'",
            "github.event_name == 'workflow_run'",
            "github.event.workflow_run.name == 'Detect Release for Pages'",
            "github.event.workflow_run.path == '.github/workflows/release-pages-trigger.yml'",
            "github.event.workflow_run.repository.full_name == 'serstkov/JSBreathing'",
            "github.event.workflow_run.head_repository.full_name == 'serstkov/JSBreathing'",
            "github.event.workflow_run.event == 'release'",
            "github.event.workflow_run.conclusion == 'success'",
        ]
        for guard in required_guards:
            self.assertIn(guard, self.pages_text)

        # Never downloads or executes untrusted artifacts or checks out head_sha/head_branch.
        self.assertNotIn("download-artifact", self.pages_text)
        self.assertNotIn("workflow_run.head_sha", self.pages_text)
        self.assertIn("ref: main", self.pages_text)
        self.assertIn("persist-credentials: false", self.pages_text)

    def test_release_trigger_workflow_is_unprivileged_and_coalesces_duplicate_events(self) -> None:
        self.assertIn("name: Detect Release for Pages", self.trigger_text)

        on_section = self.trigger_text.split("\npermissions:", 1)[0]
        self.assertIn("release:", on_section)
        self.assertIn("types: [published, edited]", on_section)
        self.assertNotIn("released", on_section)
        self.assertNotRegex(on_section, r"(?m)^\s+push:")
        self.assertNotRegex(on_section, r"(?m)^\s+create:")
        self.assertNotRegex(on_section, r"(?m)^\s+workflow_dispatch:")

        # Coalesces concurrent edited + published events for the same release.
        self.assertIn("group: pages-release-trigger-${{ github.event.release.id }}", self.trigger_text)
        self.assertIn("cancel-in-progress: true", self.trigger_text)

        # Excludes drafts, prereleases, and non-matching repositories/actions.
        for guard in [
            "github.repository == 'serstkov/JSBreathing'",
            "github.event_name == 'release'",
            "github.event.action == 'published' || github.event.action == 'edited'",
            "!github.event.release.draft",
            "!github.event.release.prerelease",
        ]:
            self.assertIn(guard, self.trigger_text)

        # Zero permissions, no checkout, no artifact upload, no deployment.
        self.assertEqual(self.trigger_text.count("permissions: {}"), 2)
        self.assertNotIn("contents:", self.trigger_text)
        self.assertNotIn("pages:", self.trigger_text)
        self.assertNotIn("id-token:", self.trigger_text)
        self.assertNotIn("actions/checkout", self.trigger_text)
        self.assertNotIn("upload-artifact", self.trigger_text)
        self.assertNotIn("deploy-pages", self.trigger_text)
        self.assertNotIn("environment:", self.trigger_text)

        # Never interpolate GitHub expressions directly inside `run:` shell code.
        run_block = self.trigger_text.split("run: |", 1)[1]
        self.assertNotIn("${{", run_block)

    def test_least_privileges_pinned_actions_and_deploy_gates_preserved(self) -> None:
        # All external actions across both workflows must be pinned to 40-char commit SHAs.
        for label, text in [
            ("release-pages-trigger.yml", self.trigger_text),
            ("pages.yml", self.pages_text),
        ]:
            for line in text.splitlines():
                if ANY_USES_RE.match(line):
                    self.assertRegex(
                        line,
                        SHA_PINNED_USES_RE,
                        f"Unpinned action in {label}: {line.strip()}",
                    )

        # Preserve least privileges and environment protections on pages.yml.
        self.assertIn("\npermissions: {}\n", self.pages_text)
        build_block, deploy_block = self.pages_text.split("\n  deploy:\n", 1)
        self.assertIn("contents: read", build_block)
        self.assertNotIn("pages: write", build_block)
        self.assertNotIn("id-token: write", build_block)
        self.assertNotIn("actions: read", build_block)
        self.assertIn("pages: write", deploy_block)
        self.assertIn("id-token: write", deploy_block)
        self.assertNotIn("contents:", deploy_block)
        self.assertIn("name: github-pages", deploy_block)

        # Serialized Pages deployment with isolated ignored runs, queue: max, and conditional upload/deploy gate.
        concurrency_block = self.pages_text.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertIn("&& 'pages' || format('pages-ignored-{0}', github.run_id)", concurrency_block)
        self.assertIn("startsWith(github.event.workflow_run.head_branch, 'v')", concurrency_block)
        self.assertIn("github.event.workflow_run.conclusion == 'success'", concurrency_block)
        self.assertIn("cancel-in-progress: false", concurrency_block)
        self.assertIn("queue: max", concurrency_block)
        self.assertNotIn("cancel-in-progress: true", concurrency_block)

        self.assertIn("startsWith(github.event.workflow_run.head_branch, 'v')", build_block)
        self.assertIn(
            "if: steps.fetch.outputs.release_eligible == 'true' && steps.render.outputs.should_deploy == 'true'",
            build_block,
        )
        self.assertIn(
            "if: needs.build.result == 'success' && needs.build.outputs.should_deploy == 'true'",
            deploy_block,
        )
        self.assertIn('ANDROID_BUILD_TOOLS_VERSION: "36.0.0"', build_block)

        # Post-deploy advisory cache marker uses built-in actions/cache (no extra permissions),
        # runs only after deploy-pages succeeds, orders by UTC deployTimestamp (retaining deployRun
        # for identification only), and never interpolates expressions in shell.
        self.assertIn("actions/cache/restore@", build_block)
        self.assertIn("pages-last-deployed-v2-", build_block)
        self.assertIn("--deploy-timestamp", build_block)
        self.assertIn("--live-deploy-timestamp", build_block)
        self.assertIn("--deploy-run", build_block)
        self.assertIn("actions/cache/save@", deploy_block)
        self.assertIn("deployTimestamp", deploy_block)
        self.assertIn("deployRun", deploy_block)
        self.assertIn("pages-last-deployed-v2-", deploy_block)
        deploy_pages_idx = deploy_block.index("uses: actions/deploy-pages@")
        cache_save_idx = deploy_block.index("uses: actions/cache/save@")
        self.assertLess(deploy_pages_idx, cache_save_idx)
        deploy_run_block = deploy_block.split("run: |", 1)[1].split("\n      - name:", 1)[0]
        self.assertNotIn("${{", deploy_run_block)


class ReleaseEligibilityAndLiveDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.config_path = REPO_ROOT / "site" / "app-config.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_fetch_live_release_digest_extracts_valid_meta_and_handles_missing_and_404(self) -> None:
        expected_digest = "a" * 64
        captured_headers: dict[str, str] = {}

        class _HtmlWithDigestOpener:
            def open(self, req: Request, timeout: int = 30) -> _FakeResponse:
                captured_headers.update(dict(req.header_items()))
                html_doc = (
                    "<!doctype html><html><head>"
                    f'<meta name="jsbreathing-release-digest" content="{expected_digest}">'
                    '<meta name="jsbreathing-deploy-timestamp" content="2026-12-29T18:00:00.123456Z">'
                    '<meta name="jsbreathing-deploy-run" content="52400000100-1">'
                    "</head></html>"
                )
                return _FakeResponse(html_doc.encode("utf-8"))

        digest, deploy_timestamp = fetch_releases.fetch_live_site_metadata(
            "https://serstkov.github.io/JSBreathing/",
            opener_factory=lambda *_h: _HtmlWithDigestOpener(),
        )
        self.assertEqual(digest, expected_digest)
        self.assertEqual(deploy_timestamp, "2026-12-29T18:00:00.123456Z")
        self.assertEqual(captured_headers.get("Cache-control"), "no-cache")
        self.assertEqual(
            fetch_releases.fetch_live_release_digest(
                "https://serstkov.github.io/JSBreathing/",
                opener_factory=lambda *_h: _HtmlWithDigestOpener(),
            ),
            expected_digest,
        )

        # Malformed live deploy timestamp meta is safely ignored (returns None) while preserving digest.
        class _MalformedTsOpener:
            def open(self, _req: Request, timeout: int = 30) -> _FakeResponse:
                html_doc = (
                    "<!doctype html><html><head>"
                    f'<meta name="jsbreathing-release-digest" content="{expected_digest}">'
                    '<meta name="jsbreathing-deploy-timestamp" content="2026-99-99T18:00:00.000000Z">'
                    "</head></html>"
                )
                return _FakeResponse(html_doc.encode("utf-8"))

        digest_m, ts_m = fetch_releases.fetch_live_site_metadata(
            "https://serstkov.github.io/JSBreathing/",
            opener_factory=lambda *_h: _MalformedTsOpener(),
        )
        self.assertEqual(digest_m, expected_digest)
        self.assertIsNone(ts_m)

        class _LegacyHtmlOpener:
            def open(self, _req: Request, timeout: int = 30) -> _FakeResponse:
                return _FakeResponse(b"<!doctype html><html><head><title>Old</title></head></html>")

        self.assertIsNone(
            fetch_releases.fetch_live_release_digest(
                "https://serstkov.github.io/JSBreathing/",
                opener_factory=lambda *_h: _LegacyHtmlOpener(),
            )
        )

        class _NotFoundOpener:
            def open(self, req: Request, timeout: int = 30):
                raise HTTPError(req.full_url, 404, "Not Found", Message(), None)

        self.assertIsNone(
            fetch_releases.fetch_live_release_digest(
                "https://serstkov.github.io/JSBreathing/",
                opener_factory=lambda *_h: _NotFoundOpener(),
            )
        )

        # Blocked redirect must still fail closed.
        class _RedirectBlockedOpener:
            def open(self, _req: Request, timeout: int = 30):
                raise render_site.RenderError("Blocked redirect to disallowed URL host 'evil.example.com'.")

        with self.assertRaisesRegex(render_site.RenderError, "Blocked redirect"):
            fetch_releases.fetch_live_release_digest(
                "https://serstkov.github.io/JSBreathing/",
                opener_factory=lambda *_h: _RedirectBlockedOpener(),
            )

    def test_workflow_run_skips_draft_and_prerelease_triggers_without_downloading(self) -> None:
        download_calls: list[str] = []

        def fail_if_download(url: str, *_a, **_k) -> int:
            download_calls.append(url)
            raise AssertionError(f"Should not download asset for ineligible trigger: {url}")

        # Case 1: Draft edit whose workflow_run.head_branch is 'main' (non-semver).
        gh_out_draft = self.tmp_dir / "out_draft.txt"
        summary_draft = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work_draft",
            trigger_event="workflow_run",
            trigger_tag="main",
            github_output=gh_out_draft,
            fetch_releases_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                AssertionError("Should not query Releases API for non-semver ref")
            ),
            download_asset_fn=fail_if_download,
            fetch_live_fn=lambda *_a, **_k: False,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(summary_draft["release_eligible"])
        self.assertEqual(summary_draft["ineligible_reason"], "non-semver-trigger-ref")
        self.assertEqual(_parse_github_output(gh_out_draft)["release_eligible"], "false")

        # Case 2: Prerelease tag like v1.2.0-rc.1 (non-semver).
        gh_out_pre_tag = self.tmp_dir / "out_pre_tag.txt"
        summary_pre_tag = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work_pre_tag",
            trigger_event="workflow_run",
            trigger_tag="v1.2.0-rc.1",
            github_output=gh_out_pre_tag,
            fetch_releases_fn=lambda *_a, **_k: [],
            download_asset_fn=fail_if_download,
            fetch_live_fn=lambda *_a, **_k: False,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(summary_pre_tag["release_eligible"])
        self.assertEqual(_parse_github_output(gh_out_pre_tag)["release_eligible"], "false")

        # Case 3: Prerelease using strict semver tag v1.2.0 with prerelease=True.
        prerelease_entry = {
            "tag_name": "v1.2.0",
            "draft": False,
            "prerelease": True,
            "assets": [],
        }
        gh_out_pre_flag = self.tmp_dir / "out_pre_flag.txt"
        summary_pre_flag = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work_pre_flag",
            trigger_event="workflow_run",
            trigger_tag="v1.2.0",
            github_output=gh_out_pre_flag,
            fetch_releases_fn=lambda _r, token=None: [prerelease_entry],
            download_asset_fn=fail_if_download,
            fetch_live_fn=lambda *_a, **_k: False,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(summary_pre_flag["release_eligible"])
        self.assertEqual(summary_pre_flag["ineligible_reason"], "draft-or-prerelease")
        self.assertEqual(_parse_github_output(gh_out_pre_flag)["release_eligible"], "false")
        self.assertEqual(download_calls, [])

    def test_workflow_run_eligible_release_fetches_live_digest_while_manual_dispatch_skips_it(self) -> None:
        v11 = {
            "tag_name": "v1.1.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "jsbreathing-v1.1.0.apk",
                    "size": 120,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.1.0/jsbreathing-v1.1.0.apk",
                },
                {
                    "name": "jsbreathing-v1.1.0.apk.sha256",
                    "size": 90,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.1.0/jsbreathing-v1.1.0.apk.sha256",
                },
            ],
        }
        expected_digest = "b" * 64
        digest_calls = {"count": 0}

        def fake_download(_url: str, dest: Path, **_kwargs) -> int:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"ok")
            return 2

        def fake_fetch_digest(_site_url: str) -> str:
            digest_calls["count"] += 1
            return expected_digest

        gh_out_auto = self.tmp_dir / "out_auto.txt"
        summary_auto = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work_auto",
            trigger_event="workflow_run",
            trigger_tag="v1.1.0",
            github_output=gh_out_auto,
            fetch_releases_fn=lambda _r, token=None: [v11],
            download_asset_fn=fake_download,
            fetch_live_fn=lambda _u, _d: True,
            fetch_live_digest_fn=fake_fetch_digest,
            sleep_fn=lambda _s: None,
        )
        self.assertTrue(summary_auto["release_eligible"])
        self.assertEqual(summary_auto["trigger_tag"], "v1.1.0")
        self.assertEqual(summary_auto["live_release_digest"], expected_digest)
        self.assertEqual(digest_calls["count"], 1)
        out_auto = _parse_github_output(gh_out_auto)
        self.assertEqual(out_auto["release_eligible"], "true")
        self.assertEqual(out_auto["trigger_tag"], "v1.1.0")
        self.assertEqual(out_auto["live_release_digest"], expected_digest)

        # Manual workflow_dispatch always deploys and does not query live HTML digest.
        summary_manual = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work_manual",
            trigger_event="workflow_dispatch",
            fetch_releases_fn=lambda _r, token=None: [v11],
            download_asset_fn=fake_download,
            fetch_live_fn=lambda _u, _d: True,
            fetch_live_digest_fn=fake_fetch_digest,
            sleep_fn=lambda _s: None,
        )
        self.assertTrue(summary_manual["release_eligible"])
        self.assertEqual(summary_manual["live_release_digest"], "")
        self.assertEqual(digest_calls["count"], 1)


class DeployDecisionAndDeduplicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.config_path = REPO_ROOT / "site" / "app-config.json"
        self.template_path = REPO_ROOT / "site" / "index.template.html"
        self.styles_path = REPO_ROOT / "site" / "styles.css"
        self.privacy_dir = REPO_ROOT / "privacy"
        self.assets_dir = self.tmp_dir / "assets"
        self.assets_dir.mkdir(parents=True, exist_ok=True)
        self.build_tools_dir = self._create_stub_build_tools(version_code=2, version_name="1.1.0")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _create_stub_build_tools(self, *, version_code: int, version_name: str) -> Path:
        bt_dir = self.tmp_dir / f"bt-{version_code}-{version_name}"
        bt_dir.mkdir(parents=True, exist_ok=True)

        aapt2 = bt_dir / "aapt2"
        aapt2.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if len(sys.argv) >= 2 and sys.argv[1] == 'version':\n"
            "    print('Android Asset Packaging Tool (aapt) 2:19-36.0.0')\n"
            "    raise SystemExit(0)\n"
            f"print(\"package: name='com.serstkov.jsbreathing' versionCode='{version_code}' versionName='{version_name}'\")\n"
            "print(\"minSdkVersion:'30'\")\n",
            encoding="utf-8",
        )
        aapt2.chmod(aapt2.stat().st_mode | stat.S_IEXEC)

        apksigner = bt_dir / "apksigner"
        apksigner.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if len(sys.argv) >= 2 and sys.argv[1] == 'version':\n"
            "    print('0.9')\n"
            "    raise SystemExit(0)\n"
            "print('Verifies')\n"
            "print('Verified using v1 scheme (JAR signing): false')\n"
            "print('Verified using v2 scheme (APK Signature Scheme v2): true')\n"
            "print('Verified using v3 scheme (APK Signature Scheme v3): true')\n"
            "print('Number of signers: 1')\n"
            f"print('Signer #1 certificate SHA-256 digest: {CERT_HEX}')\n",
            encoding="utf-8",
        )
        apksigner.chmod(apksigner.stat().st_mode | stat.S_IEXEC)
        return bt_dir

    def _stage_fixture(self, tag: str, apk_bytes: bytes, *, include_apk: bool = True) -> None:
        tag_dir = self.assets_dir / tag
        tag_dir.mkdir(parents=True, exist_ok=True)
        apk_name = f"jsbreathing-{tag}.apk"
        digest = hashlib.sha256(apk_bytes).hexdigest()
        if include_apk:
            (tag_dir / apk_name).write_bytes(apk_bytes)
        (tag_dir / f"{apk_name}.sha256").write_text(f"{digest}  {apk_name}\n", encoding="utf-8")

    def _run_render_cli(
        self,
        *,
        releases: list[dict] | None,
        output_dir: Path,
        deploy_mode: str,
        current_release_json: Path | None = None,
        live_release_digest: str = "",
        live_deploy_timestamp: str = "",
        deploy_timestamp: str = "",
        deploy_run: str = "",
        last_deployed_state: Path | None = None,
        trigger_tag: str = "",
        build_tools_dir: Path | None = None,
    ) -> tuple[int, dict[str, str]]:
        gh_out = self.tmp_dir / f"gh_out_{output_dir.name}_{deploy_mode}.txt"
        gh_out.unlink(missing_ok=True)
        argv = [
            "--config",
            str(self.config_path),
            "--template",
            str(self.template_path),
            "--styles",
            str(self.styles_path),
            "--privacy-dir",
            str(self.privacy_dir),
            "--output-dir",
            str(output_dir),
            "--deploy-mode",
            deploy_mode,
            "--github-output",
            str(gh_out),
        ]
        if releases is not None:
            releases_path = self.tmp_dir / f"releases_{output_dir.name}.json"
            releases_path.write_text(json.dumps(releases), encoding="utf-8")
            argv += ["--releases-json", str(releases_path), "--assets-dir", str(self.assets_dir)]
        if current_release_json is not None:
            argv += ["--current-release-json", str(current_release_json)]
        if live_release_digest:
            argv += ["--live-release-digest", live_release_digest]
        if live_deploy_timestamp:
            argv += ["--live-deploy-timestamp", live_deploy_timestamp]
        if deploy_timestamp:
            argv += ["--deploy-timestamp", deploy_timestamp]
        if deploy_run:
            argv += ["--deploy-run", deploy_run]
        if last_deployed_state is not None:
            argv += ["--last-deployed-state", str(last_deployed_state)]
        if trigger_tag:
            argv += ["--trigger-tag", trigger_tag]
        if build_tools_dir is not None:
            argv += ["--build-tools-dir", str(build_tools_dir)]

        rc = render_site.main(argv)
        outputs = _parse_github_output(gh_out) if gh_out.exists() else {}
        return rc, outputs

    def test_duplicate_event_skips_deploy_while_genuine_edits_and_manual_recovery_deploy(self) -> None:
        v10_bytes = b"apk-bytes-v10"
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.0.0", v10_bytes, include_apk=False)
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)

        v10, _ = build_release_fixture(
            "v1.0.0",
            apk_bytes=v10_bytes,
            body="- Initial public release",
            published_at="2026-12-28T15:22:08Z",
        )
        v11, _ = build_release_fixture(
            "v1.1.0",
            apk_bytes=v11_bytes,
            body="- Added voice improvements",
            published_at="2026-12-28T19:22:48Z",
        )

        # 1. Initial publish (no live site yet): deploys and embeds release-content digest meta.
        out_first = self.tmp_dir / "dist_first"
        rc, outputs = self._run_render_cli(
            releases=[v11, v10],
            output_dir=out_first,
            deploy_mode="auto",
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["deploy_reason"], "initial-release")
        live_digest = outputs["release_content_digest"]
        self.assertRegex(live_digest, r"^[0-9a-f]{64}$")
        self.assertIn(
            f'<meta name="jsbreathing-release-digest" content="{live_digest}">',
            (out_first / "index.html").read_text(encoding="utf-8"),
        )
        live_release_json = out_first / "release.json"

        # 2. Duplicate/second event with identical release content: skips deployment!
        out_dup = self.tmp_dir / "dist_dup"
        rc, outputs = self._run_render_cli(
            releases=[v11, v10],
            output_dir=out_dup,
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest=live_digest,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "false")
        self.assertEqual(outputs["deploy_reason"], "unchanged-release-content")

        # 3. Genuine subsequent release-note edit on latest release (v1.1.0): deploys!
        v11_edited = dict(v11, body="- Added voice improvements\n- Fixed typo in release notes")
        out_edit_latest = self.tmp_dir / "dist_edit_latest"
        rc, outputs = self._run_render_cli(
            releases=[v11_edited, v10],
            output_dir=out_edit_latest,
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest=live_digest,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["deploy_reason"], "latest-release-changed")
        self.assertNotEqual(outputs["release_content_digest"], live_digest)

        # 4. Genuine subsequent release-note edit on older release (v1.0.0): release.json unchanged,
        # but release-content digest changes -> deploys updated history!
        v10_edited = dict(v10, body="- Initial public release (clarified notes)")
        out_edit_older = self.tmp_dir / "dist_edit_older"
        rc, outputs = self._run_render_cli(
            releases=[v11, v10_edited],
            output_dir=out_edit_older,
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest=live_digest,
            trigger_tag="v1.0.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["deploy_reason"], "release-history-changed")
        self.assertNotEqual(outputs["release_content_digest"], live_digest)

        # 5. Manual recovery / intentional website redeployment with unchanged release metadata: deploys!
        out_manual = self.tmp_dir / "dist_manual"
        rc, outputs = self._run_render_cli(
            releases=[v11, v10],
            output_dir=out_manual,
            deploy_mode="always",
            current_release_json=live_release_json,
            live_release_digest=live_digest,
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["deploy_reason"], "manual-dispatch")

    def test_legacy_live_site_without_digest_meta_and_prerelease_auto_guard(self) -> None:
        v10_bytes = b"apk-bytes-v10"
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.0.0", v10_bytes, include_apk=False)
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)
        v10, _ = build_release_fixture("v1.0.0", apk_bytes=v10_bytes)
        v11, _ = build_release_fixture("v1.1.0", apk_bytes=v11_bytes)

        out_base = self.tmp_dir / "dist_legacy_base"
        rc, _ = self._run_render_cli(
            releases=[v11, v10],
            output_dir=out_base,
            deploy_mode="always",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        live_release_json = out_base / "release.json"

        # Duplicate event on latest release against legacy live site (no meta tag): skipped.
        rc, outputs = self._run_render_cli(
            releases=[v11, v10],
            output_dir=self.tmp_dir / "dist_legacy_dup",
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest="",
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "false")
        self.assertEqual(outputs["deploy_reason"], "unchanged-latest-release")

        # Older release edited against legacy live site (no meta tag): deploys and writes meta tag.
        rc, outputs = self._run_render_cli(
            releases=[v11, v10],
            output_dir=self.tmp_dir / "dist_legacy_older",
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest="",
            trigger_tag="v1.0.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["deploy_reason"], "legacy-live-site-older-release-event")

        # Auto run with zero stable releases never deploys; manual dispatch still allowed.
        rc_auto, out_auto = self._run_render_cli(
            releases=[],
            output_dir=self.tmp_dir / "dist_empty_auto",
            deploy_mode="auto",
        )
        self.assertEqual(rc_auto, 0)
        self.assertEqual(out_auto["should_deploy"], "false")
        self.assertEqual(out_auto["deploy_reason"], "no-stable-release")
        self.assertNotIn(
            "jsbreathing-release-digest",
            (self.tmp_dir / "dist_empty_auto" / "index.html").read_text(encoding="utf-8"),
        )

        rc_manual, out_manual = self._run_render_cli(
            releases=[],
            output_dir=self.tmp_dir / "dist_empty_manual",
            deploy_mode="always",
        )
        self.assertEqual(rc_manual, 0)
        self.assertEqual(out_manual["should_deploy"], "true")
        self.assertEqual(out_manual["deploy_reason"], "manual-dispatch")

    def test_invalid_digest_or_downgrade_fails_closed_without_deploy_output(self) -> None:
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)
        v11, _ = build_release_fixture("v1.1.0", apk_bytes=v11_bytes)

        out_base = self.tmp_dir / "dist_guard_base"
        rc, _ = self._run_render_cli(
            releases=[v11],
            output_dir=out_base,
            deploy_mode="always",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc, 0)
        live_release_json = out_base / "release.json"

        # Invalid live digest fails closed without writing should_deploy=true.
        rc_bad_digest, out_bad_digest = self._run_render_cli(
            releases=[v11],
            output_dir=self.tmp_dir / "dist_bad_digest",
            deploy_mode="auto",
            current_release_json=live_release_json,
            live_release_digest="not-a-sha256",
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_bad_digest, 1)
        self.assertEqual(out_bad_digest, {})

        # Downgrade baseline (live is v1.2.0, candidate is v1.1.0) fails closed.
        higher_live = json.loads(live_release_json.read_text(encoding="utf-8"))
        higher_live["version"] = "v1.2.0"
        higher_live["versionCode"] = 3
        higher_live_path = self.tmp_dir / "higher-live.json"
        higher_live_path.write_text(json.dumps(higher_live), encoding="utf-8")

        rc_downgrade, out_downgrade = self._run_render_cli(
            releases=[v11],
            output_dir=self.tmp_dir / "dist_downgrade",
            deploy_mode="auto",
            current_release_json=higher_live_path,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_downgrade, 1)
        self.assertEqual(out_downgrade, {})

    def test_cached_post_deploy_digest_prevents_stale_cdn_duplicates_and_preserves_edits_reverts_and_manual(self) -> None:
        v10_bytes = b"apk-bytes-v10"
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.0.0", v10_bytes, include_apk=True)
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)
        bt_v10 = self._create_stub_build_tools(version_code=1, version_name="1.0.0")

        v10, _ = build_release_fixture(
            "v1.0.0",
            apk_bytes=v10_bytes,
            body="- Initial public release",
            published_at="2026-12-28T15:22:08Z",
        )
        v11, _ = build_release_fixture(
            "v1.1.0",
            apk_bytes=v11_bytes,
            body="- Added voice improvements",
            published_at="2026-12-28T19:22:48Z",
        )

        ts_v10 = "2026-12-29T18:00:00.000000Z"
        ts_r1 = "2026-12-29T18:01:00.000000Z"
        ts_r2 = "2026-12-29T18:02:00.000000Z"
        ts_r3 = "2026-12-29T18:03:00.000000Z"

        # Render stale live baseline representing v1.0.0 deployed at ts_v10 still served by CDN.
        out_stale_v10 = self.tmp_dir / "dist_stale_v10"
        rc_v10, out_v10 = self._run_render_cli(
            releases=[v10],
            output_dir=out_stale_v10,
            deploy_mode="always",
            deploy_timestamp=ts_v10,
            deploy_run="100-1",
            build_tools_dir=bt_v10,
        )
        self.assertEqual(rc_v10, 0)
        v10_html = (out_stale_v10 / "index.html").read_text(encoding="utf-8")
        self.assertIn(f'<meta name="jsbreathing-deploy-timestamp" content="{ts_v10}">', v10_html)
        self.assertIn('<meta name="jsbreathing-deploy-run" content="100-1">', v10_html)
        self.assertEqual(out_v10["deploy_timestamp"], ts_v10)
        stale_live_release_json = out_stale_v10 / "release.json"
        stale_live_digest = out_v10["release_content_digest"]

        # Match production staging: only latest release (v1.1.0) APK is staged on disk.
        (self.assets_dir / "v1.0.0" / "jsbreathing-v1.0.0.apk").unlink()

        # Run 101-1 deployed v1.1.0 (content A = digest D1) at ts_r1 and recorded it in cache.
        out_run1 = self.tmp_dir / "dist_run1"
        rc_r1, out_r1 = self._run_render_cli(
            releases=[v11, v10],
            output_dir=out_run1,
            deploy_mode="auto",
            current_release_json=stale_live_release_json,
            live_release_digest=stale_live_digest,
            live_deploy_timestamp=ts_v10,
            deploy_timestamp=ts_r1,
            deploy_run="101-1",
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_r1, 0)
        self.assertEqual(out_r1["should_deploy"], "true")
        digest_d1 = out_r1["release_content_digest"]

        cache_marker = self.tmp_dir / "pages-last-deployed-digest.json"
        cache_marker.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_d1,
                    "deployTimestamp": ts_r1,
                    "deployRun": "101-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # 1. Sequential duplicate arrives while CDN STILL serves stale ts_v10 (v1.0.0):
        # cache (ts_r1) > live (ts_v10) and cached D1 == candidate D1 -> skipped!
        rc_dup, out_dup = self._run_render_cli(
            releases=[v11, v10],
            output_dir=self.tmp_dir / "dist_stale_cdn_dup",
            deploy_mode="auto",
            current_release_json=stale_live_release_json,
            live_release_digest=stale_live_digest,
            live_deploy_timestamp=ts_v10,
            deploy_timestamp=ts_r2,
            deploy_run="102-1",
            last_deployed_state=cache_marker,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_dup, 0)
        self.assertEqual(out_dup["should_deploy"], "false")
        self.assertEqual(out_dup["deploy_reason"], "unchanged-cached-release-digest")

        # 2. Genuine edit (content B = digest D2) arrives while CDN is STILL stale at ts_v10:
        # cache (ts_r1) > live (ts_v10) and D2 != cached D1 -> deploys!
        v11_edited = dict(v11, body="- Added voice improvements\n- Clarified upgrade notes")
        out_run2 = self.tmp_dir / "dist_stale_cdn_edit"
        rc_edit, out_edit = self._run_render_cli(
            releases=[v11_edited, v10],
            output_dir=out_run2,
            deploy_mode="auto",
            current_release_json=stale_live_release_json,
            live_release_digest=stale_live_digest,
            live_deploy_timestamp=ts_v10,
            deploy_timestamp=ts_r2,
            deploy_run="102-1",
            last_deployed_state=cache_marker,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_edit, 0)
        self.assertEqual(out_edit["should_deploy"], "true")
        self.assertEqual(out_edit["deploy_reason"], "cached-release-digest-changed")
        digest_d2 = out_edit["release_content_digest"]
        self.assertNotEqual(digest_d2, digest_d1)

        # 3. Immediate revert back to D1 after D2 deployed at ts_r2 while CDN is stale at ts_r1 (D1):
        # cache (ts_r2) > live (ts_r1) and cached D2 != candidate D1 -> deploys revert cleanly!
        cache_marker.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_d2,
                    "deployTimestamp": ts_r2,
                    "deployRun": "102-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        rc_revert, out_revert = self._run_render_cli(
            releases=[v11, v10],
            output_dir=self.tmp_dir / "dist_stale_cdn_revert",
            deploy_mode="auto",
            current_release_json=out_run1 / "release.json",
            live_release_digest=digest_d1,
            live_deploy_timestamp=ts_r1,
            deploy_timestamp=ts_r3,
            deploy_run="103-1",
            last_deployed_state=cache_marker,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_revert, 0)
        self.assertEqual(out_revert["should_deploy"], "true")
        self.assertEqual(out_revert["deploy_reason"], "cached-release-digest-changed")

        # 4. Manual workflow_dispatch always deploys even when cached marker matches candidate.
        cache_marker.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_d1,
                    "deployTimestamp": ts_r1,
                    "deployRun": "101-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        rc_manual, out_manual = self._run_render_cli(
            releases=[v11, v10],
            output_dir=self.tmp_dir / "dist_cached_manual",
            deploy_mode="always",
            current_release_json=out_run1 / "release.json",
            live_release_digest=digest_d1,
            live_deploy_timestamp=ts_r1,
            deploy_timestamp=ts_r3,
            deploy_run="104-1",
            last_deployed_state=cache_marker,
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_manual, 0)
        self.assertEqual(out_manual["should_deploy"], "true")
        self.assertEqual(out_manual["deploy_reason"], "manual-dispatch")

        # 5. Malformed, legacy (missing deployTimestamp), or invalid-timestamp cache markers are ignored safely.
        for bad_name, bad_payload in [
            ("corrupt-marker.json", "{not-valid-json"),
            ("missing-ts-marker.json", json.dumps({"releaseContentDigest": digest_d1, "deployRun": "101-1"})),
            ("bad-ts-marker.json", json.dumps({"releaseContentDigest": digest_d1, "deployTimestamp": "not-a-timestamp"})),
        ]:
            bad_marker = self.tmp_dir / bad_name
            bad_marker.write_text(bad_payload, encoding="utf-8")
            rc_bad, out_bad = self._run_render_cli(
                releases=[v11, v10],
                output_dir=self.tmp_dir / f"dist_{bad_name}",
                deploy_mode="auto",
                current_release_json=out_run1 / "release.json",
                live_release_digest=digest_d1,
                live_deploy_timestamp=ts_r1,
                deploy_timestamp=ts_r3,
                deploy_run="105-1",
                last_deployed_state=bad_marker,
                trigger_tag="v1.1.0",
                build_tools_dir=self.build_tools_dir,
            )
            self.assertEqual(rc_bad, 0)
            self.assertEqual(out_bad["should_deploy"], "false")
            self.assertEqual(out_bad["deploy_reason"], "unchanged-release-content")

    def test_stale_cache_after_failed_cache_save_never_overrides_confirmed_live_content(self) -> None:
        # Regression for reproduced 85a9064 bug:
        # 1. Content A deployed and cached at T1 (run 100-1).
        # 2. Content B deployed at T2 (run 101-1), but cache save FAILED (live shows B @ T2, cache still has A @ T1).
        # 3. Reverting notes back to A MUST deploy (must NOT skip due to stale cache A).
        # 4. Repeating B MUST skip (must NOT redeploy due to stale cache A).
        v10_bytes = b"apk-bytes-v10"
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.0.0", v10_bytes, include_apk=False)
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)

        v10, _ = build_release_fixture("v1.0.0", apk_bytes=v10_bytes, body="- Initial release")
        v11_a, _ = build_release_fixture("v1.1.0", apk_bytes=v11_bytes, body="- Notes version A")
        v11_b = dict(v11_a, body="- Notes version B")

        ts_a = "2026-12-29T18:00:00.000000Z"
        ts_b = "2026-12-29T18:05:00.000000Z"
        ts_c = "2026-12-29T18:10:00.000000Z"
        ts_d = "2026-12-29T18:15:00.000000Z"

        out_a = self.tmp_dir / "dist_content_a"
        rc_a, res_a = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=out_a,
            deploy_mode="always",
            deploy_timestamp=ts_a,
            deploy_run="100-1",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_a, 0)
        digest_a = res_a["release_content_digest"]

        out_b = self.tmp_dir / "dist_content_b"
        rc_b, res_b = self._run_render_cli(
            releases=[v11_b, v10],
            output_dir=out_b,
            deploy_mode="always",
            deploy_timestamp=ts_b,
            deploy_run="101-1",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_b, 0)
        digest_b = res_b["release_content_digest"]
        self.assertNotEqual(digest_a, digest_b)

        # Cache still contains stale A @ ts_a while live site confirms B @ ts_b.
        stale_cache = self.tmp_dir / "stale-cache-a.json"
        stale_cache.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_a,
                    "deployTimestamp": ts_a,
                    "deployRun": "100-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # Reproduced Scenario 1: Reverting notes back to A MUST deploy!
        rc_revert_a, out_revert_a = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=self.tmp_dir / "dist_revert_to_a",
            deploy_mode="auto",
            current_release_json=out_b / "release.json",
            live_release_digest=digest_b,
            live_deploy_timestamp=ts_b,
            deploy_timestamp=ts_c,
            deploy_run="102-1",
            last_deployed_state=stale_cache,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_revert_a, 0)
        self.assertEqual(out_revert_a["should_deploy"], "true")
        self.assertEqual(out_revert_a["deploy_reason"], "latest-release-changed")

        # Reproduced Scenario 2: Repeating B MUST skip (confirmed live already shows B)!
        rc_repeat_b, out_repeat_b = self._run_render_cli(
            releases=[v11_b, v10],
            output_dir=self.tmp_dir / "dist_repeat_b",
            deploy_mode="auto",
            current_release_json=out_b / "release.json",
            live_release_digest=digest_b,
            live_deploy_timestamp=ts_b,
            deploy_timestamp=ts_c,
            deploy_run="102-1",
            last_deployed_state=stale_cache,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_repeat_b, 0)
        self.assertEqual(out_repeat_b["should_deploy"], "false")
        self.assertEqual(out_repeat_b["deploy_reason"], "unchanged-release-content")

        # ABA scenario: A @ ts_a -> B @ ts_b (cached) -> A @ ts_c (cache save failed) -> re-apply B.
        # Live confirms A @ ts_c > cache B @ ts_b, so re-applying B MUST deploy!
        stale_cache_b = self.tmp_dir / "stale-cache-b.json"
        stale_cache_b.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_b,
                    "deployTimestamp": ts_b,
                    "deployRun": "101-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        rc_aba, out_aba = self._run_render_cli(
            releases=[v11_b, v10],
            output_dir=self.tmp_dir / "dist_aba_reapply_b",
            deploy_mode="auto",
            current_release_json=out_a / "release.json",
            live_release_digest=digest_a,
            live_deploy_timestamp=ts_c,
            deploy_timestamp=ts_d,
            deploy_run="103-1",
            last_deployed_state=stale_cache_b,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_aba, 0)
        self.assertEqual(out_aba["should_deploy"], "true")
        self.assertEqual(out_aba["deploy_reason"], "latest-release-changed")

        # Equal / ambiguous timestamps (cached_ts == live_ts): cache must NOT override confirmed live B.
        equal_ts_cache = self.tmp_dir / "equal-ts-cache-a.json"
        equal_ts_cache.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_a,
                    "deployTimestamp": ts_b,
                    "deployRun": "100-1",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        rc_equal, out_equal = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=self.tmp_dir / "dist_equal_ts_no_override",
            deploy_mode="auto",
            current_release_json=out_b / "release.json",
            live_release_digest=digest_b,
            live_deploy_timestamp=ts_b,
            deploy_timestamp=ts_d,
            deploy_run="103-1",
            last_deployed_state=equal_ts_cache,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_equal, 0)
        self.assertEqual(out_equal["should_deploy"], "true")
        self.assertEqual(out_equal["deploy_reason"], "latest-release-changed")

        # Legacy live page (no jsbreathing-deploy-timestamp meta): cache must NOT override confirmed live B.
        rc_legacy_revert, out_legacy_revert = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=self.tmp_dir / "dist_legacy_no_override",
            deploy_mode="auto",
            current_release_json=out_b / "release.json",
            live_release_digest=digest_b,
            live_deploy_timestamp="",
            deploy_timestamp=ts_d,
            deploy_run="103-1",
            last_deployed_state=stale_cache,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_legacy_revert, 0)
        self.assertEqual(out_legacy_revert["should_deploy"], "true")
        self.assertEqual(out_legacy_revert["deploy_reason"], "latest-release-changed")

    def test_older_run_id_rerun_later_orders_by_utc_timestamp_not_run_id(self) -> None:
        # Exact Codex P2 reproduction on dea73c3:
        # - Run 200-1 deploys A at T1 (18:00:00Z).
        # - Older run 100-2 reruns LATER at T2 (18:05:00Z) and deploys B (cached with deployRun 100-2, ts T2).
        # - CDN still shows stale A (from run 200-1 at T1).
        # - Genuine revert back to A MUST deploy (must NOT skip because run_id 100 < 200).
        # - Duplicate B while CDN still shows stale A MUST skip (cache T2 > live T1 and digest matches B).
        v10_bytes = b"apk-bytes-v10"
        v11_bytes = b"apk-bytes-v11"
        self._stage_fixture("v1.0.0", v10_bytes, include_apk=False)
        self._stage_fixture("v1.1.0", v11_bytes, include_apk=True)

        v10, _ = build_release_fixture("v1.0.0", apk_bytes=v10_bytes, body="- Initial release")
        v11_a, _ = build_release_fixture("v1.1.0", apk_bytes=v11_bytes, body="- Notes version A")
        v11_b = dict(v11_a, body="- Notes version B")

        ts_run200 = "2026-12-29T18:00:00.000000Z"
        ts_rerun100 = "2026-12-29T18:05:00.000000Z"
        ts_next = "2026-12-29T18:06:00.000000Z"

        # Run 200-1 deploys A at 18:00:00Z.
        out_200 = self.tmp_dir / "dist_run_200_a"
        rc_200, res_200 = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=out_200,
            deploy_mode="always",
            deploy_timestamp=ts_run200,
            deploy_run="200-1",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_200, 0)
        digest_a = res_200["release_content_digest"]

        # Older run 100-2 reruns later at 18:05:00Z and deploys B.
        out_100_rerun = self.tmp_dir / "dist_rerun_100_b"
        rc_100, res_100 = self._run_render_cli(
            releases=[v11_b, v10],
            output_dir=out_100_rerun,
            deploy_mode="always",
            deploy_timestamp=ts_rerun100,
            deploy_run="100-2",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_100, 0)
        digest_b = res_100["release_content_digest"]
        self.assertNotEqual(digest_a, digest_b)

        cache_from_rerun_100 = self.tmp_dir / "cache-rerun-100-2.json"
        cache_from_rerun_100.write_text(
            json.dumps(
                {
                    "releaseContentDigest": digest_b,
                    "deployTimestamp": ts_rerun100,
                    "deployRun": "100-2",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # Genuine revert to A while CDN still serves stale A from run 200-1 (18:00:00Z):
        # cache timestamp (18:05:00Z) > live timestamp (18:00:00Z) -> compares against B -> deploys A!
        rc_revert, out_revert = self._run_render_cli(
            releases=[v11_a, v10],
            output_dir=self.tmp_dir / "dist_codex_revert_a",
            deploy_mode="auto",
            current_release_json=out_200 / "release.json",
            live_release_digest=digest_a,
            live_deploy_timestamp=ts_run200,
            deploy_timestamp=ts_next,
            deploy_run="201-1",
            last_deployed_state=cache_from_rerun_100,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_revert, 0)
        self.assertEqual(out_revert["should_deploy"], "true")
        self.assertEqual(out_revert["deploy_reason"], "cached-release-digest-changed")

        # Duplicate B while CDN still serves stale A from run 200-1 (18:00:00Z):
        # cache timestamp (18:05:00Z) > live timestamp (18:00:00Z) -> matches B -> skips!
        rc_dup_b, out_dup_b = self._run_render_cli(
            releases=[v11_b, v10],
            output_dir=self.tmp_dir / "dist_codex_dup_b",
            deploy_mode="auto",
            current_release_json=out_200 / "release.json",
            live_release_digest=digest_a,
            live_deploy_timestamp=ts_run200,
            deploy_timestamp=ts_next,
            deploy_run="201-1",
            last_deployed_state=cache_from_rerun_100,
            trigger_tag="v1.1.0",
            build_tools_dir=self.build_tools_dir,
        )
        self.assertEqual(rc_dup_b, 0)
        self.assertEqual(out_dup_b["should_deploy"], "false")
        self.assertEqual(out_dup_b["deploy_reason"], "unchanged-cached-release-digest")


if __name__ == "__main__":
    unittest.main()
