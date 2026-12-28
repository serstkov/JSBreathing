#!/usr/bin/env python3
"""Fixture tests for scripts/fetch_releases.py covering API paging, downloads, redirects, and live baseline checks."""

from __future__ import annotations

import io
import json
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


class FetchReleasesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.config_path = REPO_ROOT / "site" / "app-config.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_redirect_handler_allows_trusted_hosts_and_strips_auth_on_object_host(self) -> None:
        handler = fetch_releases._RestrictedRedirectHandler(
            fetch_releases.ALLOWED_ASSET_REDIRECT_HOSTS
        )
        req = Request(
            "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk",
            headers={"Authorization": "Bearer secret"},
        )
        redirected = handler.redirect_request(
            req,
            None,
            302,
            "Found",
            Message(),
            "https://objects.githubusercontent.com/some/object",
        )
        assert redirected is not None
        self.assertIsNone(redirected.get_header("Authorization"))

        with self.assertRaisesRegex(render_site.RenderError, "Blocked redirect"):
            handler.redirect_request(
                req,
                None,
                302,
                "Found",
                Message(),
                "https://evil.example.com/payload.apk",
            )

        with self.assertRaisesRegex(render_site.RenderError, "Blocked redirect"):
            handler.redirect_request(
                req,
                None,
                302,
                "Found",
                Message(),
                "http://objects.githubusercontent.com/insecure",
            )

    def test_fetch_github_releases_handles_pagination(self) -> None:
        page1_url = "https://api.github.com/repos/serstkov/JSBreathing/releases?per_page=100"
        page2_url = "https://api.github.com/repos/serstkov/JSBreathing/releases?per_page=100&page=2"

        class _FakeOpener:
            def open(self, req: Request, timeout: int = 30) -> _FakeResponse:
                if req.full_url == page1_url:
                    return _FakeResponse(
                        json.dumps([{"tag_name": "v1.1.0"}]).encode("utf-8"),
                        headers={"Link": f'<{page2_url}>; rel="next"'},
                    )
                if req.full_url == page2_url:
                    return _FakeResponse(json.dumps([{"tag_name": "v1.0.0"}]).encode("utf-8"))
                raise AssertionError(f"Unexpected URL: {req.full_url}")

        releases = fetch_releases.fetch_github_releases(
            "serstkov/JSBreathing",
            opener_factory=lambda *_h: _FakeOpener(),
        )
        self.assertEqual([r["tag_name"] for r in releases], ["v1.1.0", "v1.0.0"])

    def test_download_verified_asset_checks_size_and_bounds(self) -> None:
        payload = b"hello-verified-asset"
        url = "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk"
        dest = self.tmp_dir / "jsbreathing-v1.0.0.apk"

        class _GoodOpener:
            def open(self, _req: Request, timeout: int = 120) -> _FakeResponse:
                return _FakeResponse(payload)

        written = fetch_releases.download_verified_asset(
            url,
            dest,
            expected_size=len(payload),
            max_bytes=1024,
            opener_factory=lambda *_h: _GoodOpener(),
        )
        self.assertEqual(written, len(payload))
        self.assertEqual(dest.read_bytes(), payload)

        # Size mismatch fails closed and cleans up .part file.
        dest_bad = self.tmp_dir / "bad.apk"
        with self.assertRaisesRegex(render_site.RenderError, "size mismatch"):
            fetch_releases.download_verified_asset(
                url,
                dest_bad,
                expected_size=len(payload) + 5,
                max_bytes=1024,
                opener_factory=lambda *_h: _GoodOpener(),
            )
        self.assertFalse(dest_bad.exists())

        # Boolean expected_size fails closed.
        with self.assertRaisesRegex(render_site.RenderError, "outside allowed bounds"):
            fetch_releases.download_verified_asset(
                url,
                dest_bad,
                expected_size=True,  # type: ignore[arg-type]
                max_bytes=1024,
                opener_factory=lambda *_h: _GoodOpener(),
            )

    def test_fetch_live_release_json_handles_200_404_and_errors(self) -> None:
        dest = self.tmp_dir / "current-release.json"

        class _NotFoundOpener:
            def open(self, req: Request, timeout: int = 30):
                raise HTTPError(req.full_url, 404, "Not Found", Message(), None)

        self.assertFalse(
            fetch_releases.fetch_live_release_json(
                "https://serstkov.github.io/JSBreathing/",
                dest,
                opener_factory=lambda *_h: _NotFoundOpener(),
            )
        )
        self.assertFalse(dest.exists())

        class _OkOpener:
            def open(self, _req: Request, timeout: int = 30) -> _FakeResponse:
                return _FakeResponse(json.dumps({"version": "v1.0.0", "versionCode": 1}).encode())

        self.assertTrue(
            fetch_releases.fetch_live_release_json(
                "https://serstkov.github.io/JSBreathing/",
                dest,
                opener_factory=lambda *_h: _OkOpener(),
            )
        )
        self.assertTrue(dest.is_file())

        class _ServerErrorOpener:
            def open(self, req: Request, timeout: int = 30):
                raise HTTPError(req.full_url, 503, "Unavailable", Message(), None)

        with self.assertRaisesRegex(render_site.RenderError, "HTTP 503"):
            fetch_releases.fetch_live_release_json(
                "https://serstkov.github.io/JSBreathing/",
                dest,
                opener_factory=lambda *_h: _ServerErrorOpener(),
            )

    def test_stage_release_inputs_retries_expected_tag_and_downloads_latest_apk_only(self) -> None:
        v10 = {
            "tag_name": "v1.0.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "jsbreathing-v1.0.0.apk",
                    "size": 100,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk",
                },
                {
                    "name": "jsbreathing-v1.0.0.apk.sha256",
                    "size": 90,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk.sha256",
                },
            ],
        }
        v11 = {
            "tag_name": "v1.1.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "jsbreathing-v1.1.0.apk",
                    "size": 200,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.1.0/jsbreathing-v1.1.0.apk",
                },
                {
                    "name": "jsbreathing-v1.1.0.apk.sha256",
                    "size": 90,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.1.0/jsbreathing-v1.1.0.apk.sha256",
                },
            ],
        }

        calls = {"fetch": 0}
        downloaded: list[str] = []

        def fake_fetch(_repo: str, token=None):
            calls["fetch"] += 1
            return [v10] if calls["fetch"] == 1 else [v10, v11]

        def fake_download(url: str, dest: Path, **_kwargs) -> int:
            downloaded.append(dest.name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"ok")
            return 2

        gh_out = self.tmp_dir / "github_output.txt"
        summary = fetch_releases.stage_release_inputs(
            config_path=self.config_path,
            work_dir=self.tmp_dir / "work",
            expected_tag="v1.1.0",
            github_output=gh_out,
            fetch_releases_fn=fake_fetch,
            download_asset_fn=fake_download,
            fetch_live_fn=lambda _u, _d: False,
            sleep_fn=lambda _s: None,
        )

        self.assertEqual(calls["fetch"], 2)
        self.assertTrue(summary["has_stable_release"])
        self.assertEqual(summary["latest_tag"], "v1.1.0")
        self.assertEqual(
            downloaded,
            [
                "jsbreathing-v1.1.0.apk.sha256",
                "jsbreathing-v1.1.0.apk",
                "jsbreathing-v1.0.0.apk.sha256",
            ],
        )
        out_text = gh_out.read_text(encoding="utf-8")
        self.assertIn("has_stable_release=true", out_text)
        self.assertIn("latest_tag=v1.1.0", out_text)
        self.assertIn("has_live_release=false", out_text)

    def test_stage_release_inputs_rejects_wrong_repo_url_and_missing_expected_tag(self) -> None:
        bad_release = {
            "tag_name": "v1.0.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "jsbreathing-v1.0.0.apk",
                    "size": 100,
                    "browser_download_url": "https://github.com/other/repo/releases/download/v1.0.0/jsbreathing-v1.0.0.apk",
                },
                {
                    "name": "jsbreathing-v1.0.0.apk.sha256",
                    "size": 90,
                    "browser_download_url": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk.sha256",
                },
            ],
        }
        with self.assertRaisesRegex(render_site.RenderError, "does not match expected"):
            fetch_releases.stage_release_inputs(
                config_path=self.config_path,
                work_dir=self.tmp_dir / "work_bad_url",
                fetch_releases_fn=lambda _r, token=None: [bad_release],
                download_asset_fn=lambda *_a, **_k: 1,
                fetch_live_fn=lambda _u, _d: False,
                sleep_fn=lambda _s: None,
            )

        with self.assertRaisesRegex(render_site.RenderError, "was not visible"):
            fetch_releases.stage_release_inputs(
                config_path=self.config_path,
                work_dir=self.tmp_dir / "work_missing_tag",
                expected_tag="v9.9.9",
                fetch_releases_fn=lambda _r, token=None: [],
                download_asset_fn=lambda *_a, **_k: 1,
                fetch_live_fn=lambda _u, _d: False,
                sleep_fn=lambda _s: None,
            )


if __name__ == "__main__":
    unittest.main()
