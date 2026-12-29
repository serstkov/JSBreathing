#!/usr/bin/env python3
"""Fetch published GitHub Releases, verify download hosts, and stage assets for render_site.py.

Standard-library Python only. Never prints tokens or secrets.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from render_site import (
    RenderError,
    extract_deploy_timestamp,
    extract_release_content_digest,
    load_app_config,
    normalize_sha256_hex,
    parse_deploy_timestamp,
    parse_semver_tag,
    validate_https_url,
)

USER_AGENT = "JSBreathing-Pages-Builder/1.0"
MAX_APK_BYTES = 250 * 1024 * 1024  # 250 MiB safety ceiling
MAX_CHECKSUM_BYTES = 8 * 1024  # 8 KiB safety ceiling
MAX_JSON_BYTES = 5 * 1024 * 1024  # 5 MiB safety ceiling
MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MiB safety ceiling
ALLOWED_ASSET_REDIRECT_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class _RestrictedRedirectHandler(HTTPRedirectHandler):
    """Allow HTTPS redirects only to explicitly allowlisted hosts."""

    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urlparse(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in self._allowed_hosts:
            raise RenderError(
                f"Blocked redirect to disallowed URL host '{host}' (scheme '{parsed.scheme}')."
            )
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            # Strip GitHub API auth header when redirecting to object storage hosts.
            if host != "api.github.com" and host != "github.com":
                redirected.remove_header("Authorization")
        return redirected


def _build_headers(*, accept: str, token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _parse_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    match = NEXT_LINK_RE.search(link_header)
    if not match:
        return None
    next_url = match.group(1).strip()
    parsed = urlparse(next_url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise RenderError(f"Unexpected pagination URL host: '{parsed.hostname}'.")
    return next_url


def fetch_github_releases(
    repository: str,
    *,
    token: str | None = None,
    timeout_seconds: int = 30,
    opener_factory: Callable[..., Any] = build_opener,
) -> list[dict[str, Any]]:
    """Fetch all pages of GitHub Releases for repository."""
    url: str | None = f"https://api.github.com/repos/{repository}/releases?per_page=100"
    opener = opener_factory(_RestrictedRedirectHandler(frozenset({"api.github.com"})))
    releases: list[dict[str, Any]] = []
    pages_seen = 0

    while url is not None:
        pages_seen += 1
        if pages_seen > 50:
            raise RenderError("Exceeded maximum pagination depth while listing GitHub Releases.")
        req = Request(
            url,
            headers=_build_headers(accept="application/vnd.github+json", token=token),
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                raw = resp.read(MAX_JSON_BYTES + 1)
                if len(raw) > MAX_JSON_BYTES:
                    raise RenderError("GitHub Releases API response exceeded size limit.")
                page_data = json.loads(raw.decode("utf-8"))
                if not isinstance(page_data, list):
                    raise RenderError("GitHub Releases API response was not a JSON array.")
                releases.extend(page_data)
                url = _parse_next_link(resp.headers.get("Link"))
        except HTTPError as exc:
            code = exc.code
            exc.close()
            raise RenderError(
                f"GitHub Releases API request failed with HTTP {code}."
            ) from exc
        except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RenderError(f"Failed to fetch GitHub Releases: {exc}") from exc

    return releases


def download_verified_asset(
    url: str,
    destination: Path,
    *,
    expected_size: int,
    max_bytes: int,
    timeout_seconds: int = 120,
    opener_factory: Callable[..., Any] = build_opener,
) -> int:
    """Download a GitHub Release asset over HTTPS with strict host and size checks."""
    validate_https_url(url, expected_host="github.com", context="asset download")
    if (
        isinstance(expected_size, bool)
        or not isinstance(expected_size, int)
        or expected_size <= 0
        or expected_size > max_bytes
    ):
        raise RenderError(
            f"Asset size {expected_size!r} bytes is outside allowed bounds (1..{max_bytes})."
        )

    opener = opener_factory(_RestrictedRedirectHandler(ALLOWED_ASSET_REDIRECT_HOSTS))
    req = Request(
        url,
        headers={"Accept": "application/octet-stream", "User-Agent": USER_AGENT},
        method="GET",
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.with_suffix(destination.suffix + ".part")
    total = 0

    try:
        with opener.open(req, timeout=timeout_seconds) as resp, tmp_path.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RenderError(
                        f"Downloaded asset '{destination.name}' exceeded maximum allowed size ({max_bytes} bytes)."
                    )
                out.write(chunk)
        if total != expected_size:
            raise RenderError(
                f"Downloaded asset '{destination.name}' size mismatch "
                f"(expected {expected_size} bytes, got {total} bytes)."
            )
        tmp_path.replace(destination)
        return total
    except RenderError:
        tmp_path.unlink(missing_ok=True)
        raise
    except HTTPError as exc:
        code = exc.code
        exc.close()
        tmp_path.unlink(missing_ok=True)
        raise RenderError(
            f"Failed to download asset '{destination.name}': HTTP {code}."
        ) from exc
    except (URLError, TimeoutError, OSError) as exc:
        tmp_path.unlink(missing_ok=True)
        raise RenderError(f"Failed to download asset '{destination.name}': {exc}") from exc


def fetch_live_release_json(
    site_url: str,
    destination: Path,
    *,
    timeout_seconds: int = 30,
    opener_factory: Callable[..., Any] = build_opener,
) -> bool:
    """Fetch currently live <site_url>/release.json if published.

    Returns True if a live release.json exists and was written to destination,
    False if HTTP 404 (no release.json published yet). Fails closed on other HTTP
    or JSON errors so transient failures cannot bypass downgrade protection.
    """
    base = site_url.rstrip("/")
    target_url = f"{base}/release.json"
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    validate_https_url(target_url, expected_host=host, context="live release.json")

    opener = opener_factory(_RestrictedRedirectHandler(frozenset({host})))
    req = Request(
        target_url,
        headers={
            "Accept": "application/json",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            raw = resp.read(MAX_JSON_BYTES + 1)
            if len(raw) > MAX_JSON_BYTES:
                raise RenderError("Live release.json exceeded size limit.")
            parsed_json = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed_json, dict):
                raise RenderError("Live release.json root must be a JSON object.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                json.dumps(parsed_json, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            return True
    except HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 404:
            return False
        raise RenderError(
            f"Fetching live release.json failed with HTTP {code}; "
            "refusing to bypass downgrade check."
        ) from exc
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RenderError(
            f"Fetching live release.json failed ({exc}); refusing to bypass downgrade check."
        ) from exc


def fetch_live_site_metadata(
    site_url: str,
    *,
    timeout_seconds: int = 30,
    opener_factory: Callable[..., Any] = build_opener,
) -> tuple[str | None, str | None]:
    """Fetch currently live <site_url>/ and extract release-digest and deploy-timestamp meta tags.

    Returns (release_digest, deploy_timestamp) where each value is validated or None when the
    live page is not yet published (404), predates the meta tags, or cannot be fetched cleanly.
    Blocked redirects and oversized responses fail closed.
    """
    base = site_url.rstrip("/")
    target_url = f"{base}/"
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    validate_https_url(target_url, expected_host=host, context="live index.html")

    opener = opener_factory(_RestrictedRedirectHandler(frozenset({host})))
    req = Request(
        target_url,
        headers={
            "Accept": "text/html",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            raw = resp.read(MAX_HTML_BYTES + 1)
            if len(raw) > MAX_HTML_BYTES:
                raise RenderError("Live index.html exceeded size limit.")
            html_text = raw.decode("utf-8")
            raw_digest = extract_release_content_digest(html_text)
            digest = (
                normalize_sha256_hex(raw_digest, "live index.html release")
                if raw_digest is not None
                else None
            )
            deploy_timestamp: str | None = None
            try:
                deploy_timestamp = extract_deploy_timestamp(html_text)
            except RenderError as exc:
                print(
                    f"WARNING: Ignoring malformed live deploy timestamp ({exc}); "
                    "falling back to live release comparison.",
                    file=sys.stderr,
                )
            return digest, deploy_timestamp
    except RenderError:
        raise
    except HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 404:
            return None, None
        print(
            f"WARNING: Fetching live index.html returned HTTP {code}; "
            "falling back to live release.json comparison.",
            file=sys.stderr,
        )
        return None, None
    except (URLError, TimeoutError, UnicodeDecodeError) as exc:
        print(
            f"WARNING: Fetching live index.html failed ({exc}); "
            "falling back to live release.json comparison.",
            file=sys.stderr,
        )
        return None, None


def fetch_live_release_digest(
    site_url: str,
    *,
    timeout_seconds: int = 30,
    opener_factory: Callable[..., Any] = build_opener,
) -> str | None:
    """Backward-compatible helper returning only the live jsbreathing-release-digest meta."""
    digest, _ = fetch_live_site_metadata(
        site_url,
        timeout_seconds=timeout_seconds,
        opener_factory=opener_factory,
    )
    return digest


def _write_github_output(github_output: Path | None, summary: dict[str, Any]) -> None:
    if github_output is None:
        return
    with github_output.open("a", encoding="utf-8") as handle:
        handle.write(f"release_eligible={'true' if summary['release_eligible'] else 'false'}\n")
        handle.write(f"trigger_tag={summary['trigger_tag']}\n")
        handle.write(f"has_stable_release={'true' if summary['has_stable_release'] else 'false'}\n")
        handle.write(f"latest_tag={summary['latest_tag']}\n")
        handle.write(f"stable_count={summary['stable_count']}\n")
        handle.write(f"has_live_release={'true' if summary['has_live_release'] else 'false'}\n")
        handle.write(f"releases_json={summary['releases_json']}\n")
        handle.write(f"assets_dir={summary['assets_dir']}\n")
        handle.write(f"current_release_json={summary['current_release_json']}\n")
        handle.write(f"live_release_digest={summary['live_release_digest']}\n")
        handle.write(f"live_deploy_timestamp={summary['live_deploy_timestamp']}\n")


def stage_release_inputs(
    *,
    config_path: Path,
    work_dir: Path,
    expected_tag: str | None = None,
    trigger_event: str = "workflow_dispatch",
    trigger_tag: str | None = None,
    token: str | None = None,
    github_output: Path | None = None,
    fetch_releases_fn: Callable[..., list[dict[str, Any]]] = fetch_github_releases,
    download_asset_fn: Callable[..., int] = download_verified_asset,
    fetch_live_fn: Callable[..., bool] = fetch_live_release_json,
    fetch_live_digest_fn: Callable[..., str | None] | None = None,
    fetch_live_metadata_fn: Callable[..., tuple[str | None, str | None]] = fetch_live_site_metadata,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Fetch releases JSON, download required assets, and fetch live release baseline."""
    if trigger_event not in ("workflow_dispatch", "workflow_run"):
        raise RenderError(f"Unsupported trigger event '{trigger_event}'.")

    config = load_app_config(config_path)
    if expected_tag:
        parse_semver_tag(expected_tag)

    work_dir.mkdir(parents=True, exist_ok=True)
    releases_json_path = work_dir / "releases.json"
    assets_dir = work_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    current_release_path = work_dir / "current-release.json"

    def _ineligible_summary(reason: str) -> dict[str, Any]:
        summary = {
            "release_eligible": False,
            "ineligible_reason": reason,
            "trigger_tag": "",
            "has_stable_release": False,
            "latest_tag": "",
            "stable_count": 0,
            "has_live_release": False,
            "releases_json": "",
            "assets_dir": "",
            "current_release_json": "",
            "live_release_digest": "",
            "live_deploy_timestamp": "",
        }
        _write_github_output(github_output, summary)
        return summary

    validated_trigger_tag: str | None = None
    if trigger_event == "workflow_run":
        raw_trigger = (trigger_tag or "").strip()
        if not raw_trigger:
            return _ineligible_summary("missing-trigger-ref")
        try:
            parse_semver_tag(raw_trigger)
        except RenderError:
            return _ineligible_summary("non-semver-trigger-ref")
        validated_trigger_tag = raw_trigger

    target_tag = expected_tag or validated_trigger_tag
    releases: list[dict[str, Any]] = []
    max_attempts = 3 if target_tag else 1
    for attempt in range(1, max_attempts + 1):
        releases = fetch_releases_fn(config.repository, token=token)
        if not target_tag:
            break

        matching_entries = [
            item
            for item in releases
            if isinstance(item, dict) and item.get("tag_name") == target_tag
        ]
        for item in matching_entries:
            draft = item.get("draft", False)
            prerelease = item.get("prerelease", False)
            if not isinstance(draft, bool) or not isinstance(prerelease, bool):
                raise RenderError("Release 'draft' and 'prerelease' flags must be booleans.")

        stable_matching = [
            item
            for item in matching_entries
            if not item.get("draft", False) and not item.get("prerelease", False)
        ]
        if stable_matching:
            break

        if matching_entries and trigger_event == "workflow_run" and not expected_tag:
            # Release exists for the trigger tag, but every matching release is draft or prerelease.
            return _ineligible_summary("draft-or-prerelease")

        if attempt < max_attempts:
            sleep_fn(2.0)
        else:
            raise RenderError(
                f"Expected published release tag '{target_tag}' was not visible in "
                f"{config.repository} releases after {max_attempts} attempts."
            )

    releases_json_path.write_text(
        json.dumps(releases, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    stable_entries: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    seen_semvers: set[tuple[int, int, int]] = set()
    for entry in releases:
        if not isinstance(entry, dict):
            raise RenderError("Release entry must be a JSON object.")
        draft = entry.get("draft", False)
        prerelease = entry.get("prerelease", False)
        if not isinstance(draft, bool) or not isinstance(prerelease, bool):
            raise RenderError("Release 'draft' and 'prerelease' flags must be booleans.")
        if draft or prerelease:
            continue
        tag = entry.get("tag_name")
        if not isinstance(tag, str) or not tag:
            raise RenderError("Published release is missing tag_name.")
        semver = parse_semver_tag(tag)
        if semver in seen_semvers:
            raise RenderError(f"Duplicate published release version '{tag}'.")
        seen_semvers.add(semver)
        stable_entries.append((semver, entry))

    stable_entries.sort(key=lambda item: item[0], reverse=True)
    expected_download_prefix = f"https://github.com/{config.repository}/releases/download"

    for rank, (_, entry) in enumerate(stable_entries):
        tag = entry["tag_name"]
        expected_apk = f"{config.artifact_slug}-{tag}.apk"
        expected_checksum = f"{expected_apk}.sha256"
        assets = entry.get("assets")
        if not isinstance(assets, list):
            raise RenderError(f"Release {tag} is missing assets list.")

        apk_matches = [a for a in assets if isinstance(a, dict) and a.get("name") == expected_apk]
        sha_matches = [
            a for a in assets if isinstance(a, dict) and a.get("name") == expected_checksum
        ]
        if len(apk_matches) != 1:
            raise RenderError(
                f"Release {tag} must have exactly 1 APK asset '{expected_apk}', found {len(apk_matches)}."
            )
        if len(sha_matches) != 1:
            raise RenderError(
                f"Release {tag} must have exactly 1 checksum asset '{expected_checksum}', found {len(sha_matches)}."
            )

        sha_asset = sha_matches[0]
        sha_url = sha_asset.get("browser_download_url", "")
        expected_sha_url = f"{expected_download_prefix}/{tag}/{expected_checksum}"
        if sha_url != expected_sha_url:
            raise RenderError(
                f"Release {tag} checksum URL '{sha_url}' does not match expected '{expected_sha_url}'."
            )
        download_asset_fn(
            sha_url,
            assets_dir / tag / expected_checksum,
            expected_size=sha_asset.get("size", 0),
            max_bytes=MAX_CHECKSUM_BYTES,
        )

        # Always download the latest stable APK for full byte, checksum, badging, and signature verification.
        if rank == 0:
            apk_asset = apk_matches[0]
            apk_url = apk_asset.get("browser_download_url", "")
            expected_apk_url = f"{expected_download_prefix}/{tag}/{expected_apk}"
            if apk_url != expected_apk_url:
                raise RenderError(
                    f"Release {tag} APK URL '{apk_url}' does not match expected '{expected_apk_url}'."
                )
            download_asset_fn(
                apk_url,
                assets_dir / tag / expected_apk,
                expected_size=apk_asset.get("size", 0),
                max_bytes=MAX_APK_BYTES,
            )

    current_release_path.unlink(missing_ok=True)
    has_live_release = fetch_live_fn(config.site_url, current_release_path)
    live_release_digest = ""
    live_deploy_timestamp = ""
    if has_live_release and trigger_event == "workflow_run":
        if fetch_live_digest_fn is not None:
            digest = fetch_live_digest_fn(config.site_url)
            deploy_timestamp = None
        else:
            digest, deploy_timestamp = fetch_live_metadata_fn(config.site_url)
        if digest is not None:
            live_release_digest = normalize_sha256_hex(digest, "live release")
        if deploy_timestamp is not None:
            _, live_deploy_timestamp = parse_deploy_timestamp(
                deploy_timestamp, "live deploy timestamp"
            )

    summary = {
        "release_eligible": True,
        "ineligible_reason": "",
        "trigger_tag": validated_trigger_tag or (expected_tag or ""),
        "has_stable_release": bool(stable_entries),
        "latest_tag": stable_entries[0][1]["tag_name"] if stable_entries else "",
        "stable_count": len(stable_entries),
        "has_live_release": has_live_release,
        "releases_json": str(releases_json_path),
        "assets_dir": str(assets_dir),
        "current_release_json": str(current_release_path) if has_live_release else "",
        "live_release_digest": live_release_digest,
        "live_deploy_timestamp": live_deploy_timestamp,
    }
    _write_github_output(github_output, summary)
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch published GitHub Releases and stage assets for static site rendering."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("site/app-config.json"),
        help="Path to site/app-config.json",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Working directory to write releases.json, assets/, and current-release.json",
    )
    parser.add_argument(
        "--expected-tag",
        type=str,
        default="",
        help="Optional release tag expected to be present (e.g. from release event)",
    )
    parser.add_argument(
        "--trigger-event",
        choices=("workflow_dispatch", "workflow_run"),
        default="workflow_dispatch",
        help="GitHub Actions event triggering this run",
    )
    parser.add_argument(
        "--trigger-tag",
        type=str,
        default="",
        help="Candidate release tag from workflow_run.head_branch (independently verified against Releases API)",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional path to GitHub Actions $GITHUB_OUTPUT file",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or None
    expected_tag = args.expected_tag.strip() or None
    trigger_tag = args.trigger_tag.strip() or None

    try:
        summary = stage_release_inputs(
            config_path=args.config,
            work_dir=args.work_dir,
            expected_tag=expected_tag,
            trigger_event=args.trigger_event,
            trigger_tag=trigger_tag,
            token=token,
            github_output=args.github_output,
        )
    except RenderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not summary["release_eligible"]:
        print(
            f"Skipping automatic Pages deployment: triggering release event is ineligible "
            f"({summary['ineligible_reason']})."
        )
        return 0

    if summary["has_stable_release"]:
        print(
            f"Staged {summary['stable_count']} stable release(s); latest is {summary['latest_tag']}."
        )
    else:
        print("No published stable releases found; staged pre-release state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
