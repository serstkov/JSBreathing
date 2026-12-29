#!/usr/bin/env python3
"""Static site renderer and release verifier for JSBreathing GitHub Pages.

Standard-library Python only. Validates published GitHub release metadata,
verifies APK checksums, package identity, versionCode, and signing certificate,
prevents accidental downgrades, escapes untrusted text, preserves the static
privacy policy, and emits site/dist outputs (including release.json when a
verified stable release exists).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlparse

SEMVER_TAG_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SEMVER_PLAIN_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
TEMPLATE_TOKEN_RE = re.compile(r"\{\{([^{}]*)\}\}")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  ([^\r\n/\\]+)$")
RELEASE_DIGEST_META_NAME = "jsbreathing-release-digest"
RELEASE_DIGEST_META_RE = re.compile(
    r'<meta\s+name="jsbreathing-release-digest"\s+content="([0-9a-f]{64})"\s*/?>'
)
DEPLOY_TIMESTAMP_META_NAME = "jsbreathing-deploy-timestamp"
DEPLOY_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$"
)
DEPLOY_TIMESTAMP_META_RE = re.compile(
    r'<meta\s+name="jsbreathing-deploy-timestamp"\s+content="(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)"\s*/?>'
)
DEPLOY_RUN_META_NAME = "jsbreathing-deploy-run"
DEPLOY_RUN_RE = re.compile(r"^([1-9][0-9]*)-([1-9][0-9]*)$")
DEPLOY_RUN_META_RE = re.compile(
    r'<meta\s+name="jsbreathing-deploy-run"\s+content="([1-9][0-9]*-[1-9][0-9]*)"\s*/?>'
)

PINNED_BUILD_TOOLS_VERSION = "36.0.0"

AAPT2_PACKAGE_LINE_RE = re.compile(r"^package:\s+(.+)$", re.MULTILINE)
AAPT2_MIN_SDK_RE = re.compile(r"^(?:minSdkVersion|sdkVersion):'(\d+)'\s*$", re.MULTILINE)
APKSIGNER_SIGNER_COUNT_PREFIX_RE = re.compile(r"^Number of signers\b", re.IGNORECASE)
APKSIGNER_SIGNER_COUNT_EXACT_RE = re.compile(r"^Number of signers:\s*(0|[1-9][0-9]*)$")
APKSIGNER_SHA256_RE = re.compile(
    r"^\s*(?:V\d+(?:\.\d+)?\s+)?Signer"
    r"(?:\s+#\d+)?"
    r"(?:\s+\((?:[^()\r\n]|\([^()\r\n]*\))+\))?"
    r":?\s+certificate\s+SHA-?256\s+digest:\s*([0-9a-fA-F: ]+)\s*$",
    re.MULTILINE,
)

# Generic safety guard against accidentally publishing private key material.
FORBIDDEN_PUBLIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private key block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
)

REQUIRED_TEMPLATE_TOKENS: frozenset[str] = frozenset(
    {
        "PAGE_TITLE",
        "META_DESCRIPTION",
        "RELEASE_CONTENT_META_HTML",
        "BRAND_SHORT",
        "ANDROID_MIN_VERSION",
        "EYEBROW",
        "HERO_HEADLINE_HTML",
        "SHORT_DESCRIPTION",
        "RELEASE_HERO_PANEL_HTML",
        "FEATURES_HTML",
        "LATEST_NOTES_SECTION_HTML",
        "INSTALL_SECTION_HTML",
        "RELEASE_HISTORY_SECTION_HTML",
        "APK_FAQ_SUMMARY",
        "APK_FAQ_BODY",
        "PRIVACY_POLICY_URL",
        "APP_NAME",
        "COPY_SCRIPT_HTML",
    }
)

COPY_SCRIPT_HTML = """<script>
(function () {
  var buttons = document.querySelectorAll("[data-copy-target]");
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].addEventListener("click", function (event) {
      var btn = event.currentTarget;
      var targetId = btn.getAttribute("data-copy-target");
      var target = targetId ? document.getElementById(targetId) : null;
      var statusId = btn.getAttribute("data-status-target");
      var status = statusId ? document.getElementById(statusId) : null;
      if (!target) return;
      var text = (target.textContent || "").trim();
      function report(msg) {
        if (status) status.textContent = msg;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () { report("Copied"); },
          function () { fallbackCopy(text, report); }
        );
      } else {
        fallbackCopy(text, report);
      }
    });
  }
  function fallbackCopy(text, report) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      var ok = document.execCommand("copy");
      report(ok ? "Copied" : "Copy failed");
    } catch (e) {
      report("Copy failed");
    } finally {
      document.body.removeChild(area);
    }
  }
})();
</script>"""


class RenderError(ValueError):
    """Raised when site rendering or release verification fails closed."""


@dataclasses.dataclass(frozen=True)
class FeatureItem:
    eyebrow: str
    title: str
    description: str


@dataclasses.dataclass(frozen=True)
class AppConfig:
    app_name: str
    brand_short: str
    eyebrow: str
    hero_headline_lines: tuple[str, ...]
    short_description: str
    android_min_version: str
    min_sdk: int
    package_id: str
    artifact_slug: str
    signing_cert_sha256: str
    signing_cert_sha256_hex: str
    repository: str
    site_url: str
    privacy_policy_path: str
    no_release_title: str
    no_release_message: str
    apk_faq_summary: str
    apk_faq_body_no_release: str
    apk_faq_body_released: str
    features: tuple[FeatureItem, ...]
    install_steps: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class ApkBadgingInfo:
    package_name: str
    version_code: int
    version_name: str
    min_sdk: int
    is_debuggable: bool


@dataclasses.dataclass(frozen=True)
class ApkSignatureInfo:
    verified: bool
    v2_verified: bool
    v3_verified: bool
    signer_sha256_digests: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class ApkInspectionResult:
    badging: ApkBadgingInfo
    signature: ApkSignatureInfo


@dataclasses.dataclass(frozen=True)
class ValidatedRelease:
    version: str
    semver: tuple[int, int, int]
    release_date_iso: str
    release_date_display: str
    release_notes_plain: str
    release_url: str
    apk_filename: str
    apk_url: str
    apk_size_bytes: int
    checksum_filename: str
    checksum_url: str
    sha256: str
    version_code: int | None = None


@dataclasses.dataclass(frozen=True)
class CurrentReleaseBaseline:
    version: str
    semver: tuple[int, int, int]
    version_code: int
    sha256: str
    apk_size_bytes: int


ApkInspector = Callable[[Path, Path | None], ApkInspectionResult]


def _require_non_empty_str(data: dict[str, Any], key: str, context: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RenderError(f"{context}: '{key}' must be a non-empty string.")
    return value.strip()


def _require_positive_int(data: dict[str, Any], key: str, context: str) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RenderError(f"{context}: '{key}' must be a positive integer.")
    return value


def parse_semver_tag(version: str) -> tuple[int, int, int]:
    """Validate and parse strict vX.Y.Z release tags."""
    if not isinstance(version, str):
        raise RenderError("Release version must be a string in strict vX.Y.Z format.")
    match = SEMVER_TAG_RE.fullmatch(version)
    if not match:
        raise RenderError(
            f"Invalid release version '{version}'. Expected strict vX.Y.Z (e.g. v1.0.0)."
        )
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def normalize_sha256_hex(value: str, label: str = "SHA-256") -> str:
    """Normalize a hex or colon-separated SHA-256 digest to 64 lowercase hex chars."""
    if not isinstance(value, str):
        raise RenderError(f"{label} must be a string.")
    cleaned = re.sub(r"[:\s]", "", value).lower()
    if not HEX_SHA256_RE.fullmatch(cleaned):
        raise RenderError(f"Invalid {label} digest format.")
    return cleaned


def format_colon_fingerprint(hex_digest: str) -> str:
    """Format a 64-char hex digest as AA:BB:... uppercase fingerprint."""
    normalized = normalize_sha256_hex(hex_digest, "certificate SHA-256")
    return ":".join(normalized[i : i + 2].upper() for i in range(0, 64, 2))


def validate_https_url(url: str, *, expected_host: str | None = None, context: str) -> str:
    """Strictly validate an HTTPS URL (no credentials, whitespace, or unsafe schemes)."""
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise RenderError(f"{context}: URL must be a non-empty string without whitespace.")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RenderError(f"{context}: URL must use https scheme (got '{parsed.scheme}').")
    if not parsed.netloc or parsed.username or parsed.password:
        raise RenderError(f"{context}: URL must not include credentials and must have a host.")
    host = (parsed.hostname or "").lower()
    if expected_host is not None and host != expected_host.lower():
        raise RenderError(
            f"{context}: URL host '{host}' does not match expected '{expected_host}'."
        )
    if parsed.query or parsed.fragment:
        raise RenderError(f"{context}: URL must not contain query parameters or fragments.")
    return url


def validate_relative_path(rel_path: str, context: str) -> str:
    """Validate a safe relative site path like 'privacy/'."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise RenderError(f"{context}: path must be a non-empty string.")
    cleaned = rel_path.strip()
    if cleaned.startswith("/") or "\\" in cleaned or "://" in cleaned or cleaned.startswith("//"):
        raise RenderError(f"{context}: '{cleaned}' must be a relative path.")
    parsed = urlparse(cleaned)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        raise RenderError(f"{context}: '{cleaned}' must be a plain relative path.")
    parts = [part for part in cleaned.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise RenderError(f"{context}: '{cleaned}' contains invalid path segments.")
    return cleaned


def parse_iso_utc_timestamp(raw: str, context: str) -> tuple[str, str]:
    """Parse an ISO-8601 timestamp and return (UTC ISO string, human display date)."""
    if not isinstance(raw, str) or not raw.strip():
        raise RenderError(f"{context}: missing timestamp.")
    text = raw.strip()
    if text.endswith("Z"):
        iso_input = text[:-1] + "+00:00"
    else:
        iso_input = text
    try:
        parsed = dt.datetime.fromisoformat(iso_input)
    except ValueError as exc:
        raise RenderError(f"{context}: invalid ISO-8601 timestamp '{raw}'.") from exc
    if parsed.tzinfo is None:
        raise RenderError(f"{context}: timestamp '{raw}' must include UTC timezone offset.")
    utc_dt = parsed.astimezone(dt.timezone.utc)
    iso_utc = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    display = f"{utc_dt.strftime('%B')} {utc_dt.day}, {utc_dt.year}"
    return iso_utc, display


def format_file_size(size_bytes: int) -> str:
    """Format byte size into a readable human string (MB/KB)."""
    if size_bytes >= 1_000_000:
        return f"{size_bytes / 1_000_000:.1f} MB"
    if size_bytes >= 1_000:
        return f"{size_bytes / 1_000:.1f} KB"
    return f"{size_bytes} B"


def assert_public_safe_text(text: str, context: str) -> None:
    """Fail closed if public content contains forbidden private references."""
    for label, pattern in FORBIDDEN_PUBLIC_PATTERNS:
        if pattern.search(text):
            raise RenderError(
                f"{context}: contains forbidden {label}; refusing to publish."
            )


def load_app_config(config_path: Path) -> AppConfig:
    """Load and strictly validate site/app-config.json."""
    if not config_path.is_file():
        raise RenderError(f"App config file not found: {config_path}")
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RenderError(f"Failed to parse app config '{config_path}': {exc}") from exc

    if not isinstance(raw, dict):
        raise RenderError("App config root must be a JSON object.")

    ctx = "app-config.json"
    app_name = _require_non_empty_str(raw, "appName", ctx)
    brand_short = _require_non_empty_str(raw, "brandShort", ctx)
    eyebrow = _require_non_empty_str(raw, "eyebrow", ctx)
    short_description = _require_non_empty_str(raw, "shortDescription", ctx)
    android_min_version = _require_non_empty_str(raw, "androidMinVersion", ctx)
    min_sdk = _require_positive_int(raw, "minSdk", ctx)
    package_id = _require_non_empty_str(raw, "packageId", ctx)
    if not PACKAGE_RE.fullmatch(package_id):
        raise RenderError(f"{ctx}: invalid Android packageId '{package_id}'.")

    artifact_slug = _require_non_empty_str(raw, "artifactSlug", ctx)
    if not SLUG_RE.fullmatch(artifact_slug):
        raise RenderError(f"{ctx}: invalid artifactSlug '{artifact_slug}'.")

    signing_cert_raw = _require_non_empty_str(raw, "signingCertSha256", ctx)
    signing_cert_hex = normalize_sha256_hex(signing_cert_raw, "signingCertSha256")
    signing_cert_formatted = format_colon_fingerprint(signing_cert_hex)

    repository = _require_non_empty_str(raw, "repository", ctx)
    if not REPO_RE.fullmatch(repository):
        raise RenderError(f"{ctx}: invalid repository '{repository}'.")

    site_url = validate_https_url(_require_non_empty_str(raw, "siteUrl", ctx), context=f"{ctx}.siteUrl")
    privacy_policy_path = validate_relative_path(
        _require_non_empty_str(raw, "privacyPolicyPath", ctx),
        context=f"{ctx}.privacyPolicyPath",
    )

    raw_headline = raw.get("heroHeadlineLines")
    if (
        not isinstance(raw_headline, list)
        or not raw_headline
        or not all(isinstance(line, str) and line.strip() for line in raw_headline)
    ):
        raise RenderError(f"{ctx}: 'heroHeadlineLines' must be a non-empty list of strings.")
    hero_headline_lines = tuple(line.strip() for line in raw_headline)

    raw_features = raw.get("features")
    if not isinstance(raw_features, list) or not (3 <= len(raw_features) <= 5):
        raise RenderError(f"{ctx}: 'features' must contain between 3 and 5 items.")
    features: list[FeatureItem] = []
    for idx, item in enumerate(raw_features):
        if not isinstance(item, dict):
            raise RenderError(f"{ctx}.features[{idx}] must be an object.")
        features.append(
            FeatureItem(
                eyebrow=_require_non_empty_str(item, "eyebrow", f"{ctx}.features[{idx}]"),
                title=_require_non_empty_str(item, "title", f"{ctx}.features[{idx}]"),
                description=_require_non_empty_str(item, "description", f"{ctx}.features[{idx}]"),
            )
        )

    raw_steps = raw.get("installSteps")
    if (
        not isinstance(raw_steps, list)
        or not raw_steps
        or not all(isinstance(step, str) and step.strip() for step in raw_steps)
    ):
        raise RenderError(f"{ctx}: 'installSteps' must be a non-empty list of strings.")
    install_steps = tuple(step.strip() for step in raw_steps)

    config = AppConfig(
        app_name=app_name,
        brand_short=brand_short,
        eyebrow=eyebrow,
        hero_headline_lines=hero_headline_lines,
        short_description=short_description,
        android_min_version=android_min_version,
        min_sdk=min_sdk,
        package_id=package_id,
        artifact_slug=artifact_slug,
        signing_cert_sha256=signing_cert_formatted,
        signing_cert_sha256_hex=signing_cert_hex,
        repository=repository,
        site_url=site_url,
        privacy_policy_path=privacy_policy_path,
        no_release_title=_require_non_empty_str(raw, "noReleaseTitle", ctx),
        no_release_message=_require_non_empty_str(raw, "noReleaseMessage", ctx),
        apk_faq_summary=_require_non_empty_str(raw, "apkFaqSummary", ctx),
        apk_faq_body_no_release=_require_non_empty_str(raw, "apkFaqBodyNoRelease", ctx),
        apk_faq_body_released=_require_non_empty_str(raw, "apkFaqBodyReleased", ctx),
        features=tuple(features),
        install_steps=install_steps,
    )

    assert_public_safe_text(json.dumps(raw), ctx)
    return config


def normalize_release_notes_plain_text(raw_body: str | None) -> str:
    """Convert GitHub Release markdown notes into clean plain text without HTML."""
    if raw_body is None:
        return ""
    if not isinstance(raw_body, str):
        raise RenderError("Release body must be a string or null.")

    normalized_lines: list[str] = []
    previous_blank = True

    for raw_line in raw_body.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw_line.strip()
        if not line:
            if not previous_blank:
                normalized_lines.append("")
                previous_blank = True
            continue

        # Strip markdown headings (e.g. "## Features" -> "Features").
        heading_match = re.match(r"^#{1,6}\s+(.*)$", line)
        if heading_match:
            line = heading_match.group(1).strip()
        else:
            # Normalize bullet prefixes (* or + -> -).
            bullet_match = re.match(r"^[-*+]\s+(.*)$", line)
            if bullet_match:
                line = f"- {bullet_match.group(1).strip()}"

        # Convert markdown links [label](url) -> label (prevent raw URLs or javascript: links).
        line = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", line)
        # Strip inline emphasis/code delimiters cleanly.
        line = re.sub(r"`([^`]+)`", r"\1", line)
        line = re.sub(r"\*\*([^*]+)\*\*", r"\1", line)
        line = re.sub(r"__([^_]+)__", r"\1", line)

        normalized_lines.append(line)
        previous_blank = False

    while normalized_lines and not normalized_lines[-1]:
        normalized_lines.pop()

    return "\n".join(normalized_lines)


def render_notes_html(plain_notes: str) -> str:
    """Render escaped HTML paragraphs and bullet lists from plain-text release notes."""
    if not plain_notes.strip():
        return "<p>No release notes provided for this version.</p>"

    blocks: list[str] = []
    bullet_items: list[str] = []

    def flush_bullets() -> None:
        if bullet_items:
            items_html = "".join(f"<li>{item}</li>" for item in bullet_items)
            blocks.append(f"<ul>{items_html}</ul>")
            bullet_items.clear()

    lines = plain_notes.split("\n")
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            flush_bullets()
            continue
        if stripped.startswith("- "):
            bullet_items.append(html.escape(stripped[2:].strip(), quote=True))
            continue

        flush_bullets()
        next_non_empty = next(
            (candidate.strip() for candidate in lines[idx + 1 :] if candidate.strip()),
            "",
        )
        next_is_bullet = next_non_empty.startswith("- ")
        escaped = html.escape(stripped, quote=True)
        if next_is_bullet and len(stripped) <= 60:
            blocks.append(f"<h4>{escaped}</h4>")
        else:
            blocks.append(f"<p>{escaped}</p>")

    flush_bullets()
    return "\n".join(blocks)


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_checksum_file(checksum_path: Path, expected_filename: str) -> str:
    """Parse and validate a standard `<sha256>  <filename>` checksum file."""
    if not checksum_path.is_file():
        raise RenderError(f"Missing checksum asset file: {checksum_path.name}")
    try:
        raw = checksum_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RenderError(f"Unable to read checksum file '{checksum_path.name}': {exc}") from exc

    lines = [line for line in raw.splitlines() if line.strip()]
    if len(lines) != 1:
        raise RenderError(
            f"Checksum file '{checksum_path.name}' must contain exactly 1 entry, found {len(lines)}."
        )
    match = CHECKSUM_LINE_RE.fullmatch(lines[0])
    if not match:
        raise RenderError(
            f"Checksum file '{checksum_path.name}' has invalid format; expected '<64-hex>  <filename>'."
        )
    digest_hex = normalize_sha256_hex(match.group(1), f"checksum in {checksum_path.name}")
    listed_filename = match.group(2)
    if listed_filename != expected_filename:
        raise RenderError(
            f"Checksum file '{checksum_path.name}' targets '{listed_filename}', "
            f"expected '{expected_filename}'."
        )
    return digest_hex


def resolve_asset_file(assets_dir: Path, tag: str, filename: str) -> Path | None:
    """Locate a downloaded release asset under <assets_dir>/<tag>/<filename> or <assets_dir>/<filename>."""
    nested = assets_dir / tag / filename
    if nested.is_file():
        return nested
    flat = assets_dir / filename
    if flat.is_file():
        return flat
    return None


def parse_aapt2_badging(output: str) -> ApkBadgingInfo:
    """Parse package, versionCode, versionName, minSdk, and debuggable flag from aapt2 dump badging."""
    pkg_match = AAPT2_PACKAGE_LINE_RE.search(output)
    if not pkg_match:
        raise RenderError("aapt2 output is missing the 'package:' header.")
    header = pkg_match.group(1)

    name_m = re.search(r"name='([^']+)'", header)
    code_m = re.search(r"versionCode='(\d+)'", header)
    ver_m = re.search(r"versionName='([^']+)'", header)
    if not name_m or not code_m or not ver_m:
        raise RenderError("aapt2 'package:' header is missing name, versionCode, or versionName.")

    min_sdk_m = AAPT2_MIN_SDK_RE.search(output)
    if not min_sdk_m:
        raise RenderError("aapt2 output is missing minSdkVersion/sdkVersion.")

    is_debuggable = any(line.strip() == "application-debuggable" for line in output.splitlines())
    return ApkBadgingInfo(
        package_name=name_m.group(1),
        version_code=int(code_m.group(1)),
        version_name=ver_m.group(1),
        min_sdk=int(min_sdk_m.group(1)),
        is_debuggable=is_debuggable,
    )


def sanitize_apksigner_output(output: str, max_lines: int = 30) -> str:
    """Return a credential-safe structural summary of apksigner output for diagnostics."""
    safe_lines: list[str] = []
    non_empty = [line.strip() for line in output.splitlines() if line.strip()]
    for line in non_empty[:max_lines]:
        if ":" not in line:
            safe_lines.append(f"  {line[:80]}")
            continue
        if ": " in line:
            label, raw_value = line.rsplit(": ", 1)
        else:
            label, raw_value = line.split(":", 1)
        label_clean = label.strip()[:100]
        value_clean = raw_value.strip()
        if (
            label_clean.startswith("Verified ")
            or (label_clean == "Number of signers" and re.fullmatch(r"\d+", value_clean))
            or label_clean.endswith("key algorithm")
            or label_clean.endswith("key size (bits)")
        ):
            safe_lines.append(f"  {label_clean}: {value_clean[:40]}")
        elif "digest" in label_clean.lower():
            compact_hex = re.sub(r"[:\s]", "", value_clean)
            if compact_hex and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
                safe_lines.append(
                    f"  {label_clean}: <hex len={len(compact_hex)}, raw_len={len(value_clean)}>"
                )
            else:
                safe_lines.append(f"  {label_clean}: <non-hex len={len(value_clean)}>")
        else:
            safe_lines.append(f"  {label_clean}: <redacted len={len(value_clean)}>")
    if len(non_empty) > max_lines:
        safe_lines.append(f"  ... ({len(non_empty) - max_lines} more lines omitted)")
    if not safe_lines:
        return "  <empty output>"
    return "\n".join(safe_lines)


def get_tool_version(binary_path: Path) -> str:
    """Safely query `<tool> version` and return a single-line summary."""
    try:
        proc = subprocess.run(
            [str(binary_path), "version"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return f"<exec error: {exc.__class__.__name__}>"
    if proc.returncode != 0:
        return f"<exit {proc.returncode}>"
    first_line = next(
        (
            line.strip()
            for line in proc.stdout.splitlines()
            if line.strip() and not line.strip().startswith("WARNING:")
        ),
        "",
    )
    if not first_line:
        first_line = next(
            (
                line.strip()
                for line in proc.stderr.splitlines()
                if line.strip() and not line.strip().startswith("WARNING:")
            ),
            "",
        )
    return first_line[:120] if first_line else "<unknown>"


def parse_apksigner_output(output: str) -> ApkSignatureInfo:
    """Parse `apksigner verify --verbose --print-certs` output."""
    lines = [line.strip() for line in output.splitlines()]
    verified = "Verifies" in lines
    v2_verified = any(
        line.startswith("Verified using v2 scheme") and line.endswith(": true")
        for line in lines
    )
    v3_verified = any(
        (
            line.startswith("Verified using v3 scheme")
            or line.startswith("Verified using v3.1 scheme")
            or line.startswith("Verified using v3.2 scheme")
        )
        and line.endswith(": true")
        for line in lines
    )

    signer_count_lines = [
        line for line in lines if APKSIGNER_SIGNER_COUNT_PREFIX_RE.match(line)
    ]
    if len(signer_count_lines) != 1:
        raise RenderError(
            "apksigner output must contain exactly one 'Number of signers: 1' declaration.\n"
            f"Sanitized apksigner output:\n{sanitize_apksigner_output(output)}"
        )
    count_match = APKSIGNER_SIGNER_COUNT_EXACT_RE.fullmatch(signer_count_lines[0])
    if not count_match:
        raise RenderError(
            "apksigner output has malformed 'Number of signers' declaration.\n"
            f"Sanitized apksigner output:\n{sanitize_apksigner_output(output)}"
        )
    reported_signers = int(count_match.group(1))

    digests = tuple(
        normalize_sha256_hex(match.group(1), "apksigner certificate SHA-256")
        for match in APKSIGNER_SHA256_RE.finditer(output)
    )
    if reported_signers != 1 or len(digests) != 1:
        raise RenderError(
            f"apksigner expected exactly 1 signer certificate digest, got count={reported_signers}, parsed={len(digests)}.\n"
            f"Sanitized apksigner output:\n{sanitize_apksigner_output(output)}"
        )

    return ApkSignatureInfo(
        verified=verified,
        v2_verified=v2_verified,
        v3_verified=v3_verified,
        signer_sha256_digests=digests,
    )


def find_android_build_tools(
    explicit_dir: Path | None = None,
    required_version: str | None = None,
    sdk_roots: Sequence[str | None] | None = None,
) -> Path:
    """Locate an Android SDK build-tools directory containing aapt2 and apksigner."""
    if required_version is not None:
        cleaned_version = required_version.strip()
        if (
            not cleaned_version
            or "/" in cleaned_version
            or "\\" in cleaned_version
            or cleaned_version in (".", "..")
        ):
            raise RenderError(f"Invalid Android SDK build-tools version '{required_version}'.")
        required_version = cleaned_version

    if explicit_dir is not None:
        if required_version is not None and explicit_dir.name != required_version:
            raise RenderError(
                f"Build-tools directory '{explicit_dir}' does not match required version '{required_version}'."
            )
        if (explicit_dir / "aapt2").is_file() and (explicit_dir / "apksigner").is_file():
            return explicit_dir
        raise RenderError(
            f"Build-tools directory '{explicit_dir}' does not contain both aapt2 and apksigner."
        )

    roots = (
        list(sdk_roots)
        if sdk_roots is not None
        else [
            os.environ.get("ANDROID_HOME"),
            os.environ.get("ANDROID_SDK_ROOT"),
            str(Path.home() / "Library" / "Android" / "sdk"),
            "/usr/local/lib/android/sdk",
        ]
    )

    if required_version is not None:
        for root in roots:
            if not root:
                continue
            pinned = Path(root) / "build-tools" / required_version
            if (pinned / "aapt2").is_file() and (pinned / "apksigner").is_file():
                return pinned
        raise RenderError(
            f"Required Android SDK build-tools version '{required_version}' containing "
            "aapt2 and apksigner was not found."
        )

    # Prefer the pinned compatible build-tools version when available.
    for root in roots:
        if not root:
            continue
        pinned_default = Path(root) / "build-tools" / PINNED_BUILD_TOOLS_VERSION
        if (pinned_default / "aapt2").is_file() and (pinned_default / "apksigner").is_file():
            return pinned_default

    candidates: list[tuple[tuple[int, ...], Path]] = []
    for root in roots:
        if not root:
            continue
        bt_root = Path(root) / "build-tools"
        if not bt_root.is_dir():
            continue
        for entry in bt_root.iterdir():
            if not entry.is_dir():
                continue
            if (entry / "aapt2").is_file() and (entry / "apksigner").is_file():
                version_parts = tuple(int(p) for p in re.findall(r"\d+", entry.name))
                candidates.append((version_parts, entry))

    if not candidates:
        raise RenderError(
            "Unable to locate Android SDK build-tools containing aapt2 and apksigner. "
            "Pass --build-tools-dir or configure ANDROID_HOME."
        )
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def inspect_apk_with_build_tools(
    apk_path: Path,
    build_tools_dir: Path | None = None,
    *,
    build_tools_version: str | None = None,
    min_sdk: int | None = None,
) -> ApkInspectionResult:
    """Run aapt2 and apksigner to extract APK metadata and verify its signature."""
    resolved_dir = find_android_build_tools(
        explicit_dir=build_tools_dir,
        required_version=build_tools_version,
    )
    aapt2 = resolved_dir / "aapt2"
    apksigner = resolved_dir / "apksigner"
    apksigner_ver = get_tool_version(apksigner)
    aapt2_ver = get_tool_version(aapt2)
    tool_diag = f"build-tools={resolved_dir.name}, apksigner={apksigner_ver}, aapt2={aapt2_ver}"
    print(f"Verification tools: {tool_diag}", file=sys.stderr)

    aapt2_proc = subprocess.run(
        [str(aapt2), "dump", "badging", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if aapt2_proc.returncode != 0:
        raise RenderError(
            f"aapt2 failed for '{apk_path.name}' with exit code {aapt2_proc.returncode} ({tool_diag})."
        )
    badging = parse_aapt2_badging(aapt2_proc.stdout)

    apksigner_cmd = [str(apksigner), "verify", "--verbose", "--print-certs"]
    if min_sdk is not None:
        apksigner_cmd.extend(["--min-sdk-version", str(min_sdk)])
    apksigner_cmd.append(str(apk_path))

    sig_proc = subprocess.run(
        apksigner_cmd,
        capture_output=True,
        text=True,
        check=False,
    )
    if sig_proc.returncode != 0:
        raise RenderError(
            f"apksigner verification failed for '{apk_path.name}' with exit code {sig_proc.returncode} ({tool_diag})."
        )
    try:
        signature = parse_apksigner_output(sig_proc.stdout)
    except RenderError as exc:
        raise RenderError(f"{exc}\nTools: {tool_diag}") from exc
    return ApkInspectionResult(badging=badging, signature=signature)


def validate_apk_inspection(
    inspection: ApkInspectionResult,
    *,
    config: AppConfig,
    version_tag: str,
) -> int:
    """Validate inspected APK badging and signature against app-config.json; return versionCode."""
    badging = inspection.badging
    signature = inspection.signature
    expected_version_name = version_tag[1:]

    if badging.package_name != config.package_id:
        raise RenderError(
            f"APK package '{badging.package_name}' does not match expected '{config.package_id}'."
        )
    if badging.version_name != expected_version_name:
        raise RenderError(
            f"APK versionName '{badging.version_name}' does not match release tag '{version_tag}'."
        )
    if badging.version_code <= 0:
        raise RenderError(f"APK versionCode must be positive (got {badging.version_code}).")
    if badging.min_sdk != config.min_sdk:
        raise RenderError(
            f"APK minSdk {badging.min_sdk} does not match configured minSdk {config.min_sdk}."
        )
    if badging.is_debuggable:
        raise RenderError("Refusing to publish a debuggable APK.")

    if not signature.verified:
        raise RenderError("APK signature did not verify.")
    if not (signature.v2_verified or signature.v3_verified):
        raise RenderError("APK must be signed with APK Signature Scheme v2 or v3.")
    if len(signature.signer_sha256_digests) != 1:
        raise RenderError("APK must have exactly one signing certificate.")
    actual_cert = signature.signer_sha256_digests[0]
    if actual_cert != config.signing_cert_sha256_hex:
        raise RenderError(
            "APK signing certificate SHA-256 does not match the approved release certificate."
        )
    return badging.version_code


def load_current_release_baseline(path: Path) -> CurrentReleaseBaseline:
    """Load and validate an existing live release.json baseline for downgrade protection."""
    if not path.is_file():
        raise RenderError(f"Current release baseline file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RenderError(f"Failed to parse current release baseline '{path}': {exc}") from exc
    if not isinstance(raw, dict):
        raise RenderError("Current release baseline must be a JSON object.")

    ctx = "current release.json"
    version = _require_non_empty_str(raw, "version", ctx)
    semver = parse_semver_tag(version)
    version_code = _require_positive_int(raw, "versionCode", ctx)
    sha256 = normalize_sha256_hex(_require_non_empty_str(raw, "sha256", ctx), f"{ctx}.sha256")
    apk_size_bytes = _require_positive_int(raw, "apkSizeBytes", ctx)
    return CurrentReleaseBaseline(
        version=version,
        semver=semver,
        version_code=version_code,
        sha256=sha256,
        apk_size_bytes=apk_size_bytes,
    )


def validate_against_baseline(
    latest: ValidatedRelease | None,
    baseline: CurrentReleaseBaseline | None,
) -> None:
    """Prevent downgrades and silent byte replacement against the live release.json."""
    if baseline is None:
        return
    if latest is None:
        raise RenderError(
            f"Refusing to downgrade from published release {baseline.version} "
            f"(versionCode {baseline.version_code}) to no-release state."
        )
    if latest.version_code is None:
        raise RenderError("Latest release is missing verified numeric versionCode.")

    if latest.semver < baseline.semver:
        raise RenderError(
            f"Refusing version downgrade: candidate {latest.version} is older than "
            f"currently published {baseline.version}."
        )
    if latest.version_code < baseline.version_code:
        raise RenderError(
            f"Refusing versionCode downgrade: candidate {latest.version_code} is lower than "
            f"currently published {baseline.version_code}."
        )
    if latest.semver > baseline.semver and latest.version_code <= baseline.version_code:
        raise RenderError(
            f"Newer release {latest.version} must have a strictly higher versionCode than "
            f"{baseline.version} ({baseline.version_code}); got {latest.version_code}."
        )
    if latest.semver == baseline.semver:
        if latest.version_code != baseline.version_code:
            raise RenderError(
                f"Same version {latest.version} changed versionCode from "
                f"{baseline.version_code} to {latest.version_code}."
            )
        if latest.sha256 != baseline.sha256:
            raise RenderError(
                f"Refusing duplicate version {latest.version} with different APK SHA-256 "
                f"(published {baseline.sha256}, candidate {latest.sha256})."
            )
        if latest.apk_size_bytes != baseline.apk_size_bytes:
            raise RenderError(
                f"Refusing duplicate version {latest.version} with different APK size "
                f"(published {baseline.apk_size_bytes}, candidate {latest.apk_size_bytes})."
            )


def load_and_verify_releases(
    releases_json_path: Path,
    *,
    config: AppConfig,
    assets_dir: Path | None,
    build_tools_dir: Path | None = None,
    build_tools_version: str | None = None,
    apk_inspector: ApkInspector = inspect_apk_with_build_tools,
) -> list[ValidatedRelease]:
    """Validate GitHub Releases JSON, verify assets/checksums/APK, and return newest-first list."""
    if not releases_json_path.is_file():
        raise RenderError(f"Releases JSON file not found: {releases_json_path}")
    try:
        raw_releases = json.loads(releases_json_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RenderError(f"Failed to parse releases JSON '{releases_json_path}': {exc}") from exc

    if not isinstance(raw_releases, list):
        raise RenderError("Releases JSON root must be a list.")

    expected_prefix = f"https://github.com/{config.repository}/releases"
    seen_semvers: set[tuple[int, int, int]] = set()
    parsed_entries: list[tuple[tuple[int, int, int], dict[str, Any]]] = []

    for idx, entry in enumerate(raw_releases):
        if not isinstance(entry, dict):
            raise RenderError(f"releases[{idx}] must be a JSON object.")
        draft = entry.get("draft", False)
        prerelease = entry.get("prerelease", False)
        if not isinstance(draft, bool) or not isinstance(prerelease, bool):
            raise RenderError(f"releases[{idx}]: 'draft' and 'prerelease' must be booleans.")
        if draft or prerelease:
            continue

        tag = entry.get("tag_name")
        if not isinstance(tag, str) or not tag:
            raise RenderError(f"releases[{idx}]: 'tag_name' must be a non-empty string.")
        semver = parse_semver_tag(tag)
        if semver in seen_semvers:
            raise RenderError(f"Duplicate published release version '{tag}'.")
        seen_semvers.add(semver)
        parsed_entries.append((semver, entry))

    if not parsed_entries:
        return []

    if assets_dir is None or not assets_dir.is_dir():
        raise RenderError(
            "Published stable releases exist, so --assets-dir must point to downloaded release assets."
        )

    parsed_entries.sort(key=lambda item: item[0], reverse=True)
    validated: list[ValidatedRelease] = []

    for rank, (semver, entry) in enumerate(parsed_entries):
        tag = entry["tag_name"]
        ctx = f"release {tag}"
        iso_date, display_date = parse_iso_utc_timestamp(
            entry.get("published_at") or "", f"{ctx}.published_at"
        )

        expected_release_url = f"{expected_prefix}/tag/{tag}"
        release_url = validate_https_url(
            _require_non_empty_str(entry, "html_url", ctx),
            expected_host="github.com",
            context=f"{ctx}.html_url",
        )
        if release_url != expected_release_url:
            raise RenderError(
                f"{ctx}: html_url '{release_url}' does not match expected '{expected_release_url}'."
            )

        notes_plain = normalize_release_notes_plain_text(entry.get("body"))
        assert_public_safe_text(notes_plain, f"{ctx} release notes")

        raw_assets = entry.get("assets")
        if not isinstance(raw_assets, list):
            raise RenderError(f"{ctx}: 'assets' must be a list.")

        expected_apk_name = f"{config.artifact_slug}-{tag}.apk"
        expected_checksum_name = f"{expected_apk_name}.sha256"

        apk_assets = [
            asset
            for asset in raw_assets
            if isinstance(asset, dict) and asset.get("name") == expected_apk_name
        ]
        checksum_assets = [
            asset
            for asset in raw_assets
            if isinstance(asset, dict) and asset.get("name") == expected_checksum_name
        ]

        if len(apk_assets) != 1:
            raise RenderError(
                f"{ctx}: expected exactly 1 APK asset named '{expected_apk_name}', found {len(apk_assets)}."
            )
        if len(checksum_assets) != 1:
            raise RenderError(
                f"{ctx}: expected exactly 1 checksum asset named '{expected_checksum_name}', found {len(checksum_assets)}."
            )

        apk_asset = apk_assets[0]
        checksum_asset = checksum_assets[0]

        apk_size = _require_positive_int(apk_asset, "size", f"{ctx} APK asset")
        _require_positive_int(checksum_asset, "size", f"{ctx} checksum asset")

        expected_apk_url = f"{expected_prefix}/download/{tag}/{expected_apk_name}"
        apk_url = validate_https_url(
            _require_non_empty_str(apk_asset, "browser_download_url", f"{ctx} APK asset"),
            expected_host="github.com",
            context=f"{ctx}.apkUrl",
        )
        if apk_url != expected_apk_url:
            raise RenderError(
                f"{ctx}: APK URL '{apk_url}' does not match expected '{expected_apk_url}'."
            )

        expected_checksum_url = f"{expected_prefix}/download/{tag}/{expected_checksum_name}"
        checksum_url = validate_https_url(
            _require_non_empty_str(checksum_asset, "browser_download_url", f"{ctx} checksum asset"),
            expected_host="github.com",
            context=f"{ctx}.checksumUrl",
        )
        if checksum_url != expected_checksum_url:
            raise RenderError(
                f"{ctx}: checksum URL '{checksum_url}' does not match expected '{expected_checksum_url}'."
            )

        checksum_file = resolve_asset_file(assets_dir, tag, expected_checksum_name)
        if checksum_file is None:
            raise RenderError(
                f"{ctx}: downloaded checksum file '{expected_checksum_name}' not found in '{assets_dir}'."
            )
        expected_sha256 = parse_checksum_file(checksum_file, expected_apk_name)

        apk_file = resolve_asset_file(assets_dir, tag, expected_apk_name)
        version_code: int | None = None

        if rank == 0:
            if apk_file is None:
                raise RenderError(
                    f"{ctx}: downloaded APK file '{expected_apk_name}' not found in '{assets_dir}'."
                )

        if apk_file is not None:
            actual_size = apk_file.stat().st_size
            if actual_size <= 0 or actual_size != apk_size:
                raise RenderError(
                    f"{ctx}: APK size mismatch for '{expected_apk_name}' "
                    f"(release metadata={apk_size}, file={actual_size})."
                )
            actual_sha256 = compute_file_sha256(apk_file)
            if actual_sha256 != expected_sha256:
                raise RenderError(
                    f"{ctx}: SHA-256 mismatch for '{expected_apk_name}' "
                    f"(expected {expected_sha256}, computed {actual_sha256})."
                )
            if apk_inspector is inspect_apk_with_build_tools:
                inspection = inspect_apk_with_build_tools(
                    apk_file,
                    build_tools_dir,
                    build_tools_version=build_tools_version,
                    min_sdk=config.min_sdk,
                )
            else:
                inspection = apk_inspector(apk_file, build_tools_dir)
            version_code = validate_apk_inspection(
                inspection, config=config, version_tag=tag
            )

        validated.append(
            ValidatedRelease(
                version=tag,
                semver=semver,
                release_date_iso=iso_date,
                release_date_display=display_date,
                release_notes_plain=notes_plain,
                release_url=release_url,
                apk_filename=expected_apk_name,
                apk_url=apk_url,
                apk_size_bytes=apk_size,
                checksum_filename=expected_checksum_name,
                checksum_url=checksum_url,
                sha256=expected_sha256,
                version_code=version_code,
            )
        )

    # If multiple releases had APKs inspected, ensure strictly descending versionCode.
    inspected = [rel for rel in validated if rel.version_code is not None]
    for newer, older in zip(inspected, inspected[1:]):
        assert newer.version_code is not None and older.version_code is not None
        if newer.version_code <= older.version_code:
            raise RenderError(
                f"Release {newer.version} (versionCode {newer.version_code}) must have a strictly "
                f"higher versionCode than older release {older.version} (versionCode {older.version_code})."
            )

    return validated


def build_release_json_payload(latest: ValidatedRelease) -> dict[str, Any]:
    """Build the public release.json payload from a verified latest stable release."""
    if latest.version_code is None:
        raise RenderError("Cannot build release.json without a verified numeric versionCode.")
    return {
        "versionCode": latest.version_code,
        "version": latest.version,
        "releaseDate": latest.release_date_iso,
        "releaseNotes": latest.release_notes_plain,
        "apkUrl": latest.apk_url,
        "apkSizeBytes": latest.apk_size_bytes,
        "sha256": latest.sha256,
        "releaseUrl": latest.release_url,
    }


def compute_release_content_digest(releases: Sequence[ValidatedRelease]) -> str:
    """Compute a deterministic SHA-256 digest over all rendered public release fields."""
    canonical = [
        {
            "version": rel.version,
            "versionCode": rel.version_code,
            "releaseDate": rel.release_date_iso,
            "releaseNotes": rel.release_notes_plain,
            "releaseUrl": rel.release_url,
            "apkUrl": rel.apk_url,
            "apkSizeBytes": rel.apk_size_bytes,
            "checksumUrl": rel.checksum_url,
            "sha256": rel.sha256,
        }
        for rel in releases
    ]
    encoded = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_deploy_run(raw: str, context: str = "deploy run") -> tuple[int, int]:
    """Parse a strictly formatted '<run_id>-<run_attempt>' deployment identifier (identification only)."""
    match = DEPLOY_RUN_RE.match(raw.strip())
    if not match:
        raise RenderError(
            f"Invalid {context} '{raw}'; expected '<run_id>-<run_attempt>' with positive integers."
        )
    return int(match.group(1)), int(match.group(2))


def parse_deploy_timestamp(raw: str, context: str = "deploy timestamp") -> tuple[dt.datetime, str]:
    """Parse a strict UTC ISO-8601 deployment timestamp and return (utc_datetime, canonical_str)."""
    text = raw.strip()
    match = DEPLOY_TIMESTAMP_RE.match(text)
    if not match:
        raise RenderError(
            f"Invalid {context} '{raw}'; expected UTC ISO-8601 'YYYY-MM-DDTHH:MM:SS[.ffffff]Z'."
        )
    base_part, frac_part = match.group(1), match.group(2)
    micros = int((frac_part or "").ljust(6, "0"))
    try:
        parsed = dt.datetime.strptime(base_part, "%Y-%m-%dT%H:%M:%S").replace(
            microsecond=micros,
            tzinfo=dt.timezone.utc,
        )
    except ValueError as exc:
        raise RenderError(f"Invalid {context} '{raw}': {exc}") from exc
    canonical = parsed.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return parsed, canonical


def extract_release_content_digest(html_text: str) -> str | None:
    """Extract the jsbreathing-release-digest meta value from rendered HTML, if present."""
    match = RELEASE_DIGEST_META_RE.search(html_text)
    if not match:
        return None
    return match.group(1)


def extract_deploy_timestamp(html_text: str) -> str | None:
    """Extract the jsbreathing-deploy-timestamp meta value from rendered HTML, if present."""
    match = DEPLOY_TIMESTAMP_META_RE.search(html_text)
    if not match:
        return None
    _, canonical = parse_deploy_timestamp(match.group(1), "HTML deploy timestamp")
    return canonical


def extract_deploy_run(html_text: str) -> str | None:
    """Extract the jsbreathing-deploy-run meta value from rendered HTML, if present."""
    match = DEPLOY_RUN_META_RE.search(html_text)
    if not match:
        return None
    return match.group(1)


def load_last_deployed_state(path: Path) -> tuple[str, str, str | None] | None:
    """Load and strictly validate an advisory cached post-deploy marker.

    Returns (release_content_digest, canonical_deploy_timestamp, deploy_run_or_none)
    or None if missing or malformed (never executing or trusting invalid cache content;
    caller falls back to live site checks).
    """
    if not path.is_file():
        return None
    try:
        raw_bytes = path.read_bytes()
        if len(raw_bytes) > 4096:
            raise RenderError("Cached last-deployed marker exceeded 4096 bytes.")
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise RenderError("Cached last-deployed marker must be a JSON object.")
        raw_digest = parsed.get("releaseContentDigest")
        if not isinstance(raw_digest, str) or not raw_digest.strip():
            raise RenderError("Cached last-deployed marker is missing releaseContentDigest.")
        raw_ts = parsed.get("deployTimestamp")
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            raise RenderError("Cached last-deployed marker is missing deployTimestamp.")
        digest = normalize_sha256_hex(raw_digest, "cached last-deployed release")
        _, canonical_ts = parse_deploy_timestamp(raw_ts, "cached deployTimestamp")

        deploy_run: str | None = None
        raw_run = parsed.get("deployRun")
        if raw_run is not None:
            if not isinstance(raw_run, str) or not raw_run.strip():
                raise RenderError("Cached last-deployed marker has invalid deployRun.")
            parse_deploy_run(raw_run, "cached deployRun")
            deploy_run = raw_run.strip()
        return digest, canonical_ts, deploy_run
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RenderError) as exc:
        print(
            f"WARNING: Ignoring invalid cached last-deployed state '{path}' ({exc}); "
            "falling back to live site comparison.",
            file=sys.stderr,
        )
        return None


def evaluate_deploy_decision(
    *,
    deploy_mode: str,
    latest_payload: dict[str, Any] | None,
    candidate_digest: str | None,
    live_release_payload: dict[str, Any] | None,
    live_release_digest: str | None,
    trigger_tag: str | None = None,
    live_deploy_timestamp: str | None = None,
    last_deployed_digest: str | None = None,
    last_deployed_timestamp: str | None = None,
) -> tuple[bool, str]:
    """Determine whether a verified site render should be deployed to GitHub Pages.

    Manual (`always`) runs always deploy so operators can recover outages or publish
    website template/copy changes even when release metadata is unchanged.
    Automatic (`auto`) runs only deploy when at least one verified stable release
    exists and its rendered public release content differs from confirmed live state.
    Cached post-deploy state is strictly advisory: it is only consulted when its UTC
    `deployTimestamp` is strictly newer than the live site's `jsbreathing-deploy-timestamp`
    (indicating a stale CDN response, even after rerunning an older GitHub Actions run ID)
    or when live CDN still returns 404 right after an initial deployment. When confirmed
    live state is at the same or newer timestamp (for example after a failed cache save,
    equal/ambiguous timestamps, or legacy live pages without a timestamp), confirmed live
    content always wins.
    """
    if deploy_mode == "always":
        return True, "manual-dispatch"
    if deploy_mode != "auto":
        raise RenderError(f"Unsupported deploy mode '{deploy_mode}'.")

    if latest_payload is None:
        return False, "no-stable-release"

    parsed_live_ts = (
        parse_deploy_timestamp(live_deploy_timestamp, "live deploy timestamp")[0]
        if live_deploy_timestamp
        else None
    )
    normalized_cached_digest = (
        normalize_sha256_hex(last_deployed_digest, "cached last-deployed release")
        if last_deployed_digest
        else None
    )
    parsed_cached_ts = (
        parse_deploy_timestamp(last_deployed_timestamp, "cached deploy timestamp")[0]
        if last_deployed_timestamp
        else None
    )

    cache_strictly_newer_than_live = (
        normalized_cached_digest is not None
        and parsed_cached_ts is not None
        and (
            (parsed_live_ts is not None and parsed_cached_ts > parsed_live_ts)
            or (live_release_payload is None and parsed_live_ts is None)
        )
    )
    if cache_strictly_newer_than_live:
        if candidate_digest is not None and candidate_digest == normalized_cached_digest:
            return False, "unchanged-cached-release-digest"
        return True, "cached-release-digest-changed"

    if live_release_payload is None:
        return True, "initial-release"

    latest_matches_live = (
        set(live_release_payload.keys()) == set(latest_payload.keys())
        and all(live_release_payload.get(k) == v for k, v in latest_payload.items())
    )
    if not latest_matches_live:
        return True, "latest-release-changed"

    normalized_live_digest = (
        normalize_sha256_hex(live_release_digest, "live release")
        if live_release_digest
        else None
    )
    if normalized_live_digest is not None:
        if candidate_digest is not None and candidate_digest == normalized_live_digest:
            return False, "unchanged-release-content"
        return True, "release-history-changed"

    # Legacy live site built before the release-content digest meta tag existed.
    if trigger_tag and trigger_tag != latest_payload["version"]:
        return True, "legacy-live-site-older-release-event"
    return False, "unchanged-latest-release"


def _render_hero_panel(config: AppConfig, latest: ValidatedRelease | None) -> str:
    if latest is None:
        title = html.escape(config.no_release_title, quote=True)
        message = html.escape(config.no_release_message, quote=True)
        return (
            '<aside class="release-card release-card--pending">'
            f"<strong>{title}</strong>"
            f"<p>{message}</p>"
            "</aside>"
        )

    assert latest.version_code is not None
    version_esc = html.escape(latest.version, quote=True)
    apk_url_esc = html.escape(latest.apk_url, quote=True)
    checksum_url_esc = html.escape(latest.checksum_url, quote=True)
    release_url_esc = html.escape(latest.release_url, quote=True)
    date_iso_esc = html.escape(latest.release_date_iso, quote=True)
    date_disp_esc = html.escape(latest.release_date_display, quote=True)
    size_disp_esc = html.escape(format_file_size(latest.apk_size_bytes), quote=True)
    size_exact_esc = html.escape(f"{latest.apk_size_bytes:,} bytes", quote=True)
    min_android_esc = html.escape(f"{config.android_min_version} (API {config.min_sdk})", quote=True)
    pkg_esc = html.escape(config.package_id, quote=True)
    sha_esc = html.escape(latest.sha256, quote=True)
    cert_esc = html.escape(config.signing_cert_sha256, quote=True)

    return f"""<aside class="release-card release-card--available" aria-label="Latest Android release">
  <div class="download-actions">
    <a class="btn-download" href="{apk_url_esc}">Download APK ({version_esc})</a>
    <div class="release-secondary-links">
      <a href="{checksum_url_esc}">SHA-256 file</a>
      <a href="{release_url_esc}">GitHub Release</a>
    </div>
  </div>
  <details class="install-help">
    <summary>First time installing an APK?</summary>
    <div class="install-help-body">
      <p>An APK is an Android installation file. Because this app is downloaded directly rather than through Google Play, Android may require additional permission.</p>
      <ol>
        <li>Download the APK and open the downloaded file.</li>
        <li>If prompted, tap Settings and enable <strong>Allow from this source</strong> for your browser or file manager.</li>
        <li>Return to the installer and tap Install.</li>
      </ol>
      <p class="install-help-security-heading"><svg class="install-help-shield" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><strong>Your security matters</strong></p>
      <ul>
        <li>Download JSBreathing only from this official website.</li>
        <li>Keep Google Play Protect enabled.</li>
        <li>Do not ignore malware or harmful app warnings.</li>
        <li>Turn off the installation permission again once the app is installed.</li>
      </ul>
    </div>
  </details>
  <dl class="apk-meta">
    <div>
      <dt>Version</dt>
      <dd>{version_esc} (build {latest.version_code})</dd>
    </div>
    <div>
      <dt>Released</dt>
      <dd><time datetime="{date_iso_esc}">{date_disp_esc}</time></dd>
    </div>
    <div>
      <dt>APK size</dt>
      <dd title="{size_exact_esc}">{size_disp_esc}</dd>
    </div>
    <div>
      <dt>Requires</dt>
      <dd>{min_android_esc}</dd>
    </div>
    <div>
      <dt>Package ID</dt>
      <dd><code>{pkg_esc}</code></dd>
    </div>
  </dl>
  <div class="checksum-block">
    <div class="checksum-header">
      <span class="checksum-label">APK SHA-256</span>
      <div class="copy-controls">
        <button type="button" class="copy-btn" data-copy-target="apk-sha256" data-status-target="apk-sha256-status">Copy SHA-256</button>
        <span id="apk-sha256-status" class="copy-status" role="status" aria-live="polite"></span>
      </div>
    </div>
    <code id="apk-sha256" class="sha256-code">{sha_esc}</code>
  </div>
  <details class="verify-details">
    <summary>Signing certificate fingerprint</summary>
    <p>SHA-256: <code class="sha256-code">{cert_esc}</code></p>
  </details>
</aside>"""


def _render_features(config: AppConfig) -> str:
    parts: list[str] = []
    for feature in config.features:
        eyebrow = html.escape(feature.eyebrow, quote=True)
        title = html.escape(feature.title, quote=True)
        desc = html.escape(feature.description, quote=True)
        parts.append(
            f"<article><small>{eyebrow}</small><h2>{title}</h2><p>{desc}</p></article>"
        )
    return "\n    ".join(parts)


def _render_latest_notes_section(latest: ValidatedRelease | None) -> str:
    if latest is None:
        return ""
    version_esc = html.escape(latest.version, quote=True)
    date_iso_esc = html.escape(latest.release_date_iso, quote=True)
    date_disp_esc = html.escape(latest.release_date_display, quote=True)
    notes_html = render_notes_html(latest.release_notes_plain)
    return f"""<section class="release-notes" id="release-notes" aria-labelledby="release-notes-heading">
    <div class="section-header">
      <div>
        <small>Latest release</small>
        <h2 id="release-notes-heading">What’s new in {version_esc}</h2>
      </div>
      <span class="section-meta">Published <time datetime="{date_iso_esc}">{date_disp_esc}</time></span>
    </div>
    <div class="release-notes-body">
      {notes_html}
    </div>
  </section>"""


def _render_install_section(config: AppConfig, latest: ValidatedRelease | None) -> str:
    steps_html = "\n      ".join(
        f"<li>{html.escape(step, quote=True)}</li>" for step in config.install_steps
    )
    cert_esc = html.escape(config.signing_cert_sha256, quote=True)
    min_ver_esc = html.escape(config.android_min_version, quote=True)
    pkg_esc = html.escape(config.package_id, quote=True)
    sample_file = (
        html.escape(latest.checksum_filename, quote=True)
        if latest is not None
        else html.escape(f"{config.artifact_slug}-vX.Y.Z.apk.sha256", quote=True)
    )
    availability_note = (
        ""
        if latest is not None
        else "<p class=\"section-meta\">These steps apply once the first signed release is published.</p>"
    )
    return f"""<section class="install-guide" id="install" aria-labelledby="install-heading">
    <small>Installation</small>
    <h2 id="install-heading">How to install on {min_ver_esc}</h2>
    {availability_note}
    <ol class="install-steps">
      {steps_html}
    </ol>
    <details class="install-verify">
      <summary>Verify download integrity (optional)</summary>
      <p>Download both the APK and its <code>.sha256</code> file, then run:</p>
      <pre><code>shasum -a 256 -c {sample_file}</code></pre>
      <p>Official package ID: <code>{pkg_esc}</code></p>
      <p>Signing certificate SHA-256:</p>
      <code class="sha256-code">{cert_esc}</code>
    </details>
  </section>"""


def _render_release_history_section(releases: Sequence[ValidatedRelease]) -> str:
    if not releases:
        return """<section class="release-history" id="releases" aria-labelledby="history-heading">
    <small>Archive</small>
    <h2 id="history-heading">Release history</h2>
    <p class="history-empty">No public releases have been published yet. Verified downloads and release notes will appear here starting with the first release.</p>
  </section>"""

    items: list[str] = []
    for idx, rel in enumerate(releases):
        version_esc = html.escape(rel.version, quote=True)
        date_iso_esc = html.escape(rel.release_date_iso, quote=True)
        date_disp_esc = html.escape(rel.release_date_display, quote=True)
        size_disp_esc = html.escape(format_file_size(rel.apk_size_bytes), quote=True)
        release_url_esc = html.escape(rel.release_url, quote=True)
        checksum_url_esc = html.escape(rel.checksum_url, quote=True)
        sha_esc = html.escape(rel.sha256, quote=True)
        badge = '<span class="badge-latest">Latest</span>' if idx == 0 else ""
        notes_html = render_notes_html(rel.release_notes_plain)

        links_parts = [f'<a href="{release_url_esc}">Release page</a>']
        if idx == 0:
            apk_url_esc = html.escape(rel.apk_url, quote=True)
            links_parts.insert(0, f'<a href="{apk_url_esc}">Download APK</a>')
        links_parts.append(f'<a href="{checksum_url_esc}">SHA-256</a>')
        links_html = "\n          ".join(links_parts)

        items.append(
            f"""      <li class="history-item">
        <div class="history-item-head">
          <div class="history-version">
            <strong>{version_esc}</strong>
            {badge}
          </div>
          <div class="history-meta">
            <span><time datetime="{date_iso_esc}">{date_disp_esc}</time></span>
            <span>{size_disp_esc}</span>
          </div>
        </div>
        <div class="history-links">
          {links_html}
        </div>
        <details class="history-notes">
          <summary>Release notes &amp; SHA-256</summary>
          <div class="release-notes-body">
            {notes_html}
          </div>
          <p>SHA-256: <code class="sha256-code">{sha_esc}</code></p>
        </details>
      </li>"""
        )

    items_html = "\n".join(items)
    return f"""<section class="release-history" id="releases" aria-labelledby="history-heading">
    <small>Archive</small>
    <h2 id="history-heading">Release history</h2>
    <ol class="history-list">
{items_html}
    </ol>
  </section>"""


def render_template(template_text: str, replacements: dict[str, str]) -> str:
    """Substitute {{TOKEN}} placeholders in one pass and fail on unknown/unresolved tokens."""
    found_tokens = set(TEMPLATE_TOKEN_RE.findall(template_text))
    unknown_tokens = sorted(found_tokens - set(replacements.keys()))
    if unknown_tokens:
        raise RenderError(
            f"Template contains unknown/unresolved placeholder(s): {', '.join(unknown_tokens)}."
        )
    missing_tokens = sorted(REQUIRED_TEMPLATE_TOKENS - found_tokens)
    if missing_tokens:
        raise RenderError(
            f"Template is missing required placeholder(s): {', '.join(missing_tokens)}."
        )

    stripped_template = TEMPLATE_TOKEN_RE.sub("", template_text)
    if "{{" in stripped_template or "}}" in stripped_template:
        raise RenderError(
            "Template contains malformed or unclosed '{{' / '}}' placeholder braces."
        )

    def _replace(match: re.Match[str]) -> str:
        token = match.group(1)
        if token not in replacements:
            raise RenderError(f"Unresolved template placeholder: {{{{{token}}}}}")
        return replacements[token]

    return TEMPLATE_TOKEN_RE.sub(_replace, template_text)


def render_site(
    *,
    config_path: Path,
    template_path: Path,
    styles_path: Path,
    privacy_dir: Path,
    releases_json_path: Path | None,
    assets_dir: Path | None,
    output_dir: Path,
    current_release_json_path: Path | None = None,
    build_tools_dir: Path | None = None,
    build_tools_version: str | None = None,
    deploy_timestamp: str | None = None,
    deploy_run: str | None = None,
    apk_inspector: ApkInspector = inspect_apk_with_build_tools,
) -> dict[str, Any] | None:
    """Render the static website into output_dir and return release.json payload (or None)."""
    config = load_app_config(config_path)
    normalized_deploy_timestamp: str | None = None
    if deploy_timestamp:
        _, normalized_deploy_timestamp = parse_deploy_timestamp(
            deploy_timestamp, "deploy timestamp"
        )
    normalized_deploy_run: str | None = None
    if deploy_run:
        parse_deploy_run(deploy_run, "deploy run")
        normalized_deploy_run = deploy_run.strip()

    if not template_path.is_file():
        raise RenderError(f"Template file not found: {template_path}")
    if not styles_path.is_file():
        raise RenderError(f"Stylesheet file not found: {styles_path}")
    privacy_index = privacy_dir / "index.html"
    if not privacy_index.is_file():
        raise RenderError(f"Privacy policy file not found: {privacy_index}")

    baseline = (
        load_current_release_baseline(current_release_json_path)
        if current_release_json_path is not None
        else None
    )

    releases: list[ValidatedRelease] = []
    if releases_json_path is not None:
        releases = load_and_verify_releases(
            releases_json_path,
            config=config,
            assets_dir=assets_dir,
            build_tools_dir=build_tools_dir,
            build_tools_version=build_tools_version,
            apk_inspector=apk_inspector,
        )

    latest = releases[0] if releases else None
    validate_against_baseline(latest, baseline)

    meta_lines: list[str] = []
    if releases:
        release_digest = compute_release_content_digest(releases)
        meta_lines.append(
            f'<meta name="{RELEASE_DIGEST_META_NAME}" content="{release_digest}">'
        )
        if normalized_deploy_timestamp is not None:
            meta_lines.append(
                f'<meta name="{DEPLOY_TIMESTAMP_META_NAME}" content="{normalized_deploy_timestamp}">'
            )
        if normalized_deploy_run is not None:
            meta_lines.append(
                f'<meta name="{DEPLOY_RUN_META_NAME}" content="{normalized_deploy_run}">'
            )
    release_content_meta_html = "".join(f"{line}\n" for line in meta_lines)

    hero_headline_html = "<br>".join(
        html.escape(line, quote=True) for line in config.hero_headline_lines
    )
    replacements = {
        "PAGE_TITLE": html.escape(config.app_name, quote=True),
        "META_DESCRIPTION": html.escape(config.short_description, quote=True),
        "RELEASE_CONTENT_META_HTML": release_content_meta_html,
        "BRAND_SHORT": html.escape(config.brand_short, quote=True),
        "ANDROID_MIN_VERSION": html.escape(config.android_min_version, quote=True),
        "EYEBROW": html.escape(config.eyebrow, quote=True),
        "HERO_HEADLINE_HTML": hero_headline_html,
        "SHORT_DESCRIPTION": html.escape(config.short_description, quote=True),
        "RELEASE_HERO_PANEL_HTML": _render_hero_panel(config, latest),
        "FEATURES_HTML": _render_features(config),
        "LATEST_NOTES_SECTION_HTML": _render_latest_notes_section(latest),
        "INSTALL_SECTION_HTML": _render_install_section(config, latest),
        "RELEASE_HISTORY_SECTION_HTML": _render_release_history_section(releases),
        "APK_FAQ_SUMMARY": html.escape(config.apk_faq_summary, quote=True),
        "APK_FAQ_BODY": html.escape(
            config.apk_faq_body_released if latest is not None else config.apk_faq_body_no_release,
            quote=True,
        ),
        "PRIVACY_POLICY_URL": html.escape(config.privacy_policy_path, quote=True),
        "APP_NAME": html.escape(config.app_name, quote=True),
        "COPY_SCRIPT_HTML": COPY_SCRIPT_HTML if latest is not None else "",
    }

    template_text = template_path.read_text(encoding="utf-8")
    rendered_html = render_template(template_text, replacements)
    assert_public_safe_text(rendered_html, "rendered index.html")

    release_payload: dict[str, Any] | None = None
    release_json_text: str | None = None
    if latest is not None:
        release_payload = build_release_json_payload(latest)
        release_json_text = json.dumps(release_payload, indent=2, ensure_ascii=False) + "\n"
        assert_public_safe_text(release_json_text, "rendered release.json")

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=".render_site_staging_", dir=str(output_dir.parent))
    )
    try:
        (staging_dir / "index.html").write_text(rendered_html, encoding="utf-8")
        shutil.copyfile(styles_path, staging_dir / "styles.css")
        (staging_dir / ".nojekyll").write_text("", encoding="utf-8")

        target_privacy_dir = staging_dir / config.privacy_policy_path.rstrip("/")
        shutil.copytree(privacy_dir, target_privacy_dir)
        copied_privacy = target_privacy_dir / "index.html"
        if not copied_privacy.is_file() or copied_privacy.read_bytes() != privacy_index.read_bytes():
            raise RenderError("Failed to preserve privacy/index.html verbatim in staged output.")

        if release_json_text is not None:
            (staging_dir / "release.json").write_text(release_json_text, encoding="utf-8")

        backup_dir: Path | None = None
        if output_dir.exists():
            backup_dir = Path(
                tempfile.mkdtemp(prefix=".render_site_backup_", dir=str(output_dir.parent))
            )
            backup_dir.rmdir()
            output_dir.rename(backup_dir)
        try:
            staging_dir.rename(output_dir)
        except Exception:
            if backup_dir is not None and backup_dir.exists() and not output_dir.exists():
                backup_dir.rename(output_dir)
            raise
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir)
    except Exception:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    return release_payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render the static JSBreathing GitHub Pages site from verified release metadata."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("site/app-config.json"),
        help="Path to site/app-config.json",
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=Path("site/index.template.html"),
        help="Path to site/index.template.html",
    )
    parser.add_argument(
        "--styles",
        type=Path,
        default=Path("site/styles.css"),
        help="Path to site/styles.css",
    )
    parser.add_argument(
        "--privacy-dir",
        type=Path,
        default=Path("privacy"),
        help="Path to the static privacy policy directory to preserve verbatim",
    )
    parser.add_argument(
        "--releases-json",
        type=Path,
        default=None,
        help="Path to GitHub Releases API JSON list (omit for no-release state)",
    )
    parser.add_argument(
        "--assets-dir",
        type=Path,
        default=None,
        help="Directory containing downloaded release APK and .sha256 assets",
    )
    parser.add_argument(
        "--current-release-json",
        type=Path,
        default=None,
        help="Optional path to currently live release.json for downgrade protection",
    )
    parser.add_argument(
        "--build-tools-dir",
        type=Path,
        default=None,
        help="Optional explicit Android SDK build-tools directory containing aapt2 and apksigner",
    )
    parser.add_argument(
        "--build-tools-version",
        type=str,
        default=None,
        help="Optional required Android SDK build-tools version (e.g. 36.0.0)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("site/dist"),
        help="Output directory for generated static site files",
    )
    parser.add_argument(
        "--deploy-mode",
        choices=("always", "auto"),
        default="always",
        help="Deploy decision mode: 'always' for manual/local runs, 'auto' to skip unchanged release content",
    )
    parser.add_argument(
        "--live-release-digest",
        type=str,
        default="",
        help="Optional SHA-256 release-content digest read from currently live index.html",
    )
    parser.add_argument(
        "--live-deploy-timestamp",
        type=str,
        default="",
        help="Optional UTC ISO-8601 deployment timestamp read from currently live index.html",
    )
    parser.add_argument(
        "--deploy-timestamp",
        type=str,
        default="",
        help="Optional fresh UTC ISO-8601 timestamp for the current serialized render attempt",
    )
    parser.add_argument(
        "--deploy-run",
        type=str,
        default="",
        help="Optional '<run_id>-<run_attempt>' identifier for the current GitHub Actions run (identification only)",
    )
    parser.add_argument(
        "--last-deployed-state",
        type=Path,
        default=None,
        help="Optional path to advisory cached JSON marker recording releaseContentDigest, deployTimestamp, and deployRun",
    )
    parser.add_argument(
        "--trigger-tag",
        type=str,
        default="",
        help="Optional release tag from triggering release event",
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
    try:
        raw_live_digest = args.live_release_digest.strip() or None
        live_digest = (
            normalize_sha256_hex(raw_live_digest, "live release")
            if raw_live_digest is not None
            else None
        )
        raw_live_ts = args.live_deploy_timestamp.strip() or None
        live_deploy_timestamp = (
            parse_deploy_timestamp(raw_live_ts, "live deploy timestamp")[1]
            if raw_live_ts is not None
            else None
        )
        raw_deploy_ts = args.deploy_timestamp.strip() or None
        deploy_timestamp = (
            parse_deploy_timestamp(raw_deploy_ts, "deploy timestamp")[1]
            if raw_deploy_ts is not None
            else None
        )
        deploy_run = args.deploy_run.strip() or None
        if deploy_run is not None:
            parse_deploy_run(deploy_run, "deploy run")
        trigger_tag = args.trigger_tag.strip() or None
        if trigger_tag is not None:
            parse_semver_tag(trigger_tag)

        payload = render_site(
            config_path=args.config,
            template_path=args.template,
            styles_path=args.styles,
            privacy_dir=args.privacy_dir,
            releases_json_path=args.releases_json,
            assets_dir=args.assets_dir,
            output_dir=args.output_dir,
            current_release_json_path=args.current_release_json,
            build_tools_dir=args.build_tools_dir,
            build_tools_version=args.build_tools_version,
            deploy_timestamp=deploy_timestamp,
            deploy_run=deploy_run,
        )
        rendered_html = (args.output_dir / "index.html").read_text(encoding="utf-8")
        candidate_digest = extract_release_content_digest(rendered_html)
        rendered_deploy_timestamp = extract_deploy_timestamp(rendered_html)

        live_release_payload: dict[str, Any] | None = None
        if args.current_release_json is not None:
            parsed_live = json.loads(args.current_release_json.read_text(encoding="utf-8"))
            if isinstance(parsed_live, dict):
                live_release_payload = parsed_live

        cached_state = (
            load_last_deployed_state(args.last_deployed_state)
            if args.last_deployed_state is not None
            else None
        )
        last_deployed_digest = cached_state[0] if cached_state is not None else None
        last_deployed_timestamp = cached_state[1] if cached_state is not None else None

        should_deploy, deploy_reason = evaluate_deploy_decision(
            deploy_mode=args.deploy_mode,
            latest_payload=payload,
            candidate_digest=candidate_digest,
            live_release_payload=live_release_payload,
            live_release_digest=live_digest,
            trigger_tag=trigger_tag,
            live_deploy_timestamp=live_deploy_timestamp,
            last_deployed_digest=last_deployed_digest,
            last_deployed_timestamp=last_deployed_timestamp,
        )
    except RenderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as handle:
            handle.write(f"should_deploy={'true' if should_deploy else 'false'}\n")
            handle.write(f"deploy_reason={deploy_reason}\n")
            handle.write(f"release_content_digest={candidate_digest or ''}\n")
            handle.write(f"deploy_timestamp={rendered_deploy_timestamp or ''}\n")

    if payload is None:
        print(f"Rendered pre-release site (downloads disabled) into {args.output_dir}")
    else:
        print(
            f"Rendered release {payload['version']} (versionCode {payload['versionCode']}) "
            f"into {args.output_dir}"
        )
    action = "deploy" if should_deploy else "skip"
    print(f"Deploy decision: {action} ({deploy_reason})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
