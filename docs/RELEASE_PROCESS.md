# Release & GitHub Pages Process

This document describes how public Android APK releases for **Justas’ Breathing Interpretation** are verified, published to GitHub Pages, previewed locally on macOS, and recovered if a Pages deployment fails.

## Overview

- **Public distribution repository**: `serstkov/JSBreathing`
- **Public website**: `https://serstkov.github.io/JSBreathing/`
- **Privacy policy**: `https://serstkov.github.io/JSBreathing/privacy/` (preserved verbatim from `privacy/index.html` on every deployment)
- **Update metadata feed**: `https://serstkov.github.io/JSBreathing/release.json` (published only when at least one verified stable release exists)
- **Android release identity**:
  - Package ID: `com.serstkov.jsbreathing`
  - Minimum Android version: Android 11+ (`minSdk 30`)
  - Release signing certificate SHA-256: `4A:AB:0A:28:12:86:E5:36:4A:7C:EB:71:BF:4D:9A:0D:6A:0E:51:81:EC:F6:4A:9D:1E:13:BC:BF:2C:F3:73:11`

Merging a pull request or pushing a tag alone **never** publishes a release or updates the live GitHub Pages site.

## Repository & GitHub Pages Setup

1. **Pre-release state**: Before the first verified stable release is published, the site stays in a pre-release state with downloads disabled, no `release.json` file, and the privacy policy live at `/privacy/`.
2. **GitHub Pages source**:
   - In GitHub repository settings (**Settings → Pages → Build and deployment**), switch **Source** from **Deploy from a branch** to **GitHub Actions** when ready to activate automated Pages deployments.
   - Ensure the `github-pages` environment permits deployments from `main` (and release workflows).
3. **Workflow permissions & separation**:
   - `.github/workflows/pages.yml` triggers on `release` types `published` and `edited` (omitting `released`, which GitHub emits alongside `published` for non-prerelease releases and would queue a duplicate run) plus manual `workflow_dispatch`.
   - `.github/workflows/pages.yml` keeps top-level `permissions: {}`.
   - The `build` job uses `contents: read` only.
   - Only the `deploy` job holds `pages: write` and `id-token: write`.
   - Deployments are serialized with `concurrency: group: pages` and `cancel-in-progress: false`.

## Release Asset & Metadata Contract

Every published stable GitHub Release (non-draft, non-prerelease) in `serstkov/JSBreathing` must satisfy all checks below, or site generation fails closed and leaves the live page unchanged:

1. **Tag format**: Strict semantic version `vX.Y.Z` (for example `v1.0.0`). Drafts and prereleases are ignored.
2. **Required release assets**:
   - `jsbreathing-vX.Y.Z.apk` — non-empty signed release APK
   - `jsbreathing-vX.Y.Z.apk.sha256` — single-line `sha256sum` checksum file in `<64-hex>  jsbreathing-vX.Y.Z.apk` format
3. **APK verification** (on the latest stable release):
   - Actual downloaded byte size matches GitHub Release asset metadata.
   - Computed SHA-256 matches `jsbreathing-vX.Y.Z.apk.sha256`.
   - Android SDK Build Tools are pinned explicitly to `36.0.0` in GitHub Actions (with parser compatibility for both `36.0.0` `Signer #1` and `37.0.0` `V2/V3 Signer:` output formats).
   - `aapt2 dump badging` confirms package `com.serstkov.jsbreathing`, `versionName` equal to `X.Y.Z`, positive numeric `versionCode`, `minSdk` matching `site/app-config.json` (`30`), and non-debuggable.
   - `apksigner verify --verbose --print-certs --min-sdk-version 30` confirms valid v2/v3 signature, exactly one signer, and certificate SHA-256 matching `site/app-config.json`.
4. **Downgrade & immutability protection**:
   - Releases are sorted strictly by semantic version `(major, minor, patch)` descending, never by publish timestamp.
   - Before deploying, the workflow fetches the currently live `https://serstkov.github.io/JSBreathing/release.json` (HTTP `404` is allowed before the first release; non-`404` errors fail closed).
   - A deployment fails closed if:
     - A published site would revert to the no-release state.
     - Candidate semantic version or `versionCode` is lower than the live release.
     - Candidate semantic version is higher without a strictly higher `versionCode`.
     - Candidate reuses the live version with a different `versionCode`, SHA-256 digest, or APK byte size.
5. **Public `release.json` schema**:
   ```json
   {
     "versionCode": 1,
     "version": "v1.0.0",
     "releaseDate": "2026-12-28T12:00:00Z",
     "releaseNotes": "Plain-text public release notes",
     "apkUrl": "https://github.com/serstkov/JSBreathing/releases/download/v1.0.0/jsbreathing-v1.0.0.apk",
     "apkSizeBytes": 12345678,
     "sha256": "<64-char-lowercase-hex>",
     "releaseUrl": "https://github.com/serstkov/JSBreathing/releases/tag/v1.0.0"
   }
   ```

## Owner Approval Checklist Before Publishing

Before publishing a draft release on `serstkov/JSBreathing`:

1. Confirm the tag (`vX.Y.Z`) and numeric `versionCode` are strictly higher than the previous public release.
2. Confirm both `jsbreathing-vX.Y.Z.apk` and `jsbreathing-vX.Y.Z.apk.sha256` are attached to the draft release.
3. Verify the APK SHA-256 and signing certificate match the tested candidate build.
4. Review the public release notes carefully so they contain only clean, user-facing changes with no internal links, private repository details, or sensitive data.
5. Test installation on an Android device (and verify an in-place upgrade from the previous public version preserves local history and settings).
6. Publish the GitHub Release. GitHub Actions will automatically verify the published assets and deploy the updated website and `release.json`.

## macOS Local Verification & Preview Steps

From the root of `JSBreathing` on macOS:

### 1. Run unit and fixture tests

```bash
python3 -m compileall -q scripts
python3 -m unittest discover -s scripts -p 'test_*.py' -v
```

### 2. Verify a downloaded APK and checksum on macOS

```bash
shasum -a 256 -c jsbreathing-v1.0.0.apk.sha256

BUILD_TOOLS="$(ls -d "$HOME/Library/Android/sdk/build-tools"/* | sort -V | tail -n 1)"
"$BUILD_TOOLS/aapt2" dump badging jsbreathing-v1.0.0.apk | grep -E '^(package:|sdkVersion:|minSdkVersion:|application-debuggable)'
"$BUILD_TOOLS/apksigner" verify --verbose --print-certs jsbreathing-v1.0.0.apk
```

Confirm:
- `shasum -a 256 -c` prints `OK`.
- `package: name='com.serstkov.jsbreathing' versionCode='...' versionName='1.0.0'`.
- `application-debuggable` is absent.
- `apksigner` reports `Verifies`, `Number of signers: 1`, and the expected SHA-256 certificate digest.

### 3. Preview the rendered site locally

Render the pre-release state (no releases):

```bash
python3 scripts/render_site.py --output-dir site/dist
python3 -m http.server 8000 --directory site/dist
```

Open `http://127.0.0.1:8000/` and `http://127.0.0.1:8000/privacy/` in a browser to inspect both light and dark modes and mobile responsiveness.

To preview with local release metadata and downloaded assets:

```bash
python3 scripts/render_site.py \
  --releases-json /path/to/releases.json \
  --assets-dir /path/to/assets \
  --output-dir site/dist
python3 -m http.server 8000 --directory site/dist
```

## Manual Redeploy & Recovery

If a Pages deployment fails due to a transient GitHub Pages or network outage—or after updating site templates/styles on `main`—redeploy **without rebuilding, re-signing, or creating a duplicate release**:

1. Open **Actions → Deploy GitHub Pages** in `serstkov/JSBreathing`.
2. Click **Run workflow**.
3. Ensure **Use workflow from** is set to `Branch: main`.
4. Optionally enter a short reason (for example `recover-pages-deploy`), then click **Run workflow**.

What manual redeploy does:
- Fetches existing published stable releases and their `.sha256` / latest `.apk` assets directly from `serstkov/JSBreathing` Releases.
- Re-verifies APK size, SHA-256 checksum, `aapt2` metadata, and `apksigner` certificate.
- Checks the live `release.json` to prevent downgrades and confirm identical APK bytes for the same version.
- Re-renders `site/dist/` (preserving `privacy/index.html`) and deploys to GitHub Pages.

### Updating Release Notes After Publication

If a typo needs to be corrected in published release notes:
1. Edit the published GitHub Release description directly (do not replace APK or `.sha256` assets).
2. Saving the edit triggers `Deploy GitHub Pages` (`release: edited`), which re-verifies the existing assets against live `release.json` (confirming identical `versionCode`, size, and SHA-256) and updates the rendered page and `release.json` notes cleanly.

### Recovering from a Bad Draft or Incomplete Release

- If an asset is missing, corrupted, or fails signature/checksum checks, the `build` job fails closed and `deploy` never runs—the previously deployed website and `release.json` remain live and unaffected.
- Never silently overwrite the APK bytes of an already-published version. To ship a fix, prepare and publish a new strictly higher `vX.Y.Z` release with a strictly higher `versionCode`.
