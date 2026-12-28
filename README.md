# JSBreathing

Official Android APK downloads and release notes for **Justas’ Breathing Interpretation**.

- Website: <https://serstkov.github.io/JSBreathing/>
- Privacy Policy: <https://serstkov.github.io/JSBreathing/privacy/>
- Release and GitHub Pages documentation: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)

## Structure

- `site/` — static site configuration (`app-config.json`), template (`index.template.html`), and styles (`styles.css`).
- `privacy/` — static privacy policy page preserved verbatim on every deployment.
- `scripts/` — standard-library Python scripts (`render_site.py`, `fetch_releases.py`) and fixture tests.
- `.github/workflows/pages.yml` — GitHub Pages verification and deployment workflow triggered by published releases or manual redeploy.
