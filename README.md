# TriageVault

**Client-side vulnerability management dashboard** — import Nmap and Trivy scan
results, triage findings through a remediation lifecycle, and export reports.
Everything runs in your browser: no server, no database, no data leaves your machine.

[![Deploy to GitHub Pages](https://github.com/sharadpatelcs/triagevault/actions/workflows/deploy.yml/badge.svg)](https://github.com/sharadpatelcs/triagevault/actions/workflows/deploy.yml)

**Live demo:** https://sharadpatelcs.github.io/triagevault/

## Features

- **Scanner parsing** — Nmap XML (open ports, service/version detection, NSE script
  output) and Trivy JSON (CVEs with CVSS scores) parsed entirely client-side
- **Findings lifecycle** — New → Triaged → In Remediation → Verified → Closed / Risk
  Accepted, with per-finding status tracking
- **Automatic deduplication** — stable fingerprints mean re-importing a scan updates
  `lastSeen` instead of creating duplicate findings
- **CVSS-based prioritization** — severity bands from CVSS v3 scores (Trivy) and
  risk heuristics for exposed services (Nmap)
- **Dashboard** — severity distribution, remediation pipeline, riskiest assets,
  import history
- **CSV export** — one click to a report-ready spreadsheet for stakeholders
- **Persistent local storage** — findings and scan history live in IndexedDB
- **Demo data** — one button populates a realistic dataset to explore the workflow

## Why client-side?

Vulnerability data is sensitive. TriageVault's zero-backend design means scan results
never leave the browser — a deliberate architecture choice for a tool analysts can
use on real data without provisioning anything. Scan files are parsed with the
DOMParser / `JSON.parse`, stored locally, and exported on demand.

## Stack

- React 18 + TypeScript
- Vite
- IndexedDB (hand-rolled persistence layer, no ORM)
- Hand-rolled SVG charts (zero chart-library dependencies)
- GitHub Actions → GitHub Pages CI/CD

## Run locally

```bash
npm install
npm run dev        # http://localhost:5173/triagevault/
npm run build      # production build in dist/
```

## Try it

1. Open the live demo and click **Load demo data**, or
2. Upload a real scan:
   - `nmap -sV -oA scan 10.0.0.0/24` → upload `scan.xml`
   - `trivy image --format json nginx:latest > trivy.json` → upload `trivy.json`

Sample files are in [`samples/`](samples/) if you want to test the parsers.

## Roadmap (phase 2)

- FastAPI + PostgreSQL backend with multi-user RBAC (viewer / analyst / admin)
- Scheduled scan orchestration (Celery workers running Nmap/Trivy against targets)
- Auto-dedup + SLA aging policy engine
- Webhook fan-out (Slack / Telegram) on new critical findings
- Wazuh integration: pipe critical findings into SIEM alerting

## Author

Sharad Patel — [sharadpatelcs.com](https://sharadpatelcs.com)

MS Cybersecurity @ NYU Tandon. Licensed under [MIT](LICENSE).
