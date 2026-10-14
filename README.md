# ScamFlow - Currently in a state of Work in Progress

ScamFlow is a proprietary reporting and monitoring toolkit designed to analyze, log, and report scam-related email activity. The tool aims to assist individuals, SOC teams, and cybersecurity enthusiasts in identifying, classifying, and submitting abuse reports against scam campaigns, with an eventual goal of growing into a full network analysis tool with built-in dashboards for visualizing trends, infrastructure and traffic.

## Project Objectives

* Parse suspicious emails or `.eml` files to extract key metadata (headers, domains, links)
* Perform IP/domain analysis (WHOIS, SPF/DKIM/DMARC, DNS)
* Submit reports to known anti-abuse and anti-phishing platforms
* Visualize findings through built-in dashboards, and export data to SIEM or threat intel platforms
* Build an interactive CLI and a web UI (Angular)
* Expand beyond email into domain security audits, infrastructure mapping and traffic analysis

## Features (Planned & In Progress)

### Initial Features

* Raw email parser
* Domain + IP extractor (domain from `From`, IP from `X-Originating-Ip`; body and redirect extraction still open)
* WHOIS (domain and IP RDAP) and IP geolocation lookups
* AbuseIPDB lookups ([AbuseIPDB](https://www.abuseipdb.com/))
* Report generator (.json, .csv; .eml output still open)

### Implemented, pending live verification

These are built and covered by tests, but need their API keys to be exercised end to end:

* AbuseIPDB integration (`ABUSEIPDB_API_KEY`)
* Google Safe Browsing link check (`GOOGLE_SAFE_BROWSING_API_KEY`)
* Email campaign frequency tracking (per sender domain, stored in `scamFlow/JSON_Output/campaign_tracker.json`)
* FastAPI service and Angular web UI

### Upcoming

* Export to Logstash-ready format for SIEM ingestion (ElastiFlow, Elastic, etc.)
* Submit reports to anti-abuse and anti-phishing platforms
* Full SPF/DKIM/DMARC record validation
* `.eml` report output

## How It Works (Overview)

A shared core with pluggable modules. Each module feeds findings into the same storage and graph layer, so results can be correlated across email, infrastructure and traffic data.

```
    [ Emails ]            [ Domains ]           [ Zeek logs / pcaps ]
        |                  /         \                    |
        v                v              v                 v
    [ email ]    [ domain-audit ]  [ infra-map ]      [ traffic ]
        \                |               |                /
         \               |               |               /
          v              v               v              v
 +--------------------------------------------------------------------+
 |  CORE                                                              |
 |                                                                    |
 |  [ Lookups ] -------------> [ Graph engine ] -------> [ Storage ]  |
 |  WHOIS, DNS, SPF, DKIM,                               PostgreSQL + |
 |  DMARC, CT logs                                       Apache AGE   |
 +--------------------------------------------------------------------+
                                     |
            +------------------------+---------------------+
            |                        |                     |
            v                        v                     v
      [ Reports ]             [ SIEM export ]         [ FastAPI ] ----> [ Angular UI ]
  matplotlib, plotly          Logstash-ready                          ECharts, Cytoscape.js
```

### Planned Modules

| Module | Purpose |
|---|---|
| `email` | Analyze suspicious emails, trace senders, links and redirects |
| `domain-audit` | Audit SPF, DKIM, DMARC, MX, DNSSEC and MTA-STS for any domain |
| `infra-map` | Map domains to subdomains, IPs, ASNs and hosting via passive sources |
| `traffic` | Ingest Zeek logs, map connections, flows and protocol usage |

### Tech Stack

| Layer | Tools |
|---|---|
| Backend | Python, FastAPI |
| Storage | PostgreSQL, Apache AGE (graph queries) |
| Analysis | pandas, networkx |
| Reports | matplotlib, plotly |
| Frontend | Angular, Apache ECharts, Cytoscape.js, Leaflet |
| Traffic ingestion | Zeek |
| Deployment | Docker Compose |

## Installation

```
git clone https://github.com/Adrian0491/ScamFlow.git
cd ScamFlow
pip install -r requirements.txt
```

For running tests, also install the dev requirements:

```
pip install -r requirements-dev.txt
```

### API keys (optional)

Lookups that need a key read it from an environment variable. Without a key, that lookup returns an error or empty result, and the rest of the report still runs:

| Variable | Used by |
|---|---|
| `ABUSEIPDB_API_KEY` | AbuseIPDB abuse check |
| `IPINFO_TOKEN` | ipinfo.io geolocation |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing link check |

## Usage

### CLI

```
python scamflow.py --file suspicious.eml --report --output json
python scamflow.py --paste-header
```

### Full stack (Docker Compose)

Runs the FastAPI service and the Angular frontend together. No local Node install is needed.

```
docker compose up --build
```

* Frontend: http://localhost:4200 (Angular dev server, proxies `/api` to the backend)
* API: http://localhost:5000/api, with interactive docs at http://localhost:5000/docs

Saved reports persist in `scamFlow/JSON_Output/` on your machine. Compose sets `SCAMFLOW_INCLUDE_FIXTURES=1`, which also loads the synthetic sample reports from `scamFlow/test_fixtures/reports/` (clearly marked "synthetic" in the UI) so the charts and graph have something to show. Leave it unset to see only your own analyses.

| Endpoint | Purpose |
|---|---|
| `POST /api/analyze` | Analyze pasted text (JSON `raw_email`) or an uploaded file; returns the report and its `_id` |
| `GET /api/analyses` | List saved analyses, newest first |
| `GET /api/analyses/{id}` | One analysis with every output section |
| `GET /api/charts` | Chart-ready aggregates (pandas): emails per domain, SPF results, analyses per day |
| `GET /api/graph` | Node/edge lists linking identical domains, IPs, ASNs and linked hosts |

If you change `package.json`, recreate the frontend's `node_modules` volume with `docker compose down -v` before the next `up --build`.

### Backend only

```
python -m uvicorn scamFlow.scamFlow_backend.api:app --port 5000
```

## Testing

```
python -m pytest
```

Frontend tests run inside the frontend image (Vitest + jsdom):

```
docker build -t scamflow-frontend ./scamFlow/frontend
docker run --rm scamflow-frontend npx ng test --watch=false
```

## Development Rules

These apply to all contributors, human or AI.

1. **Licensing:** only MIT, Apache 2.0, BSD (2- and 3-clause), ISC, PostgreSQL, PSF-2.0, 0BSD, Zlib or CC0-1.0 licensed dependencies. No GPL, AGPL, LGPL or SSPL, including transitive dependencies. MPL-2.0, CC-BY-4.0, BlueOak-1.0.0 and MIT-0 are tolerated only in dev-only build tooling that ships nothing (for example Angular's toolchain), never in runtime dependencies. Ask before adding any new dependency, and run the license check below.
2. **Passive only:** lookups use passive sources (DNS, WHOIS, certificate transparency logs, public reputation data). No active scanning of third-party hosts.
3. **Respect existing code:** do not rewrite working code unless asked. Explain any change to existing logic before making it.
4. **Analysis logic is core IP:** scoring, correlation and "is this suspicious" heuristics are designed by the project owner. Explain proposed changes to this logic in detail before implementing.
5. **Tests:** every new feature gets pytest coverage.
6. **Small steps:** one feature or phase at a time, committed once working.

### License check

Each command exits non-zero and names the offending package if a dependency uses a license outside rule 1. Run them after adding or upgrading a dependency. They work the same in PowerShell and Git Bash.

Python runtime dependencies, checked inside the backend image (`pip-licenses` is installed in a throwaway container, not into the image):

```bash
docker compose build backend
docker run --rm scamflow-backend sh -c "pip install -q --root-user-action=ignore --disable-pip-version-check pip-licenses && pip-licenses --summary --allow-only='MIT;MIT License;Apache-2.0;Apache Software License;BSD-2-Clause;BSD-3-Clause;BSD License;ISC;PostgreSQL;PSF-2.0;Python Software Foundation License;0BSD;Zlib;CC0-1.0;BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0'"
```

Frontend runtime dependencies (what ships to browsers):

```bash
docker build -t scamflow-frontend ./scamFlow/frontend
docker run --rm scamflow-frontend npx --yes license-checker --production --excludePrivatePackages --summary --onlyAllow "MIT;Apache-2.0;BSD-2-Clause;BSD-3-Clause;ISC;PostgreSQL;PSF-2.0;0BSD;Zlib;CC0-1.0"
```

Frontend build tooling, which also allows the dev-only exceptions from rule 1:

```bash
docker run --rm scamflow-frontend npx --yes license-checker --excludePrivatePackages --summary --onlyAllow "MIT;Apache-2.0;BSD-2-Clause;BSD-3-Clause;ISC;PostgreSQL;PSF-2.0;0BSD;Zlib;CC0-1.0;MPL-2.0;CC-BY-4.0;BlueOak-1.0.0;MIT-0;(Apache-2.0 AND BSD-3-Clause)"
```

If a check fails, review the new license before touching a list. The long `AND` entry is numpy's full license expression, so it changes whenever numpy adds a bundled component; that is intended to prompt a review. The generic "BSD License" and "MIT License" names come from package metadata and cannot tell BSD variants apart, so glance at any new package that reports only those.

## Roadmap

- [x] Phase 1: Refactor into shared core + `email` module
- [ ] Phase 2: PostgreSQL storage and findings schema
- [ ] Phase 3: Graph layer (Apache AGE) and Python report charts
- [ ] Phase 4: FastAPI endpoints (partial: the API is live and typed, but still reads saved JSON reports until Phase 2 adds PostgreSQL; `verdict`/`score`/`report_status` are not defined yet)
- [ ] Phase 5: Angular UI (dashboards, graph view, map)
- [ ] Phase 6: `domain-audit` and `infra-map` modules
- [ ] Phase 7: `traffic` module (Zeek ingestion)
- [ ] Phase 8: Docker Compose stack

## License

Copyright (c) 2026 George Adrian Pircalaboiu. All rights reserved.

This software is proprietary. No part of it may be copied, modified, distributed or used without written permission from the copyright holder.
