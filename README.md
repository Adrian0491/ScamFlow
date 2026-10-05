# ScamFlow - Currently in a state of Work in Progress

ScamFlow is a proprietary reporting and monitoring toolkit designed to analyze, log, and report scam-related email activity. The tool aims to assist individuals, SOC teams, and cybersecurity enthusiasts in identifying, classifying, and submitting abuse reports against scam campaigns, with an eventual goal of growing into a full network analysis tool with built-in dashboards for visualizing trends, infrastructure and traffic.

## Project Objectives

* Parse suspicious emails or `.eml` files to extract key metadata (headers, domains, links)
* Perform IP/domain analysis (WHOIS, SPF/DKIM/DMARC, DNS)
* Submit reports to known anti-abuse and anti-phishing platforms
* Visualize findings through built-in dashboards, and export data to SIEM or threat intel platforms
* Build an interactive CLI and a web UI (Streamlit as internal prototype, Angular for the final UI)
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
* Streamlit dashboard and Flask web UI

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
| Backend | Python, Flask (current web UI), FastAPI (planned) |
| Storage | PostgreSQL, Apache AGE (graph queries) |
| Analysis | pandas, networkx |
| Reports | matplotlib, plotly |
| Frontend | Angular, Apache ECharts, Cytoscape.js, Leaflet |
| Prototype UI | Streamlit |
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

### Web UI (Flask)

```
python scamFlow/scamFlow_backend/flask_server.py
```

Then open http://127.0.0.1:5000 in a browser.

### Dashboard (Streamlit)

```
streamlit run scamFlow/scamFlow_backend/server.py
```

### Docker

```
docker build -t scamflow .
docker run -p 5000:5000 scamflow
```

Then open http://127.0.0.1:5000.

## Testing

```
python -m pytest
```

## Development Rules

These apply to all contributors, human or AI.

1. **Licensing:** only MIT, Apache 2.0, BSD, ISC or PostgreSQL-licensed dependencies. No GPL, AGPL or SSPL, including transitive dependencies. Ask before adding any new dependency.
2. **Passive only:** lookups use passive sources (DNS, WHOIS, certificate transparency logs, public reputation data). No active scanning of third-party hosts.
3. **Respect existing code:** do not rewrite working code unless asked. Explain any change to existing logic before making it.
4. **Analysis logic is core IP:** scoring, correlation and "is this suspicious" heuristics are designed by the project owner. Explain proposed changes to this logic in detail before implementing.
5. **Tests:** every new feature gets pytest coverage.
6. **Small steps:** one feature or phase at a time, committed once working.

### License check

```bash
pip-licenses --order=license
# frontend, once it exists:
npx license-checker --summary
```

## Roadmap

- [ ] Phase 1: Refactor into shared core + `email` module (partial: email parsing and lookups are separate modules, but there is no shared core layer yet)
- [ ] Phase 2: PostgreSQL storage and findings schema
- [ ] Phase 3: Graph layer (Apache AGE) and Python report charts
- [ ] Phase 4: FastAPI endpoints
- [ ] Phase 5: Angular UI (dashboards, graph view, map)
- [ ] Phase 6: `domain-audit` and `infra-map` modules
- [ ] Phase 7: `traffic` module (Zeek ingestion)
- [ ] Phase 8: Docker Compose stack

## License

Copyright (c) 2026 George Adrian Pircalaboiu. All rights reserved.

This software is proprietary. No part of it may be copied, modified, distributed or used without written permission from the copyright holder.
