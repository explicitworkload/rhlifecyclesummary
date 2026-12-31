# 🚀 Red Hat Product Lifecycle Dashboard

An interactive, live dashboard that aggregates and tracks end-of-life (EOL), support phase transitions, and active update windows across Red Hat products. Built with FastAPI and vanilla JavaScript, it consumes the official Red Hat Product Life Cycles API to give system administrators, platform engineers, and enterprise architects a unified view of their infrastructure's support status. Powered with AI-powered Lifecycle Advisor to answer any questions you have about lifecycle.

🌐 **Live Demo:** [https://rhlifecycle.kubernetes.day](https://rhlifecycle.kubernetes.day)

![lifecycle-dashboard](images/rhlifecycle-dashboard.png)

<!-- Core Stack -->
![Python](https://img.shields.io/badge/Python-3.12%2B-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688?logo=fastapi&logoColor=white)
![Bootstrap](https://img.shields.io/badge/Bootstrap-5.3-7952B3?logo=bootstrap&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![Render](https://img.shields.io/badge/Render-Hosted-46E3B7?logo=render&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-DNS%20%26%20SSL-F38020?logo=cloudflare&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Supported-2496ED?logo=docker&logoColor=white)
![Podman](https://img.shields.io/badge/Podman-Compatible-892CA0?logo=podman&logoColor=white)
![UptimeRobot](https://img.shields.io/badge/UptimeRobot-Monitored-3BD4AE?logo=uptimerobot&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green.svg)

---

## 🌟 Features

- ⚡ **Real-Time API Data** — Pulls support lifecycle phases directly from Red Hat's public API endpoints.
- 🏷️ **Dynamic Status Resolution** — Evaluates live phase windows (Full Support, EUS, Maintenance, EOM, EOL) against today's date to compute accurate status badges.
- 🤖 **AI-Powered Lifecycle Advisor** — Integrated chatbot grounded with live Red Hat API data (supports OpenAI-compatible primary endpoint, Azure OpenAI, and Groq fallbacks) with dynamically refreshed sample prompts.
- 🔔 **Multi-Channel Expiration Alerts** —
  - **Email Alerts (Resend + Turso):** Double opt-in subscriptions with per-subscriber **Weekly (Mondays)**, **Daily**, or **Monthly (1st)** cadence, customizable **120 / 90 / 60 / 30 day** thresholds, and self-service Manage/Unsubscribe links.
  - **Slack, Microsoft Teams & Discord Webhooks:** SSRF-allowlisted webhook delivery with rich cards and per-webhook cadence.
  - **Live Webcal (`/calendar.ics`) & Atom Feed (`/feed.xml`):** Auto-updating calendar subscriptions and RSS/Atom feeds filtered by product/version.
  - **Prometheus `/metrics` & `/api/expiring` JSON:** Ready for OpenShift Monitoring, Alertmanager, Ansible, and CI pipelines.
- 🛡️ **Built-In Admin Console (`/admin`)** — Dual-auth (`ADMIN_PASSWORD` + one-time Resend magic link) backend to manage subscribers and webhooks, send direct or product-filtered emails with live preview and audit log, run dry-run dispatch simulations, inspect/reset sent-alert history, and force-refresh the Red Hat lifecycle cache.
- ⏳ **EOL Urgency Counters** — Visual badges flag versions nearing support expiration within 120 days.
- 🔍 **Quick Filter & Search** — Search by product name, major/minor version, and filter out End of Life or End of Maintenance entries.
- 📱 **Responsive UI** — Mobile-friendly card layout with sticky search bar, built on Bootstrap 5 in a dark enterprise theme.

---

## 🏗️ Architecture

```text
Browser ──► GET / ──────────────────► FastAPI (Jinja2) ──► index.html
        ──► GET /admin ─────────────► Admin Router (HMAC Cookie / Magic Link) ──► admin.html
        ──► GET /api/data ──────────► Fan-out async httpx ──► Red Hat Lifecycle API
        ──► POST /api/chat ─────────► Live Context Grounding + LLM Chain ──► Red Hat Lifecycle API
        ──► GET /calendar.ics, /feed.xml, /metrics, /api/expiring
Cron    ──► POST /api/alerts/dispatch ──► Turso HTTP (/v2/pipeline) ──► Resend & Slack/Teams/Discord
```

- **Modular FastAPI Backend:** `app.py` (dashboard, feeds, Prometheus metrics, AI advisor, alert dispatch), `admin.py` (authenticated `/admin` console & API), `alerts_store.py` (Turso HTTP + local SQLite fallback with automatic startup migrations), `email_sender.py` (Resend HTTPS), and `webhook_sender.py` (Slack/Teams/Discord).
- **Zero-Build Frontend:** `templates/index.html` and `templates/admin.html` served via Jinja2 with Bootstrap 5 and vanilla ES6 JavaScript.
- **AI Chat:** Grounded server-side with live Red Hat lifecycle records plus tool-calling across a configurable `LLM_PRIORITY` chain (`primary → azure → groq`).

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| Backend | Python 3.12+, FastAPI, httpx, Jinja2 |
| Frontend | Vanilla JS (ES6+), Bootstrap 5, Bootstrap Icons |
| Storage | [Turso](https://turso.tech/) (libSQL over HTTPS) with local SQLite fallback |
| Email & Notifications | [Resend](https://resend.com/) (HTTPS API), Slack / MS Teams / Discord Webhooks, Webcal, Atom 1.0, Prometheus |
| AI / LLM | OpenAI-compatible primary, Azure OpenAI, Groq (configurable chain) |
| Data Source | [Red Hat Product Life Cycles API](https://access.redhat.com/product-life-cycles/api/v1/products) |
| Hosting | [Render](https://render.com/) |
| DNS & Security | [Cloudflare](https://www.cloudflare.com/) (Proxied DNS, SSL/TLS Full Strict, Workers for failover) |
| Monitoring & Cron | UptimeRobot / Cron-Job.org via `/health` and `/api/alerts/dispatch` |

---

## 🐳 Quickstart

Pre-built container images are published automatically on every push to `main`:

- **Quay:** `quay.io/jgoh/rhlifecyclesummary:latest`
- **GHCR:** `ghcr.io/explicitworkload/rhlifecyclesummary:latest`

### 📦 Run from a pre-built image

```bash
podman run -d -p 8881:8881 --env-file .env --name rh-dashboard quay.io/jgoh/rhlifecyclesummary:latest
```

### 🐳 Run with Podman/Docker Compose

```bash
git clone https://github.com/explicitworkload/rhlifecyclesummary.git
cd rhlifecyclesummary

# Production
podman-compose up -d

# Development (mounts local files for hot-reload)
podman-compose -f podman-compose.yaml -f podman-compose.override.yaml up -d
```

### ⚡ Run with Tilt

```bash
tilt up
```

### 💻 Run locally (no container)

```bash
pip install fastapi uvicorn jinja2 httpx requests
uvicorn app:app --host 0.0.0.0 --port 8881 --reload
```

### 🔐 Environment Variables

Copy `.env.sample` to `.env` and fill in the values. The dashboard works without AI credentials — the Lifecycle Advisor will simply be disabled.

The Lifecycle Advisor tries backends in the order set by `LLM_PRIORITY` (default **primary → Azure → Groq**). The first one configured and responding wins, and a backend left out of the list is disabled entirely.

| Variable | Required | Description |
| :--- | :--- | :--- |
| `LLM_PRIORITY` | No | Comma-separated backend order — any of `primary`, `azure`, `groq` (default `primary,azure,groq`) |
| `PRIMARY_API_URL` | No | Primary LLM endpoint — full URL **including** `/chat/completions`. Setting this enables the primary backend |
| `PRIMARY_MODEL` | No | Model name for the primary endpoint (default `qwen38-27b`) |
| `PRIMARY_API_KEY` | No | Bearer token for the primary endpoint — omit if it needs no auth |
| `GROQ_API_KEY` | No | Groq API key (fallback LLM) |
| `GROQ_MODEL` | No | Model name for Groq endpoint |
| `GROQ_API_URL` | No | Groq-compatible API URL |
| `AZURE_TENANT_ID` | No | Azure AD tenant ID |
| `AZURE_CLIENT_ID` | No | Azure AD app client ID |
| `AZURE_CLIENT_SECRET` | No | Azure AD app client secret |
| `AZURE_OPENAI_ENDPOINT` | No | Azure OpenAI endpoint URL |
| `AZURE_OPENAI_DEPLOYMENT` | No | Azure OpenAI deployment name |
| `RESEND_API_KEY` | No | Resend Sending-only API key (enables Email Alerts over HTTPS) |
| `EMAIL_FROM` | No | Sender display name and address (default `Red Hat Lifecycle Dashboard <john@alerts.kubernetes.day>`) |
| `EMAIL_REPLY_TO` | No | Reply-To address for alert emails (default `me@kubernetes.day`) |
| `APP_BASE_URL` | No | Public dashboard base URL used in verification/manage/unsubscribe links |
| `TURSO_DATABASE_URL` | No | Turso database URL (`libsql://...` or `https://...`) for persistent alert subscriptions on Render Free |
| `TURSO_AUTH_TOKEN` | No | Turso database auth token |
| `ALERTS_SQLITE_PATH` | No | Local SQLite fallback path when Turso is not configured (default `alerts.db`) |
| `ALERT_DISPATCH_SECRET` | No | Bearer secret required by `POST /api/alerts/dispatch` for daily cron runs |
| `ADMIN_PASSWORD` | No | Enables password sign-in on `/admin` (admin panel stays disabled if neither password nor magic link is configured) |
| `ADMIN_EMAIL` | No | Enables one-time Resend magic-link sign-in on `/admin` (restricted to this exact email) and default "Send Test to Me" address |
| `ADMIN_SESSION_SECRET` | No | Optional custom HMAC key for signing admin session cookies (auto-derived if omitted) |
| `ADMIN_SESSION_TTL_HOURS` | No | Admin session cookie lifetime in hours (default `24`, range `1–168`) |

---

## 📡 API Endpoints

| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/` | `GET`, `HEAD` | Main dashboard UI |
| `/admin` | `GET` | Authenticated Admin Console UI (password + Resend magic link) |
| `/admin/magic` | `GET` | Consume single-use magic sign-in link and start admin session |
| `/api/admin/*` | `GET`, `POST`, `PUT`, `DELETE` | Admin API for overview, subscribers, CSV export, direct/broadcast email, dry-run/live dispatch, alert history, webhooks, and cache refresh |
| `/api/data` | `GET` | Aggregated JSON feed from Red Hat API |
| `/api/chat` | `POST` | Lifecycle Advisor chat endpoint (SSE streaming) |
| `/calendar.ics` | `GET` | Live subscribable Webcal (`webcal://`) iCalendar feed (`?items=RHEL:8,OCP:4.22&alarms=120,90,60,30`) |
| `/feed.xml`, `/atom.xml` | `GET` | Atom 1.0 milestone feed for Slack `/feed subscribe`, MS Teams, and RSS readers |
| `/metrics` | `GET` | Prometheus text exposition metrics (`rh_lifecycle_days_remaining`, filterable via `?items=` / `?products=`) |
| `/api/expiring` | `GET` | JSON list of versions expiring within `?days=120` (for Ansible, CI, or scripts) |
| `/api/alerts/config` | `GET` | Public alert configuration status (`email_enabled`, `store`, `default_frequency`) |
| `/api/alerts/subscribe` | `POST` | Subscribe email to lifecycle alerts (double opt-in via Resend; supports `weekly`, `daily`, `monthly`) |
| `/alerts/verify` | `GET` | Confirm double opt-in email subscription |
| `/alerts/manage` | `GET` | Token-authenticated email alert preferences UI |
| `/alerts/unsubscribe` | `GET`, `POST` | One-click email unsubscribe (supports RFC 8058 POST) |
| `/api/webhooks/subscribe` | `POST` | Register & verify a Slack, Microsoft Teams, or Discord webhook URL |
| `/webhooks/manage` | `GET` | Token-authenticated webhook preferences & removal UI |
| `/webhooks/unsubscribe` | `GET`, `POST` | One-click webhook removal |
| `/api/alerts/dispatch` | `POST` | Trigger cadence-aware email + webhook alert dispatch (requires `ALERT_DISPATCH_SECRET`; optional `?force=true`) |
| `/health` | `GET`, `HEAD` | Health check — returns `{"status": "ok"}` |
| `/robots.txt` | `GET` | Web crawler rules |

---

## 📁 Repository Structure

```text
rh-lifecycle-summary/
├── .github/workflows/
│   ├── dispatch-alerts.yml         # Daily cron trigger for email + webhook alert dispatch
│   ├── release-latest.yml          # Build & push :latest to GHCR on main
│   └── release.yml                 # Tagged release build
├── templates/
│   ├── index.html                  # Jinja2 dashboard UI (inline JS/CSS)
│   └── admin.html                  # Admin console UI (/admin)
├── app.py                          # FastAPI backend, feeds, metrics, chat & alert routes
├── admin.py                        # Admin console router (auth, subscriber/email/dispatch mgmt)
├── alerts_store.py                 # Turso HTTP (/v2/pipeline) + local SQLite store
├── email_sender.py                 # Resend HTTPS email sender (verification, digests & direct)
├── webhook_sender.py               # Slack, MS Teams & Discord webhook sender (SSRF-allowlisted)
├── azure_token_refresh.py          # Azure OAuth2 client credentials token manager
├── Dockerfile                      # Container build
├── podman-compose.yaml             # Production compose config
├── podman-compose.override.yaml    # Dev overrides (volume mount, .env)
├── Tiltfile                        # Tilt local dev orchestration
├── .env.sample                     # Environment variable template
└── README.md
```

---

## 🛡️ Admin Console (`/admin`)

![admin-console](images/rhlifecycle-admin.png)

The built-in admin panel is disabled by default until configured via environment variables:

- `ADMIN_PASSWORD`: enables passphrase login on `/admin`.
- `ADMIN_EMAIL`: enables passwordless 15-minute one-time **Magic Link** sign-in via Resend (only sent to this exact address) and sets the default target for "Send Test to Me".
- `ADMIN_SESSION_SECRET` *(optional)*: custom HMAC signing key for stateless `HttpOnly` session cookies.

Features include:
- **Overview & System Health:** Subscriber/webhook counts by cadence, Turso/Resend/LLM status, and a one-click Red Hat lifecycle cache refresh.
- **Subscriber Management:** Add/edit/verify/delete subscribers, resend verification emails, send `[TEST]` digests, clear alert history, and export CSV.
- **Direct & Broadcast Email Composer:** Send branded HTML emails to specific address(es), selected subscribers, all verified subscribers, or subscribers watching a specific Red Hat product — with optional live **Product EOL Dates** tables, live HTML preview, and a Turso audit log.
- **Dispatch Dry-Run & Alert History:** Simulate what would send on Today / Next Monday / 1st of Month without sending, trigger live dispatch manually, and inspect/reset `sent_alerts` rows.
- **Webhook Management:** Edit, test, clear history, or delete Slack / Microsoft Teams / Discord webhooks.

---

## ⚠️ Disclaimer

Dates displayed on this dashboard are dynamically fetched for summary tracking. The AI-powered Lifecycle Advisor may produce inaccurate responses. Always reference official [Red Hat lifecycle policy pages](https://access.redhat.com/product-life-cycles/update_policies) linked in each product card and contact [Red Hat Support](https://access.redhat.com/support) for critical decisions.

---

## 👤 Maintainer

Maintained by **John** — [me@kubernetes.day](mailto:me@kubernetes.day)

Distributed under the MIT License. Contributions, bug reports, and feature requests are welcome!
