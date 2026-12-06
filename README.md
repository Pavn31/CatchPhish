# CatchPhish

<p align="center">
  <img src="frontend/assets/Icon.png" width="72" height="72" alt="CatchPhish logo">
</p>

<h3 align="center">Think first. Click second.</h3>

<p align="center">
  An explainable phishing, scam, QR, screenshot and URL analysis workspace built with FastAPI and vanilla JavaScript.
</p>

<p align="center">
  <a href="https://catchphish.pavn31.dpdns.org/">Live app</a> ·
  <a href="https://github.com/Pavn31/CatchPhish">Source code</a> ·
  <a href="https://catchphish-bxab.onrender.com/docs">API docs</a>
</p>

## Overview

CatchPhish helps people inspect suspicious content before they open a link, share an OTP, make a payment, install an application or trust a sender. It combines deterministic detection rules with optional external intelligence and explains the evidence behind every result.

The platform is designed to be cautious: a low score is not a guarantee of safety, external services are optional, and the application does not claim SPF, DKIM or DMARC verification unless that evidence is included in supplied email headers.

## What it does

- **Message and SMS analysis:** urgency, threats, OTP theft, banking, UPI, fake rewards, delivery, job, investment, government and digital-arrest scam patterns.
- **URL intelligence:** IP hosts, punycode, shorteners, suspicious TLDs, brand impersonation, nested subdomains, encoded paths, redirect parameters and executable downloads.
- **Email analysis:** sender-domain impersonation, suspicious sender fields, supplied SPF/DKIM/DMARC results, credential requests and fraudulent payment language.
- **QR analysis:** QR decoding, destination extraction and analysis through the URL/content engine.
- **Screenshot analysis:** in-memory PNG/JPEG/WebP/BMP/GIF decoding, OCR text extraction, phone/URL detection and safe result rendering.
- **Phone signals:** normalized phone-number extraction and distinction between a detected number and evidence of scam pressure.
- **Explainable scoring:** separate heuristic risk score, confidence signal, severity, category, evidence summary and recommended action.
- **Private workspace:** session authentication, SQLite history, personal statistics, report details and per-user deletion.
- **Optional intelligence:** private urlscan.io polling and VirusTotal enrichment when configured.

## How it works

```text
frontend/index.html + style.css + script.js
                  │
                  │ authenticated JSON / multipart requests
                  ▼
          FastAPI application (backend/main.py)
                  │
       ┌──────────┼──────────┐
       ▼          ▼          ▼
   SQLite      OCR / QR   Optional TI
   history     pipeline   URLScan / VT
```

The detector remains available without third-party API keys. Uploaded images are decoded and analyzed in memory; the image endpoint does not save uploads or execute file contents.

## Stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, vanilla JavaScript |
| Backend | Python 3.11+, FastAPI, Uvicorn |
| Database | SQLite with optional Supabase mirror |
| Authentication | Signed sessions, PBKDF2-HMAC password hashing |
| Image analysis | Pillow, OpenCV, optional Tesseract OCR |
| Intelligence | Optional urlscan.io and VirusTotal APIs |
| Deployment | Render or any ASGI/static-hosting setup |

## Run locally

```bash
git clone https://github.com/Pavn31/CatchPhish.git
cd CatchPhish

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install -r backend/requirements.txt
```

Start the API:

```bash
uvicorn backend.main:app --reload --port 8000
```

In another terminal, serve the static frontend:

```bash
python3 -m http.server 5500 --directory frontend
```

Open <http://127.0.0.1:5500>. The local frontend automatically targets `http://127.0.0.1:8000`.

## Configuration

Create `backend/.env` for local secrets. Never commit this file.

| Variable | Required | Description |
|---|---:|---|
| `SESSION_SECRET` | Production | Stable random secret used to sign browser sessions. |
| `DATABASE_PATH` | No | Writable SQLite path. Defaults to `backend/catchphish.db`. |
| `FRONTEND_URLS` | No | Comma-separated browser origins allowed by CORS. |
| `URLSCAN_API_KEY` | No | Enables private urlscan.io submissions and polling. |
| `VIRUSTOTAL_API_KEY` | No | Enables optional VirusTotal URL enrichment. |
| `SUPABASE_URL` | No | Optional Supabase project URL. |
| `SUPABASE_SECRET_KEY` | No | Optional server-side Supabase key. |

External integrations are deliberately optional. Missing keys produce a clearly labelled disabled state instead of fabricated intelligence.

## API reference

Interactive OpenAPI documentation is available at `/docs` when the API is running.

| Method | Endpoint | Authentication | Purpose |
|---|---|---:|---|
| `GET` | `/api/health` | No | Database and service health. |
| `POST` | `/api/auth/signup` | No | Create an account. |
| `POST` | `/api/auth/login` | No | Start a signed session. |
| `GET` | `/api/auth/me` | Yes | Read the current user. |
| `POST` | `/api/auth/logout` | Yes | End the current session. |
| `POST` | `/api/analyze` | Optional | Analyze text, URLs, SMS, email or payloads. |
| `POST` | `/api/analyze/image` | Optional | Analyze a screenshot or QR image. |
| `GET` | `/api/urlscan/{scan_id}` | Optional | Poll an existing urlscan result. |
| `GET` | `/api/history` | Yes | List the signed-in user's reports. |
| `GET` | `/api/history/stats` | Yes | Read private analysis totals and categories. |
| `GET` | `/api/history/{id}` | Yes | Read one private report. |
| `DELETE` | `/api/history/{id}` | Yes | Delete one private report. |

The core analysis response preserves `risk_score`, `risk_level`, `verdict`, `indicators` and `analyzed_urls`, and also returns `confidence`, `threat_category`, `evidence_summary` and `input_type`.

## Security

- URLScan and VirusTotal requests reject non-HTTP(S), localhost, loopback, private, link-local, reserved and cloud-metadata destinations.
- Redirect/external analysis is bounded by timeouts and degrades gracefully on rate limits or service failures.
- Passwords are hashed with PBKDF2-HMAC-SHA256 and per-user salts.
- Analysis and authentication endpoints have lightweight rate limiting.
- Uploaded files are size-limited, decoded as real images, constrained by dimensions and never executed.
- CORS is allowlisted and production responses include security headers.
- History queries are scoped to the authenticated user's database ID.
- Sensitive API keys remain server-side.

## Testing

```bash
python -m pytest -q
python -m compileall -q backend
node --check frontend/script.js
```

The test suite covers safe and suspicious content, SQL injection/XSS payloads, WhatsApp and UPI patterns, phone pressure, multilingual content, brand impersonation, QR text, image validation, email evidence and SSRF protection.

OCR requires the Tesseract binary at runtime. QR and OCR features remain optional and report unavailable dependencies instead of inventing results.

## Deployment notes

For production:

1. Set a strong, persistent `SESSION_SECRET`.
2. Configure a writable persistent `DATABASE_PATH`; `/tmp` is ephemeral on many hosts.
3. Set the exact frontend origin in `FRONTEND_URLS`.
4. Add URLScan or VirusTotal keys only when the corresponding account and quota are available.
5. Rotate any credential that may have been exposed in old environment files or logs.

The included `render.yaml` defines a Render API service and static frontend service.

## Limitations

CatchPhish is an assistive detection tool, not a malware sandbox or a guarantee that content is safe. URL reputation depends on optional third-party availability. SPF/DKIM/DMARC results are interpreted from supplied headers and are not independently queried. PDF export and full redirect-chain visualization remain future work.

## Team

| [Pavn31](https://github.com/Pavn31) | [Seema-patil24](https://github.com/Seema-patil24) | [Shetty22](https://github.com/Shetty22) | [skk-07](https://github.com/skk-07) |
|:---:|:---:|:---:|:---:|
| <img src="https://github.com/Pavn31.png" width="64" alt="Pavn31"> | <img src="https://github.com/Seema-patil24.png" width="64" alt="Seema-patil24"> | <img src="https://github.com/Shetty22.png" width="64" alt="Shetty22"> | <img src="https://github.com/skk-07.png" width="64" alt="skk-07"> |

## License and contribution

Open an issue or pull request with a clear description, reproduction steps and test coverage for security-sensitive changes. Keep secrets, local databases, logs and generated reports out of commits.
