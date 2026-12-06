<div align="center">

<img src="frontend/assets/Icon.png" width="84" height="84" alt="CatchPhish logo">

# CatchPhish

### Phishing detection that explains the risk.

Check suspicious links, messages, emails, screenshots and QR codes before you trust them.

<a href="https://catchphish-front.onrender.com">Live App</a> ·
<a href="https://catchphish-bxab.onrender.com/docs">API Docs</a> ·
<a href="https://github.com/Pavn31/CatchPhish">Source Code</a>

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?style=flat-square&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/status-active-c03d59?style=flat-square)

</div>

## Features

| Analysis | Detection coverage |
|---|---|
| **SMS & messages** | OTP theft, urgency, banking, UPI, rewards, job, investment and digital-arrest scams |
| **URLs** | Brand impersonation, shorteners, punycode, IP hosts, redirects, risky TLDs and downloads |
| **Emails** | Sender-domain impersonation, payment fraud and supplied SPF/DKIM/DMARC evidence |
| **QR codes** | Decode QR contents and analyze extracted destinations |
| **Screenshots** | OCR text extraction, URL/phone detection and scam analysis |
| **Phone numbers** | Normalize numbers and identify scam-pressure context |

### Every result includes

`Risk score` · `Confidence` · `Threat category` · `Severity` · `Evidence` · `Impact` · `Recommended action`

## Product flow

```text
Submit content  →  Extract indicators  →  Score the evidence  →  Explain the risk
```

## Interface

- Dark matte security dashboard
- Cherry-red accent system
- Responsive mobile layout
- Private analysis history
- Workspace statistics
- Accessible loading, error and empty states

## Tech stack

| Layer | Tools |
|---|---|
| Frontend | HTML5 · CSS3 · Vanilla JavaScript |
| Backend | Python · FastAPI · Uvicorn |
| Storage | SQLite · optional Supabase mirror |
| Images | Pillow · OpenCV · optional Tesseract OCR |
| Intelligence | Optional urlscan.io · VirusTotal |
| Deployment | Render |

## Quick start

```bash
git clone https://github.com/Pavn31/CatchPhish.git
cd CatchPhish

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install -r backend/requirements.txt
```

Start the backend:

```bash
uvicorn backend.main:app --reload --port 8000
```

Serve the frontend in a second terminal:

```bash
python3 -m http.server 5500 --directory frontend
```

Open **http://127.0.0.1:5500**.

## Environment variables

Create `backend/.env` locally. Never commit secrets.

| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | Stable production session secret |
| `DATABASE_PATH` | Writable SQLite database path |
| `FRONTEND_URLS` | Allowed frontend origins |
| `URLSCAN_API_KEY` | Optional private urlscan.io scans |
| `VIRUSTOTAL_API_KEY` | Optional VirusTotal enrichment |
| `SUPABASE_URL` | Optional Supabase project URL |
| `SUPABASE_SECRET_KEY` | Optional server-side Supabase key |
| `SMTP_HOST` / `SMTP_PORT` | Password-reset mail server |
| `SMTP_USER` / `SMTP_PASSWORD` | Password-reset mail credentials |
| `SMTP_FROM` | Password-reset sender address |
| `PASSWORD_RESET_URL` | Frontend URL used in reset links |

Without external API keys, the local detection engine continues to work.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/analyze` | Analyze text, URLs, SMS, email and payloads |
| `POST` | `/api/analyze/image` | Analyze screenshots and QR images |
| `POST` | `/api/auth/request-password-reset` | Send password-reset instructions |
| `POST` | `/api/auth/reset-password` | Set a new password with a one-time token |
| `GET` | `/api/health` | Service health check |
| `GET` | `/api/urlscan/{scan_id}` | Poll a urlscan result |
| `GET` | `/api/history` | Read the signed-in user's history |
| `GET` | `/api/history/stats` | Read private workspace statistics |
| `GET` | `/api/history/{id}` | Read one private report |
| `DELETE` | `/api/history/{id}` | Delete one private report |

Interactive documentation: **`/docs`**

## Security baseline

- Private and local destinations are blocked before external scanning.
- Uploads are size-limited, decoded as images and never executed.
- Passwords use PBKDF2-HMAC-SHA256 with unique salts.
- Auth and analysis endpoints have rate limiting.
- History is scoped to the authenticated user.
- API keys stay on the backend.
- Missing integrations are labelled unavailable, never faked.

## Testing

```bash
python -m pytest -q
python -m compileall -q backend
node --check frontend/script.js
```

## Team

| [Pavn31](https://github.com/Pavn31) | [Seema-patil24](https://github.com/Seema-patil24) | [Shetty22](https://github.com/Shetty22) | [skk-07](https://github.com/skk-07) |
|:---:|:---:|:---:|:---:|
| <img src="https://github.com/Pavn31.png" width="64" alt="Pavn31"> | <img src="https://github.com/Seema-patil24.png" width="64" alt="Seema-patil24"> | <img src="https://github.com/Shetty22.png" width="64" alt="Shetty22"> | <img src="https://github.com/skk-07.png" width="64" alt="skk-07"> |

<div align="center">

**Stay alert. Verify first. Click second.**

</div>
