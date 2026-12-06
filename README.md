<div align="center">

<img src="frontend/assets/Icon.jpeg" width="96" height="96" alt="CatchPhish logo">

# CatchPhish

### 🛡️ Spot the bait before you take it.

CatchPhish is a security analysis workspace for checking suspicious messages, links, emails, screenshots and QR codes — and understanding *why* something looks risky.

<p>
  <a href="https://catchphish-front.onrender.com"><strong>Try the live app</strong></a>
  ·
  <a href="https://catchphish-bxab.onrender.com/docs">Explore the API</a>
  ·
  <a href="https://github.com/Pavn31/CatchPhish">View the source</a>
</p>

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Status](https://img.shields.io/badge/status-active-c03d59?style=for-the-badge)

</div>

<br>

> **🔍 Security should be understandable.** CatchPhish turns suspicious content into a risk score, evidence trail and clear next step — so people can pause before they click, reply or pay.

## 🔎 What it checks

| Input | Signals it can investigate |
| --- | --- |
| **Messages & SMS** | OTP theft, urgency, banking, UPI, rewards, jobs, investments and digital-arrest language |
| **URLs** | Brand impersonation, shorteners, punycode, IP hosts, redirects, risky TLDs and downloads |
| **Emails** | Sender-domain impersonation, payment fraud and supplied SPF/DKIM/DMARC evidence |
| **Screenshots** | OCR text extraction, URLs, phone numbers and scam language |
| **QR codes** | QR decoding followed by destination analysis |
| **Phone numbers** | Number normalization and scam-pressure context |

Every analysis is designed to return:

`Risk score` · `Confidence` · `Threat category` · `Severity` · `Evidence` · `Potential impact` · `Recommended action`

## ⚙️ How it works

```text
  Submit content
        │
        ▼
  Extract signals ──► Inspect URLs, domains, language, images and metadata
        │
        ▼
  Score evidence ──► Classify risk, category and confidence
        │
        ▼
  Explain the result ──► Show what to do next
```

## ✨ Product highlights

- 🌙 Dark, responsive security dashboard with a focused cherry-red visual system
- 🔐 Sign up, sign in, session management and password-reset flow
- 🧾 Private analysis history with workspace statistics
- 🖼️ Image uploads for screenshots and QR codes, with an 8 MB limit
- 🌐 Optional urlscan.io and VirusTotal enrichment
- 💾 SQLite-first local storage with optional Supabase mirroring
- ✅ API keys kept server-side; unavailable integrations are reported honestly

## 🧩 Architecture

```text
┌──────────────────────┐       HTTP/JSON       ┌─────────────────────────┐
│  Static frontend     │ ────────────────────► │  FastAPI backend        │
│  HTML / CSS / JS     │                        │  Detection + auth       │
└──────────────────────┘                        └───────────┬─────────────┘
                                                            │
                              ┌─────────────────────────────┼─────────────────────────────┐
                              ▼                             ▼                             ▼
                         SQLite / Supabase            urlscan.io                   VirusTotal
```

## 🚀 Run it locally

### 1️⃣ Clone and install

```bash
git clone https://github.com/Pavn31/CatchPhish.git
cd CatchPhish

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install -r backend/requirements.txt
```

### 2️⃣ Start the API

```bash
uvicorn backend.main:app --reload --port 8000
```

### 3️⃣ Serve the frontend

In a second terminal:

```bash
python3 -m http.server 5500 --directory frontend
```

Then open [http://127.0.0.1:5500](http://127.0.0.1:5500). Interactive API docs are available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## 🔧 Configuration

Create `backend/.env` for local configuration. Keep secrets out of Git.

| Variable | Description |
| --- | --- |
| `SESSION_SECRET` | Stable secret used to sign sessions |
| `DATABASE_PATH` | Writable SQLite database path |
| `FRONTEND_URLS` | Comma-separated allowed frontend origins |
| `URLSCAN_API_KEY` | Optional private urlscan.io scans |
| `VIRUSTOTAL_API_KEY` | Optional VirusTotal URL enrichment |
| `SUPABASE_URL` | Optional Supabase project URL |
| `SUPABASE_SECRET_KEY` | Optional server-side Supabase key |
| `SMTP_HOST`, `SMTP_PORT` | Password-reset mail server |
| `SMTP_USER`, `SMTP_PASSWORD` | Password-reset mail credentials |
| `SMTP_FROM` | Password-reset sender address |
| `PASSWORD_RESET_URL` | Frontend base URL for reset links |

The local detection engine works without the optional external API keys. 🎉

## 📡 API at a glance

### 📝 Analyze text

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"content":"Your bank account will be blocked. Verify now: https://example.com","scan_type":"auto"}'
```

### 🖼️ Analyze an image

```bash
curl -X POST http://127.0.0.1:8000/api/analyze/image \
  -F 'file=@suspicious-message.png'
```

### 🧭 Core endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/analyze` | Analyze text, URLs, messages and email content |
| `POST` | `/api/analyze/image` | Analyze screenshots and QR-code images |
| `GET` | `/api/health` | Check service and storage health |
| `GET` | `/api/history` | Read the signed-in user’s analysis history |
| `GET` | `/api/history/stats` | Read private workspace statistics |
| `GET` | `/api/urlscan/{scan_id}` | Poll a urlscan result |
| `POST` | `/api/auth/signup` | Create an account |
| `POST` | `/api/auth/login` | Start an authenticated session |
| `POST` | `/api/auth/request-password-reset` | Request reset instructions |
| `POST` | `/api/auth/reset-password` | Set a new password with a one-time token |

## 🛡️ Security baseline

- 🚫 Private and local destinations are blocked before external scanning.
- 📦 Uploads are type-checked, size-limited, decoded as images and never executed.
- 🔑 Passwords use PBKDF2-HMAC-SHA256 with unique salts.
- ⏱️ Authentication and analysis routes have rate limiting.
- 👤 History is scoped to the authenticated user.
- 🔒 Secrets and third-party API keys stay on the backend.
- ℹ️ Missing integrations are marked unavailable instead of being faked.

## 🧪 Test and validate

```bash
python -m pytest -q
python -m compileall -q backend
node --check frontend/script.js
```

## ☁️ Deploying on Render

The repository includes [`render.yaml`](render.yaml) for the API and static frontend. Set the secret environment variables in Render, then deploy the Blueprint. The configured health check is `/api/health`.

## 📁 Project structure

```text
CatchPhish/
├── backend/
│   ├── main.py                  # FastAPI app and detection engine
│   ├── requirements.txt         # Python dependencies
│   └── supabase_schema.sql       # Optional Supabase schema
├── frontend/
│   ├── index.html               # App shell
│   ├── script.js                # UI and API client
│   ├── style.css                # Visual system and responsive layout
│   └── assets/                  # Icons and app artwork
└── render.yaml                  # Render deployment definition
```

## 👥 Team

| [Pavn31](https://github.com/Pavn31) | [Seema-patil24](https://github.com/Seema-patil24) | [Shetty22](https://github.com/Shetty22) | [skk-07](https://github.com/skk-07) |
|:---:|:---:|:---:|:---:|
| <img src="https://github.com/Pavn31.png" width="64" alt="Pavn31"> | <img src="https://github.com/Seema-patil24.png" width="64" alt="Seema-patil24"> | <img src="https://github.com/Shetty22.png" width="64" alt="Shetty22"> | <img src="https://github.com/skk-07.png" width="64" alt="skk-07"> |

<div align="center">

### 🚨 Stay alert. Verify first. Click second.

</div>
