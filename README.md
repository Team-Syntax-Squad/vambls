<div align="center">

<img src="logo.jpg" alt="VAMBLS logo" width="120"/>

# VAMBLS

### One Platform. Every Service. Intelligent Resolution.

An AI-powered, multi-service complaint and repair management platform with per-customer AI memory, transparent cost tracking and role-based portals.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![Groq](https://img.shields.io/badge/LLM-Groq-F55036)
![Hindsight](https://img.shields.io/badge/Memory-Hindsight-7c3aed)
![Render](https://img.shields.io/badge/Deploy-Render-46E3B7?logo=render&logoColor=white)

[Live Demo](#-live-demo) · [Features](#-key-features) · [Architecture](#%EF%B8%8F-architecture) · [Setup](#-getting-started) · [Team](#-team-syntax-squad)

</div>

---

## 📌 Table of Contents

1. [About the Project](#-about-the-project)
2. [Live Demo](#-live-demo)
3. [Screenshots](#%EF%B8%8F-screenshots)
4. [Key Features](#-key-features) ([Billing](#-billing-and-pdf-bills))
5. [Architecture](#%EF%B8%8F-architecture)
6. [Tech Stack](#-tech-stack)
7. [Project Structure](#-project-structure)
8. [Getting Started](#-getting-started)
9. [Environment Variables](#-environment-variables)
10. [Deployment on Render](#%EF%B8%8F-deployment-on-render)
11. [API Overview](#-api-overview)
12. [Security](#-security)
13. [Team Syntax Squad](#-team-syntax-squad)
14. [Roadmap](#%EF%B8%8F-roadmap)

---

## 📖 About the Project

**VAMBLS** is a single platform where customers can raise service complaints for **multiple service companies**, chat with an **AI assistant** that remembers their devices and history, track every repair through a clear pipeline, and see exactly what they will pay at each step. When the service is completed, they can download a branded **PDF bill**.

Instead of repeating the same details on every call, the customer describes the problem once. The AI helps collect the details, the customer confirms the service request, and the technician receives a structured complaint. The customer sees a live roadmap and a transparent cost breakdown from estimate to final bill, which can be downloaded as a PDF after the service is completed.

### Services on the platform

| Service | Company | Covers |
|---|---|---|
| 🛵 Vehicle Care | **VoltRide EV & Bike Care** | EV and petrol 2W / 3W / 4W diagnostics, battery and brake care |
| 💻 Laptop Care | **ByteFix Laptop Studio** | Thermal, motherboard, display and OS troubleshooting |
| 📡 Network Care | **FiberNet Broadband Care** | Fiber outage, router configuration, speed-drop resolution |

---

## 🌐 Live Demo

> 🔗 **Live URL:** **[https://vambls.onrender.com](https://vambls.onrender.com/)**
>
> The free Render plan sleeps after inactivity, so the first load can take about a minute. Accounts and data are kept in PostgreSQL, so they are not lost while the app sleeps.

---

## 🖼️ Screenshots

### Landing & sign-up

| Landing Page | Customer Sign-up with Email OTP |
|:---:|:---:|
| ![Landing](01-landing.jpeg) | ![Sign-up and OTP](02-auth-otp.jpeg) |

### Customer portal

| Customer Dashboard | AI Chat Assistant (with memory) |
|:---:|:---:|
| ![Dashboard](03-customer-dashboard.jpeg) | ![AI Chat](04-ai-chat.jpeg) |

| Service Tracker & Cost Breakdown |
|:---:|
| ![Service Tracker](05-service-tracker.jpeg) |

### Service bill (PDF)

<div align="center">
  <img src="10-service-bill.jpeg" alt="Sample VAMBLS PDF service bill" width="520"/>
</div>

### Technician portal

| Technician Queue & Price Panel |
|:---:|
| ![Technician Queue](06-technician-queue.jpeg) |

### Admin portal

| AI Analysis | Hindsight Memory Insights |
|:---:|:---:|
| ![AI Analysis](07-admin-ai-analysis.jpeg) | ![Memory Insights](09-memory-insights.jpeg) |

| Product & Price List |
|:---:|
| ![Product and Price List](08-admin-catalog.jpeg) |

---

## ✨ Key Features

### 👤 Customer portal
- **Email OTP sign-up and password reset**; one login works across all three services, and each service keeps its own data
- **AI chat assistant** that understands the problem, asks follow-ups and suggests product details for the customer to confirm
- **Product registry** with searchable brand, model, configuration and issue dropdowns
- **Service Tracker** with a 5-stage roadmap: `Received → Diagnosed → In repair → Ready → Delivered`
- **Transparent cost card** that moves from *Estimate → Quoted → Final*, with parts approval before repair starts
- **Parts request alerts** on the dashboard with Approve / Decline buttons, a pop-up message and menu badges (also shown in the Service Tracker)
- **Live updates** without a manual refresh
- **PDF bill** download once a service is delivered ([details](#-billing-and-pdf-bills))
- **Feedback and ratings** pop-up after delivery, plus in-app notifications

### 🧾 Billing and PDF bills
Once a service reaches **Delivered**, the bill is ready. A service can be completed only after the product is received and the customer has confirmed every repair.

- **Download** from the completion banner in Service Tracker or from the post-service feedback pop-up
- **Contents:** bill number (`VB-<request id>`), date, service company, customer details, product, intake type (centre drop-off or company pickup), each issue with the work done and its amount, the total, and collection instructions (plus the support phone number, if one is configured)
- **Clear amounts:** free items show as *No charge*, and items without a price show as *To be quoted*
- **Access control:** customers can download only their own bills; technicians and admins can access any bill through the API
- **Generated on demand** with ReportLab; the download is sent with `Cache-Control: no-store`

### 🎨 User interface
- Animated introduction on the landing page and a splash loader
- Skeleton loading screens, button spinners and a typing indicator in chat
- Collapsible sidebar on desktop and a slide-in drawer on phones
- Touch-friendly mobile layout, with reduced animation for users who prefer reduced motion

### 🛠️ Technician portal
- Live **work queue** across services that refreshes automatically, with assign and stage controls
- **Walk-in request** creation for customers who arrive at the shop
- **AI assistant for technicians** and price panel per complaint
- Parts requests and customer update requests, with acknowledgements

### 🛡️ Admin portal
- **Security Overview**, active **session management** (terminate any session)
- **Accounts & Roles**: create, update, suspend or delete users
- **Audit & Traffic logs**, complaints and feedback review
- **AI Analysis** dashboard and reviewed **shared-solutions** queue
- **Product & Price List** manager (add/edit models, bulk price edit, copy and adjust prices)
- **Server Config** for API keys, saved encrypted
- **Demo mode** that adds sample customers with history and removes them again without touching real accounts

### 🤖 AI and memory
- **Groq LLM** (`openai/gpt-oss-120b`) powers the customer and technician assistants
- **Hindsight memory** keeps a private memory bank per customer per service, plus a shared bank of redacted, admin-approved solutions
- Customers can clear the chat screen; saved messages and AI memory are kept
- Per-user AI quotas (per minute and per day) to control usage

### 🗂️ Built-in product catalog
Seeded from `catalog_seed.json`: **472 models** across Laptop (182), Petrol 2W (91), Petrol 4W (66), EV 2W (38), EV 4W (38), Network (38), EV 3W (14) and Petrol 3W (5), each with its own spec fields and price rows.

---

## 🏗️ Architecture

```
┌───────────────────────────────┐
│   Frontend (single page app)  │   index.html
│   Customer · Technician · Admin│
└──────────────┬────────────────┘
               │  REST / JSON  (Bearer token)
┌──────────────▼────────────────┐
│        FastAPI backend        │   backend.py
│  Auth · Workflow · Catalog ·  │
│  AI orchestration · Admin     │
└───┬───────────┬───────────┬───┘
    │           │           │
┌───▼──────┐ ┌──▼───────┐ ┌─▼────────────┐
│PostgreSQL│ │ Groq LLM │ │  Hindsight   │
│ (db.py)  │ │  (chat)  │ │ (AI memory)  │
└──────────┘ └──────────┘ └──────────────┘
      Brevo API or Gmail SMTP (OTP email)
```

Without `DATABASE_URL`, `db.py` is not used and the app stores data in a local SQLite file.

**Live updates:** customer and technician screens call `GET /api/sync` about every 2.5 seconds and reload only when their data has changed.

**Request flow:** customer message → auth and quota checks → recall of memory (own bank + approved solutions) → Groq response → customer confirms the service request → technician queue → stage updates and cost changes → customer notification.

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Backend | Python, FastAPI, Uvicorn, Pydantic |
| Database | PostgreSQL in production (`psycopg`), SQLite for local development |
| AI model | Groq API |
| AI memory | Hindsight |
| Security | `cryptography` (Fernet), hashed passwords and OTPs, rate limiting |
| Email OTP | Brevo HTTPS API (or Gmail SMTP) |
| PDF bills | ReportLab |
| Hosting | Render |

---

## 📁 Project Structure

```
vambls/
├── backend.py            # FastAPI app: auth, workflow, catalog, AI, admin
├── db.py                 # PostgreSQL storage layer (used when DATABASE_URL is set)
├── index.html            # Single-page frontend (all portals)
├── catalog_seed.json     # Seed data: segments, brands, models, specs, prices
├── requirements.txt      # Python dependencies
├── .env.example          # Environment variable template
├── .gitignore
├── logo.jpg              # Platform logo
├── service_comp*.jpeg    # Service company images
└── 01-…10-*.jpeg         # README screenshots
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.11 or newer
- A [Groq](https://console.groq.com) API key and a [Hindsight](https://hindsight.vectorize.io) API key (for AI features)
- A [Brevo](https://www.brevo.com) API key and verified sender, or a Gmail address with an app password (for OTP emails)

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/Team-Syntax-Squad/vambls.git
cd vambls

# 2. Create a virtual environment
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env        # Windows: copy .env.example .env
# then edit .env (see the table below)

# 5. Generate a secret key and paste it into SECRET_KEY
python -c "import secrets; print(secrets.token_hex(32))"

# 6. Run the server
uvicorn backend:app --reload
```

Open **http://localhost:8000** in your browser.

> For local testing without email, leave the email settings empty, set `DEV_PRINT_OTP=true` and read OTP codes from the server console.
>
> Leave `DATABASE_URL` empty locally to use a SQLite file (`VAMBLS.db`).

---

## 🔐 Environment Variables

Copy `.env.example` to `.env`. **Never commit the real `.env` file.**

| Variable | Required | Description |
|---|:---:|---|
| `SECRET_KEY` | ✅ | 32+ character secret for tokens and encryption; keep it the same across deploys |
| `DATABASE_URL` | ✅ on Render | PostgreSQL connection string; without it, data on Render is lost when the service restarts or sleeps |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` | ✅ | Platform admin account (created or updated at every start) |
| `TECH_USERNAME` / `TECH_PASSWORD` / `TECH_EMAIL` | ✅ | Technician account |
| `GROQ_API_KEY` | AI | Powers the chat assistants |
| `HINDSIGHT_API_KEY` | AI | Powers customer memory |
| `BREVO_API_KEY` / `BREVO_SENDER_EMAIL` | OTP | Sends OTP emails over HTTPS |
| `SMTP_EMAIL` / `SMTP_PASS` | OTP (alternative) | Gmail address and app password; blocked on Render's free plan |
| `ADMIN_PHONE` / `TECH_PHONE` | – | Phone numbers for the admin and technician accounts |
| `SUPPORT_PHONE` | – | Support number shown to customers |
| `DB_PATH` | – | SQLite file path, used only when `DATABASE_URL` is empty |
| `DEV_PRINT_OTP` | – | Print OTPs in the console (local only) |
| `FORCE_HTTPS` | – | `true` on Render |
| `ENABLE_DOCS` | – | Exposes `/docs` and `/redoc` (keep `false` in production) |
| `SOLUTIONS_AUTO_APPROVE` | – | Auto-approve technician fixes for the shared-solutions bank, skipping admin review |
| `TRUSTED_PROXIES` | – | Comma-separated proxy IPs to trust |
| `ALLOW_LEGACY_HASHES` | – | Accept old password hashes until they are upgraded (default `true`) |

---

## ☁️ Deployment on Render

1. Push the repository to GitHub.
2. On Render, create a database with **New → Postgres**, in the same region you will use for the web service.
3. Create a **New → Web Service** and connect the repo.
4. Settings:
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:**
     ```bash
     uvicorn backend:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="*"
     ```
5. Under **Environment**, add the variables you need from the table above. Set `DATABASE_URL` to the database's **Internal Database URL** and `FORCE_HTTPS=true`.
6. Deploy, then open `/api/health`. A correct setup returns:
   ```json
   {"ok":true,"database":"postgresql","permanent":true}
   ```

> ⚠️ Render's **free** PostgreSQL database expires 30 days after creation. You then have 14 days to upgrade it before Render deletes its data. For longer free use, you can point `DATABASE_URL` to another hosted PostgreSQL provider such as [Neon](https://neon.com).

---

## 🔌 API Overview

Interactive docs are available at `/docs` when `ENABLE_DOCS=true`.

| Area | Example endpoints |
|---|---|
| Auth | `POST /api/auth/send-otp`, `POST /api/auth/verify-otp`, `POST /api/register`, `POST /api/login`, `POST /api/auth/reset-password` |
| Catalog | `GET /api/catalog/models`, `GET /api/catalog/issues` |
| AI | `POST /api/ai/chat`, `POST /api/ai/chat/clear`, `GET /api/memory/recall` |
| Requests | `POST /api/requests/confirm`, `POST /api/customer/parts-decision`, `POST /api/feedback` |
| Billing | `GET /api/requests/{request_id}/bill` (PDF) |
| Technician | `GET /api/technician/queue`, `POST /api/technician/update`, `POST /api/technician/stage`, `POST /api/tech/walk-in` |
| Status | `GET /api/health`, `GET /api/sync` |
| Admin | `/api/admin/overview`, `/api/admin/users/*`, `/api/admin/catalog/*`, `/api/admin/solutions`, `/api/admin/analytics`, `/api/admin/demo` |

---

## 🔒 Security

- Role-based access control (`customer`, `technician`, `admin`)
- Passwords and OTPs stored hashed, with legacy hash upgrade support
- Stored API keys encrypted with Fernet
- OTP and login **rate limiting** with progressive back-off
- Session tracking with remote termination and revocation
- **Audit and traffic logging** for security events
- Customer data isolated per service company
- Personal details **redacted** before any solution is shared across customers
- API docs disabled by default in production

---

## 👥 Team Syntax Squad

VAMBLS was designed and built by a six-member team, each owning a core area of the platform.

| # | Role | Member(s) | Responsibility |
|:-:|---|---|---|
| 1 | **Frontend & UI/UX Developer** | [R Murali Manohar Naik](https://github.com/muralirs18) · [S Bhanu Prakash](https://github.com/sbhanuprakash-sbp/) | Interface, portals, user experience |
| 2 | **Backend & Database Developer** | [S Bhanu Prakash](https://github.com/sbhanuprakash-sbp/) | FastAPI services, database, authentication |
| 3 | **AI Agent Developer** | [Singari Laharika](https://github.com/Singari-Laharika) | AI chat agent and prompts |
| 4 | **AI Memory & Intelligence Developer** | [S Bhanu Prakash](https://github.com/sbhanuprakash-sbp/) · [S Srinika Sagar](https://github.com/srinikasagar) | Hindsight memory, recall, shared solutions |
| 5 | **Service Workflow & Testing Developer** | [Singari Laharika](https://github.com/Singari-Laharika) · [Y Naga Vinay](https://github.com/nagavinay4156-cyber) | Service pipeline, technician flow, testing |
| 6 | **Integration, Deployment & Documentation Lead** | [Prajvita Angelina Kotnala](https://github.com/angelinacode-29) | Integration, Render deployment, documentation |

### Member profiles

<table>
  <tr>
    <td align="center" width="200">
      <a href="https://github.com/sbhanuprakash-sbp/">
        <img src="https://github.com/sbhanuprakash-sbp.png" width="90" alt="S Bhanu Prakash"/><br/>
        <b>S Bhanu Prakash</b>
      </a><br/>
      Roles 1 · 2 · 4<br/>
      <a href="https://github.com/sbhanuprakash-sbp/">GitHub</a>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/muralirs18">
        <img src="https://github.com/muralirs18.png" width="90" alt="R Murali Manohar Naik"/><br/>
        <b>R Murali Manohar Naik</b>
      </a><br/>
      Role 1<br/>
      <a href="https://github.com/muralirs18">GitHub</a>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/Singari-Laharika">
        <img src="https://github.com/Singari-Laharika.png" width="90" alt="Singari Laharika"/><br/>
        <b>Singari Laharika</b>
      </a><br/>
      Roles 3 · 5<br/>
      <a href="https://github.com/Singari-Laharika">GitHub</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="200">
      <a href="https://github.com/srinikasagar">
        <img src="https://github.com/srinikasagar.png" width="90" alt="S Srinika Sagar"/><br/>
        <b>S Srinika Sagar</b>
      </a><br/>
      Role 4<br/>
      <a href="https://github.com/srinikasagar">GitHub</a>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/nagavinay4156-cyber">
        <img src="https://github.com/nagavinay4156-cyber.png" width="90" alt="Y Naga Vinay"/><br/>
        <b>Y Naga Vinay</b>
      </a><br/>
      Role 5<br/>
      <a href="https://github.com/nagavinay4156-cyber">GitHub</a>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/angelinacode-29">
        <img src="https://github.com/angelinacode-29.png" width="90" alt="Prajvita Angelina Kotnala"/><br/>
        <b>Prajvita Angelina Kotnala</b>
      </a><br/>
      Role 6<br/>
      <a href="https://github.com/angelinacode-29">GitHub</a>
    </td>
  </tr>
</table>

### 🤝 Contributors

Thanks to everyone who helped build VAMBLS:

[@sbhanuprakash-sbp](https://github.com/sbhanuprakash-sbp/) · [@muralirs18](https://github.com/muralirs18) · [@Singari-Laharika](https://github.com/Singari-Laharika) · [@srinikasagar](https://github.com/srinikasagar) · [@nagavinay4156-cyber](https://github.com/nagavinay4156-cyber) · [@angelinacode-29](https://github.com/angelinacode-29)

---

## 🗺️ Roadmap

- [x] Downloadable PDF service bills
- [ ] Payment gateway for final bills
- [ ] SMS / WhatsApp notifications
- [x] PostgreSQL storage for permanent data
- [ ] Mobile app (PWA)
- [ ] Analytics export (CSV / PDF)
- [ ] Multi-language AI assistant

---

<div align="center">

**Made with ❤️ by Team Syntax Squad**

 Vinay · Angelina · Murali Manohar Naik · Bhanu Prakash · Laharika · Srinika 

⭐ If you like this project, give it a star!

</div>
