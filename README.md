<div align="center">

<img src="logo.jpg" alt="VAMBLS logo" width="120"/>

# VAMBLS

### One Platform. Every Service. Intelligent Resolution.

An AI-powered, multi-service complaint and repair management platform with per-customer AI memory, transparent cost tracking and role-based portals.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Groq](https://img.shields.io/badge/LLM-Groq-F55036)
![Hindsight](https://img.shields.io/badge/Memory-Hindsight-7c3aed)
![Render](https://img.shields.io/badge/Deploy-Render-46E3B7?logo=render&logoColor=white)

[Live Demo](#-live-demo) · [Features](#-key-features) · [Architecture](#-architecture) · [Setup](#-getting-started) · [Team](#-team-syntax-squad)

</div>

---

## 📌 Table of Contents

1. [About the Project](#-about-the-project)
2. [Live Demo](#-live-demo)
3. [Screenshots](#-screenshots)
4. [Key Features](#-key-features)
5. [Architecture](#-architecture)
6. [Tech Stack](#-tech-stack)
7. [Project Structure](#-project-structure)
8. [Getting Started](#-getting-started)
9. [Environment Variables](#-environment-variables)
10. [Deployment on Render](#-deployment-on-render)
11. [API Overview](#-api-overview)
12. [Security](#-security)
13. [Team Syntax Squad](#-team-syntax-squad)
14. [Roadmap](#-roadmap)
15. [License](#-license)

---

## 📖 About the Project

**VAMBLS** is a single platform where customers can raise service complaints for **multiple service companies**, chat with an **AI assistant** that remembers their devices and history, track every repair through a clear pipeline, and see exactly what they will pay at each step.

Instead of repeating the same details on every call, the customer describes the problem once. The AI collects the details, registers the product, and hands the technician a structured complaint. The customer sees a live roadmap and a transparent cost breakdown from estimate to final bill.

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
> The free Render plan sleeps after inactivity, so the first load can take about 30 to 60 seconds.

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
- **Email OTP sign-up and login**, separate account per service company
- **AI chat assistant** that understands the problem, asks follow-ups and registers the product
- **Product registry** with searchable brand, model, configuration and issue dropdowns
- **Service Tracker** with a 5-stage roadmap: `Received → Diagnosed → In repair → Ready → Delivered`
- **Transparent cost card** that moves from *Estimate → Quoted → Final*, with parts approval before repair starts
- **Feedback and ratings** after delivery, plus in-app notifications

### 🛠️ Technician portal
- Live **work queue** across services, with assign and stage controls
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

### 🤖 AI and memory
- **Groq LLM** (`openai/gpt-oss-120b`) powers the customer and technician assistants
- **Hindsight memory** keeps a private memory bank per customer per service, plus a shared bank of redacted, admin-approved solutions
- Customers can clear chat history and their memory
- Per-user AI quotas (per minute and per day) to control usage

### 🗂️ Built-in product catalog
Seeded from `catalog_seed.json`: **472 models** across Laptop (182), Petrol 2W (91), Petrol 4W (66), EV 2W (38), EV 4W (38), Network (38), EV 3W (14) and Petrol 3W (5), each with its own spec fields and price rows.

---

## 🏗️ Architecture

```
┌───────────────────────────────┐
│   Frontend (single page app)  │   index.html + vc.js + vc.css
│   Customer · Technician · Admin│
└──────────────┬────────────────┘
               │  REST / JSON  (Bearer token)
┌──────────────▼────────────────┐
│        FastAPI backend        │   backend.py
│  Auth · Workflow · Catalog ·  │
│  AI orchestration · Admin     │
└───┬───────────┬───────────┬───┘
    │           │           │
┌───▼───┐  ┌────▼─────┐ ┌───▼──────────┐
│SQLite │  │ Groq LLM │ │  Hindsight   │
│ VAMBLS│  │  (chat)  │ │ (AI memory)  │
│  .db  │  └──────────┘ └──────────────┘
└───────┘          Brevo API (OTP email)
```

**Request flow:** customer message → quota and auth checks → recall of memory (own bank + approved solutions) → Groq response → structured complaint saved → technician queue → stage updates and cost changes → customer notification.

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Backend | Python, FastAPI, Uvicorn, Pydantic |
| Database | SQLite (persistent disk on Render) |
| AI model | Groq API |
| AI memory | Hindsight |
| Security | `cryptography` (Fernet), hashed passwords and OTPs, rate limiting |
| Email OTP | Brevo HTTPS API |
| Hosting | Render |

---

## 📁 Project Structure

```
vambls/
├── backend.py            # FastAPI app: auth, workflow, catalog, AI, admin
├── index.html            # Single-page frontend (all portals)
├── vc.js                 # Product list, price list and cost breakdown logic
├── vc.css                # Styles for dropdowns, cost card and admin catalog
├── catalog_seed.json     # Seed data: segments, brands, models, specs
├── logo.jpg              # Platform logo
├── requirements.txt      # Python dependencies
├── .env.example          # Environment variable template
└── docs/
    └── screenshots/      # README images
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.11 or newer
- A [Groq](https://console.groq.com) API key and a [Hindsight](https://hindsight.vectorize.io) API key (for AI features)
- A [Brevo](https://www.brevo.com) API key and verified sender (for OTP emails)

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

> For local testing without email, set `DEV_PRINT_OTP=true` and read OTP codes from the server console.

---

## 🔐 Environment Variables

Copy `.env.example` to `.env`. **Never commit the real `.env` file.**

| Variable | Required | Description |
|---|:---:|---|
| `SECRET_KEY` | ✅ | 32+ character secret for tokens and encryption |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` | ✅ | Platform admin account (created at every start) |
| `TECH_USERNAME` / `TECH_PASSWORD` / `TECH_EMAIL` | ✅ | Technician account |
| `GROQ_API_KEY` | AI | Powers the chat assistants |
| `HINDSIGHT_API_KEY` | AI | Powers customer memory |
| `BREVO_API_KEY` / `BREVO_SENDER_EMAIL` | OTP | Sends OTP emails over HTTPS |
| `SUPPORT_PHONE` | – | Support number shown to customers |
| `DB_PATH` | – | SQLite file path (use a persistent disk on Render) |
| `DEV_PRINT_OTP` | – | Print OTPs in the console (local only) |
| `FORCE_HTTPS` | – | `true` on Render |
| `ENABLE_DOCS` | – | Exposes `/docs` and `/redoc` (keep `false` in production) |
| `SOLUTIONS_AUTO_APPROVE` | – | Auto-approve parts requests |

---

## ☁️ Deployment on Render

1. Push the repository to GitHub.
2. On Render, create a **New → Web Service** and connect the repo.
3. Settings:
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:**
     ```bash
     uvicorn backend:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="*"
     ```
4. Add every variable from the table above under **Environment**, with `FORCE_HTTPS=true`.
5. Optional: attach a persistent disk and set `DB_PATH=/var/data/VAMBLS.db` so data survives redeploys. On the free plan without a disk, the database resets on each deploy.

---

## 🔌 API Overview

Interactive docs are available at `/docs` when `ENABLE_DOCS=true`.

| Area | Example endpoints |
|---|---|
| Auth | `POST /api/auth/send-otp`, register, login, password reset |
| Catalog | `GET /api/catalog/models`, `GET /api/catalog/issues` |
| AI | `POST /api/ai/chat`, `POST /api/ai/chat/clear`, `GET /api/memory/recall` |
| Requests | `POST /api/requests/confirm`, `POST /api/customer/parts-decision`, `POST /api/feedback` |
| Technician | `GET /api/technician/queue`, `POST /api/technician/update`, `POST /api/tech/walk-in` |
| Admin | `/api/admin/overview`, `/api/admin/users/*`, `/api/admin/catalog/*`, `/api/admin/solutions` |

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
| 6 | **Integration, Deployment & Documentation Lead** | [Prajvitha Angelina Kotnala](https://github.com/angelinacode-29) | Integration, Render deployment, documentation |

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
        <img src="https://github.com/angelinacode-29.png" width="90" alt="Prajvitha Angelina Kotnala"/><br/>
        <b>Prajvitha Angelina Kotnala</b>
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

- [ ] Payment gateway for final bills
- [ ] SMS / WhatsApp notifications
- [ ] PostgreSQL option for larger deployments
- [ ] Mobile app (PWA)
- [ ] Analytics export (CSV / PDF)
- [ ] Multi-language AI assistant

---

## 📄 License

This project is licensed under the **MIT License**. Add a `LICENSE` file to the repo, or change this section to match your choice.

---

<div align="center">

**Made with ❤️ by Team Syntax Squad**

Bhanu Prakash · Murali Manohar · Laharika · Srinika · Naga Vinay · Angelina

⭐ If you like this project, give it a star!

</div>
