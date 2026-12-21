# Customer Segmentation & Churn Pattern Analytics in European Banking

A modular Python, Streamlit, Plotly, SQLite, and Model Context Protocol (MCP) multi-user analytics platform built to help banking teams investigate customer churn patterns, segment-level retention performance, geographic risk, engagement behavior, and financial exposure across European retail banking portfolios.

> **Prototype Disclaimer:** This application is an **internship prototype** demonstrating practical, production-oriented security controls. It does **not** claim regulatory certification (e.g., PCI-DSS, GDPR legal sign-off, SOC 2, or ISO 27001) and requires external infrastructure hardening and professional security review before production banking use.

---

## Problem Statement & Objectives

Retail banking teams often track only a headline churn percentage (for example, **20.37%** overall churn across the 10,000-row 2025 baseline dataset) without clear visibility into *which* countries, age brackets, credit tiers, engagement cohorts, or balance segments drive attrition and balance exposure. This project delivers a descriptive and diagnostic analytics platform (non-ML, decision-support focused) to:

- Validate and ingest user-uploaded customer datasets (`CSV`, `XLSX`, `XLS`) or baseline sample portfolios with strict per-user isolation.
- Measure dynamic portfolio KPIs, Geographic Risk Index, High-Value Churn Ratio, and engagement drop indicators.
- Segment customers using documented, non-overlapping thresholds across Geography, Age, Credit Score, Tenure, and Balance.
- Separate churn **rate** (intensity within a segment) from churn **contribution** (share of total churn volume).
- Quantify financial balance exposure without assuming undocumented currency units.
- Provide an authenticated multi-user workspace with Argon2id signup/login, SMTP password reset, AES-256-GCM dataset encryption at rest, browser-refresh persistence, read-only MCP analytics tools, and a ChatGPT-style Gemini AI Churn Analyst.

---

## Technology Stack

- **Language:** Python 3.12+
- **Data Processing:** Pandas, NumPy, OpenPyXL, xlrd
- **Dashboard & Visualization:** Streamlit (`1.37.1`), Plotly
- **Database & Persistence:** SQLite (`data/app.db`) + custom WebSocket cookie bridge component (`dashboard/cookie_bridge/`)
- **MCP Integration:** Official Python MCP SDK (`mcp>=2.0.0`, `MCPServer`, `ClientSession` over `stdio`)
- **AI Integration:** OpenAI Python SDK (`openai>=1.50.0`, using Google Gemini `gemini-3.5-flash-lite` via Google's OpenAI-compatible endpoint) + `python-dotenv`
- **Security & Cryptography:** `argon2-cffi>=21.3.0` (Argon2id password hashing), `cryptography>=43.0.0` (AES-256-GCM authenticated encryption)
- **Testing & Linting:** Pytest (`pytest>=7.4.0`), Flake8

---

## Architecture & Folder Structure

```text
European-Banking-Churn-Analytics/
├── app.py                         # Auth gate, session restoration, dataset workspace & Streamlit entrypoint
├── requirements.txt               # Project dependencies
├── README.md                      # Project, security, deployment & testing documentation
├── .env.example                   # Template for server-side secrets, SMTP & AI governance settings
├── .gitignore                     # Excludes .env, secrets.toml, SQLite DB, encrypted datasets & keys
├── .streamlit/
│   └── config.toml                # Light high-contrast theme, minimal toolbar & 25 MB upload limit
├── data/
│   ├── bank_customers.csv         # Baseline synthetic 2025 sample dataset (10,000 rows, 14 columns)
│   ├── processed/                 # Staged processing directory (gitignored except .gitkeep)
│   ├── auth/                      # Local encryption master key store (gitignored except .gitkeep)
│   └── audit/                     # Auxiliary audit artifacts (gitignored except .gitkeep)
├── src/
│   ├── __init__.py
│   ├── data_loader.py             # CSV/XLSX/XLS loader enforcing upload security checks
│   ├── data_profile.py            # Exploratory profiling script
│   ├── data_quality.py            # Exploratory data quality check script
│   ├── validation.py              # Schema, missing-value, duplicate-ID, category & range checks
│   ├── preprocessing.py           # Deterministic segmentation rules & clean typing
│   ├── kpi_calculator.py          # Reusable KPI functions with zero-denominator guards
│   ├── segmentation.py            # Single-dimension & multi-attribute cohort analytics
│   ├── churn_analysis.py          # Overview, geography, demographics, tenure & engagement
│   ├── financial_analysis.py      # Balance exposure, salary bands & high-value churn
│   └── insights.py                # Evidence-based dynamic insights & retention priorities
├── security/
│   ├── __init__.py
│   ├── database.py                # SQLite schema & migrations (users, sessions, tokens, datasets, chat, audit)
│   ├── auth.py                    # Argon2id hashing, HMAC-SHA256 sessions, SMTP reset & CLI user manager
│   ├── authz.py                   # Single 'User' role policy & per-user resource ownership enforcement
│   ├── audit.py                   # Hash-chained SQLite audit logger, secret/PII redaction & retention pruning
│   ├── crypto.py                  # AES-256-GCM encryption at rest, secrets lookup & TLS validation
│   ├── dataset_store.py           # Encrypted per-user dataset storage, history & atomic activation
│   └── upload_guard.py            # Magic-byte checks, macro blocking, formula guard & path sanitization
├── dashboard/
│   ├── __init__.py
│   ├── theme.py                   # Colorblind-safe Plotly palette, layout & Streamlit chrome hiding
│   ├── sidebar.py                 # Midnight Navy FinTech sidebar cards & navigation formatting
│   ├── auth_ui.py                 # Dark SaaS Sign Up, Log In, Forgot Password & Reset Password UI
│   ├── persistence.py             # Cookie bridge, URL ?page= single source of truth & filter sync
│   ├── cookie_bridge/
│   │   └── index.html             # Zero-dependency bidirectional component for Cloud session cookies
│   ├── overview.py                # Page 1: Executive Portfolio Overview
│   ├── geography.py               # Page 2: Geographic Churn & Risk Index
│   ├── demographics.py            # Page 3: Age, Gender & Interaction Matrix
│   ├── segmentation.py            # Page 4: Single & Composite Customer Segments
│   ├── engagement.py              # Page 5: Activity, Products, Card & Tenure
│   ├── financial.py               # Page 6: Balance Exposure & Salary Comparison
│   ├── customer_explorer.py       # Page 7: Privacy-Safe Multi-Filter Explorer (formula-safe CSV export)
│   └── chatbot.py                 # Page 8: ChatGPT-Style AI Churn Analyst & Direct MCP Quick-Queries
├── mcp_server/
│   ├── __init__.py
│   ├── tools.py                   # 10 read-only, ownership-enforced, audited MCP analytics tools
│   └── server.py                  # Official MCP SDK server (stdio default; network transport guard)
├── ai_assistant/
│   ├── __init__.py
│   ├── mcp_bridge.py              # Minimal-env MCP stdio bridge scoped to caller session & dataset
│   └── agent.py                   # Server-side AI governance, thought_signature handling, retries & limits
├── tests/
│   ├── conftest.py                # Isolates test SQLite database & dataset stores to temporary directories
│   ├── test_data_validation.py    # Loading, schema, missing, duplicate & category validation tests
│   ├── test_preprocessing.py      # Boundary tests for age, tenure, credit & balance segments
│   ├── test_segmentation.py       # Single-dimension, cross-segment & analytics module tests
│   ├── test_kpis.py               # KPI formulas, empty/zero guards & insight tests
│   ├── test_mcp_tools.py          # MCP tools, ownership, arg bounds, dataset lock & transport tests
│   ├── test_ai_assistant.py       # MCP stdio bridge, thought_signature, key isolation & status tests
│   ├── test_ai_governance.py      # Allowlists, rate limits, retries, PII guards & AI-disabled tests
│   ├── test_chatbot_ui.py         # ChatGPT-style UI, 12 suggested questions, follow-up & clear dialog tests
│   ├── test_multiuser_isolation.py # End-to-end User A vs. User B dataset, AI & conversation isolation tests
│   ├── test_refresh_persistence.py # F5 refresh, URL routing, Back/Forward, logout, expiry & bridge tests
│   ├── test_security_auth.py      # Argon2id, sessions, SMTP reset flow, legacy migration & user policy tests
│   ├── test_security_audit.py     # Hash-chain tamper detection, redaction, user isolation & pruning tests
│   ├── test_security_crypto.py    # AES-256-GCM roundtrip, encrypted MCP reads & TLS checks
│   ├── test_security_uploads.py   # Magic bytes, macros, size limit, formula injection & isolation tests
│   └── test_dashboard_smoke.py    # End-to-end AppTest across auth, onboarding, sidebar & all 8 pages
└── reports/
    ├── analytical_report.md       # Full descriptive & diagnostic findings report
    └── executive_summary.md       # Management-ready executive summary
```

---

## Dashboard Pages

All authenticated users share the common `User` role and access the same **8 analytics pages**, dynamically computed from their own active uploaded (or imported baseline) dataset:

1. **Overview:** Portfolio KPIs, churn vs. retention share charts, and dynamic data-driven insights.
2. **Geographic Analysis:** Country-wise comparison (`France`, `Germany`, `Spain`) distinguishing churn rate from churn contribution and Geographic Risk Index.
3. **Demographic Analysis:** Non-overlapping age group churn (`Under 30`, `30–45`, `46–60`, `61+`), gender split, and age-by-gender interaction heatmap.
4. **Customer Segmentation:** Documented segmentation rules across Geography, Age, Credit Score, Tenure, and Balance plus adjustable multi-attribute risk cohorts.
5. **Engagement Analysis:** Active vs. inactive members, product count (`1–4`), credit card ownership, and tenure churn patterns.
6. **Financial Analysis:** Balance exposure, high-value churn ratio (`Balance > 100,000`), salary comparisons, and zero-balance toggle.
7. **Customer Explorer:** Multi-filter cohort table omitting `Surname`, masking `CustomerId` (`****4602`), and exporting formula-sanitized CSVs.
8. **AI Churn Analyst:** ChatGPT-style conversational interface with a **Suggested Questions** panel (12 categorized questions), saved per-dataset chat history, **Direct MCP Quick-Queries** (works without an AI API key), and MCP-grounded Gemini explanations.

---

## Dataset Description

Baseline dataset: `data/bank_customers.csv` (10,000 rows, 14 columns, Year `2025` — synthetic sample data, **not real customer records**):

- **Required Columns:** `Year`, `CustomerId`, `Surname`, `CreditScore`, `Geography`, `Gender`, `Age`, `Tenure`, `Balance`, `NumOfProducts`, `HasCrCard`, `IsActiveMember`, `EstimatedSalary`, `Exited`.
- **Target Interpretation:** `Exited = 1` (Churned), `Exited = 0` (Retained).
- **Documented Segmentation Thresholds:**
  - **Age:** `Under 30` (`< 30`), `30-45` (`30–45`), `46-60` (`46–60`), `61+` (`>= 61`).
  - **Tenure:** `New` (`0–2 yrs`), `Mid-term` (`3–5 yrs`), `Long-term` (`6+ yrs`).
  - **Credit Score:** `Low` (`< 580`), `Medium` (`580–699`), `High` (`>= 700`).
  - **Balance:** `Zero Balance` (`0`), `Low Balance` (`0 < Balance <= 100,000`), `High Balance` (`> 100,000`).
  - **High-Value Criterion:** `Balance > 100,000`.
- **Currency Note:** Currency units are unspecified in dataset documentation; monetary values are displayed without assumed currency symbols.

---

## Security Architecture

Security controls are implemented in `security/` and shared across the Streamlit dashboard (`app.py`, `dashboard/`), the AI assistant (`ai_assistant/`), and the MCP server (`mcp_server/`):

1. **Authentication, Auto-Login & Password Reset (`security/auth.py`, `dashboard/auth_ui.py`):**
   - Passwords are hashed with **Argon2id** (`argon2.low_level.Type.ID`, `time_cost=3`, `memory_cost=65536`, `parallelism=4`). No plaintext passwords are stored.
   - Creating an account validates email uniqueness and password strength, assigns the common `User` role automatically, and signs the user in immediately.
   - `SessionManager` issues **HMAC-SHA256 signed tokens** tracked in SQLite `sessions` with configurable expiry (`CHURN_SESSION_TTL_SECONDS`, default `1800`s) and immediate server-side `logout()`.
   - **Forgot & Reset Password:** Generates cryptographically random single-use tokens, stores only their **SHA-256 hash** in `password_reset_tokens` with expiry (`CHURN_RESET_TOKEN_TTL_SECONDS`, default `900`s) and sliding-window rate limiting (`5` requests per `900`s), sends a reset link via Gmail/SMTP (`STARTTLS` / `SMTP_SSL`), never enumerates unregistered emails or displays raw tokens in the UI, validates the token server-side before rendering password fields, revokes active sessions on reset, and redirects cleanly back to **Log In** while stripping `?reset_token=`.
2. **Browser Refresh & URL Navigation Persistence (`dashboard/persistence.py`, `dashboard/cookie_bridge/index.html`):**
   - `init_navigation_state()` and `resolve_navigation_page()` maintain `?page=...` and `st.session_state["current_page"]` as a single source of truth, supporting `F5` reload, direct URL deep links, and Browser Back/Forward without trusting URL parameters for `user_id` or dataset access.
   - Session continuity uses the signed `ebca_auth_session` cookie read via `st.context.cookies` and a zero-height bidirectional WebSocket component (`ebca_cookie_bridge`) for reverse-proxied Streamlit Community Cloud deployments.
3. **Strict Multi-User Data Isolation (`security/authz.py`, `security/dataset_store.py`):**
   - Every uploaded dataset (`data/user_datasets/<user_id>/`), upload history record, restore action, conversation thread, and MCP query is bound to the server-verified `user_id` (`authorize_resource_ownership()`).
   - Valid uploads atomically become the user's active dataset; failed uploads preserve the prior active dataset untouched.
4. **Encryption at Rest & in Transit (`security/crypto.py`):**
   - **Encryption at Rest:** User datasets and payloads are encrypted on disk with **AES-256-GCM** (`AESGCM`, random 96-bit nonces, Associated Data binding) and decrypted strictly in memory when analyzed.
   - **Encryption in Transit:** `validate_tls_endpoint()` enforces HTTPS (`https://`) for external AI endpoints (permitting `http://` only for `localhost`/`127.0.0.1` testing), and SMTP uses `STARTTLS` (port `587`) or `SMTP_SSL` (port `465`).
5. **Tamper-Evident Audit Logging (`security/audit.py`):**
   - Writes structured events (`auth.register`, `auth.login`, `auth.login_failed`, `auth.logout`, `auth.password_reset_request`, `auth.password_reset`, `dataset.upload`, `dataset.restore`, `dataset.export`, `ai.question`, `mcp.tool_call`, `authz.denied`) to SQLite `audit_events` with SHA-256 hash chaining (`verify_audit_log_integrity()`), automatic secret/PII/prompt redaction, per-user log isolation, and `90`-day retention pruning.
6. **Approved AI Provider Governance (`ai_assistant/agent.py`, `ai_assistant/mcp_bridge.py`):**
   - Server-side `GEMINI_API_KEY` loaded via `get_secret()` (`.env`, OS env, or Streamlit Secrets)—never exposed to browser inputs, logs, or MCP subprocess environments.
   - Model/endpoint allowlists (`gemini-3.5-flash-lite` default), `thought_signature` preservation across parallel/multi-round tool calls, bounded timeouts (`30`s), transient retries (`2`), per-user rate limiting (`20`/min), PII outbound guards, and an external-AI disable toggle (`CHURN_EXTERNAL_AI_ENABLED=false`) that keeps **Direct MCP Quick-Queries** functional.
7. **Read-Only MCP Server & Upload Security (`mcp_server/`, `security/upload_guard.py`):**
   - Registers 10 strictly read-only MCP analytics tools (`get_overall_churn`, `analyze_geography`, `analyze_age_segments`, `analyze_tenure`, `analyze_customer_segments`, `get_high_value_churners`, `analyze_engagement`, `get_financial_analysis`, `get_business_insights`, `get_dataset_summary`) returning aggregated metrics only.
   - Upload validation rejects path traversal, enforces a `25 MB` limit, inspects CSV/XLSX/XLS magic bytes, blocks VBA macros (`xl/vbaProject.bin`), and neutralizes CSV formula injection on export.

---

## Local Development Setup

```powershell
# 1. Enter project directory
cd European-Banking-Churn-Analytics

# 2. Create and activate virtual environment (recommended)
python -m venv .venv
.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment template (add GEMINI_API_KEY, secrets & optional SMTP settings)
Copy-Item .env.example .env

# 5. (Optional) Create a local user from CLI or use Sign Up directly in the app
python -m security.auth create-user --email manager@bank.eu --full-name "Branch Manager" --password "<StrongPassword>"

# 6. Launch the Streamlit dashboard
streamlit run app.py
```

### Independent MCP Server Commands

```powershell
# Verify registered 10 read-only MCP tools and dataset readiness
python -m mcp_server.server --check

# Run MCP stdio server (default local transport)
python -m mcp_server.server
```

---

## Streamlit Community Cloud Secrets

When deploying to Streamlit Community Cloud, `.env`, `.streamlit/secrets.toml`, and `data/app.db` remain excluded by `.gitignore`. Configure your secrets under **Manage app → Settings → Secrets** using top-level keys:

```toml
GEMINI_API_KEY = "your-gemini-api-key"
CHURN_SESSION_SECRET = "your-long-random-session-secret"
CHURN_DATA_ENCRYPTION_KEY = "your-long-random-encryption-key"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = "your-gmail@gmail.com"
SMTP_PASSWORD = "your-16-char-gmail-app-password"
SMTP_FROM_EMAIL = "your-gmail@gmail.com"
SMTP_USE_TLS = true
CHURN_APP_BASE_URL = "https://your-app-name.streamlit.app"
```

---

## Testing & Linting

Run the complete automated test suite (**95 tests** across validation, preprocessing, segmentation, KPIs, MCP tools, AI governance, chatbot UI, multi-user isolation, refresh persistence, auth/SMTP reset, audit hash-chain, AES-256-GCM crypto, upload security, and Streamlit `AppTest` flows) plus Flake8:

```powershell
python -m pytest -v
python -m flake8 app.py dashboard mcp_server ai_assistant security src tests --max-line-length=110
```

---

## Implemented Controls vs. Production Infrastructure Requirements

### Known Prototype Limitations
- **Ephemeral Container Disk on Free Cloud Hosting:** Local SQLite (`data/app.db`) and encrypted user files (`data/user_datasets/`) reset if a free Streamlit Cloud container sleeps or reboots; production deployments should use managed PostgreSQL and encrypted object storage (S3/GCS/Azure Blob).
- **In-Memory Reset & AI Rate Limiters:** Sliding-window rate limiters live in process memory; multi-worker deployments require Redis or a shared rate-limit store.
- **No SSO / MFA / Malware AV Scanning:** Uses local email + Argon2id + SMTP reset without SAML/OIDC SSO, MFA, or OS-level antivirus scanning (e.g., ClamAV).
- **Streamlit Community Cloud Viewer Badge:** On free `share.streamlit.io` hosting, the outer platform wrapper renders a bottom-right viewer badge outside the app iframe; self-hosting (e.g., Render, Railway, Cloud Run, or Docker) removes this wrapper completely.

### Production Hardening Checklist
- [ ] Enforce **TLS 1.2/1.3 (HTTPS)** with HSTS at a dedicated reverse proxy / load balancer.
- [ ] Migrate SQLite (`data/app.db`) to managed **PostgreSQL** and user dataset blobs to **KMS-encrypted object storage**.
- [ ] Store secrets in a managed **Secret Manager / KMS / HSM** with scheduled key rotation.
- [ ] Add enterprise **SSO / OIDC + MFA** and Redis-backed distributed rate limiting / account lockout.
- [ ] Stream audit events to an **immutable WORM SIEM** sink and integrate antivirus scanning in isolated upload workers.
- [ ] Complete formal **DPIA / GDPR** review and penetration testing prior to handling real customer records.

---

## Analytical Limitations

- **Descriptive & Diagnostic Scope Only:** Does not include predictive ML models or unsupervised clustering algorithms.
- **Correlation vs. Causation:** Observed differences (such as higher churn among inactive members or 3–4 product holders) reflect historical associations, not causal proof.
- **Unspecified Currency & Single-Year Baseline:** Monetary fields lack documented currency units, and the baseline sample covers 2025 only.
