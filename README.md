# Customer Segmentation & Churn Pattern Analytics in European Banking

A modular Python, Streamlit, Plotly, and Model Context Protocol (MCP) analytics platform built to help bank managers investigate customer churn patterns, segment-level retention performance, geographic risk, engagement behavior, and financial exposure across European retail banking portfolios.

> **Prototype Disclaimer:** This application is an **internship prototype** demonstrating practical, production-oriented security controls. It does **not** claim regulatory certification (e.g., PCI-DSS, GDPR legal sign-off, SOC 2, or ISO 27001) and requires external infrastructure hardening and professional security review before production banking use.

---

## Problem Statement & Objectives

Retail banking teams often monitor overall churn percentages without visibility into *which* customer segments, countries, or balance tiers drive attrition and balance exposure. This project delivers a descriptive and diagnostic analytics system (non-ML, decision-support focused) to:

- Validate and ingest baseline or manager-uploaded customer datasets (CSV, XLSX, XLS).
- Measure dynamic portfolio KPIs, geographic risk index, high-value churn ratio, and engagement drop indicators.
- Segment customers using documented, transparent thresholds across geography, age, credit score, tenure, and balance.
- Separate churn **rate** (intensity within a cohort) from churn **contribution** (share of total churn volume).
- Surface financial balance exposure without making unverified currency assumptions.
- Enforce role-based access control (RBAC), tamper-evident audit logging, AES-256-GCM encryption for staged uploads, approved AI provider governance, and read-only MCP analytics tools.

---

## Technology Stack

- **Language:** Python 3.12+
- **Data Processing:** Pandas, NumPy, OpenPyXL, xlrd
- **Dashboard & Visualization:** Streamlit, Plotly
- **MCP Integration:** Official Python MCP SDK (`mcp>=2.0.0`, `MCPServer`, `ClientSession`)
- **AI Integration:** OpenAI Python SDK (`openai>=1.50.0`, supporting Google Gemini 3.5 Flash Lite via OpenAI-compatible endpoint, OpenAI, and allowlisted OpenAI-compatible endpoints) + `python-dotenv`
- **Security & Cryptography:** `argon2-cffi>=21.3.0` (Argon2id password hashing), `cryptography>=43.0.0` (AES-256-GCM authenticated encryption)
- **Testing:** Pytest (`pytest>=7.4.0`), Flake8

---

## Architecture & Folder Structure

```text
European-Banking-Churn-Analytics/
├── app.py                         # Auth gate, RBAC routing, upload staging & Streamlit entrypoint
├── requirements.txt               # Project dependencies
├── README.md                      # Project, security & deployment documentation
├── .env.example                   # Template for server-side secrets & governance settings
├── .gitignore                     # Excludes .env, auth stores, audit logs, staged uploads & caches
├── .streamlit/
│   └── config.toml                # Pinned light high-contrast theme & 25 MB server upload cap
├── data/
│   ├── bank_customers.csv         # Baseline synthetic/sample 2025 dataset (10,000 rows, 14 columns)
│   ├── auth/                      # Local Argon2id user store (gitignored; .gitkeep only)
│   ├── audit/                     # Hash-chained JSONL audit logs (gitignored; .gitkeep only)
│   └── processed/                 # Session-scoped AES-256-GCM .enc uploads (gitignored)
├── src/
│   ├── __init__.py
│   ├── data_loader.py             # CSV/XLSX/XLS loader enforcing upload security checks
│   ├── data_profile.py            # Exploratory profiling script
│   ├── data_quality.py            # Exploratory quality check script
│   ├── validation.py              # Schema, missing-value, duplicate-ID, category & range checks
│   ├── preprocessing.py           # Deterministic segmentation rules & clean typing
│   ├── kpi_calculator.py          # 6 reusable KPI functions with zero-denominator guards
│   ├── segmentation.py            # Single-dimension & multi-attribute cohort analytics
│   ├── churn_analysis.py          # Overview, geography, demographics, tenure & engagement
│   ├── financial_analysis.py      # Balance exposure, salary bands & high-value churn
│   └── insights.py                # Evidence-based dynamic insights & recommendations
├── security/
│   ├── __init__.py
│   ├── auth.py                    # Argon2id hashing, HMAC-signed expiring sessions & CLI user tool
│   ├── authz.py                   # Centralized RBAC policies for UI pages, actions & MCP tools
│   ├── audit.py                   # Hash-chained JSONL audit logger, redaction & retention pruning
│   ├── crypto.py                  # AES-256-GCM file/payload encryption, secrets & TLS validation
│   └── upload_guard.py            # Magic-byte checks, macro blocking, formula guard & session isolation
├── dashboard/
│   ├── __init__.py
│   ├── theme.py                   # Colorblind-safe palette, Plotly layout & ID masking
│   ├── overview.py                # Page 1: Executive Portfolio Overview
│   ├── geography.py               # Page 2: Geographic Churn & Risk Index
│   ├── demographics.py            # Page 3: Age, Gender & Interaction Matrix
│   ├── segmentation.py            # Page 4: Single & Composite Customer Segments
│   ├── engagement.py              # Page 5: Activity, Products, Card & Tenure
│   ├── financial.py               # Page 6: Balance Exposure & Salary Comparison
│   ├── customer_explorer.py       # Page 7: Privacy-Safe Multi-Filter Explorer (formula-safe CSV)
│   ├── ai_analyst.py              # Page 8: MCP-Grounded AI Churn Analyst & Direct Quick-Queries
│   └── security_audit.py          # Page 9 (Admin only): Security Monitoring & Audit Console
├── mcp_server/
│   ├── __init__.py
│   ├── tools.py                   # 10 read-only, RBAC-enforced, audited MCP analytics tools
│   └── server.py                  # Official MCP SDK server (stdio default; network transport guard)
├── ai_assistant/
│   ├── __init__.py
│   ├── mcp_bridge.py              # MCP stdio client bridge (propagates role, user, correlation ID & key)
│   └── agent.py                   # Approved AI governance, thought_signature preservation, retries & limits
├── tests/
│   ├── conftest.py                # Isolates test audit logs to temporary files
│   ├── test_data_validation.py    # Loading, schema, missing, duplicate & category validation tests
│   ├── test_preprocessing.py      # Boundary tests for age, tenure, credit & balance segments
│   ├── test_segmentation.py       # Single-dimension, cross-segment & analytics module tests
│   ├── test_kpis.py               # KPI formulas, empty/zero guards & insight tests
│   ├── test_mcp_tools.py          # MCP tools, RBAC, arg bounds, dataset lock & transport block tests
│   ├── test_ai_assistant.py       # MCP stdio bridge, thought_signature, key isolation & status tests
│   ├── test_ai_governance.py      # Allowlists, rate limits, retries, PII guards & AI-disabled tests
│   ├── test_security_auth.py      # Argon2id, sessions, expiry, logout & RBAC tests
│   ├── test_security_audit.py     # Hash-chain tamper detection, redaction, Admin RBAC & pruning tests
│   ├── test_security_crypto.py    # AES-256-GCM roundtrip, user store encryption & TLS checks
│   ├── test_security_uploads.py   # Magic bytes, macros, size limit, formula injection & isolation tests
│   └── test_dashboard_smoke.py    # End-to-end Streamlit AppTest across auth, roles & all 9 pages
└── reports/
    ├── analytical_report.md       # Full descriptive & diagnostic findings report
    └── executive_summary.md       # Management-ready executive summary
```

---

## Dataset Description

Baseline dataset: `data/bank_customers.csv` (10,000 rows, 14 columns, Year `2025` — synthetic/sample data, **not real customer records**):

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

Security controls are implemented in a dedicated `security/` layer shared across Streamlit (`app.py`, `dashboard/`), the AI assistant (`ai_assistant/`), and the MCP server (`mcp_server/`):

1. **Authentication & Session Integrity (`security/auth.py`):**
   - Passwords are hashed using **Argon2id** (`argon2.low_level.Type.ID`, `time_cost=3`, `memory_cost=65536`, `parallelism=4`). No plaintext passwords are stored or hardcoded in source code.
   - `SessionManager` issues **HMAC-SHA256 signed tokens** bound to an active server-side session registry with configurable expiration (`CHURN_SESSION_TTL_SECONDS`, default `1800`s) and immediate server-side `logout()`.
   - Manipulating `st.session_state["role"]` or `st.session_state["authenticated"]` cannot bypass authentication or escalate privileges because `app.py` always resolves identity from `DEFAULT_SESSION_MANAGER.validate_token(auth_token)`.
2. **Authentication and Role Permissions (`security/authz.py`):**

| Capability / Resource | Admin | Bank Manager | Analyst |
| :--- | :---: | :---: | :---: |
| Core Analytics Pages (`Overview` – `Financial Analysis`) | Yes | Yes | Yes |
| `Customer Explorer` (masked IDs, no Surname) & CSV Export | Yes | Yes | No |
| Upload / Replace CSV & Excel Datasets | Yes | Yes | No |
| `AI Churn Analyst (MCP)` & Direct MCP Quick-Queries | Yes | Yes | No |
| `Provider Settings (Optional)` & Disable External AI Toggle | Yes | No | No |
| `Security & Audit` Monitoring Console & Log Pruning | Yes | No | No |
| MCP Analytical Tools (9 core tools) | Yes | Yes | Yes |
| MCP `get_business_insights` Tool | Yes | Yes | No |

3. **Audit Logging (`security/audit.py`):**
   - Appends structured JSONL events to `data/audit/audit.jsonl` (gitignored) containing `timestamp` (UTC), `correlation_id`, `user_id`, `role`, `action`, `resource`, `outcome`, `details`, `prev_hash`, and `entry_hash`.
   - Records login, failed login, logout, dataset upload/replace, CSV report export, AI questions (length + hash prefix only — **never raw prompt text**), MCP tool invocations, Admin provider changes, and authorization denials.
   - **Tamper Evidence:** SHA-256 hash chaining (`verify_audit_log_integrity()`) detects post-write modifications.
   - **Redaction & Access:** Automatically strips passwords, API keys (`AIza...`, `sk-...`, `Bearer ...`), `Surname`, `CustomerId`, and raw prompts; `read_audit_events()` and `prune_expired_logs()` (default `90` days) require `Admin`.
4. **Encryption Strategy (`security/crypto.py`):**
   - **Encryption at Rest:** Protects stored artifacts on disk using **authenticated AES-256-GCM** (`AESGCM`, random 96-bit nonces, Associated Data binding). Uploaded temporary datasets are encrypted on disk as `data/processed/active_upload_*.enc` (never plaintext) and decrypted solely in memory by `mcp_server/tools.py`. When `CHURN_DATA_ENCRYPTION_KEY` is configured, `data/auth/users.json` is also encrypted at rest with AES-256-GCM.
   - **Encryption in Transit:** Protects network traffic using **TLS (`https://`)**. `validate_tls_endpoint()` blocks unencrypted `http://` external AI endpoints (allowing `http://` only for `localhost`/`127.0.0.1` testing). For deployed Streamlit hosting, TLS termination must be enforced by a reverse proxy or managed cloud host.
5. **Secrets Management:**
   - API keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `AI_API_KEY`), `CHURN_SESSION_SECRET`, and `CHURN_DATA_ENCRYPTION_KEY` are read server-side via `get_secret()` (`.env` / OS environment / `st.secrets`).
   - `.env`, `data/auth/*`, `data/audit/*`, and `data/processed/*` are excluded in `.gitignore`.
   - Server-side API keys are **never prefilled** into Streamlit inputs, HTML, `session_state`, logs, or error messages (`_redact_secrets()`).
6. **AI Provider Governance (`ai_assistant/agent.py`):**
   - Server-side approved defaults (`AI_PROVIDER=gemini`, model `gemini-3.5-flash-lite` via Google's OpenAI-compatible endpoint).
   - Model and endpoint host allowlists (`APPROVED_MODELS_BY_PROVIDER`, `APPROVED_ENDPOINT_HOSTS`, extendable only via `CHURN_ALLOWED_MODELS` / `CHURN_ALLOWED_ENDPOINT_HOSTS`).
   - Ordinary Bank Managers cannot view or edit `Provider Settings (Optional)`.
   - Bounded timeouts (`CHURN_AI_TIMEOUT_SECONDS=30`), transient error retries (`CHURN_AI_MAX_RETRIES=2`), per-caller sliding-window rate limiting (`CHURN_AI_RATE_LIMIT_PER_MIN=20`), and an Admin disable switch (`CHURN_EXTERNAL_AI_ENABLED=false`) that keeps **Direct MCP Quick-Queries** operational.
   - Preserves Gemini `extra_content.google.thought_signature` verbatim across parallel and multi-round MCP tool calls.
7. **MCP Server Security (`mcp_server/server.py`, `mcp_server/tools.py`):**
   - All 10 tools are strictly read-only (`read_only_hint=True`), execute zero dynamic Python/SQL, validate dimension names and numeric bounds (`min_customers` `1..10,000`, `top_n` `1..50`, finite thresholds `0..100,000,000`), lock tools to the active dataset (`CHURN_LOCK_DATASET`), enforce RBAC (`CHURN_MCP_ENFORCE_AUTH`), verify zero PII in tool outputs (`_assert_no_raw_pii_in_output`), and block non-`stdio` HTTP/SSE transports unless both `CHURN_MCP_ALLOW_HTTP=true` and `CHURN_MCP_ENFORCE_AUTH=true` are set behind an authenticated TLS proxy.
8. **Dataset Privacy & Upload Security (`security/upload_guard.py`, `dashboard/customer_explorer.py`):**
   - Rejects path traversal (`..`, `/`, `\`, null bytes), enforces `25 MB` max upload size, verifies actual CSV text / XLSX ZIP / XLS OLE2 signatures, blocks macro-enabled Excel workbooks (`xl/vbaProject.bin`) and ZIP bombs, sanitizes exported CSV cells against formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`), scopes encrypted staged uploads to each user's `session_id`, and wipes staged files on dataset switch, logout, and exit.
   - `Customer Explorer` omits `Surname` and masks `CustomerId` (`****4602`); MCP and AI tools receive only aggregated metrics.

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

# 4. Configure environment template (optional: add GEMINI_API_KEY, CHURN_SESSION_SECRET, CHURN_DATA_ENCRYPTION_KEY)
Copy-Item .env.example .env

# 5. Create local user accounts (Argon2id-hashed into data/auth/users.json; passwords >= 8 chars)
python -m security.auth create-user --username admin --role Admin --display-name "System Admin" --password "<StrongAdminPassword>"
python -m security.auth create-user --username manager --role "Bank Manager" --display-name "Branch Manager" --password "<StrongManagerPassword>"
python -m security.auth create-user --username analyst --role Analyst --display-name "Churn Analyst" --password "<StrongAnalystPassword>"

# 6. Launch the Streamlit dashboard
streamlit run app.py
```

### Independent MCP Server Commands

```powershell
# Verify registered read-only MCP tools and dataset readiness
python -m mcp_server.server --check

# Run MCP stdio server (default local transport)
python -m mcp_server.server
```

---

## Testing

Run the full Pytest suite (validation, segmentation, KPIs, MCP, AI governance, auth/RBAC, audit hash-chain, AES-256-GCM crypto, upload security, and Streamlit `AppTest` smoke checks) plus Flake8:

```powershell
python -m pytest -v
python -m flake8 app.py dashboard mcp_server ai_assistant security tests src/__init__.py src/data_loader.py src/validation.py src/preprocessing.py src/kpi_calculator.py src/segmentation.py src/churn_analysis.py src/financial_analysis.py src/insights.py --max-line-length=110
```

---

## Implemented Controls vs. Production Infrastructure Requirements

### Known Security Limitations (Current Prototype)
- **Local Single-Process Session & Rate-Limit Stores:** `SessionManager` and `SlidingWindowRateLimiter` live in Python process memory; multi-worker deployments require Redis or a shared session store.
- **File-Backed Auth & Audit Logs:** `data/auth/users.json` and `data/audit/audit.jsonl` are local files suited for single-node demos; enterprise deployments need a centralized database / SIEM sink (`Splunk`, `Cloud Logging`, etc.).
- **Local HTTP Development:** `streamlit run app.py` serves plain HTTP on `localhost`; TLS termination must be provided externally in deployment.
- **No SSO / MFA / Account Lockout:** Uses local username + Argon2id password without SAML/OIDC SSO, MFA, or persistent brute-force IP lockout.
- **No Automated Malware Antivirus Scanning:** Upload checks inspect magic bytes, structure, and macros, not OS-level AV signatures (e.g., ClamAV).

### Secure Deployment Recommendations & Production Checklist
Before any real banking deployment (requires infrastructure engineering and formal security audit):
- [ ] Enforce **TLS 1.2/1.3 (HTTPS)** at a reverse proxy / load balancer (Nginx, Envoy, Cloud Run) and enable HSTS.
- [ ] Replace local `users.json` with enterprise **SSO / OIDC + MFA** and centralized RBAC claims.
- [ ] Store secrets (`GEMINI_API_KEY`, `CHURN_SESSION_SECRET`, `CHURN_DATA_ENCRYPTION_KEY`) in a managed **Secret Manager / KMS / HSM** with rotation policies.
- [ ] Move sessions and rate limits to **Redis** (or equivalent) for multi-replica consistency and add brute-force account lockout.
- [ ] Stream audit events to an **immutable WORM SIEM / centralized log service** rather than local disk.
- [ ] Integrate **antivirus/malware scanning** on uploaded files and isolate untrusted file parsing in sandboxed containers.
- [ ] Keep `mcp_server` isolated behind `stdio` or an **authenticated, mTLS/OAuth-protected HTTPS gateway** with `CHURN_MCP_ENFORCE_AUTH=true` and `CHURN_RESTRICT_DATA_DIR=true`.
- [ ] Complete formal **DPIA / GDPR legal review**, penetration testing, and vendor data-processing agreements before sending any aggregated metrics to external AI providers.

---

## Limitations

- **Descriptive & Diagnostic Scope Only:** Does not include predictive machine learning models or customer clustering algorithms.
- **Correlation vs. Causation:** Observed differences (e.g., higher churn among inactive members or multi-product outliers) are historical associations, not causal proof.
- **Unspecified Currency & Single-Year Baseline:** Monetary columns lack documented currency units, and the baseline sample covers 2025 only.
