# Customer Segmentation and Churn Pattern Analytics in European Retail Banking: A Secure Multi-User Decision-Support Architecture with MCP-Grounded Conversational Intelligence

**Author:** Sarika Khoje (B.Tech Information Technology)  
**Repository:** [Customer-Segmentation-Churn-Pattern-Analytics-in-European-Banking](https://github.com/SarikaKhoje/Customer-Segmentation-Churn-Pattern-Analytics-in-European-Banking.)  
**Live Prototype:** [Streamlit Web Application](https://sarikakhoje-customer-segmentation-churn-pattern-anal-app-0vucbn.streamlit.app/)

---

## Abstract

Customer attrition in European retail banking is frequently monitored through aggregate portfolio churn rates that mask underlying geographic, demographic, engagement, and balance-tier concentrations. Across the 2025 baseline European banking dataset (`n = 10,000` records across France, Germany, and Spain), the headline churn rate is **20.37%** (`2,037` churned customers), yet aggregate averages conceal sharp segment disparities and **185,588,094.63** monetary units in churned balance exposure (**24.26%** of total portfolio balance). This paper presents the design, mathematical KPI formulation, multi-user security architecture, and empirical findings of **Customer Segmentation & Churn Pattern Analytics in European Banking**—a descriptive and diagnostic decision-support platform built using Python, Pandas, Plotly, Streamlit, SQLite, AES-256-GCM authenticated encryption, Argon2id authentication, and a strictly read-only Model Context Protocol (MCP) server coupled with Google Gemini (`gemini-3.5-flash-lite`). Results demonstrate that Germany exhibits nearly double the churn rate of France and Spain (**32.44%** vs. **16.15%** and **16.67%**, Geographic Risk Index **1.593x**), customers aged **46–60** churn at **51.12%**, and high-balance customers (`Balance > 100,000`) represent **59.45%** of all churned accounts (**159,489,691.00** in balance exposure). The implemented system passes **95 automated Pytest verification checks**, enforces zero PII leakage in external AI interactions, and demonstrates practical end-to-end multi-user dataset isolation and cloud session persistence.

**Keywords:** *Customer Churn Analytics, Customer Segmentation, European Retail Banking, Descriptive Diagnostics, Model Context Protocol (MCP), Streamlit, Multi-User Isolation, AES-256-GCM, Argon2id.*

---

## 1. Introduction & Problem Statement

Customer retention is a primary driver of deposit stability and long-term profitability in retail banking. When managers rely solely on a single portfolio-wide churn percentage, two critical analytical failures occur:

1. **Conflation of Churn Rate vs. Churn Contribution:** Markets or demographic brackets with moderate headcount but extreme attrition intensity (high churn rate) can remain hidden alongside large markets that generate substantial churn volume despite moderate churn rates.
2. **Untracked Financial Exposure:** Treating every lost account equally ignores balance concentration—losing high-balance depositors produces disproportionate liquidity and balance-sheet impact compared with zero-balance accounts.

To address these gaps, this project implements a dedicated **descriptive and diagnostic banking analytics platform** (explicitly scoped without black-box ML prediction, transaction processing, or loan management) that empowers banking analysts to upload validated customer portfolios, evaluate standardized KPIs dynamically, explore privacy-safe customer cohorts, and ask natural-language analytical questions backed by verified server-side computations.

### Key Objectives
- Ingest baseline and custom-uploaded datasets (`CSV`, `XLSX`, `XLS`) with strict schema, type, duplicate-ID, magic-byte, and macro validation.
- Compute dynamic KPIs (`Overall Churn Rate`, `Retention Rate`, `Segment Churn Rate`, `Contribution to Total Churn`, `Geographic Risk Index`, `High-Value Churn Ratio`, and `Engagement Drop Indicator`) with zero-denominator guards.
- Apply transparent, documented, non-overlapping segmentation rules across Geography, Age, Tenure, Credit Score, and Balance.
- Provide strict multi-user isolation so every registered user analyzes only their own encrypted datasets and conversation threads.
- Ground conversational AI insights in **10 read-only MCP analytics tools** without sending customer `Surname` or `CustomerId` identifiers to external LLM APIs.

---

## 2. Dataset & Validation Pipeline

The baseline dataset (`data/bank_customers.csv`) contains **10,000** unique customer records from **2025** across **14** required fields, with **0** missing values, **0** duplicate full rows, and **0** duplicate `CustomerId` entries.

| Column | Type / Domain | Analytical Role |
| :--- | :--- | :--- |
| `Year` | Integer (`2025` baseline) | Portfolio reporting year |
| `CustomerId` | Unique integer identifier | Integrity check; masked (`****4602`) in UI exports |
| `Surname` | String | Excluded from Explorer tables, AI prompts, and audit logs |
| `CreditScore` | Numeric | Credit-tier segmentation (`Low`, `Medium`, `High`) |
| `Geography` | `France`, `Germany`, `Spain` | Country-level risk and volume analysis |
| `Gender` | `Female`, `Male` | Demographic churn and age interaction analysis |
| `Age` | Numeric | Non-overlapping lifecycle bracket assignment |
| `Tenure` | Numeric (years) | Relationship length segmentation |
| `Balance` | Numeric (currency unspecified) | Balance tiering and churned financial exposure |
| `NumOfProducts` | Integer (`1`–`4`) | Product depth retention behavior |
| `HasCrCard` | Binary (`0` / `1`) | Credit card engagement analysis |
| `IsActiveMember` | Binary (`0` / `1`) | Active vs. inactive engagement comparison |
| `EstimatedSalary` | Numeric (currency unspecified) | Income band distribution comparison |
| `Exited` | Binary (`1` = Churned, `0` = Retained) | Target attrition indicator |

### Ingestion & Upload Security (`src/validation.py`, `security/upload_guard.py`)
Every uploaded file undergoes a deterministic validation pipeline prior to activation:
1. Filename sanitization preventing path traversal (`..`, `/`, `\`, null bytes).
2. `25 MB` upload cap (`CHURN_MAX_UPLOAD_BYTES = 26,214,400`).
3. Format verification via magic-byte inspection (`CSV` UTF-8/text, `XLSX` ZIP structure, `XLS` OLE2 header) and rejection of macro-enabled workbooks (`xl/vbaProject.bin`).
4. Required column completeness, empty-dataset rejection, missing-value rejection, duplicate `CustomerId` rejection, categorical domain validation, and binary/range checks.
5. Atomic activation in SQLite (`datasets` table): invalid uploads leave the user's prior active dataset intact.

---

## 3. Methodology: Segmentation Rules & KPI Formulations

### 3.1 Deterministic Customer Segmentation (`src/preprocessing.py`)

All segmentation thresholds are non-overlapping and documented:

- **Age Group:**
  - `Under 30`: $\text{Age} < 30$
  - `30-45`: $30 \le \text{Age} \le 45$
  - `46-60`: $46 \le \text{Age} \le 60$
  - `61+`: $\text{Age} \ge 61$
- **Tenure Segment:**
  - `New`: $0 \le \text{Tenure} \le 2$ years
  - `Mid-term`: $3 \le \text{Tenure} \le 5$ years
  - `Long-term`: $\text{Tenure} \ge 6$ years
- **Credit Score Segment** (aligned with retail credit tiers and baseline quartiles $Q_1 = 584$, median $= 652$, $Q_3 = 718$):
  - `Low`: $\text{CreditScore} < 580$
  - `Medium`: $580 \le \text{CreditScore} \le 699$
  - `High`: $\text{CreditScore} \ge 700$
- **Balance Segment** (isolates zero-balance accounts and splits positive balances near the baseline median $97{,}198.54$):
  - `Zero Balance`: $\text{Balance} = 0$
  - `Low Balance`: $0 < \text{Balance} \le 100{,}000$
  - `High Balance`: $\text{Balance} > 100{,}000$ *(also serves as the High-Value Customer criterion)*

### 3.2 Reusable KPI Formulations (`src/kpi_calculator.py`)

Let $N$ be total customers, $C$ be churned customers ($\text{Exited} = 1$), and $R = N - C$ be retained customers ($\text{Exited} = 0$):

$$\text{Overall Churn Rate (\%)} = \frac{C}{N} \times 100, \qquad \text{Retention Rate (\%)} = \frac{R}{N} \times 100$$

For any segment $S$ with $N_S$ total customers and $C_S$ churned customers:

$$\text{Segment Churn Rate (\%)} = \frac{C_S}{N_S} \times 100, \qquad \text{Churn Contribution (\%)} = \frac{C_S}{C} \times 100$$

To normalize geographic attrition against the overall portfolio baseline:

$$\text{Geographic Risk Index}_g = \frac{\text{Churn Rate}_g}{\text{Overall Churn Rate}}$$

where values $> 1.05$ classify as `Elevated Risk`, $< 0.95$ as `Below Average`, and $[0.95, 1.05]$ as `Baseline`.

High-value financial concentration (`Balance > 100,000`, set $HV$) is quantified via:

$$\text{High-Value Churn Ratio (\%)} = \frac{C_{HV}}{C} \times 100, \qquad \text{High-Value Segment Churn Rate (\%)} = \frac{C_{HV}}{N_{HV}} \times 100$$

Observed behavioral disparity (`calculate_engagement_drop_indicator`) is measured descriptively using the percentage-point gap $\Delta_{\text{eng}} = \text{Rate}_{\text{inactive}} - \text{Rate}_{\text{active}}$ and relative ratio $\text{Rate}_{\text{inactive}} / \text{Rate}_{\text{active}}$, explicitly annotated as associational rather than causal.

---

## 4. System & Multi-User Security Architecture

The platform separates presentation (`dashboard/`), analytics computation (`src/`), security & storage (`security/`), read-only MCP analytics tools (`mcp_server/`), and governed AI orchestration (`ai_assistant/`).

```mermaid
flowchart TD
    U["Authenticated User Browser"] -->|"HTTPS + Cookie / Query Params"| ST["Streamlit App (app.py)"]
    ST -->|"Verify Session & Token"| AUTH["Auth & SessionManager (Argon2id + HMAC-SHA256)"]
    AUTH -->|"Read/Write"| DB[("SQLite data/app.db")]
    ST -->|"Authorize Ownership"| DS["Dataset Store (AES-256-GCM)"]
    DS -->|"Decrypt In-Memory"| SRC["Analytics & KPIs (src/)"]
    SRC -->|"Plotly Charts & Explorer"| ST
    ST -->|"Direct MCP or Chat"| AI["AI Assistant (ai_assistant/agent.py)"]
    AI -->|"stdio + Scoped User/Dataset"| MCP["Read-Only MCP Server (10 Tools)"]
    MCP -->|"Load User Dataset"| DS
    AI -->|"Aggregated Metrics Only (No PII)"| LLM["Gemini API (gemini-3.5-flash-lite)"]
```

### 4.1 Security Controls Implemented
- **Authentication & Password Reset (`security/auth.py`, `dashboard/auth_ui.py`):**
  - Password hashing via **Argon2id** (`time_cost=3`, `memory_cost=65536`, `parallelism=4`).
  - Automatic immediate sign-in after registration, assigning the single common `User` role.
  - **HMAC-SHA256** signed session tokens validated against SQLite `sessions` (`1800`s default TTL), with instant server-side revocation on logout and password reset.
  - **SMTP Password Reset:** Cryptographically random single-use tokens stored exclusively as **SHA-256 hashes** (`password_reset_tokens`, `900`s TTL, sliding-window rate limit of `5` attempts per `900`s), delivered via Gmail/SMTP (`STARTTLS`/`SMTP_SSL`), validated server-side before rendering password fields, and cleared from URL state (`?reset_token=`) upon redirect to Log In.
- **Browser Refresh & Navigation Persistence (`dashboard/persistence.py`, `dashboard/cookie_bridge/index.html`):**
  - Single-source-of-truth routing syncing `?page=` with `st.session_state["current_page"]` (supporting deep links, `F5` reload, and Browser Back/Forward).
  - Signed `ebca_auth_session` cookie read via both `st.context.cookies` and a custom bidirectional WebSocket component (`ebca_cookie_bridge`) for proxied Streamlit Community Cloud deployments.
- **Per-User Data Isolation & Cryptography (`security/dataset_store.py`, `security/crypto.py`):**
  - All uploaded datasets are encrypted at rest under `data/user_datasets/<user_id>/` using **AES-256-GCM** with random 96-bit nonces and Associated Data binding.
  - Cross-user IDOR attempts are blocked via `authorize_resource_ownership()`.
  - Exported CSVs in **Customer Explorer** exclude `Surname`, mask `CustomerId`, and neutralize Excel formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Tamper-Evident Audit Logging (`security/audit.py`):**
  - Records authentication, dataset, AI, MCP, and authorization events in SQLite `audit_events` linked via **SHA-256 hash chaining**, with automatic redaction of secrets, emails, customer identifiers, and raw prompts.
- **MCP Server & AI Provider Governance (`mcp_server/`, `ai_assistant/`):**
  - Exposes **10 read-only MCP tools** over `stdio` locked to the caller's active dataset.
  - Enforces server-side `GEMINI_API_KEY` secrets, model/endpoint allowlists, `extra_content.google.thought_signature` preservation across multi-round parallel tool calls, bounded timeouts (`30`s), transient retries (`2`), per-user rate limits (`20`/min), and **Direct MCP Quick-Queries** when external AI is disabled.

---

## 5. Empirical Analytical Results (2025 Baseline Dataset, $n = 10{,}000$)

### 5.1 Executive Portfolio Overview
- **Total Customers:** `10,000`
- **Retained Customers:** `7,963` (**79.63%** retention rate)
- **Churned Customers:** `2,037` (**20.37%** overall churn rate)

### 5.2 Geographic Performance (Churn Rate vs. Contribution)

| Country | Customers | Churned | Churn Rate (%) | Churn Contribution (%) | Geographic Risk Index | Risk Tier |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Germany** | 2,509 | 814 | 32.44% | 39.96% | 1.593x | Elevated Risk |
| **Spain** | 2,477 | 413 | 16.67% | 20.27% | 0.818x | Below Average |
| **France** | 5,014 | 810 | 16.15% | 39.76% | 0.793x | Below Average |

Although France represents half of total customers (`50.14%`) and `39.76%` of churn volume at the lowest churn rate (`16.15%`), Germany drives nearly double the churn rate (`32.44%`, Risk Index `1.593x`) and the largest absolute churn count (`814`).

### 5.3 Demographic & Segmentation Findings

| Dimension | Segment | Customers | Churned | Churn Rate (%) | Churn Contribution (%) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Age Group** | `Under 30` | 1,641 | 124 | 7.56% | 6.09% |
| **Age Group** | `30-45` | 6,248 | 956 | 15.30% | 46.93% |
| **Age Group** | `46-60` | 1,647 | 842 | 51.12% | 41.34% |
| **Age Group** | `61+` | 464 | 115 | 24.78% | 5.65% |
| **Balance** | `Zero Balance` | 3,617 | 500 | 13.82% | 24.55% |
| **Balance** | `Low Balance` | 1,584 | 326 | 20.58% | 16.00% |
| **Balance** | `High Balance` | 4,799 | 1,211 | 25.23% | 59.45% |
| **Credit Score** | `Low` (`< 580`) | 2,362 | 520 | 22.02% | 25.53% |
| **Credit Score** | `Medium` (`580–699`) | 4,490 | 893 | 19.89% | 43.84% |
| **Credit Score** | `High` (`>= 700`) | 3,148 | 624 | 19.82% | 30.63% |
| **Tenure** | `New` (`0–2 yrs`) | 2,496 | 528 | 21.15% | 25.92% |
| **Tenure** | `Mid-term` (`3–5 yrs`) | 3,010 | 625 | 20.76% | 30.68% |
| **Tenure** | `Long-term` (`6+ yrs`) | 4,494 | 884 | 19.67% | 43.40% |

- **Gender & Age Interaction:** Female customers exhibit a **25.07%** churn rate (`1,139 / 4,543`; `55.92%` of total churn) compared with **16.46%** for male customers (`898 / 5,457`), peaking at **57.30%** in the `Female, 46–60` cohort (`471 / 822`) versus **44.97%** for `Male, 46–60`.
- **Composite Hotspots (`min_customers >= 30`):** High-balance customers in Germany aged `46–60` record the highest composite churn rates—**72.00%** (`New` tenure, `72/100`), **70.07%** (`Mid-term`, `96/137`), and **67.78%** (`Long-term`, `122/180`).

### 5.4 Engagement & Financial Balance Exposure
- **Activity Status:** Inactive members churn at **26.85%** (`1,302 / 4,849`) vs. **14.27%** for active members (`735 / 5,151`)—a **+12.58 percentage-point** gap (`1.88x` relative ratio).
- **Product Depth:** Two-product customers retain best (**7.58%** churn across `4,590` accounts), whereas single-product customers churn at **27.71%** (`5,084` accounts) and 3–4 product accounts show extreme churn (**82.71%** for 3 products; **100.00%** for 4 products). Credit card ownership shows minimal differentiation (**20.18%** with card vs. **20.81%** without).
- **Financial Exposure (Raw Monetary Units):**
  - Total Portfolio Balance: `764,858,892.88`
  - Churned Balance Exposure: **`185,588,094.63`** (**24.26%** of total balance)
  - High-Value Churned Exposure (`Balance > 100,000`): **`159,489,691.00`** across **`1,211`** churned customers (**59.45%** High-Value Churn Ratio; **25.23%** segment churn rate; **35.91%** in Germany alone).
  - Estimated Salary shows weak differentiation (churn ranges narrowly between **19.87%** and **21.47%** across salary bands).

---

## 6. Verification & Testing Summary

| Verification Suite | Scope | Result |
| :--- | :--- | :--- |
| `pytest -v` (`15` test modules) | Validation, preprocessing, segmentation, KPIs, MCP tools, AI governance, chatbot UI, multi-user isolation, F5 refresh & cookie bridge, auth/SMTP reset, audit hash chain, AES-256-GCM crypto, upload security, `AppTest` smoke | **95 passed, 0 failed** |
| `flake8 --max-line-length=110` | Style & syntax verification across `app.py`, `dashboard/`, `mcp_server/`, `ai_assistant/`, `security/`, `src/`, `tests/` | **Exit code 0** |
| `python -m mcp_server.server --check` | MCP server readiness & read-only schema check | **10 read-only tools verified** |
| Live Browser & Cloud E2E Checks | Sign Up auto-login, dataset load, all 8 pages, Browser Back/Forward, `F5` reload via `ebca_cookie_bridge`, Forgot/Reset Password URL handling | **Verified on `localhost` & Streamlit Community Cloud** |

---

## 7. Business Recommendations

1. **Prioritize High-Balance Retention in Germany:** Launch targeted relationship-manager outreach for German `High Balance` accounts (`35.91%` churn rate, `706` churned customers) and `Age 46–60` cohorts (`67.78%–72.00%` composite churn).
2. **Re-Engage Inactive Single-Product Accounts:** Convert inactive 1-product holders (`36.65%` churn) toward active multi-product relationships (`5.56%` churn among active 2-product customers).
3. **Audit Multi-Product Outliers (3–4 Products):** Investigate onboarding friction, fee structures, or cross-sell mismatches driving `82.71%–100.00%` churn among 3–4 product holders.

---

## 8. Limitations & Future Scope

- **Descriptive Scope:** Intentional focus on historical diagnostics without predictive ML models (`Exited` probabilities) or unsupervised clustering; observed differences represent statistical associations, not causation.
- **Single-Year & Unspecified Currency:** Baseline data reflects 2025 only and lacks documented currency denominations.
- **Prototype Infrastructure:** Free-tier Streamlit Cloud containers use ephemeral local storage (`data/app.db`); future production scaling should migrate persistence to managed PostgreSQL, KMS-backed object storage, Redis rate limiting, and enterprise SSO/MFA, alongside optional future ML churn-risk scoring modules.

---

## References

1. Streamlit Documentation (`st.context`, `st.query_params`, Custom Components), https://docs.streamlit.io/
2. Model Context Protocol (MCP) Python SDK, https://modelcontextprotocol.io/
3. Google Gemini API & Thought Signatures Documentation, https://ai.google.dev/gemini-api/docs/thought-signatures
4. OWASP Password Storage & Transport Layer Protection Cheat Sheets (Argon2id & TLS), https://cheatsheetseries.owasp.org/
5. NIST Special Publication 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM).
