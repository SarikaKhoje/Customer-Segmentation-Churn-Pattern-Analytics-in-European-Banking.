# Executive Summary: European Banking Customer Churn Analytics

## Purpose
This platform provides descriptive and diagnostic churn intelligence across European retail banking markets (France, Germany, and Spain) to help bank managers identify high-risk customer cohorts, quantify balance exposure, and prioritize retention interventions.

## Key Portfolio Metrics (2025 Baseline Dataset, `n = 10,000`)
- **Overall Churn Rate:** **20.37%** (`2,037` churned customers; `7,963` retained / `79.63%` retention rate).
- **Churned Balance Exposure:** **185,588,094.63** raw monetary units (`24.26%` of total portfolio balance `764,858,892.88`). *(Currency is unspecified in source documentation.)*
- **High-Value Churn Concentration (`Balance > 100,000`):** `1,211` high-balance customers churned — representing **59.45%** of all churned accounts and **159,489,691.00** in balance exposure.

## Core Analytical Findings
1. **Germany Drives Disproportionate Churn Risk:** Germany records a **32.44%** churn rate (`Geographic Risk Index: 1.593x`), nearly double France (**16.15%**) and Spain (**16.67%**), and accounts for **39.96%** of all churned customers (`814` of `2,037`).
2. **Age 46–60 Is the Highest-Risk Lifecycle Bracket:** Customers aged **46–60** churn at **51.12%** (`842` of `1,647`), compared with **15.30%** for ages 30–45 and **7.56%** for under 30.
3. **High-Risk Multi-Attribute Hotspot:** Within Germany, high-balance customers aged **46–60** exhibit churn rates between **67.78%** (long-term tenure) and **72.00%** (new tenure).
4. **Engagement & Product Signals (Associational, Not Causal):** Inactive members show a **26.85%** churn rate versus **14.27%** for active members (`+12.58 pp` gap). Two-product customers retain best (**7.58%** churn), whereas single-product customers churn at **27.71%** and 3–4 product holders churn at **82.71%–100.00%**.
5. **Salary Is Not a Primary Differentiator:** Churn rates across estimated salary bands range narrowly between **19.87%** and **21.47%**.

## Priority Management Actions
- **Protect High-Balance Relationships (`Balance > 100,000`):** Institute proactive relationship-manager reviews focused initially on German high-balance accounts (`35.91%` churn rate).
- **Target Age 46–60 Retention:** Redesign retention outreach and mid-to-late-career product offerings for customers aged 46–60.
- **Re-Engage Inactive Single-Product Customers:** Convert inactive 1-product accounts (`36.65%` churn) into active multi-product relationships (`5.56%` churn among active 2-product holders) and investigate root causes behind 3–4 product attrition.
