# Analytical Report: Customer Segmentation & Churn Pattern Analytics in European Banking

## 1. Executive Portfolio Overview

This report summarizes descriptive and diagnostic churn findings from the baseline 2025 customer portfolio (`data/bank_customers.csv`, 10,000 unique customer records across 14 validated fields with zero missing values and zero duplicate `CustomerId` records).

| Metric | Value |
| --- | ---: |
| Total Customers | 10,000 |
| Retained Customers (`Exited = 0`) | 7,963 |
| Churned Customers (`Exited = 1`) | 2,037 |
| Overall Churn Rate | 20.37% |
| Overall Retention Rate | 79.63% |

> **Analytical Scope Note:** All findings reflect historical associations within the active dataset. Observed relationships (such as inactivity or product holdings vs. churn) do not prove causation. Currency denominations for `Balance` and `EstimatedSalary` are unspecified in the source dataset and are reported in raw monetary units.

---

## 2. Geographic Analysis (Churn Rate vs. Contribution & Risk Index)

Geographic Risk Index compares each country's churn rate to the portfolio baseline (`Country Churn Rate / Overall Churn Rate`, where `> 1.00x` indicates elevated risk).

| Country | Total Customers | Churned | Retained | Churn Rate (%) | Retention Rate (%) | Churn Contribution (%) | Geographic Risk Index | Risk Tier |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Germany | 2,509 | 814 | 1,695 | 32.44% | 67.56% | 39.96% | 1.593x | Elevated Risk |
| Spain | 2,477 | 413 | 2,064 | 16.67% | 83.33% | 20.27% | 0.818x | Below Average |
| France | 5,014 | 810 | 4,204 | 16.15% | 83.85% | 39.76% | 0.793x | Below Average |

- **Rate vs. Volume Distinction:** France holds 50.14% of all customers and generates 39.76% of churn volume (810 customers) despite having the lowest churn rate (16.15%). Germany holds 25.09% of customers yet exhibits nearly double the churn rate (32.44%, Risk Index 1.593x), producing the highest churn volume (814 customers; 39.96% of total churn).

---

## 3. Demographic Analysis

### 3.1 Age Group Breakdown
| Age Group | Total Customers | Churned | Churn Rate (%) | Churn Contribution (%) |
| --- | ---: | ---: | ---: | ---: |
| Under 30 (`< 30`) | 1,641 | 124 | 7.56% | 6.09% |
| 30–45 (`30–45`) | 6,248 | 956 | 15.30% | 46.93% |
| 46–60 (`46–60`) | 1,647 | 842 | 51.12% | 41.34% |
| 61+ (`>= 61`) | 464 | 115 | 24.78% | 5.65% |

- Customers aged **46–60** experience the highest churn intensity (51.12%), accounting for 41.34% of all churned customers despite representing only 16.47% of the customer base.
- Customers aged **30–45** represent the largest cohort (62.48% of customers) and the largest absolute churn contribution (46.93%, 956 customers) at a 15.30% churn rate.

### 3.2 Gender & Age Interaction
| Gender | Total Customers | Churned | Churn Rate (%) | Churn Contribution (%) |
| --- | ---: | ---: | ---: | ---: |
| Female | 4,543 | 1,139 | 25.07% | 55.92% |
| Male | 5,457 | 898 | 16.46% | 44.08% |

Across every age bracket, female customers show higher observed churn rates than male customers, peaking in the **Female, 46–60** cohort (57.30% churn rate; 471 churned of 822 customers) versus **Male, 46–60** (44.97%; 371 of 825).

---

## 4. Documented Customer Segmentation

| Dimension | Segment | Rule | Customers | Churned | Churn Rate (%) | Churn Contribution (%) |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| **Credit Score** | Low | `< 580` | 2,362 | 520 | 22.02% | 25.53% |
| **Credit Score** | Medium | `580–699` | 4,490 | 893 | 19.89% | 43.84% |
| **Credit Score** | High | `>= 700` | 3,148 | 624 | 19.82% | 30.63% |
| **Tenure** | New | `0–2 yrs` | 2,496 | 528 | 21.15% | 25.92% |
| **Tenure** | Mid-term | `3–5 yrs` | 3,010 | 625 | 20.76% | 30.68% |
| **Tenure** | Long-term | `6+ yrs` | 4,494 | 884 | 19.67% | 43.40% |
| **Balance** | Zero Balance | `0` | 3,617 | 500 | 13.82% | 24.55% |
| **Balance** | Low Balance | `0 < Balance <= 100,000` | 1,584 | 326 | 20.58% | 16.00% |
| **Balance** | High Balance | `> 100,000` | 4,799 | 1,211 | 25.23% | 59.45% |

### Top Composite Risk Cohorts (Minimum Cohort Size `>= 30`)
1. **Germany | Age 46–60 | High Balance | New**: 72.00% churn (72 / 100 customers; mean balance 126,370.05)
2. **Germany | Age 46–60 | High Balance | Mid-term**: 70.07% churn (96 / 137 customers; mean balance 127,201.05)
3. **Germany | Age 46–60 | High Balance | Long-term**: 67.78% churn (122 / 180 customers; mean balance 128,538.49)
4. **France | Age 46–60 | High Balance | New**: 56.06% churn (37 / 66 customers; mean balance 132,729.94)
5. **Germany | Age 46–60 | Low Balance | Long-term**: 55.56% churn (20 / 36 customers; mean balance 89,517.58)

---

## 5. Engagement & Product Holdings

- **Engagement Drop Indicator (Descriptive):** Inactive members (`4,849` customers) exhibit a **26.85%** churn rate (`1,302` churned), compared with **14.27%** among active members (`5,151` customers, `735` churned) — a **+12.58 percentage point** gap (`1.88x` relative ratio).
- **Credit Card Ownership:** Negligible observed difference (`20.18%` churn with credit card vs. `20.81%` without).
- **Number of Products:**
  - `1 product`: 5,084 customers — 27.71% churn (69.17% of all churn)
  - `2 products`: 4,590 customers — 7.58% churn (lowest churn group)
  - `3 products`: 266 customers — 82.71% churn (220 churned)
  - `4 products`: 60 customers — 100.00% churn (60 churned)
- **Tenure:** Churn rates remain relatively stable across tenure tiers (`21.15%` New, `20.76%` Mid-term, `19.67%` Long-term).

---

## 6. Financial Exposure Analysis

| Financial Metric | Value (Raw Monetary Units) |
| --- | ---: |
| Total Portfolio Balance | 764,858,892.88 |
| Retained Customers Balance | 579,270,798.25 |
| Churned Customers Balance Exposure | 185,588,094.63 (24.26% of total balance) |
| High-Value Criterion | `Balance > 100,000` |
| High-Value Customers | 4,799 (1,211 churned) |
| High-Value Churn Ratio (% of all churned) | 59.45% |
| High-Value Segment Churn Rate | 25.23% |
| High-Value Churned Balance Exposure | 159,489,691.00 |

- **Balance vs. Churn:** Churned customers hold a higher average balance (`91,108.54`, median `109,349.29`) than retained customers (`72,745.30`, median `92,072.68`).
- **Salary vs. Churn:** Estimated salary varies little across churn status (retained mean `99,738.39` vs. churned mean `101,465.68`; churn rate ranges narrowly from `19.87%` to `21.47%` across salary bands).

---

## 7. Data-Driven Retention Priorities

1. **Critical — High-Balance Accounts (`Balance > 100,000`):** Prioritize relationship-manager reviews, especially in Germany where `706` of `1,966` high-balance customers churned (`35.91%`, representing `58.30%` of all high-value churned accounts).
2. **High — Germany Market Diagnostics:** Conduct market-level product, pricing, and service diagnostics to address Germany's `32.44%` churn rate (`1.593x` portfolio average).
3. **High — Age 46–60 Lifecycle Cohort:** Review product fit and proactive retention outreach for customers aged 46–60 (`51.12%` churn rate overall; `57.73%` among high-balance 46–60 customers).
4. **Medium-High — Inactive & Single-Product / Multi-Product Outliers:** Target inactive single-product customers (`36.65%` churn vs. `5.56%` for active two-product customers) and audit accounts holding 3–4 products (`82.71%` and `100.00%` churn) for service friction or mis-selling signals.
