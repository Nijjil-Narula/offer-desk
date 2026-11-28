# Compensation Rules — GATI Foundation
**Profile ID:** COMP_GATI_V1  
**Version:** 1.0  
**Status:** [DEMO — FOR LEGAL / FINANCE REVIEW]

---

## A. Policy Parameters

### A1. Engagement Types & Employment Terms

| Parameter | Full-Time (Permanent) | Fixed-Term Contract | Internship |
|---|---|---|---|
| Probation Period | 3 months | 2 months **or** first 20% of contract duration, whichever is **shorter** | Not applicable |
| Notice Period (post-probation) | 60 days | 30 days | 7 days |
| Notice Period (during probation) | 30 days (standard) | 15 days | 7 days |
| Annual Leave Entitlement | 24 days / year | 24 days / year, **pro-rated** to contract duration | Nil (no paid leave) |
| Compensation Vehicle | CTC salary breakup | CTC salary breakup (pro-rated for partial year) | Monthly stipend |

> **Probation cap rule (Fixed-Term):** `probation_months = min(2, floor(contract_duration_months × 0.20))`  
> Minimum probation = 1 month if the above formula yields 0.

---

### A2. Statutory Deductions

| Item | Rule |
|---|---|
| **Provident Fund (PF)** | Employer contribution capped at **₹1,800/month** (12% of ₹15,000 statutory wage cap). Employee deduction mirrors employer contribution. If employee's Basic > ₹15,000, PF is shown on a voluntary basis; the statutory cap still applies to the employer share shown in the CTC breakup. |
| **ESIC** | **Not applicable** if monthly gross CTC > ₹21,000. For employees at or below that threshold, ESIC applies at standard rates. |

---

### A3. Salary Band Structure — COMP_GATI_V1

**Component formula (all bands):**

| Component | Rule |
|---|---|
| Basic Salary | 40% of monthly gross CTC |
| HRA | 50% of Basic Salary |
| Employer PF | min(12% of Basic, ₹1,800) |
| Special Allowance | Monthly gross CTC − Basic − HRA − Employer PF |
| **CTC Total (monthly)** | Basic + HRA + Employer PF + Special Allowance = Monthly Gross CTC |

> **Note:** "Gross CTC" here means the full employer cost per month. Special Allowance absorbs any residual to make the total exact.

#### Band Definitions

| Band | CTC Range | Target Midpoint |
|---|---|---|
| Band 1 | ₹10 L – ₹15 L p.a. | ₹12 L p.a. |
| Band 2 | ₹15 L – ₹25 L p.a. | ₹18 L p.a. |
| Band 3 | ₹25 L – ₹40 L p.a. | ₹30 L p.a. |

#### Sample CTC Breakup — Band 1 Midpoint (₹12,00,000 p.a. / ₹1,00,000/month)

| Component | Monthly (₹) | Annual (₹) | Notes |
|---|---|---|---|
| Basic Salary | 40,000 | 4,80,000 | 40% of gross |
| HRA | 20,000 | 2,40,000 | 50% of Basic |
| Employer PF | 1,800 | 21,600 | Capped at ₹1,800/month |
| Special Allowance | 38,200 | 4,58,400 | Residual |
| **Total CTC** | **1,00,000** | **12,00,000** | |

#### Sample CTC Breakup — Band 2 Midpoint (₹18,00,000 p.a. / ₹1,50,000/month)

| Component | Monthly (₹) | Annual (₹) | Notes |
|---|---|---|---|
| Basic Salary | 60,000 | 7,20,000 | 40% of gross |
| HRA | 30,000 | 3,60,000 | 50% of Basic |
| Employer PF | 1,800 | 21,600 | Capped at ₹1,800/month |
| Special Allowance | 58,200 | 6,98,400 | Residual |
| **Total CTC** | **1,50,000** | **18,00,000** | |

#### Sample CTC Breakup — Band 3 Midpoint (₹30,00,000 p.a. / ₹2,50,000/month)

| Component | Monthly (₹) | Annual (₹) | Notes |
|---|---|---|---|
| Basic Salary | 1,00,000 | 12,00,000 | 40% of gross |
| HRA | 50,000 | 6,00,000 | 50% of Basic |
| Employer PF | 1,800 | 21,600 | Capped at ₹1,800/month |
| Special Allowance | 98,200 | 11,78,400 | Residual |
| **Total CTC** | **2,50,000** | **30,00,000** | |

---

## B. Stipend Rules (Internship)

> Stipend bands are **identical** across GATI and TCF.

| Tier | Profile | Duration | Stipend Range | Midpoint |
|---|---|---|---|---|
| Tier 1 | UG student | 1–3 months | ₹10,000–₹15,000/month | ₹12,000/month |
| Tier 2 | PG student / domain-specific | 3–6 months | ₹15,000–₹25,000/month | ₹18,000/month |
| Tier 3 | Specialist / Research intern | 6–12 months | ₹25,000–₹40,000/month | ₹30,000/month |

**TDS on Stipend:**  
- TDS is deducted at source if the annualised stipend exceeds **₹50,000/year**.  
- Monthly threshold: ₹4,167/month (= ₹50,000 ÷ 12; rounded).  
- All three midpoint tiers (₹12,000, ₹18,000, ₹30,000) exceed this threshold → TDS applies at applicable slab rate.  
- No PF deduction unless mandated by statute.  
- No ESIC for interns.

---

## C. Rules Engine Logic — COMP_GATI_V1

### Rule 1 — Select Compensation Profile

```
INPUT: org_id, engagement_type, annual_ctc (integer, paise-precise or rounded to nearest rupee)

IF org_id == "GATI":
    profile = COMP_GATI_V1
    IF engagement_type == "INTERNSHIP":
        → go to Stipend Rules (Section B)
    ELSE:
        → continue to Rule 2
ELSE:
    ERROR: wrong profile file; use COMP_TCF_V1
```

### Rule 2 — Compute Monthly Components

```
monthly_gross = annual_ctc / 12   # float; round to nearest integer rupee at end

basic_monthly     = round(monthly_gross * 0.40)
hra_monthly       = round(basic_monthly * 0.50)
employer_pf       = min(round(basic_monthly * 0.12), 1800)   # Rule 3 handles cap
special_allowance = monthly_gross - basic_monthly - hra_monthly - employer_pf
# special_allowance absorbs rounding residual; must be ≥ 0
IF special_allowance < 0:
    RAISE ValueError("CTC structure yields negative Special Allowance — check inputs")
```

> **Rounding convention:** Each component is rounded to the nearest whole rupee **individually**. Special Allowance is computed last as the residual and therefore carries all rounding remainder; it is never independently rounded.

### Rule 3 — PF Cap Application

```
pf_uncapped = round(basic_monthly * 0.12)
employer_pf = min(pf_uncapped, 1800)
employee_pf = employer_pf   # employee mirrors employer contribution in CTC display

IF basic_monthly > 15000:
    pf_note = "Voluntary PF — employee Basic exceeds statutory wage cap. Employer PF capped at ₹1,800/month."
ELSE:
    pf_note = "Statutory PF applicable."
```

### Rule 4 — ESIC Applicability

```
monthly_gross_for_esic = annual_ctc / 12

IF monthly_gross_for_esic > 21000:
    esic_applicable = False
    esic_note = "ESIC not applicable — monthly gross exceeds ₹21,000."
ELSE:
    esic_applicable = True
    esic_note = "ESIC applicable at standard rates."
```

> At Band 1 midpoint (₹1,00,000/month) ESIC is not applicable. For any CTC at or below ₹2,52,000 p.a. (₹21,000/month), ESIC applies.

### Rule 5 — Pro-Ration of Leave (Fixed-Term)

```
# Full entitlement = 24 days / year
ANNUAL_LEAVE_FULL = 24

IF engagement_type == "FIXED_TERM":
    contract_months = (contract_end_date - joining_date).months  # integer
    leave_entitlement_days = round((contract_months / 12) * ANNUAL_LEAVE_FULL)
    leave_entitlement_days = max(leave_entitlement_days, 1)   # minimum 1 day
ELSE:
    leave_entitlement_days = ANNUAL_LEAVE_FULL
```

### Rule 6 — Stipend TDS Trigger

```
STIPEND_TDS_THRESHOLD_ANNUAL = 50000
STIPEND_TDS_THRESHOLD_MONTHLY = round(50000 / 12)  # = 4167

IF engagement_type == "INTERNSHIP":
    annual_stipend = monthly_stipend * contract_duration_months
    IF annual_stipend > STIPEND_TDS_THRESHOLD_ANNUAL:
        tds_applicable = True
    ELSE:
        tds_applicable = False
```

### Rule 7 — Build comp_rows Output Array

```
comp_rows = [
    {
        "component":   "Basic Salary",
        "monthly_inr": basic_monthly,
        "annual_inr":  basic_monthly * 12,
        "is_total":    False
    },
    {
        "component":   "House Rent Allowance (HRA)",
        "monthly_inr": hra_monthly,
        "annual_inr":  hra_monthly * 12,
        "is_total":    False
    },
    {
        "component":   "Employer Provident Fund Contribution",
        "monthly_inr": employer_pf,
        "annual_inr":  employer_pf * 12,
        "is_total":    False
    },
    {
        "component":   "Special Allowance",
        "monthly_inr": special_allowance,
        "annual_inr":  special_allowance * 12,
        "is_total":    False
    },
    {
        "component":   "Total Cost to Company (CTC)",
        "monthly_inr": basic_monthly + hra_monthly + employer_pf + special_allowance,
        "annual_inr":  (basic_monthly + hra_monthly + employer_pf + special_allowance) * 12,
        "is_total":    True
    }
]

# Integrity check
ASSERT comp_rows[-1]["monthly_inr"] == round(annual_ctc / 12)
ASSERT comp_rows[-1]["annual_inr"]  == comp_rows[-1]["monthly_inr"] * 12
# Note: annual_inr of total row = monthly × 12; this may differ from annual_ctc input
# by up to ₹11 due to rounding. Acceptable; offer letter displays the total row value.
```

### Rule 8 — Derive annual_ctc_formatted and annual_ctc_words

```
# Use total row annual_inr as the canonical figure
ctc_annual = comp_rows[-1]["annual_inr"]

# Format: Indian number system with ₹ prefix and "p.a." suffix
annual_ctc_formatted = format_inr(ctc_annual) + " p.a."
# e.g. ₹12,00,000 p.a.

annual_ctc_words = inr_to_words(ctc_annual) + " only"
# e.g. "Rupees Twelve Lakhs only"

FUNCTION format_inr(n):
    # Groups: last 3 digits, then pairs from right
    # 1200000 → "12,00,000"

FUNCTION inr_to_words(n):
    # Crore / Lakh / Thousand / Hundred layer decomposition
    # Must handle: crores, lakhs, thousands, hundreds, tens, units
```

---

## D. Standard Company Offer Letter Placeholders (8 Approved Placeholders)

In accordance with leadership directives, all GATI Foundation offer letters strictly use only the following **8 standardized placeholders**:

| # | Placeholder | Token Identifier | Type | Description & Policy Mapping |
|---|---|---|---|---|
| 1 | **Candidate Name** | `{{ candidate_name }}` | String (PII) | Full legal name of the candidate as confirmed via identity documents. |
| 2 | **Email** | `{{ email }}` | String (PII) | Verified primary email address of the candidate. |
| 3 | **Contact** | `{{ contact }}` | String (PII) | Verified primary 10-digit mobile phone number of the candidate. |
| 4 | **Designation** | `{{ designation }}` | String | Official position / job title offered within the Foundation. |
| 5 | **Notice Period** | `{{ notice_period }}` | String | Applicable separation notice period (e.g., `60 calendar days` for Full-Time; `30 calendar days` for Fixed-Term; `7 calendar days` for Internship). |
| 6 | **Duration** | `{{ duration }}` | String | Formal term of engagement (e.g., `Permanent, open-ended appointment` for Full-Time; `12 months` for Fixed-Term; `3 months` for Internship). |
| 7 | **Compensation** | `{{ compensation }}` | String | Total agreed annual CTF or monthly stipend formatted with currency and words (e.g., `INR 18,00,000 p.a. (Rupees Eighteen Lakh only)` for Full-Time; `INR 18,000 per month (gross)` for Internship). |
| 8 | **Date of Issuance** | `{{ date_of_issuance }}` | Date | Official date on which the offer letter is issued and dispatched (e.g., `25 November 2026`). |

*All organizational identifiers (legal name, CIN, registered address, authorized signatory, umbrella mailbox) and standard employment policy terms are static boilerplate per entity, eliminating redundant tokens.*

---

*End of COMP_GATI_V1 Rules Document*
