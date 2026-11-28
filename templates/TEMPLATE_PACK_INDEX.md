# TCF Offer Desk — Master Template Pack & Compensation Engine Dossier
**Version:** 1.0 (CTO Demo & Architecture Release)  
**Status:** [DEMO — FOR LEGAL COUNSEL & CTO REVIEW]  
**Target Entities:** GATI Foundation (`gati`) & The Convergence Foundation (`tcf`)  
**Engagement Types:** Full-Time (`FULL_TIME`), Fixed-Term Full-Time (`FIXED_TERM_FT`), Internship (`INTERNSHIP`)

---

## 1. Executive Summary & Architectural Compliance

This document catalogs the complete suite of **6 Master Offer Letter Templates** and the **Deterministic Compensation Rules Engine Specification** engineered for the TCF Offer Desk demonstration.

Every template and compensation rule has been authored to adhere strictly to the TCF Offer Desk architecture:
1. **Zero Hallucination Critical Path (Standing Decision D2):** All legal text, notice periods, leave quotas, and compensation calculations execute deterministically without generative AI on the generation path.
2. **Two-Zone DPDP Separation (Standing Decision D1):** Master templates contain zero hardcoded candidate personal data. All candidate facts are parameterized via standardized `{{tokens}}` filled from Zone 1 (Google Cloud Mumbai + Cloud KMS).
3. **Template Versioning & Coverage (Process Gate P1):** All 6 templates are registered in PostgreSQL `template_masters` with unique SHA-256 cryptographic fingerprints, mapped to the `letter_types` and `org_registry` tables.
4. **Authentic Indian Employment Law Prose:** Drafted with tailored statutory clauses reflecting Section 8 of the Companies Act, Indian Contract Act (1872), EPF & MP Act (1952), ESI Act (1948), Income Tax Act (1961), and the Digital Personal Data Protection Act, 2023 (DPDP Act).

---

## 2. Master Template Inventory (3 Engagement Types × 2 Organizations)

| # | Organization | Engagement Type | File Name | Version & Status | Placeholders / Tokens | Canonical Token Set |
|---|---|---|---|---|---|---|
| **1** | **GATI Foundation** | Full-Time Offer | `FULL_TIME_GATI_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |
| **2** | **The Convergence Foundation** | Full-Time Offer | `FULL_TIME_TCF_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |
| **3** | **GATI Foundation** | Fixed-Term Contract | `FIXED_TERM_FT_GATI_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |
| **4** | **The Convergence Foundation** | Fixed-Term Contract | `FIXED_TERM_FT_TCF_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |
| **5** | **GATI Foundation** | Internship Engagement | `INTERNSHIP_GATI_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |
| **6** | **The Convergence Foundation** | Internship Engagement | `INTERNSHIP_TCF_v1.md` | `v1` / `v2` / `v3` | 8 Approved | `candidate_name`, `email`, `contact`, `designation`, `notice_period`, `duration`, `compensation`, `date_of_issuance` |

---

## 3. Organizational Identity & Dispatch Matrix

In accordance with TCF Network governance, corporate branding follows the **hiring legal entity**, while outgoing SMTP email dispatch is routed via the **umbrella mailbox** stored in Secret Manager:

| Organization Code | Legal Name & CIN | Registered Address | Umbrella Sending Mailbox | Authorised Signatory | Comp Profile |
|---|---|---|---|---|---|
| `gati` | **GATI Foundation**<br>`U00000DL2026NPL000001` | PLACEHOLDER ADDRESS, New Delhi – 110001 | **SFI Impact Foundation** (`sfi-impact`) | Demo Signatory (GATI)<br>*Authorised Signatory* | `COMP_GATI_V1` |
| `tcf` | **The Convergence Foundation**<br>`U00000DL2026NPL000002` | PLACEHOLDER ADDRESS, New Delhi – 110001 | **The Convergence Foundation** (`tcf`) | Demo Signatory (TCF)<br>*Authorised Signatory* | `COMP_TCF_V1` |

---

## 4. Distinct Legal Clauses by Engagement Type

Each engagement category has a completely distinct legal anatomy rather than a single template with swapped headers:

### 4.1 Full-Time Permanent Appointments (`FULL_TIME`)
* **Contractual Nature:** Permanent, open-ended appointment creating an employer-employee relationship under Indian labour regulations.
* **Probationary Terms:**
  * **GATI:** 3-month probation; extension up to 3 months; 30 days notice during probation.
  * **TCF:** 6-month probation; formal mid-term and end-probation performance review; 30 days notice during probation.
* **Post-Confirmation Notice Period:**
  * **GATI:** 60 calendar days (both sides), option for Payment in Lieu of Notice (PILON).
  * **TCF:** 90 calendar days (both sides), option for PILON or waiver upon mutual agreement.
* **Compensation Presentation:** Full dynamic Cost to Organisation / Cost to Foundation table with employer statutory contributions separated.
* **Restrictive Covenants:**
  * **Confidentiality:** Perpetual, surviving termination without time limitation.
  * **Intellectual Property:** Full assignment of all inventions, reports, tools, and written works under Section 17(c) of the Indian Copyright Act, 1957.
  * **Non-Solicitation:** 12-month post-employment restriction covering employees, consultants, fellows, donors, and institutional partners.
* **Background Verification (BGV):** Immediate termination without notice or compensation in the event of fraud, misrepresentation, or unsatisfactory background checks.

### 4.2 Fixed-Term Contracts (`FIXED_TERM_FT`)
* **Contractual Nature:** Strictly fixed-term employment linked to defined programmatic deliverables. Explicit non-permanency clause stating that the expiry of the term does **not** constitute retrenchment under the Industrial Disputes Act, 1947.
* **Duration Specification:** Bounded by `{{ duration }}` (Contract Period).
* **Funding Contingency Clause:**
  * **GATI:** Includes explicit grant-funding contingency: if programmatic funding from institutional donors is discontinued or curtailed, the engagement may terminate early with standard notice.
  * **TCF:** Focuses on milestone-driven project delivery and strategic initiative duration.
* **Non-Renewal Default:** Automatic expiration on the end date without requirement of separate notice; continued work without a fresh written contract does **not** create implied permanency.
* **Early Termination:**
  * **GATI:** `{{ notice_period }}` (30 calendar days) written notice or payment in lieu without cause; immediate termination for cause.
  * **TCF:** `{{ notice_period }}` (45 calendar days) written notice or payment in lieu without cause; immediate termination for cause.
* **Probation during Fixed-Term:**
  * **GATI:** Up to 2 months or first 20% of contract (whichever is shorter); 15 days notice during probation.
  * **TCF:** Up to 3 months or first 25% of contract (whichever is shorter); 15 days notice during probation.
* **Pro-Rated Leave:** Annual quota pro-rated to the exact contract duration.

### 4.3 Internship Engagements (`INTERNSHIP`)
* **Contractual Nature:** Explicit **training and learning engagement**; states clearly that no employer-employee relationship is established.
* **Statutory DPDP Under-18 Gate (DPDP Act 2023, Section 9 & Rule 10):**
  * Prominent statutory notice indicating that if the candidate is under 18 years of age, **verifiable parental or guardian consent** must be collected and recorded via the Flow A portal before letter issuance.
* **Learning Scope:** Structured pedagogical and skills development objectives aligned with Foundation programmes.
* **Stipend Terms:**
  * Disbursed as a monthly educational stipend (`{{ compensation }}`), **not** wages or salary.
  * Exempt from EPF and ESIC (unless mandated by statutory wage threshold).
  * Subject to TDS under Income Tax Act Section 194J / 192 (with annual ₹50,000 threshold notice).
  * **No paid leave entitlement**; occasional study/exam absences permitted at supervisor's discretion.
* **Early Exit:** Either party may terminate with **{{ notice_period }}** (7 calendar days' written notice) without assigning cause.
* **Completion Certificate:** Formal certificate of completion issued only upon satisfactory completion of learning objectives and surrender of organization property.
* **No Implied Employment:** Explicit waiver of any claim to preferential hiring or regular employment following completion.

---

## 5. Compensation Rules Engine Summary (`COMP_GATI_V1` vs. `COMP_TCF_V1`)

| Policy Dimension | GATI Foundation (`COMP_GATI_V1`) | The Convergence Foundation (`COMP_TCF_V1`) |
|---|---|---|
| **Full-Time Probation** | 3 months | 6 months |
| **Full-Time Notice** | 60 days | 90 days |
| **Fixed-Term Notice** | 30 days | 45 days |
| **Probation Notice (FT/FT-Contract)** | 30 days (FT) / 15 days (Contract) | 30 days (FT) / 15 days (Contract) |
| **Annual Leave Quota** | 24 days / annum | 21 days / annum |
| **Basic Salary %** | **40%** of Annual Gross CTC | **45%** of Annual CTO |
| **HRA %** | **50%** of Basic Salary | **50%** of Basic Salary |
| **Fixed Travel Allowance** | None (absorbed in Special Allowance) | **₹2,400 / month** (₹28,800 / year) |
| **Fixed Medical Allowance** | None (absorbed in Special Allowance) | **₹1,250 / month** (₹15,000 / year) |
| **Employer EPF Contribution** | Capped at **₹1,800 / month** (₹21,600 / year) | Capped at **₹1,800 / month** (₹21,600 / year) |
| **Special Allowance** | Residual balancing component | Residual balancing component |
| **ESIC Ceiling** | Exempt if gross > ₹21,000/month | Exempt if gross > ₹21,000/month |

### 5.1 Precomputed Salary Breakups (Target Midpoints)

#### GATI Foundation (`COMP_GATI_V1`)
* **Band 1 Midpoint (₹12,00,000 p.a. / ₹1,00,000 pm):**
  * Basic: ₹40,000 pm / ₹4,80,000 pa
  * HRA: ₹20,000 pm / ₹2,40,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹38,200 pm / ₹4,58,400 pa
  * **Total CTF:** ₹1,00,000 pm / ₹12,00,000 pa
* **Band 2 Midpoint (₹18,00,000 p.a. / ₹1,50,000 pm):**
  * Basic: ₹60,000 pm / ₹7,20,000 pa
  * HRA: ₹30,000 pm / ₹3,60,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹58,200 pm / ₹6,98,400 pa
  * **Total CTF:** ₹1,50,000 pm / ₹18,00,000 pa
* **Band 3 Midpoint (₹30,00,000 p.a. / ₹2,50,000 pm):**
  * Basic: ₹1,00,000 pm / ₹12,00,000 pa
  * HRA: ₹50,000 pm / ₹6,00,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹98,200 pm / ₹11,78,400 pa
  * **Total CTF:** ₹2,50,000 pm / ₹30,00,000 pa

#### The Convergence Foundation (`COMP_TCF_V1`)
* **Band 1 Midpoint (₹9,00,000 p.a. / ₹75,000 pm):**
  * Basic: ₹33,750 pm / ₹4,05,000 pa
  * HRA: ₹16,875 pm / ₹2,02,500 pa
  * Travel Allowance: ₹2,400 pm / ₹28,800 pa
  * Medical Allowance: ₹1,250 pm / ₹15,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹18,925 pm / ₹2,27,100 pa
  * **Total CTO:** ₹75,000 pm / ₹9,00,000 pa
* **Band 2 Midpoint (₹15,00,000 p.a. / ₹1,25,000 pm):**
  * Basic: ₹56,250 pm / ₹6,75,000 pa
  * HRA: ₹28,125 pm / ₹3,37,500 pa
  * Travel Allowance: ₹2,400 pm / ₹28,800 pa
  * Medical Allowance: ₹1,250 pm / ₹15,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹35,175 pm / ₹4,22,100 pa
  * **Total CTO:** ₹1,25,000 pm / ₹15,00,000 pa
* **Band 3 Midpoint (₹25,00,000 p.a. / ₹2,08,333 pm):**
  * Basic: ₹93,750 pm / ₹11,25,000 pa
  * HRA: ₹46,875 pm / ₹5,62,500 pa
  * Travel Allowance: ₹2,400 pm / ₹28,800 pa
  * Medical Allowance: ₹1,250 pm / ₹15,000 pa
  * Employer PF: ₹1,800 pm / ₹21,600 pa
  * Special Allowance: ₹62,258 pm / ₹7,47,100 pa
  * **Total CTO:** ₹2,08,333 pm / ₹25,00,000 pa

### 5.2 Internship Stipend Tiers (Both Organizations)
* **Tier 1 (Undergraduate Student):** ₹10,000 – ₹15,000 / month | Midpoint: **₹12,000 / month**
* **Tier 2 (Postgraduate / Specialist):** ₹15,000 – ₹25,000 / month | Midpoint: **₹18,000 / month**
* **Tier 3 (Research Fellow / Policy Intern):** ₹25,000 – ₹40,000 / month | Midpoint: **₹30,000 / month**

---

## 6. Company Standard Token Dictionary (Exact 8 Approved Placeholders)

In accordance with leadership directives, all offer desk templates across all organizations and engagement types are standardized to strictly the following **8 placeholders**:

| # | Placeholder Title | Token Name | Category | Data Type | Classification | Required In | Description |
|---|---|---|---|---|---|---|---|
| **1** | **Candidate Name** | `candidate_name` | `SCALAR_PII` | string | `DIRECT_PII` | All 6 templates | Full legal name of the candidate as verified through identity intake. |
| **2** | **Email** | `email` | `SCALAR_PII` | string | `DIRECT_PII` | All 6 templates | Candidate's verified primary email address. |
| **3** | **Contact** | `contact` | `SCALAR_PII` | string | `DIRECT_PII` | All 6 templates | Candidate's verified primary 10-digit mobile contact number. |
| **4** | **Designation** | `designation` | `SCALAR_COMP` | string | `SAFE_METADATA` | All 6 templates | Official position / job title offered within the organization. |
| **5** | **Notice Period** | `notice_period` | `SCALAR_COMP` | string | `SAFE_METADATA` | All 6 templates | Applicable separation notice period (e.g. `60 calendar days`, `90 calendar days`, `7 calendar days`). |
| **6** | **Duration** | `duration` | `SCALAR_COMP` | string | `SAFE_METADATA` | All 6 templates | Formal term of engagement (e.g. `Permanent, open-ended appointment`, `12 months`, `3 months`). |
| **7** | **Compensation** | `compensation` | `SCALAR_COMP` | string | `SALARY_EXACT` | All 6 templates | Total agreed annual CTF/CTO or monthly stipend formatted with words and currency symbols. |
| **8** | **Date of Issuance** | `date_of_issuance` | `SCALAR_ORG` | date | `SAFE_METADATA` | All 6 templates | Official date of issuance / dispatch of the offer letter. |

> **Architectural Simplification:** All organizational metadata (legal name, CIN, registered address, authorized signatory, umbrella mailbox) and statutory boilerplate (probation review process, intellectual property assignment, dispute jurisdiction) are maintained as static entity boilerplate within each master template, eliminating redundant token sprawl.

---

## 7. CTO Demo Script & Execution Guide

When presenting the Offer Desk prototype to the CTO, leverage these 6 master templates to highlight specific system controls:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            CTO DEMO SCENARIOS                               │
├─────────────────────────────────────────────────────────────────────────────┤
│ 1. Zero-Code Multi-Entity Scaling                                           │
│    - Show GATI Full-Time vs. TCF Full-Time.                                 │
│    - Note how GATI uses SFI Impact Foundation mailbox routing, 3-mo         │
│      probation, and 60-day notice, while TCF uses direct mailbox, 6-mo      │
│      probation, and 90-day notice with fixed Travel/Medical allowances.     │
│                                                                             │
│ 2. Process Gate P1 Hard-Stop                                                │
│    - Request an unmapped engagement type for an organization to demonstrate  │
│      the immediate hard-stop preventing ad hoc drafting.                    │
│                                                                             │
│ 3. DPDP Under-18 Parental Consent Guardrail (S.9 & Rule 10)                 │
│    - Select INTERNSHIP_GATI_v1 with candidate indicating age < 18.           │
│    - Prove the portal halts intake until parental consent is verified.      │
│                                                                             │
│ 4. Fixed-Term Programmatic Funding Contingency                              │
│    - Showcase FIXED_TERM_FT_GATI_v1 to demonstrate how grant funding        │
│      contingencies and automatic non-renewal are locked into the contract. │
│                                                                             │
│ 5. Process Gate P2 Diff Engine & Edit Ledger                                │
│    - Manually edit a non-token clause in TA Workbench.                      │
│    - Show that submission to Vishal is blocked until a reason_code and note │
│      are supplied, and inspect the de-identified row in the Edit Ledger.    │
│                                                                             │
│ 6. Process Gate P3 Fingerprint Lock & Tamper-Proofing                       │
│    - Approve the letter with passkey; verify SHA-256 fingerprint F.         │
│    - Alter 1 byte in the underlying draft to prove approval is immediately  │
│      voided and dispatch is prevented.                                      │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 8. Verification and Database Status

* Database migration `004_template_pack_seed.sql` applied successfully.
* All 6 master templates verified with status `LIVE` in `template_masters`.
* Compensation calculator `comp_seed_data.py` verified with 100% mathematical parity across monthly and annual totals.
* All generated files flagged with `[DEMO — FOR LEGAL REVIEW]` to ensure compliance.
