"""
Compensation Seed Data and Deterministic Calculator for TCF Offer Desk.

Profiles:
- COMP_GATI_V1 (GATI Foundation)
- COMP_TCF_V1 (The Convergence Foundation)

Provides static precomputed midpoints for demo tests, policy parameters,
and pure-Python functions to generate exact comp_rows for any CTC amount.
"""

from typing import Any, Dict, List, Optional


GATI_POLICY: Dict[str, Any] = {
    "profile_id": "COMP_GATI_V1",
    "org_id": "gati",
    "org_name": "GATI Foundation",
    "full_time": {
        "probation_months": 3,
        "notice_period_days": 60,
        "probation_notice_days": 30,
        "leave_entitlement_days": 24,
    },
    "fixed_term": {
        "probation_months": 2,  # or 20% of contract duration
        "notice_period_days": 30,
        "probation_notice_days": 15,
        "leave_entitlement_days": 24,  # pro-rated to duration
    },
    "internship": {
        "notice_period_days": 7,
        "leave_entitlement_days": 0,
    },
    "pf_statutory_cap_monthly": 1800,
    "pf_statutory_cap_annual": 21600,
    "esic_threshold_monthly": 21000,
    "salary_bands": {
        "Band 1": {"min": 1000000, "max": 1500000, "midpoint": 1200000, "label": "10-15 L"},
        "Band 2": {"min": 1500000, "max": 2500000, "midpoint": 1800000, "label": "15-25 L"},
        "Band 3": {"min": 2500000, "max": 4000000, "midpoint": 3000000, "label": "25-40 L"},
    },
}

TCF_POLICY: Dict[str, Any] = {
    "profile_id": "COMP_TCF_V1",
    "org_id": "tcf",
    "org_name": "The Convergence Foundation",
    "full_time": {
        "probation_months": 6,
        "notice_period_days": 90,
        "probation_notice_days": 30,
        "leave_entitlement_days": 21,
    },
    "fixed_term": {
        "probation_months": 3,  # or 25% of contract duration
        "notice_period_days": 45,
        "probation_notice_days": 15,
        "leave_entitlement_days": 21,  # pro-rated to duration
    },
    "internship": {
        "notice_period_days": 7,
        "leave_entitlement_days": 0,
    },
    "pf_statutory_cap_monthly": 1800,
    "pf_statutory_cap_annual": 21600,
    "esic_threshold_monthly": 21000,
    "fixed_allowances": {
        "travel_monthly": 2400,
        "travel_annual": 28800,
        "medical_monthly": 1250,
        "medical_annual": 15000,
    },
    "salary_bands": {
        "Band 1": {"min": 600000, "max": 1200000, "midpoint": 900000, "label": "6-12 L"},
        "Band 2": {"min": 1200000, "max": 2000000, "midpoint": 1500000, "label": "12-20 L"},
        "Band 3": {"min": 2000000, "max": 3500000, "midpoint": 2500000, "label": "20-35 L"},
    },
}

INTERNSHIP_STIPEND_TIERS: Dict[str, Dict[str, Any]] = {
    "Tier 1": {
        "profile": "Undergraduate Student",
        "duration_min_months": 1,
        "duration_max_months": 3,
        "min_stipend": 10000,
        "max_stipend": 15000,
        "midpoint": 12000,
        "midpoint_formatted": "12,000",
    },
    "Tier 2": {
        "profile": "Postgraduate / Domain Specialist",
        "duration_min_months": 3,
        "duration_max_months": 6,
        "min_stipend": 15000,
        "max_stipend": 25000,
        "midpoint": 18000,
        "midpoint_formatted": "18,000",
    },
    "Tier 3": {
        "profile": "Research Fellow / Policy Intern",
        "duration_min_months": 6,
        "duration_max_months": 12,
        "min_stipend": 25000,
        "max_stipend": 40000,
        "midpoint": 30000,
        "midpoint_formatted": "30,000",
    },
}

# -------------------------------------------------------------------------
# Company Standard Placeholders (Exact 8 Approved Placeholders)
# -------------------------------------------------------------------------
COMPANY_PLACEHOLDERS: Dict[str, str] = {
    "Candidate Name": "candidate_name",
    "Email": "email",
    "Contact": "contact",
    "Designation": "designation",
    "Notice Period": "notice_period",
    "Duration": "duration",
    "Compensation": "compensation",
    "Date of Issuance": "date_of_issuance",
}

APPROVED_TOKENS: List[str] = [
    "candidate_name",
    "email",
    "contact",
    "designation",
    "notice_period",
    "duration",
    "compensation",
    "date_of_issuance",
]


def inr_format(val: int | float | None) -> str:
    """Format integers using Indian numbering comma grouping."""
    if val is None:
        return "-"
    n = int(round(val))
    sign = "-" if n < 0 else ""
    s = str(abs(n))
    if len(s) <= 3:
        return sign + s
    head, tail = s[:-3], s[-3:]
    parts = []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return sign + ",".join(parts + [tail])


def number_to_words_inr(n: int) -> str:
    """Convert integer to Indian rupee words (up to Crore)."""
    units = ["", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine",
             "Ten", "Eleven", "Twelve", "Thirteen", "Fourteen", "Fifteen", "Sixteen",
             "Seventeen", "Eighteen", "Nineteen"]
    tens = ["", "", "Twenty", "Thirty", "Forty", "Fifty", "Sixty", "Seventy", "Eighty", "Ninety"]

    def _two_digits(num: int) -> str:
        if num < 20:
            return units[num]
        return (tens[num // 10] + (" " + units[num % 10] if num % 10 != 0 else "")).strip()

    def _three_digits(num: int) -> str:
        h = num // 100
        rem = num % 100
        res = ""
        if h > 0:
            res += units[h] + " Hundred"
            if rem > 0:
                res += " and "
        if rem > 0:
            res += _two_digits(rem)
        return res.strip()

    if n == 0:
        return "Zero"

    crore = n // 10000000
    n %= 10000000
    lakh = n // 100000
    n %= 100000
    thousand = n // 1000
    rem = n % 1000

    parts = []
    if crore > 0:
        parts.append(_two_digits(crore) + " Crore")
    if lakh > 0:
        parts.append(_two_digits(lakh) + " Lakh")
    if thousand > 0:
        parts.append(_two_digits(thousand) + " Thousand")
    if rem > 0:
        parts.append(_three_digits(rem))

    return " ".join(parts).strip()


def calculate_comp_gati(annual_ctc: int) -> List[Dict[str, Any]]:
    """
    Calculate compensation rows for GATI Foundation (COMP_GATI_V1).
    Basic: 40% of CTC
    HRA: 50% of Basic
    Employer PF: capped at 1,800/month (21,600/year)
    Special Allowance: remainder
    """
    annual_basic = int(round(annual_ctc * 0.40))
    annual_hra = int(round(annual_basic * 0.50))
    annual_pf = 21600 if annual_basic >= 180000 else int(round(annual_basic * 0.12))
    annual_special = annual_ctc - (annual_basic + annual_hra + annual_pf)

    monthly_basic = int(round(annual_basic / 12))
    monthly_hra = int(round(annual_hra / 12))
    monthly_pf = int(round(annual_pf / 12))
    monthly_ctc = int(round(annual_ctc / 12))
    monthly_special = monthly_ctc - (monthly_basic + monthly_hra + monthly_pf)

    return [
        {"component": "Basic Salary", "monthly_inr": inr_format(monthly_basic), "annual_inr": inr_format(annual_basic), "is_total": False},
        {"component": "House Rent Allowance (HRA)", "monthly_inr": inr_format(monthly_hra), "annual_inr": inr_format(annual_hra), "is_total": False},
        {"component": "Employer Provident Fund (EPF)", "monthly_inr": inr_format(monthly_pf), "annual_inr": inr_format(annual_pf), "is_total": False},
        {"component": "Special Allowance", "monthly_inr": inr_format(monthly_special), "annual_inr": inr_format(annual_special), "is_total": False},
        {"component": "Total Cost to the Foundation (CTF)", "monthly_inr": inr_format(monthly_ctc), "annual_inr": inr_format(annual_ctc), "is_total": True},
    ]


def calculate_comp_tcf(annual_ctc: int) -> List[Dict[str, Any]]:
    """
    Calculate compensation rows for The Convergence Foundation (COMP_TCF_V1).
    Basic: 45% of CTO
    HRA: 50% of Basic
    Travel Allowance: fixed 2,400/month (28,800/year)
    Medical Allowance: fixed 1,250/month (15,000/year)
    Employer PF: capped at 1,800/month (21,600/year)
    Special Allowance: remainder
    """
    annual_basic = int(round(annual_ctc * 0.45))
    annual_hra = int(round(annual_basic * 0.50))
    annual_travel = 28800
    annual_medical = 15000
    annual_pf = 21600 if annual_basic >= 180000 else int(round(annual_basic * 0.12))
    annual_special = annual_ctc - (annual_basic + annual_hra + annual_travel + annual_medical + annual_pf)

    monthly_basic = int(round(annual_basic / 12))
    monthly_hra = int(round(annual_hra / 12))
    monthly_travel = 2400
    monthly_medical = 1250
    monthly_pf = int(round(annual_pf / 12))
    monthly_ctc = int(round(annual_ctc / 12))
    monthly_special = monthly_ctc - (monthly_basic + monthly_hra + monthly_travel + monthly_medical + monthly_pf)

    return [
        {"component": "Basic Salary", "monthly_inr": inr_format(monthly_basic), "annual_inr": inr_format(annual_basic), "is_total": False},
        {"component": "House Rent Allowance (HRA)", "monthly_inr": inr_format(monthly_hra), "annual_inr": inr_format(annual_hra), "is_total": False},
        {"component": "Travel Allowance", "monthly_inr": inr_format(monthly_travel), "annual_inr": inr_format(annual_travel), "is_total": False},
        {"component": "Medical Allowance", "monthly_inr": inr_format(monthly_medical), "annual_inr": inr_format(annual_medical), "is_total": False},
        {"component": "Employer Provident Fund (EPF)", "monthly_inr": inr_format(monthly_pf), "annual_inr": inr_format(annual_pf), "is_total": False},
        {"component": "Special Allowance", "monthly_inr": inr_format(monthly_special), "annual_inr": inr_format(annual_special), "is_total": False},
        {"component": "Total Cost to Organisation (CTO)", "monthly_inr": inr_format(monthly_ctc), "annual_inr": inr_format(annual_ctc), "is_total": True},
    ]


# Precomputed midpoints for demo testing
SAMPLE_COMP_ROWS: Dict[str, List[Dict[str, Any]]] = {
    "GATI_FT_BAND1_12L": calculate_comp_gati(1200000),
    "GATI_FT_BAND2_18L": calculate_comp_gati(1800000),
    "GATI_FT_BAND3_30L": calculate_comp_gati(3000000),
    "TCF_FT_BAND1_9L": calculate_comp_tcf(900000),
    "TCF_FT_BAND2_15L": calculate_comp_tcf(1500000),
    "TCF_FT_BAND3_25L": calculate_comp_tcf(2500000),
}


def build_placeholder_values(
    org_id: str,
    letter_type: str,
    *,
    candidate_name: str,
    email: str,
    contact: str,
    designation: str,
    date_of_issuance: str,
    annual_ctc: Optional[int] = None,
    stipend_monthly: Optional[int] = None,
    duration_months: Optional[int] = None,
) -> Dict[str, str]:
    """Emit the exact 8 company-mandated placeholder values for an offer letter."""
    policy = GATI_POLICY if org_id.lower() == "gati" else TCF_POLICY

    # 1. Notice Period
    if letter_type == "FULL_TIME":
        notice_days = policy["full_time"]["notice_period_days"]
        notice_period = f"{notice_days} calendar days"
        duration = "Permanent, open-ended appointment"
    elif letter_type == "FIXED_TERM_FT":
        notice_days = policy["fixed_term"]["notice_period_days"]
        notice_period = f"{notice_days} calendar days"
        m = duration_months or 12
        duration = f"{m} month" if m == 1 else f"{m} months"
    else:  # INTERNSHIP
        notice_days = policy["internship"]["notice_period_days"]
        notice_period = f"{notice_days} calendar days"
        m = duration_months or 3
        duration = f"{m} month" if m == 1 else f"{m} months"

    # 2. Compensation
    if letter_type == "INTERNSHIP":
        amt = stipend_monthly or 18000
        compensation = f"INR {inr_format(amt)} per month (gross)"
    else:
        ctc = annual_ctc or (1800000 if org_id.lower() == "gati" else 1500000)
        words = number_to_words_inr(ctc)
        label = "CTF" if org_id.lower() == "gati" else "CTO"
        compensation = f"INR {inr_format(ctc)} p.a. (Rupees {words} only) [{label}]"

    payload = {
        "candidate_name": candidate_name,
        "email": email,
        "contact": contact,
        "designation": designation,
        "notice_period": notice_period,
        "duration": duration,
        "compensation": compensation,
        "date_of_issuance": date_of_issuance,
    }
    assert set(payload.keys()) == set(APPROVED_TOKENS), "Mismatch with company approved tokens"
    return payload


# Demo sample payloads for all 6 template combinations
SAMPLE_PLACEHOLDERS: Dict[str, Dict[str, str]] = {
    "GATI_FULL_TIME": build_placeholder_values(
        "gati", "FULL_TIME",
        candidate_name="Asha Verma", email="asha.verma@example.com", contact="9876543210",
        designation="Programme Associate", date_of_issuance="25 November 2026", annual_ctc=1800000),
    "TCF_FULL_TIME": build_placeholder_values(
        "tcf", "FULL_TIME",
        candidate_name="Rohan Sharma", email="rohan.sharma@example.com", contact="9876543211",
        designation="Senior Associate", date_of_issuance="25 November 2026", annual_ctc=1500000),
    "GATI_FIXED_TERM": build_placeholder_values(
        "gati", "FIXED_TERM_FT",
        candidate_name="Vikram Mehta", email="vikram.mehta@example.com", contact="9876543212",
        designation="Project Consultant", date_of_issuance="25 November 2026", annual_ctc=1200000, duration_months=12),
    "TCF_FIXED_TERM": build_placeholder_values(
        "tcf", "FIXED_TERM_FT",
        candidate_name="Pooja Patel", email="pooja.patel@example.com", contact="9876543213",
        designation="Strategic Initiative Lead", date_of_issuance="25 November 2026", annual_ctc=1500000, duration_months=12),
    "GATI_INTERNSHIP": build_placeholder_values(
        "gati", "INTERNSHIP",
        candidate_name="Ananya Singh", email="ananya.singh@example.com", contact="9876543214",
        designation="Research Intern", date_of_issuance="25 November 2026", stipend_monthly=18000, duration_months=3),
    "TCF_INTERNSHIP": build_placeholder_values(
        "tcf", "INTERNSHIP",
        candidate_name="Aditya Nair", email="aditya.nair@example.com", contact="9876543215",
        designation="Policy Fellow Intern", date_of_issuance="25 November 2026", stipend_monthly=18000, duration_months=3),
}


if __name__ == "__main__":
    print("=== GATI 18L Midpoint ===")
    for row in SAMPLE_COMP_ROWS["GATI_FT_BAND2_18L"]:
        print(f"  {row['component']}: {row['monthly_inr']} / {row['annual_inr']}")

    print("\n=== TCF 15L Midpoint ===")
    for row in SAMPLE_COMP_ROWS["TCF_FT_BAND2_15L"]:
        print(f"  {row['component']}: {row['monthly_inr']} / {row['annual_inr']}")

    print("\n=== Company Approved 8 Placeholders (Sample GATI Full-Time) ===")
    for k, v in SAMPLE_PLACEHOLDERS["GATI_FULL_TIME"].items():
        print(f"  {COMPANY_PLACEHOLDERS.get(k, k)}: {v}")
