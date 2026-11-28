"""Deterministic Rules Engine. No AI, no network, no database: pure functions that turn
(organisation, letter type, a few numbers) into the exact figures and terms that go into a letter.

Policy values come from templates/comp_rules_GATI_v1.md and comp_rules_TCF_v1.md (DEMO policy, for
finance/legal review). templates/comp_seed_data.py is the user's own reference implementation; the
Phase 5 check compares this module against it.

Rounding convention (ANNUAL-FIRST, same as comp_seed_data.py and the TCF spec):
  * every annual component is computed from the agreed annual CTC, Special Allowance is the residual,
    so the annual column ALWAYS sums to the agreed CTC exactly and the letter states the agreed figure;
  * the monthly column is computed the same way from round(CTC / 12), again with Special Allowance as
    the residual, so the monthly column sums to the monthly total exactly;
  * monthly x 12 can therefore differ from the annual figure by a few rupees on some rows (rounding).
    The GATI spec text (Rule 7) says annual = monthly x 12 instead; that would change the stated CTC
    (e.g. TCF 25,00,000 would become 24,99,996), so it is NOT used. Flagged for finance review."""
from __future__ import annotations

import calendar
from dataclasses import dataclass, field
from datetime import date, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

IST = timezone(timedelta(hours=5, minutes=30))        # India has no daylight saving: a fixed offset is exact
LETTER_TYPES = ("FULL_TIME", "FIXED_TERM_FT", "INTERNSHIP")
MAX_CTC = 100_000_000                                   # Rs 10 crore: anything above is almost certainly a typo
MAX_STIPEND = 200_000
FIXED_TERM_MONTHS = (1, 60)
INTERNSHIP_MONTHS = (1, 12)
PF_CAP_MONTHLY = 1800
PF_CAP_ANNUAL = 21600
ESIC_THRESHOLD_MONTHLY = 21000


class RuleViolation(ValueError):
    """The inputs break a policy rule. The message is safe to show to staff (it never contains personal data)."""


@dataclass(frozen=True)
class OrgPolicy:
    profile_id: str
    basic_pct: Decimal
    hra_pct_of_basic: Decimal
    fixed_allowances: tuple            # ((label, monthly, annual), ...) placed between HRA and EPF
    total_label: str
    pf_label: str
    full_time: dict
    fixed_term: dict
    bands: dict                        # label -> (min, max, midpoint)
    fixed_term_probation_pct: Decimal
    fixed_term_probation_cap: int


POLICIES: dict[str, OrgPolicy] = {
    "gati": OrgPolicy(
        profile_id="COMP_GATI_V1", basic_pct=Decimal("0.40"), hra_pct_of_basic=Decimal("0.50"),
        fixed_allowances=(), total_label="Total Cost to the Foundation (CTF)",
        pf_label="Employer Provident Fund (EPF)",
        full_time={"probation_months": 3, "notice_period_days": 60, "leave_entitlement_days": 24},
        fixed_term={"notice_period_days": 30, "leave_days_per_year": 24},
        bands={"Band 1": (1_000_000, 1_500_000, 1_200_000), "Band 2": (1_500_000, 2_500_000, 1_800_000),
               "Band 3": (2_500_000, 4_000_000, 3_000_000)},
        fixed_term_probation_pct=Decimal("0.20"), fixed_term_probation_cap=2),
    "tcf": OrgPolicy(
        profile_id="COMP_TCF_V1", basic_pct=Decimal("0.45"), hra_pct_of_basic=Decimal("0.50"),
        fixed_allowances=(("Travel Allowance", 2400, 28800), ("Medical Allowance", 1250, 15000)),
        total_label="Total Cost to Organisation (CTO)", pf_label="Employer Provident Fund (EPF)",
        full_time={"probation_months": 6, "notice_period_days": 90, "leave_entitlement_days": 21},
        fixed_term={"notice_period_days": 45, "leave_days_per_year": 21},
        bands={"Band 1": (600_000, 1_200_000, 900_000), "Band 2": (1_200_000, 2_000_000, 1_500_000),
               "Band 3": (2_000_000, 3_500_000, 2_500_000)},
        fixed_term_probation_pct=Decimal("0.25"), fixed_term_probation_cap=3),
}

# Internship stipend tiers are identical for both organisations: (min months, max months, min, max)
STIPEND_TIERS = {
    "Tier 1": (1, 3, 10_000, 15_000),
    "Tier 2": (3, 6, 15_000, 25_000),
    "Tier 3": (6, 12, 25_000, 40_000),
}


# ------------------------------------------------------------------------------------ formatting
def _int_arg(value: Any, name: str, lo: int, hi: int) -> int:
    """Accept a real integer (or a string of digits). Reject bools, floats with a fraction, negatives, huge values."""
    if isinstance(value, bool):
        raise RuleViolation(f"{name} must be a whole number")
    if isinstance(value, str):
        value = value.strip().replace(",", "")
        if not value.isascii() or not value.isdigit():
            raise RuleViolation(f"{name} must be a whole number")
        value = int(value)
    elif isinstance(value, float):
        if value != int(value):
            raise RuleViolation(f"{name} must be a whole number")
        value = int(value)
    elif not isinstance(value, int):
        raise RuleViolation(f"{name} must be a whole number")
    if not lo <= value <= hi:
        raise RuleViolation(f"{name} must be between {lo:,} and {hi:,}")
    return value


def inr(value: int) -> str:
    """Indian digit grouping: 1200000 -> '12,00,000'."""
    n = int(value)
    sign, s = ("-" if n < 0 else ""), str(abs(n))
    if len(s) <= 3:
        return sign + s
    head, tail, parts = s[:-3], s[-3:], []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return sign + ",".join(parts + [tail])


_UNITS = ["", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve",
          "Thirteen", "Fourteen", "Fifteen", "Sixteen", "Seventeen", "Eighteen", "Nineteen"]
_TENS = ["", "", "Twenty", "Thirty", "Forty", "Fifty", "Sixty", "Seventy", "Eighty", "Ninety"]


def words(n: int) -> str:
    """Indian number words, e.g. 1500000 -> 'Fifteen Lakh'. Matches the user's number_to_words_inr()."""
    n = int(n)
    if n < 0:
        raise ValueError("negative amount")
    if n == 0:
        return "Zero"

    def two(x: int) -> str:
        return _UNITS[x] if x < 20 else (_TENS[x // 10] + (" " + _UNITS[x % 10] if x % 10 else ""))

    def three(x: int) -> str:
        h, r = divmod(x, 100)
        out = _UNITS[h] + " Hundred" if h else ""
        if r:
            out += (" and " if h else "") + two(r)
        return out

    crore, n = divmod(n, 10_000_000)
    lakh, n = divmod(n, 100_000)
    thousand, rem = divmod(n, 1000)
    parts = []
    if crore:
        parts.append(two(crore) + " Crore")                 # MAX_CTC keeps this below 100 crore
    if lakh:
        parts.append(two(lakh) + " Lakh")
    if thousand:
        parts.append(two(thousand) + " Thousand")
    if rem:
        parts.append(three(rem))
    return " ".join(parts)


def _round_half_up(x: Decimal) -> int:
    return int(x.quantize(Decimal(1), rounding=ROUND_HALF_UP))


# ------------------------------------------------------------------------------------ compensation
@dataclass(frozen=True)
class CompResult:
    annual_ctc: int
    rows: list[dict]                   # template shape: component, monthly_inr, annual_inr, is_total (formatted strings)
    raw: list[dict]                    # same rows with integers, for validators
    annual_ctc_formatted: str
    annual_ctc_words: str
    band_label: str
    warnings: list[str] = field(default_factory=list)


def band_for(org_id: str, annual_ctc: int) -> str | None:
    """The band whose range contains the CTC (lower bound inclusive; shared edges go to the higher band)."""
    policy = POLICIES[org_id]
    for label, (lo, hi, _mid) in sorted(policy.bands.items(), key=lambda kv: kv[1][0], reverse=True):
        if lo <= annual_ctc <= hi:
            return label
    return None


def compute_comp(org_id: str, annual_ctc: Any) -> CompResult:
    if org_id not in POLICIES:
        raise RuleViolation(f"no compensation profile for organisation {org_id!r}")
    p = POLICIES[org_id]
    ctc = _int_arg(annual_ctc, "annual CTC", 1, MAX_CTC)
    monthly_ctc = _round_half_up(Decimal(ctc) / 12)
    if monthly_ctc <= ESIC_THRESHOLD_MONTHLY:
        raise RuleViolation("monthly pay is at or below the ESIC threshold (Rs 21,000): ESIC applies and "
                            "these letter templates do not cover it")

    a_basic = _round_half_up(Decimal(ctc) * p.basic_pct)
    a_hra = _round_half_up(Decimal(a_basic) * p.hra_pct_of_basic)
    m_basic = _round_half_up(Decimal(a_basic) / 12)
    m_hra = _round_half_up(Decimal(a_hra) / 12)
    m_pf = min(_round_half_up(Decimal(m_basic) * Decimal("0.12")), PF_CAP_MONTHLY)
    a_pf = min(_round_half_up(Decimal(a_basic) * Decimal("0.12")), PF_CAP_ANNUAL)
    fixed = [(lbl, m, a) for lbl, m, a in p.fixed_allowances]
    a_special = ctc - (a_basic + a_hra + a_pf + sum(a for _, _, a in fixed))
    m_special = monthly_ctc - (m_basic + m_hra + m_pf + sum(m for _, m, _ in fixed))
    if a_special < 0 or m_special < 0:
        raise RuleViolation("this CTC is too low to cover the fixed components (Special Allowance would be negative)")

    raw = [{"component": "Basic Salary", "monthly": m_basic, "annual": a_basic, "is_total": False},
           {"component": "House Rent Allowance (HRA)", "monthly": m_hra, "annual": a_hra, "is_total": False}]
    raw += [{"component": lbl, "monthly": m, "annual": a, "is_total": False} for lbl, m, a in fixed]
    raw += [{"component": p.pf_label, "monthly": m_pf, "annual": a_pf, "is_total": False},
            {"component": "Special Allowance", "monthly": m_special, "annual": a_special, "is_total": False},
            {"component": p.total_label, "monthly": monthly_ctc, "annual": ctc, "is_total": True}]
    rows = [{"component": r["component"], "monthly_inr": inr(r["monthly"]), "annual_inr": inr(r["annual"]),
             "is_total": r["is_total"]} for r in raw]

    band = band_for(org_id, ctc)
    warnings = [] if band else ["CTC_OUTSIDE_BANDS"]
    return CompResult(ctc, rows, raw, "\u20b9" + inr(ctc), words(ctc), band or "Outside bands", warnings)


@dataclass(frozen=True)
class StipendResult:
    monthly: int
    formatted: str
    tier: str | None
    tds_applies: bool
    warnings: list[str]


def compute_stipend(monthly: Any, duration_months: Any) -> StipendResult:
    m = _int_arg(monthly, "monthly stipend", 1, MAX_STIPEND)
    d = _int_arg(duration_months, "internship duration (months)", *INTERNSHIP_MONTHS)
    fits = [t for t, (dmin, dmax, smin, smax) in STIPEND_TIERS.items() if dmin <= d <= dmax and smin <= m <= smax]
    warnings = [] if fits else ["STIPEND_OUTSIDE_TIER"]
    return StipendResult(m, "\u20b9" + inr(m), fits[0] if fits else None, m * d > 50_000, warnings)


# ------------------------------------------------------------------------------------ terms and dates
def add_months(d: date, n: int) -> date:
    y, m0 = divmod(d.month - 1 + n, 12)
    year, month = d.year + y, m0 + 1
    return date(year, month, min(d.day, calendar.monthrange(year, month)[1]))


def end_date(joining: date, months: int) -> date:
    """Last day of the term: joining + N months - 1 day (start 1 Jan for 6 months -> ends 30 Jun)."""
    return add_months(joining, months) - timedelta(days=1)


def fmt_date(d: date) -> str:
    return f"{d.day} {d:%B %Y}"


def parse_date(value: Any, name: str) -> date:
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise RuleViolation(f"{name} must be a valid date (YYYY-MM-DD)") from None


def fixed_term_terms(org_id: str, duration_months: Any) -> dict:
    p = POLICIES[org_id]
    d = _int_arg(duration_months, "contract duration (months)", *FIXED_TERM_MONTHS)
    probation = min(p.fixed_term_probation_cap,
                    max(1, int((Decimal(d) * p.fixed_term_probation_pct).to_integral_value(rounding="ROUND_FLOOR"))))
    leave = max(1, (d * p.fixed_term["leave_days_per_year"] + 6) // 12)          # round half up, minimum 1 day
    return {"contract_duration_months": d, "probation_months": probation,
            "notice_period_days": p.fixed_term["notice_period_days"], "leave_entitlement_days": leave}


def full_time_terms(org_id: str) -> dict:
    return dict(POLICIES[org_id].full_time)


def plural(n: int, unit: str) -> str:
    return f"{n} {unit}" if n == 1 else f"{n} {unit}s"


def today_ist(now=None) -> date:
    from datetime import datetime
    return (now or datetime.now(timezone.utc)).astimezone(IST).date()


# The only placeholders a template may use: exactly the values this system supplies (the 8 approved by leadership, plus
# template_ref, the name of the master a letter was built from). A template using anything else cannot be filled.
SUPPLIED_TOKENS = frozenset({"candidate_name", "email", "contact", "designation", "notice_period", "duration",
                             "compensation", "date_of_issuance", "template_ref"})
INTERNSHIP_NOTICE_DAYS = 7
NOTICE_DAYS = (1, 180)
PERMANENT_DURATION_TEXT = "Permanent, open-ended appointment"
TOTAL_ABBR = {"gati": "CTF", "tcf": "CTO"}
JOINING_MAX_DAYS_AHEAD = 3 * 366


def default_notice_days(org_id: str, letter_type: str) -> int:
    """Policy notice period (days) for an organisation and letter type."""
    p = POLICIES[org_id]
    if letter_type == "FULL_TIME":
        return p.full_time["notice_period_days"]
    if letter_type == "FIXED_TERM_FT":
        return p.fixed_term["notice_period_days"]
    return INTERNSHIP_NOTICE_DAYS


def notice_text(days: int) -> str:
    return f"{days} calendar day" if days == 1 else f"{days} calendar days"


def compensation_text(org_id: str, letter_type: str, comp_inputs: dict, duration_months=None) -> str:
    """The 'compensation' placeholder, in the exact wording of the owner's reference (comp_seed_data.py)."""
    if letter_type == "INTERNSHIP":
        st = compute_stipend(comp_inputs.get("stipend_monthly"), duration_months)
        return f"INR {inr(st.monthly)} per month (gross)"
    comp = compute_comp(org_id, comp_inputs.get("annual_ctc"))
    return f"INR {inr(comp.annual_ctc)} p.a. (Rupees {comp.annual_ctc_words} only) [{TOTAL_ABBR[org_id]}]"


def build_values(org_id: str, letter_type: str, *, comp_inputs: dict, terms: dict, joining_date: Any,
                 role_title: str, today: date | None = None) -> tuple[dict, dict]:
    """The business values of a letter, WITHOUT any registry or personal data: exactly the approved placeholders
    designation, notice_period, duration, compensation, date_of_issuance. Returns (values, meta); meta carries
    integers and warnings for the validators."""
    if org_id not in POLICIES:
        raise RuleViolation(f"unknown organisation {org_id!r}")
    if letter_type not in LETTER_TYPES:
        raise RuleViolation(f"unknown letter type {letter_type!r}")
    joining = parse_date(joining_date, "joining date")
    notice = terms.get("notice_period_days")
    notice = default_notice_days(org_id, letter_type) if notice in (None, "") else _int_arg(notice, "notice period (days)", *NOTICE_DAYS)
    values: dict[str, Any] = {
        "date_of_issuance": fmt_date(today or today_ist()),
        "designation": role_title,
        "notice_period": notice_text(notice),
    }
    meta: dict[str, Any] = {"joining": joining, "warnings": [], "notice_days": notice,
                            "notice_default": default_notice_days(org_id, letter_type)}
    if notice != meta["notice_default"]:
        meta["warnings"].append("NOTICE_DIFFERS_FROM_POLICY")
    if letter_type == "FULL_TIME":
        comp = compute_comp(org_id, comp_inputs.get("annual_ctc"))
        values["duration"] = PERMANENT_DURATION_TEXT
        meta.update({"comp": comp})
        meta["warnings"] += comp.warnings
    elif letter_type == "FIXED_TERM_FT":
        ft = fixed_term_terms(org_id, terms.get("duration_months"))
        comp = compute_comp(org_id, comp_inputs.get("annual_ctc"))
        values["duration"] = plural(ft["contract_duration_months"], "month")
        meta.update({"comp": comp, "duration": ft["contract_duration_months"],
                     "end": end_date(joining, ft["contract_duration_months"])})
        meta["warnings"] += comp.warnings
    else:
        d = _int_arg(terms.get("duration_months"), "internship duration (months)", *INTERNSHIP_MONTHS)
        st = compute_stipend(comp_inputs.get("stipend_monthly"), d)
        values["duration"] = plural(d, "month")
        meta.update({"stipend": st, "duration": d, "end": end_date(joining, d)})
        meta["warnings"] += st.warnings
    values["compensation"] = compensation_text(org_id, letter_type, comp_inputs, meta.get("duration"))
    return values, meta


DESIGNATION_MAX = 150


def validate_case_inputs(org_id: str, letter_type: str, comp_inputs: dict, terms: dict,
                         joining_date: Any, designation: str, today: date | None = None) -> tuple[dict, dict, str | None]:
    """Check everything staff typed when creating a case. Returns (clean terms, clean comp_inputs, band label).
    Raises RuleViolation with a message that is safe to show (it never echoes values)."""
    if org_id not in POLICIES:
        raise RuleViolation(f"unknown organisation {org_id!r}")
    if letter_type not in LETTER_TYPES:
        raise RuleViolation(f"unknown letter type {letter_type!r}")
    if not isinstance(designation, str) or not designation.strip():
        raise RuleViolation("designation is required")
    if len(designation.strip()) > DESIGNATION_MAX:
        raise RuleViolation(f"designation is too long ({DESIGNATION_MAX} characters at most)")
    if not joining_date:
        raise RuleViolation("joining date is required")
    joining = parse_date(joining_date, "joining date")
    now = today or today_ist()
    if joining < now:
        raise RuleViolation("the joining date cannot be in the past")
    if (joining - now).days > JOINING_MAX_DAYS_AHEAD:
        raise RuleViolation("the joining date is too far ahead; check the year")
    unknown = set(terms) - {"notice_period_days", "duration_months"}
    if unknown:
        raise RuleViolation(f"unexpected term fields: {sorted(unknown)}")
    notice = terms.get("notice_period_days")
    notice = default_notice_days(org_id, letter_type) if notice in (None, "") else _int_arg(notice, "notice period (days)", *NOTICE_DAYS)
    clean: dict[str, Any] = {"notice_period_days": notice}
    if letter_type == "FULL_TIME":
        if terms.get("duration_months") not in (None, ""):
            raise RuleViolation("a full-time letter has no duration")
        if comp_inputs.get("stipend_monthly") not in (None, ""):
            raise RuleViolation("a stipend is only for internships")
        comp = compute_comp(org_id, comp_inputs.get("annual_ctc"))
        return clean, {"annual_ctc": comp.annual_ctc}, comp.band_label
    if letter_type == "FIXED_TERM_FT":
        if comp_inputs.get("stipend_monthly") not in (None, ""):
            raise RuleViolation("a stipend is only for internships")
        ft = fixed_term_terms(org_id, terms.get("duration_months"))
        clean["duration_months"] = ft["contract_duration_months"]
        comp = compute_comp(org_id, comp_inputs.get("annual_ctc"))
        return clean, {"annual_ctc": comp.annual_ctc}, comp.band_label
    if comp_inputs.get("annual_ctc") not in (None, ""):
        raise RuleViolation("an annual CTC is not used for an internship")
    d = _int_arg(terms.get("duration_months"), "internship duration (months)", *INTERNSHIP_MONTHS)
    clean["duration_months"] = d
    st = compute_stipend(comp_inputs.get("stipend_monthly"), d)
    return clean, {"stipend_monthly": st.monthly}, st.tier
