"""Display helpers."""
from __future__ import annotations


def inr(value) -> str:
    """Format a number with Indian digit grouping: 1850000 -> 18,50,000."""
    if value is None or value == "":
        return "-"
    try:
        n = int(round(float(value)))
    except Exception:          # not a number (or a missing template value): show it as plain text
        return str(value)
    sign, digits = ("-" if n < 0 else ""), str(abs(n))
    if len(digits) <= 3:
        return sign + digits
    head, tail = digits[:-3], digits[-3:]
    groups = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    return sign + ",".join(groups + [tail])
