# Master templates v2 — what changed (DEMO — FOR LEGAL REVIEW)
Found when the first generated PDF was reviewed. v1 files are unchanged and archived. Wording changes are marked (W).
1. Plural-safe months: `{{ probation_months }} months` -> `{{ probation_period }}` ("1 month" / "3 months"); `{{ contract_duration_months }} months` -> `{{ contract_duration }}`; internship `{{ internship_duration_months }} month(s)` -> `{{ internship_duration }}`.
   (W) GATI fixed-term: "up to a further N months" -> "up to a further {{ probation_period }}".
   (W) TCF fixed-term: "does not exceed N additional months" -> "does not exceed a further {{ probation_period }}".
2. Lettered clauses "(a)…(e)" in the fixed-term letters no longer carry an extra bullet marker (bullet dropped, lettering kept).
3. Full-time and fixed-term letterheads: hard-coded CIN and registered office replaced by `{{ cin }}` and `{{ org_registered_address }}`.
Not changed: all other legal text, the "Umbrella Mailbox" / "Correspondence through SFI Impact Foundation" lines (still flagged to reviewers).
