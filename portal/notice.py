"""The DPDP privacy notice shown before consent (DPDP Act s.5, Rule 3).

DRAFT FOR LEGAL REVIEW. The retention periods and rights wording follow the blueprint; the exact
text, the cross-border statement (Workspace storage runs outside India under a pending legal check)
and the contact details must be settled by counsel before this is used with real candidates.
Bump NOTICE_VERSION whenever the text changes: every consent is recorded against a version."""
from __future__ import annotations

NOTICE_VERSION = "v0.2-demo"


def notice_sections(org_name: str, dpo_contact: str) -> list[tuple[str, str]]:
    return [
        ("What we collect",
         "Your name, email address and phone number; your permanent address and current location; "
         "and the compensation terms being offered to you."),
        ("Why we collect it",
         f"{org_name} uses this only to prepare, approve and send your offer letter and, if you join, "
         "to set up your employment record. We do not use it for anything else."),
        ("Who can see it",
         "Only the talent-acquisition team members working on your offer, the person who approves your letter, "
         "and HR if you join. Your details are stored encrypted."),
        ("How long we keep it",
         "If you do not join, your details are deleted 6 months after the decision. "
         "If you join, they move to your employment record."),
        ("Your rights",
         f"You can ask to see, correct or erase your details, or withdraw your consent, at any time. We will respond "
         f"within 90 days. Contact: {dpo_contact}. If you are not satisfied with our response, you may complain to "
         "the Data Protection Board of India."),
        ("Withdrawing consent",
         "Withdrawing is as easy as giving consent: write to the contact above. If you withdraw, we stop using your "
         "details and your offer may not be able to go ahead."),
    ]
