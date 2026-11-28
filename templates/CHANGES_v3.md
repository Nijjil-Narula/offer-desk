# Master templates v3 — what changed
1. The footer line "generated from master template ..." (fixed-term) and "Template: ..." (full-time) are now `{{ template_ref }}`, filled by the system from the master actually used. v2 letters said `_v1`.
2. DEMO banners removed from the letter text: the top banner on every letter, the closing "[DEMO ...]" tags. Kept: "Not a binding document until signed by both parties and countersigned by an authorised representative" (fixed-term footer).
3. The PDF page header "DEMO - FOR LEGAL REVIEW - NOT FOR ISSUANCE" is removed from the renderer.
Consequence (owner decision): nothing in a generated letter says it is a demo. The templates are still not reviewed by counsel and all data is synthetic.
