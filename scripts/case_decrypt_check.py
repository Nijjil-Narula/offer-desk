"""READ-ONLY check that every existing case's encrypted data still decrypts (used after a seal migration or a restore).

    docker exec -i offerdesk-app python - < scripts/case_decrypt_check.py

Runs INSIDE the app container (it needs the database and OpenBao on the private network). It decrypts each stored section with the app's own
token and only counts successes and failures: it prints no personal data, writes nothing, and adds no audit rows. Exit code 1 on any failure."""
import sys

from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app

s = load_settings()
crypto = VaultTransitProvider.from_settings(s)
conn = connect_app(s)
ok = bad = skipped = 0
with conn, conn.cursor() as cur:
    cur.execute("SELECT c.case_id, c.pii_erased_at, c.vault_pii_key, c.vault_referee_key, c.ta_inputs_ct, c.candidate_ct, r.referees_ct "
                "FROM candidate_cases c LEFT JOIN candidate_referees r USING (case_id)")
    rows = cur.fetchall()
for _id, erased, pii_key, ref_key, ta_ct, cand_ct, ref_ct in rows:
    if erased:
        skipped += 1
        continue
    for key, ct in ((pii_key, ta_ct), (pii_key, cand_ct), (ref_key, ref_ct)):
        if ct is None:
            continue
        try:
            crypto.decrypt_json(key, ct)
            ok += 1
        except Exception:                     # counted, never printed: the message could name a key
            bad += 1
print(f"cases: {len(rows)}  sections decrypted: {ok}  failed: {bad}  erased cases skipped: {skipped}")
sys.exit(1 if bad or ok == 0 and len(rows) > skipped else 0)
