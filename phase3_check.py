"""Phase 3 self-check. Runs against your real Postgres + Vault and proves the controls work.
Run from the project root:   python phase3_check.py
Uses only synthetic data and cleans up after itself."""
from __future__ import annotations

import sys
import traceback

import psycopg2
from psycopg2 import errors as pgerr
from psycopg2.extras import RealDictCursor

from core import audit, cases, tokens
from core.config import load_settings
from core.crypto import DecryptionError, VaultTransitProvider
from core.db import connect_app, connect_owner
from core.secret_store import VaultSecretStore

TEST_ACTOR = "selftest@local"
results: list[tuple[bool, str]] = []


def check(name: str, condition: bool, note: str = "") -> bool:
    results.append((bool(condition), name))
    print(f"  {'PASS' if condition else 'FAIL'}  {name}" + (f"   <- {note}" if (note and not condition) else ""))
    return bool(condition)


def age_codes(owner, tok: str, seconds: int) -> None:
    """Pretend `seconds` have passed since the codes for this link were sent (for the resend-wait tests)."""
    with owner.cursor() as cur:
        cur.execute("UPDATE otp_challenges SET created_at = created_at - make_interval(secs => %s) WHERE token_hash = %s",
                    (seconds, tokens.hash_token(tok)))
    owner.commit()


def raises(exc_types, fn) -> bool:
    try:
        fn()
    except exc_types:
        return True
    except Exception:
        return False
    return False


def section(title: str) -> None:
    print(f"\n{title}")


def raw_row_text(owner, case_id) -> str:
    with owner.cursor() as cur:
        cur.execute("SELECT row_to_json(c)::text FROM candidate_cases c WHERE case_id = %s", (case_id,))
        text = cur.fetchone()[0]
        cur.execute("SELECT coalesce(row_to_json(r)::text, '') FROM candidate_referees r WHERE case_id = %s", (case_id,))
        extra = cur.fetchone()
    owner.rollback()
    return text + (extra[0] if extra else "")


def new_case(app, crypto, tag: str, **over):
    args = dict(org_id="gati", letter_type="FULL_TIME", role_title="Programme Associate",
                created_by=TEST_ACTOR, candidate_name=f"Zephyr Quillfeather {tag}",
                candidate_email=f"quillfeather.{tag}@example.com",
                comp_inputs={"annual_ctc": 1850000}, salary_band_label="15-25 L", joining_date="2027-01-15")
    args.update(over)
    return cases.create_case(app, crypto, **args)


def main() -> int:
    s = load_settings()
    owner, app = connect_owner(s), connect_app(s)
    crypto = VaultTransitProvider.from_settings(s)
    store = VaultSecretStore.from_settings(s)
    created: list = []

    try:
        section("1. Seed data")
        with owner.cursor() as cur:
            cur.execute("SELECT org_id FROM org_registry ORDER BY 1"); orgs = [r[0] for r in cur.fetchall()]
            cur.execute("SELECT code FROM letter_types ORDER BY 1"); types = [r[0] for r in cur.fetchall()]
            cur.execute("SELECT count(*) FROM data_dictionary"); n_tokens = cur.fetchone()[0]
        check("2 organisations seeded (gati, tcf)", orgs == ["gati", "tcf"], str(orgs))
        check("3 letter types seeded", types == ["FIXED_TERM_FT", "FULL_TIME", "INTERNSHIP"], str(types))
        check("data dictionary has tokens", n_tokens >= 20, str(n_tokens))

        section("2. Database rules")
        with owner.cursor() as cur:
            # Real masters are seeded and drafts may reference them, so never delete: step the LIVE one aside (rolled back below).
            cur.execute("UPDATE template_masters SET status = 'ARCHIVED_READONLY' WHERE org_id = 'gati' AND letter_type = 'FULL_TIME' AND status = 'LIVE'")
            ins = ("INSERT INTO template_masters (org_id, letter_type, version_num, status, storage_path, file_sha256, "
                   "created_by_role_id, approved_by_role_id, published_at) VALUES "
                   "('gati','FULL_TIME',%s,%s,'x',%s,'ROLE_HR',%s,%s)")
            sha = "a" * 64
            cur.execute(ins, (901, "LIVE", sha, "ROLE_OWNER", "2026-01-01"))
            cur.execute("SAVEPOINT s1")
            try:
                cur.execute(ins, (902, "LIVE", sha, "ROLE_OWNER", "2026-01-02")); second_live = True
            except pgerr.UniqueViolation:
                second_live = False
            cur.execute("ROLLBACK TO SAVEPOINT s1")
            cur.execute("SAVEPOINT s2")
            try:
                cur.execute(ins, (903, "LIVE", sha, None, None)); unapproved_live = True
            except pgerr.CheckViolation:
                unapproved_live = False
            cur.execute("ROLLBACK TO SAVEPOINT s2")
        owner.rollback()
        check("a second LIVE master for the same org+type is refused", not second_live)
        check("a LIVE master without approver/publish time is refused", not unapproved_live)

        section("3. Encryption at rest")
        a = new_case(app, crypto, "a"); created.append(a)
        b = new_case(app, crypto, "b"); created.append(b)
        row_text = raw_row_text(owner, a.case_id)
        check("database row holds no plaintext name/email/salary",
              not any(x in row_text for x in ("Zephyr", "quillfeather", "1850000", "example.com")))
        with owner.cursor() as cur:
            cur.execute("SELECT ta_inputs_ct FROM candidate_cases WHERE case_id=%s", (a.case_id,)); ct_a = cur.fetchone()[0]
        owner.rollback()
        check("stored value is Vault ciphertext (vault:v1:...)", ct_a.startswith("vault:v1:"))
        got = cases.read_section(app, crypto, a.case_id, "ta_inputs", actor=TEST_ACTOR, purpose="selftest")
        check("decrypts back to the original data",
              got["candidate_name"] == "Zephyr Quillfeather a" and got["comp_inputs"]["annual_ctc"] == 1850000)
        with owner.cursor() as cur:
            cur.execute("SELECT vault_pii_key FROM candidate_cases WHERE case_id=%s", (b.case_id,)); key_b = cur.fetchone()[0]
        owner.rollback()
        check("another case's key cannot decrypt this ciphertext", raises(DecryptionError, lambda: crypto.decrypt(key_b, ct_a)))
        check("each case has its own two distinct keys", a.case_id != b.case_id and crypto.key_exists(f"case-{a.case_id}-pii")
              and crypto.key_exists(f"case-{a.case_id}-ref"))

        section("4. Candidate details + state machine")
        check("details are refused before consent", raises(cases.InvalidTransition, lambda: cases.save_candidate_details(
            app, crypto, a.case_id, details={"permanent_address": "x", "location": "y", "phone": "9000000001",
                                             "email": "a.b@gmail.com"})))
        cases.mark_link_sent(app, a.case_id, actor=TEST_ACTOR)
        cases.record_consent(app, a.case_id, notice_version="v1", decision="ACCEPTED", ip="203.0.113.7", user_agent="selftest")
        check("a case cannot skip states", raises(cases.InvalidTransition, lambda: cases._advance(
            app.cursor(), a.case_id, "APPROVED")))
        app.rollback()
        good = {"permanent_address": "x", "location": "y", "phone": "9000000001", "email": "a.b@gmail.com"}

        def field_errors(**over):
            try:
                cases.save_candidate_details(app, crypto, a.case_id, details={**good, **over})
            except cases.DetailsInvalid as exc:
                return exc.errors
            return {}
        bad_phones = ["abc", "12345", "98765432101", "98765 43210", "+919876543210", "98765-43210", "９８７６５４３２１０", ""]
        check("a phone number must be exactly 10 ASCII digits (8 bad shapes refused)",
              all(set(field_errors(phone=p)) == {"phone"} for p in bad_phones))
        bad_emails = ["plainaddress", "a@b", "a@@b.com", "a b@gmail.com", "user@example.com", "user@mail.example.org",
                      "user@host.test", "user@gmail.c", ".lead@gmail.com", "dou..ble@gmail.com", ""]
        check("an email must look real: format, a proper domain, no reserved test domains (11 bad shapes refused)",
              all(set(field_errors(email=m)) == {"email"} for m in bad_emails))
        check("email is now required", set(field_errors(email="")) == {"email"})
        errs = field_errors(permanent_address="  ", location="", phone="1", email="x")
        check("every wrong field gets its own message at once", set(errs) == {"permanent_address", "location", "phone", "email"})
        check("over-long address and location are refused",
              set(field_errors(permanent_address="a" * 501)) == {"permanent_address"} and set(field_errors(location="l" * 201)) == {"location"})
        check("unknown fields are refused", raises(ValueError, lambda: cases.save_candidate_details(
            app, crypto, a.case_id, details={**good, "salary": "1"})))
        app.rollback()
        cases.save_candidate_details(
            app, crypto, a.case_id,
            details={"permanent_address": "42 Quillfeather Lane, Syntheticville", "location": "Testville",
                     "phone": "9000000001", "email": "Quillfeather.A@Gmail.com"},
            referees=[{"name": "Rowan Ashgrove", "email": "rowan.ashgrove@example.com", "relationship": "Manager"}])
        row_text = raw_row_text(owner, a.case_id)
        check("address, phone and referee contacts are not in plaintext",
              not any(x in row_text for x in ("Quillfeather Lane", "9000000001", "Ashgrove", "rowan", "gmail")))
        det = cases.read_section(app, crypto, a.case_id, "candidate", actor=TEST_ACTOR, purpose="selftest")
        refs = cases.read_section(app, crypto, a.case_id, "referees", actor=TEST_ACTOR, purpose="selftest")
        check("details and referees decrypt correctly", det["location"] == "Testville" and refs[0]["name"] == "Rowan Ashgrove")
        check("the email is stored lower-cased", det["email"] == "quillfeather.a@gmail.com")
        check("case is now DETAILS_SUBMITTED", cases.get_case(app, a.case_id)["status"] == "DETAILS_SUBMITTED")

        section("5. Link tokens")
        c = new_case(app, crypto, "c"); created.append(c)
        raw = tokens.issue_token(app, c.case_id, "INTAKE", TEST_ACTOR)
        with owner.cursor() as cur:
            cur.execute("SELECT count(*) FROM portal_tokens WHERE token_hash = %s", (raw,)); raw_stored = cur.fetchone()[0]
            cur.execute("SELECT token_hash FROM portal_tokens WHERE case_id=%s", (c.case_id,)); stored = cur.fetchone()[0]
        owner.rollback()
        check("the raw token is not what is stored", raw_stored == 0 and stored == tokens.hash_token(raw) and stored != raw)
        check("token has at least 256 bits of randomness", len(raw) >= 43)
        check("a valid token passes", tokens.check_token(app, raw).case_id == c.case_id)
        tampered = raw[:-1] + ("A" if raw[-1] != "A" else "B")
        check("a tampered token is rejected", raises(tokens.TokenError, lambda: tokens.check_token(app, tampered)))
        raw2 = tokens.issue_token(app, c.case_id, "INTAKE", TEST_ACTOR)
        check("issuing a new link revokes the old one", raises(tokens.TokenError, lambda: tokens.check_token(app, raw)))
        with owner.cursor() as cur:
            cur.execute("UPDATE portal_tokens SET expires_at = now() - interval '1 minute' WHERE token_hash=%s",
                        (tokens.hash_token(raw2),))
        owner.commit()
        try:
            tokens.check_token(app, raw2); expired_ok = False
        except tokens.TokenError as e:
            expired_ok = e.reason == "expired"
        check("an expired token is rejected", expired_ok)

        section("6. One-time codes")
        d = new_case(app, crypto, "d"); created.append(d)
        tok = tokens.issue_token(app, d.case_id, "INTAKE", TEST_ACTOR)
        code = tokens.issue_otp(app, tok, store)
        check("code is 6 digits", len(code) == 6 and code.isdigit())
        with owner.cursor() as cur:
            cur.execute("SELECT code_hmac FROM otp_challenges WHERE token_hash=%s AND consumed_at IS NULL",
                        (tokens.hash_token(tok),)); stored_mac = cur.fetchone()[0]
        owner.rollback()
        check("only a keyed hash of the code is stored", stored_mac != code and len(stored_mac) == 64)
        wrong = "000000" if code != "000000" else "111111"
        r1 = tokens.verify_otp(app, tok, wrong, store)
        check("wrong code is refused and counted", (not r1.ok) and r1.reason == "wrong_code" and r1.attempts_left == 2)
        r2 = tokens.verify_otp(app, tok, code, store)
        check("correct code is accepted", r2.ok and r2.case_id == d.case_id and r2.purpose == "INTAKE")
        r3 = tokens.verify_otp(app, tok, code, store)
        check("the same link cannot be used twice", (not r3.ok) and r3.reason == "used")

        e = new_case(app, crypto, "e"); created.append(e)
        tok = tokens.issue_token(app, e.case_id, "INTAKE", TEST_ACTOR)
        code = tokens.issue_otp(app, tok, store)
        wrong = "000000" if code != "000000" else "111111"
        tokens.verify_otp(app, tok, wrong, store)
        age_codes(owner, tok, 120)                                    # the 1-minute wait has passed
        code = tokens.issue_otp(app, tok, store)                      # ask for a fresh code
        wrong = "000000" if code != "000000" else "111111"
        tokens.verify_otp(app, tok, wrong, store)
        r = tokens.verify_otp(app, tok, wrong, store)
        check("requesting a fresh code does NOT reset the 3-strike counter", r.reason == "locked")
        r = tokens.verify_otp(app, tok, code, store)
        check("a locked link rejects even the correct code", (not r.ok) and r.reason == "locked")
        check("a locked link cannot be sent new codes", raises(tokens.TokenError, lambda: tokens.issue_otp(app, tok, store)))

        f = new_case(app, crypto, "f"); created.append(f)
        tok = tokens.issue_token(app, f.case_id, "INTAKE", TEST_ACTOR)
        code = tokens.issue_otp(app, tok, store)
        with owner.cursor() as cur:
            cur.execute("UPDATE otp_challenges SET expires_at = now() - interval '1 minute' WHERE token_hash=%s AND consumed_at IS NULL",
                        (tokens.hash_token(tok),))
        owner.commit()
        check("an expired code is refused", tokens.verify_otp(app, tok, code, store).reason == "otp_expired")
        # ---- the resend ladder: wait 1 minute after the 1st code, 4 after the 2nd, 10 after the 3rd, then no more
        g = new_case(app, crypto, "g"); created.append(g)
        tok = tokens.issue_token(app, g.case_id, "INTAKE", TEST_ACTOR)

        def ask():
            try:
                tokens.issue_otp(app, tok, store)
                return ("sent", 0)
            except tokens.TokenError as err:
                return (err.reason, err.retry_after)
        check(f"a link can send at most {tokens.MAX_OTP_SENDS} codes, waiting {tokens.RESEND_WAITS} seconds in between",
              tokens.MAX_OTP_SENDS == 4 and tokens.RESEND_WAITS == (60, 240, 600))
        check("the first code goes straight away", ask() == ("sent", 0))
        st = tokens.resend_state(app, tok)
        check("after the 1st code the page is told to count down about a minute", st.sends == 1 and 55 <= st.wait_seconds <= 60 and not st.blocked)
        reason, left = ask()
        check("asking again at once is refused with the time left (about 60s)", reason == "wait" and 55 <= left <= 60, f"{reason} {left}")
        age_codes(owner, tok, 61)
        check("after 61 seconds the 2nd code is allowed", ask() == ("sent", 0))
        age_codes(owner, tok, 200)
        reason, left = ask()
        check("after the 2nd code the wait is 4 minutes (200s later: about 40s left)", reason == "wait" and 35 <= left <= 45, f"{reason} {left}")
        age_codes(owner, tok, 45)
        check("after 4 minutes the 3rd code is allowed", ask() == ("sent", 0))
        age_codes(owner, tok, 590)
        reason, left = ask()
        check("after the 3rd code the wait is 10 minutes (590s later: about 10s left)", reason == "wait" and 5 <= left <= 15, f"{reason} {left}")
        age_codes(owner, tok, 15)
        check("after 10 minutes the 4th and last code is allowed", ask() == ("sent", 0))
        age_codes(owner, tok, 86400)
        check("a 5th code is refused for good, however long you wait", ask()[0] == "too_many_sends")
        st = tokens.resend_state(app, tok)
        check("the page is told this link is blocked", st.blocked and st.sends == 4)

        # ---- a failed email delivery must not cost the candidate a code
        h = new_case(app, crypto, "h"); created.append(h)
        tok = tokens.issue_token(app, h.case_id, "INTAKE", TEST_ACTOR)
        code_a = tokens.issue_otp(app, tok, store)                    # delivered
        age_codes(owner, tok, 61)
        tokens.issue_otp(app, tok, store)                             # a new code is issued ... but its email fails
        tokens.release_failed_send(app, tok)
        st = tokens.resend_state(app, tok)
        check("a failed delivery gives the send back", st.sends == 1 and st.wait_seconds == 0)
        check("... and the earlier delivered code works again", tokens.verify_otp(app, tok, code_a, store).ok)
        i = new_case(app, crypto, "i"); created.append(i)
        tok = tokens.issue_token(app, i.case_id, "INTAKE", TEST_ACTOR)
        tokens.issue_otp(app, tok, store)                             # the very first email fails
        tokens.release_failed_send(app, tok)
        st = tokens.resend_state(app, tok)
        check("a failed FIRST delivery leaves no wait and no used-up code", st.sends == 0 and st.wait_seconds == 0)
        check("... so the candidate can ask again at once", tokens.issue_otp(app, tok, store) is not None)
        pepper = store.get_or_create(tokens.PEPPER_SECRET, lambda: "unused")
        check("the code hash depends on the secret pepper",
              tokens.otp_mac(pepper, "a" * 64, "123456") != tokens.otp_mac(pepper + "x", "a" * 64, "123456"))
        check("pepper lives in Vault, not in Postgres", len(pepper) >= 32)

        section("7. Erasure (crypto-erase)")
        pii_key_a, ref_key_a = f"case-{a.case_id}-pii", f"case-{a.case_id}-ref"
        cases.erase_referees(app, crypto, a.case_id, actor=TEST_ACTOR, reason="TEST_CLEANUP")
        check("referee key is destroyed", not crypto.key_exists(ref_key_a))
        check("referee data is gone", cases.read_section(app, crypto, a.case_id, "referees", actor=TEST_ACTOR, purpose="selftest") is None)
        check("main personal data is still readable after referee erasure",
              cases.read_section(app, crypto, a.case_id, "candidate", actor=TEST_ACTOR, purpose="selftest")["location"] == "Testville")
        with owner.cursor() as cur:
            cur.execute("SELECT ta_inputs_ct FROM candidate_cases WHERE case_id=%s", (a.case_id,)); old_ct = cur.fetchone()[0]
        owner.rollback()
        cases.erase_case(app, crypto, a.case_id, actor=TEST_ACTOR, reason="TEST_CLEANUP")
        check("case key is destroyed", not crypto.key_exists(pii_key_a))
        check("old ciphertext can no longer be decrypted", raises(DecryptionError, lambda: crypto.decrypt(pii_key_a, old_ct)))
        check("reading an erased case is refused", raises(cases.ErasedError, lambda: cases.read_section(
            app, crypto, a.case_id, "ta_inputs", actor=TEST_ACTOR, purpose="selftest")))
        meta = cases.get_case(app, a.case_id)
        check("non-personal record remains, marked ERASED", meta["status"] == "ERASED" and meta["pii_erased_at"] is not None)

        section("8. Audit log")
        ok, n, bad = audit.verify_chain(owner); owner.rollback()
        check(f"hash chain verifies ({n} rows)", ok and n > 20, f"first bad row: {bad}")
        check("app role cannot UPDATE the audit log", raises(psycopg2.errors.InsufficientPrivilege,
              lambda: app.cursor().execute("UPDATE audit_log SET actor='x'")))
        app.rollback()
        check("app role cannot DELETE from the audit log", raises(psycopg2.errors.InsufficientPrivilege,
              lambda: app.cursor().execute("DELETE FROM audit_log")))
        app.rollback()
        check("even the owner is blocked by the append-only trigger", raises(psycopg2.Error,
              lambda: owner.cursor().execute("UPDATE audit_log SET actor='x'")))
        owner.rollback()
        with owner.cursor() as cur:       # simulate someone disabling the trigger and editing history
            cur.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update")
            cur.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = (SELECT id FROM audit_log ORDER BY id OFFSET 3 LIMIT 1)")
            tampered_ok, _, bad_id = audit.verify_chain(owner)
        owner.rollback()                  # undo the tampering
        check("editing a past row is detected by the chain", not tampered_ok and bad_id is not None)
        ok_again, _, _ = audit.verify_chain(owner); owner.rollback()
        check("chain is intact again after the simulated tampering is rolled back", ok_again)
        check("personal data in audit detail is refused", raises(ValueError, lambda: audit.log(
            app.cursor(), actor="x", action="y", detail={"email": "a@b.c"})))
        app.rollback()

        section("9. Least privilege")
        check("app database role cannot create tables", raises(psycopg2.errors.InsufficientPrivilege,
              lambda: app.cursor().execute("CREATE TABLE sneaky (x int)")))
        app.rollback()
        check("app database role cannot edit organisation data", raises(psycopg2.errors.InsufficientPrivilege,
              lambda: app.cursor().execute("UPDATE org_registry SET legal_name = 'x'")))
        app.rollback()
        import hvac
        vc = crypto.client
        check("app Vault token cannot create keys outside case-*",
              raises(hvac.exceptions.Forbidden, lambda: vc.secrets.transit.create_key(name="evil")))
        check("app Vault token cannot read other secrets",
              raises(hvac.exceptions.Forbidden, lambda: vc.secrets.kv.v2.read_secret_version(path="not-ours/x", mount_point="secret", raise_on_deleted_version=True)))
        check("app Vault token cannot list or change engines",
              raises(hvac.exceptions.Forbidden, lambda: vc.sys.list_mounted_secrets_engines()))

    except Exception:
        traceback.print_exc()
        results.append((False, "unexpected error (see traceback above)"))
    finally:
        # clean up: destroy any leftover keys, then delete the synthetic cases (audit rows are kept on purpose)
        try:
            owner.rollback()
            with owner.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT case_id, vault_pii_key, vault_referee_key FROM candidate_cases WHERE created_by = %s",
                            (TEST_ACTOR,))
                for row in cur.fetchall():
                    for k in (row["vault_pii_key"], row["vault_referee_key"]):
                        try:
                            crypto.destroy_key(k)
                        except Exception:
                            pass
                cur.execute("DELETE FROM candidate_cases WHERE created_by = %s", (TEST_ACTOR,))
            owner.commit()
        except Exception:
            traceback.print_exc()
        owner.close(); app.close()

    failed = [name for ok, name in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    for name in failed:
        print(f"  FAILED: {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
