-- Offer Desk schema (Phase 3). Run via:  python -m db.migrate

-- Least-privilege role the application uses at runtime.
-- The password and LOGIN are set by db/migrate.py from .env.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'offerdesk_app') THEN
    CREATE ROLE offerdesk_app NOLOGIN;
  END IF;
END
$$;

CREATE OR REPLACE FUNCTION touch_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END
$$;

-- ---------------------------------------------------------------- reference data
CREATE TABLE letter_types (
  code              text PRIMARY KEY,
  label             text NOT NULL,
  may_involve_minor boolean NOT NULL DEFAULT false   -- DPDP S.9 parental-consent flag
);

CREATE TABLE org_registry (
  org_id                text PRIMARY KEY CHECK (org_id ~ '^[a-z0-9_-]{2,32}$'),
  legal_name            text NOT NULL,
  cin                   text NOT NULL,
  registered_address    text NOT NULL,
  umbrella_entity       text NOT NULL,   -- entity whose mailbox sends this org's letters
  mailbox_key           text NOT NULL,   -- routing key: letterhead follows org, mailbox follows this
  sender_display_name   text NOT NULL,
  signatory_role_id     text NOT NULL,
  signatory_name        text NOT NULL,
  signatory_designation text NOT NULL,
  comp_rules_profile_id text NOT NULL,
  brand_fonts           text[] NOT NULL DEFAULT '{}',
  expected_logo_sha256  char(64) CHECK (expected_logo_sha256 ~ '^[0-9a-f]{64}$'),
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE data_dictionary (
  token_name               text PRIMARY KEY CHECK (token_name ~ '^[a-z][a-z0-9_]*$'),
  category                 text NOT NULL CHECK (category IN ('SCALAR_PII','SCALAR_ORG','SCALAR_COMP','TABLE_ROW')),
  data_type                text NOT NULL CHECK (data_type IN ('string','date','integer','money','table')),
  pii_classification       text NOT NULL CHECK (pii_classification IN ('DIRECT_PII','SALARY_EXACT','SAFE_METADATA')),
  deidentified_replacement text NOT NULL,
  required_for_types       text[] NOT NULL DEFAULT '{}',
  description              text NOT NULL DEFAULT ''
);

-- ---------------------------------------------------------------- templates (P1 control)
CREATE TABLE template_masters (
  master_id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id             text NOT NULL REFERENCES org_registry,
  letter_type        text NOT NULL REFERENCES letter_types,
  version_num        integer NOT NULL CHECK (version_num > 0),
  status             text NOT NULL CHECK (status IN ('DRAFT','PENDING_APPROVAL','LIVE','ARCHIVED_READONLY')),
  storage_path       text NOT NULL,
  file_sha256        char(64) NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
  required_tokens    text[] NOT NULL DEFAULT '{}',
  created_by_role_id text NOT NULL,
  approved_by_role_id text,
  reason_code        text CHECK (reason_code IN ('POLICY','LEGAL','NEW_ORG','CORRECTION','OTHER')),
  reason_note        text,
  published_at       timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, letter_type, version_num),
  -- a master cannot go LIVE without an approver and a publish time
  CHECK (status <> 'LIVE' OR (approved_by_role_id IS NOT NULL AND published_at IS NOT NULL))
);
-- at most ONE live master per organisation x letter type
CREATE UNIQUE INDEX one_live_master_per_org_type
  ON template_masters (org_id, letter_type) WHERE status = 'LIVE';

-- ---------------------------------------------------------------- cases
-- Personal data and exact salary live ONLY in the *_ct columns (Vault ciphertext).
CREATE TABLE candidate_cases (
  case_id           uuid PRIMARY KEY,
  rotating_case_ref text NOT NULL UNIQUE,
  org_id            text NOT NULL REFERENCES org_registry,
  letter_type       text NOT NULL REFERENCES letter_types,
  role_title        text NOT NULL,
  salary_band_label text,
  status            text NOT NULL DEFAULT 'CREATED' CHECK (status IN (
                      'CREATED','LINK_SENT','QUERIED','CONSENTED','DETAILS_SUBMITTED',
                      'BLOCKED_NO_MASTER_TEMPLATE','DRAFT_READY','PENDING_APPROVAL','APPROVED',
                      'DISPATCHED','ACCEPTED','DECLINED','ERASED')),
  created_by        text NOT NULL,
  vault_pii_key     text NOT NULL,
  vault_referee_key text NOT NULL,
  ta_inputs_ct      text,
  candidate_ct      text,
  pii_erased_at     timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER candidate_cases_touch BEFORE UPDATE ON candidate_cases
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE template_coverage_requests (
  request_id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id               text NOT NULL REFERENCES org_registry,
  letter_type          text NOT NULL REFERENCES letter_types,
  triggered_by_case_id uuid REFERENCES candidate_cases ON DELETE SET NULL,
  requested_by_role_id text NOT NULL,
  status               text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','IN_DRAFT','RESOLVED_PUBLISHED')),
  resolved_master_id   uuid REFERENCES template_masters,
  created_at           timestamptz NOT NULL DEFAULT now()
);
-- one open ticket per gap, not one per case
CREATE UNIQUE INDEX one_open_request_per_gap
  ON template_coverage_requests (org_id, letter_type) WHERE status IN ('OPEN','IN_DRAFT');

CREATE TABLE candidate_referees (
  case_id     uuid PRIMARY KEY REFERENCES candidate_cases ON DELETE CASCADE,
  referees_ct text,
  erase_at    timestamptz NOT NULL,
  erased_at   timestamptz
);

CREATE TABLE consent_records (
  id              bigserial PRIMARY KEY,
  case_id         uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  notice_version  text NOT NULL,
  decision        text NOT NULL CHECK (decision IN ('ACCEPTED','QUERIED','DECLINED')),
  decided_at      timestamptz NOT NULL DEFAULT now(),
  ip              text,
  user_agent_hash char(64)
);

-- ---------------------------------------------------------------- portal tokens + OTP
CREATE TABLE portal_tokens (
  token_hash      char(64) PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  case_id         uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  purpose         text NOT NULL CHECK (purpose IN ('INTAKE','OFFER_ACCEPT')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  consumed_at     timestamptz,
  locked_at       timestamptz,
  revoked_at      timestamptz,
  failed_attempts integer NOT NULL DEFAULT 0,
  otp_sends       integer NOT NULL DEFAULT 0
);
CREATE INDEX portal_tokens_case_idx ON portal_tokens (case_id);

CREATE TABLE otp_challenges (
  challenge_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash   char(64) NOT NULL REFERENCES portal_tokens ON DELETE CASCADE,
  code_hmac    char(64) NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  consumed_at  timestamptz,
  outcome      text CHECK (outcome IN ('USED','SUPERSEDED','EXPIRED','LOCKED'))
);
CREATE UNIQUE INDEX one_active_otp_per_token
  ON otp_challenges (token_hash) WHERE consumed_at IS NULL;

-- ---------------------------------------------------------------- audit log (hash-chained, append-only)
CREATE TABLE audit_log (
  id        bigserial PRIMARY KEY,
  ts        timestamptz NOT NULL,
  actor     text NOT NULL,
  action    text NOT NULL,
  case_id   uuid,            -- deliberately NOT a foreign key: the log must outlive the case
  org_id    text,
  detail    text NOT NULL DEFAULT '{}',
  device_fp text,
  ip        text,
  prev_hash char(64) NOT NULL,
  row_hash  char(64) NOT NULL
);
CREATE FUNCTION audit_log_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- ---------------------------------------------------------------- privileges
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO offerdesk_app;
-- reference data is changed by migrations (owner), never by the running app
GRANT SELECT ON org_registry, letter_types, data_dictionary TO offerdesk_app;
GRANT SELECT, INSERT, UPDATE ON template_masters, template_coverage_requests, candidate_cases,
      candidate_referees, consent_records, portal_tokens, otp_challenges TO offerdesk_app;
-- audit log: the app can add and read, never change or delete
GRANT SELECT, INSERT ON audit_log TO offerdesk_app;
GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq, consent_records_id_seq TO offerdesk_app;
