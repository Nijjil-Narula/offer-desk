-- Phase 4: candidate portal. Sessions, candidate questions, and the under-18 stop status.

-- Candidates who say they are under 18 are stopped until parental consent is handled.
ALTER TABLE candidate_cases DROP CONSTRAINT candidate_cases_status_check;
ALTER TABLE candidate_cases ADD CONSTRAINT candidate_cases_status_check CHECK (status IN (
  'CREATED','LINK_SENT','QUERIED','PARENTAL_CONSENT_REQUIRED','CONSENTED','DETAILS_SUBMITTED',
  'BLOCKED_NO_MASTER_TEMPLATE','DRAFT_READY','PENDING_APPROVAL','APPROVED',
  'DISPATCHED','ACCEPTED','DECLINED','ERASED'));

CREATE TABLE portal_sessions (
  session_hash  char(64) PRIMARY KEY CHECK (session_hash ~ '^[0-9a-f]{64}$'),
  case_id       uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  purpose       text NOT NULL CHECK (purpose IN ('INTAKE','OFFER_ACCEPT')),
  csrf_token    text NOT NULL,
  ua_hash       char(64) NOT NULL,
  age_confirmed boolean NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  ended_at      timestamptz
);
CREATE INDEX portal_sessions_case_idx ON portal_sessions (case_id);

-- A candidate's question about the compensation breakup (free text, so it is stored encrypted).
CREATE TABLE case_queries (
  query_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id     uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  message_ct  text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  answered_at timestamptz
);
CREATE INDEX case_queries_case_idx ON case_queries (case_id);

GRANT SELECT, INSERT, UPDATE ON portal_sessions, case_queries TO offerdesk_app;
