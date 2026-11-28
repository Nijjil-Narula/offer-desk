-- Migration 008 (Phase 6): reason-coded deviations (P2) and submissions for approval (feeds P3 in Phase 7).
CREATE TABLE IF NOT EXISTS draft_deviations (
  deviation_id  bigserial PRIMARY KEY,
  case_id       uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  draft_version integer NOT NULL,
  ordinal       integer NOT NULL,
  clause_key    text NOT NULL,            -- template heading + paragraph number, e.g. '3. Probation Period ¶2' (no personal data)
  change_type   text NOT NULL CHECK (change_type IN ('CHANGED','ADDED','REMOVED')),
  before_sha    char(64) NOT NULL,
  after_sha     char(64) NOT NULL,
  reason_code   text CHECK (reason_code IN ('POLICY','LEGAL','SENIOR_HIRE','CORRECTION','OTHER')),
  note_ct       text,                      -- the written justification, encrypted under the case key
  coded_by      text,
  coded_at      timestamptz,
  UNIQUE (case_id, draft_version, ordinal),
  CHECK ((reason_code IS NULL) = (coded_by IS NULL))
);
GRANT SELECT, INSERT ON draft_deviations TO offerdesk_app;
GRANT UPDATE (reason_code, note_ct, coded_by, coded_at) ON draft_deviations TO offerdesk_app;
GRANT USAGE, SELECT ON SEQUENCE draft_deviations_deviation_id_seq TO offerdesk_app;

CREATE TABLE IF NOT EXISTS offer_submissions (
  submission_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id       uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  draft_version integer NOT NULL,
  pdf_sha256    char(64) NOT NULL CHECK (pdf_sha256 ~ '^[0-9a-f]{64}$'),   -- the fingerprint the approver will be asked to approve
  md_sha256     char(64) NOT NULL CHECK (md_sha256  ~ '^[0-9a-f]{64}$'),
  submitted_by  text NOT NULL,
  submitted_at  timestamptz NOT NULL DEFAULT now(),
  voided_at     timestamptz,
  void_reason   text CHECK (void_reason IN ('EDITED','REJECTED','WITHDRAWN','ERASED')),
  voided_by     text
);
CREATE UNIQUE INDEX IF NOT EXISTS one_live_submission_per_case ON offer_submissions (case_id) WHERE voided_at IS NULL;
GRANT SELECT, INSERT ON offer_submissions TO offerdesk_app;
GRANT UPDATE (voided_at, void_reason, voided_by) ON offer_submissions TO offerdesk_app;
