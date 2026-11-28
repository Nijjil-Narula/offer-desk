-- Migration 005 (Phase 5): letter draft versions.
-- A draft contains the candidate's name, address and exact salary, so both the Markdown and the PDF are stored
-- ENCRYPTED under the case's own Vault key (never as plain text, files or bytea). Rows are append-only for the app role:
-- it may INSERT, and may UPDATE only the two ciphertext columns plus erased_at (that is how erasure blanks them).
CREATE TABLE IF NOT EXISTS offer_draft_versions (
  draft_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id       uuid NOT NULL REFERENCES candidate_cases ON DELETE CASCADE,
  version       integer NOT NULL CHECK (version > 0),
  kind          text NOT NULL CHECK (kind IN ('MACHINE','EDITED','FINAL')),
  base_version  integer,                                  -- the MACHINE version an EDITED/FINAL version was derived from
  markdown_ct   text,
  pdf_ct        text,
  md_sha256     char(64) NOT NULL CHECK (md_sha256  ~ '^[0-9a-f]{64}$'),
  pdf_sha256    char(64) NOT NULL CHECK (pdf_sha256 ~ '^[0-9a-f]{64}$'),
  master_id     uuid REFERENCES template_masters,
  master_sha256 char(64) CHECK (master_sha256 ~ '^[0-9a-f]{64}$'),
  validation    text NOT NULL DEFAULT '[]',               -- JSON list of {level, code}: no values, no personal data
  actor         text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  erased_at     timestamptz,
  UNIQUE (case_id, version),
  CHECK (erased_at IS NOT NULL OR (markdown_ct IS NOT NULL AND pdf_ct IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS offer_draft_versions_case_idx ON offer_draft_versions (case_id, version DESC);
GRANT SELECT, INSERT ON offer_draft_versions TO offerdesk_app;
GRANT UPDATE (markdown_ct, pdf_ct, erased_at) ON offer_draft_versions TO offerdesk_app;
