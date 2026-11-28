-- Migration 009: master templates v4 = the owner's standardised letters (exactly 8 approved placeholders).
-- v1-v3 stay on disk with their original content and become ARCHIVED_READONLY history. v4 becomes LIVE. Idempotent.
-- The letterhead is typed into each template, so the registry now also holds each organisation's registration number
-- (the validators compare the letterhead against it). [Legal-check] the numbers below are the ones in the owner's templates.

ALTER TABLE org_registry ADD COLUMN IF NOT EXISTS registration_no text;
UPDATE org_registry SET registration_no = 'GATI-DEL-2026-NPL-000001' WHERE org_id = 'gati';
UPDATE org_registry SET registration_no = 'TCF-DEL-2026-NPL-000002'  WHERE org_id = 'tcf';
GRANT SELECT (registration_no) ON org_registry TO offerdesk_app;

INSERT INTO data_dictionary
  (token_name, category, data_type, pii_classification, deidentified_replacement, required_for_types, description)
VALUES
  ('contact',          'SCALAR_PII',  'string', 'DIRECT_PII',    '{{contact}}',          '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Candidate phone number (10 digits), entered by the candidate'),
  ('date_of_issuance', 'SCALAR_COMP', 'string', 'SAFE_METADATA', '{{date_of_issuance}}', '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Date the letter is issued, e.g. 25 November 2026'),
  ('duration',         'SCALAR_COMP', 'string', 'SAFE_METADATA', '{{duration}}',         '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Term of the engagement: 6 months, or Permanent, open-ended appointment'),
  ('notice_period',    'SCALAR_COMP', 'string', 'SAFE_METADATA', '{{notice_period}}',    '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Notice period, e.g. 60 calendar days'),
  ('compensation',     'SCALAR_COMP', 'string', 'SALARY_EXACT',  '{{salary_band}}',      '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Exact pay text, e.g. INR 15,00,000 p.a. (Rupees Fifteen Lakh only) [CTO]')
ON CONFLICT (token_name) DO NOTHING;

-- archive the previous LIVE version first: only one LIVE master per org x type is allowed
UPDATE template_masters SET status = 'ARCHIVED_READONLY' WHERE version_num = 3 AND status = 'LIVE';

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FULL_TIME', 4, 'LIVE', 'templates/FULL_TIME_GATI_v4.md', '0bc06d83f25e0b5b63fc0d2a30d92a806dc25fed01e1aa9c26443d77bc93eec1',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FIXED_TERM_FT', 4, 'LIVE', 'templates/FIXED_TERM_FT_GATI_v4.md', 'f8c8dd60d778ca7c1d0e5ef4f5bf0195144568dba503832a1b249f0f7ed2391f',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'INTERNSHIP', 4, 'LIVE', 'templates/INTERNSHIP_GATI_v4.md', 'e644ee5dec5903bc761ef903151f78faf27439f6f0b9c64f3d5998558a0c01e2',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FULL_TIME', 4, 'LIVE', 'templates/FULL_TIME_TCF_v4.md', '832d36d5e5db248fed3ad47b8dcdce678976f53da84087928fd13f9045112575',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FIXED_TERM_FT', 4, 'LIVE', 'templates/FIXED_TERM_FT_TCF_v4.md', '3afd724b585a03ebcd61218b35b07293f616f2b891a46b665738c5f83b044f3e',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'INTERNSHIP', 4, 'LIVE', 'templates/INTERNSHIP_TCF_v4.md', 'ca1844948d52dbdfe14f631302113d5d4e380587ed3b00eea951a31e2f6dbe60',
   '{candidate_name,compensation,contact,date_of_issuance,designation,duration,email,notice_period}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'POLICY',
   'v4: owner-standardised letter with exactly 8 placeholders (leadership directive).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;
