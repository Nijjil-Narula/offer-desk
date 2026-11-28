-- Migration 004: Seed 6 Master Templates (3 Types x 2 Orgs) and Extended Data Dictionary Tokens
-- Idempotent: safe to re-run.

-- 1. Insert newly required tokens into data_dictionary
INSERT INTO data_dictionary
  (token_name, category, data_type, pii_classification, deidentified_replacement, required_for_types, description)
VALUES
  ('cin',               'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{cin}}',               '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Corporate Identification Number (alias for org_cin)'),
  ('designation',       'SCALAR_COMP', 'string',  'SAFE_METADATA', '{{designation}}',       '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Official position title / designation offered'),
  ('department',        'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{department}}',        '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Assigned department, programme vertical, or team'),
  ('work_location',     'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{work_location}}',     '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Primary work location city / state'),
  ('reporting_manager', 'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{reporting_manager}}', '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Reporting supervisor name or official role designation')
ON CONFLICT (token_name) DO UPDATE SET
  category = EXCLUDED.category,
  data_type = EXCLUDED.data_type,
  pii_classification = EXCLUDED.pii_classification,
  deidentified_replacement = EXCLUDED.deidentified_replacement,
  required_for_types = EXCLUDED.required_for_types,
  description = EXCLUDED.description;

-- 2. Insert 6 Master Templates into template_masters
-- GATI Full-Time
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FULL_TIME', 1, 'LIVE',
   'templates/FULL_TIME_GATI_v1.md',
   'ed3d2d37a72c7ea7c2ad6fc32aa0702b44bd164bc9de1a5d85e20bd9b7bf484a',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_months,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'NEW_ORG', 'Initial seed master template for GATI Foundation Full-Time Offer', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;

-- TCF Full-Time
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FULL_TIME', 1, 'LIVE',
   'templates/FULL_TIME_TCF_v1.md',
   'b63b8c935de35f7a4d4220c6026cd3eebd36d13c7dd12bac63526aae368174b3',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_months,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'NEW_ORG', 'Initial seed master template for The Convergence Foundation Full-Time Offer', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;

-- GATI Fixed-Term
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FIXED_TERM_FT', 1, 'LIVE',
   'templates/FIXED_TERM_FT_GATI_v1.md',
   '6f718c36c3c6e844ae92693bae58403ee304b8c760038bb255a0dbda551168f8',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration_months,contract_end_date,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_months,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'NEW_ORG', 'Initial seed master template for GATI Foundation Fixed-Term Contract', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;

-- TCF Fixed-Term
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FIXED_TERM_FT', 1, 'LIVE',
   'templates/FIXED_TERM_FT_TCF_v1.md',
   'c507886bc57898971e46de06c48b41ef34f5a8da0ee47fddbcce26d088fbbdd2',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration_months,contract_end_date,department,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_months,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'NEW_ORG', 'Initial seed master template for The Convergence Foundation Fixed-Term Contract', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;

-- GATI Internship
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'INTERNSHIP', 1, 'LIVE',
   'templates/INTERNSHIP_GATI_v1.md',
   'eb67c0ecbe10b2a63b463ea0899cac990aad8bed1eb59ed47534875122bded4e',
   '{candidate_name,cin,department,designation,internship_duration_months,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'NEW_ORG', 'Initial seed master template for GATI Foundation Internship Letter', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;

-- TCF Internship
INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'INTERNSHIP', 1, 'LIVE',
   'templates/INTERNSHIP_TCF_v1.md',
   '991c93685eb3cfd6a8a34da1fdd4238d569bcc8b70657aee4743830bc4e6eaa3',
   '{candidate_name,cin,department,designation,internship_duration_months,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'NEW_ORG', 'Initial seed master template for The Convergence Foundation Internship Letter', '2026-11-23 00:00:00+00')
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET
  status = EXCLUDED.status,
  storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256,
  required_tokens = EXCLUDED.required_tokens,
  approved_by_role_id = EXCLUDED.approved_by_role_id,
  published_at = EXCLUDED.published_at;
