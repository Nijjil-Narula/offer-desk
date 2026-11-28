-- Migration 006: master templates v2 (cosmetic corrections found when the first real PDF was reviewed).
-- v1 files are untouched and become ARCHIVED_READONLY; v2 becomes the LIVE master. Idempotent: safe to re-run.
-- Changes (see templates/CHANGES_v2.md): singular/plural of month phrases via new tokens; no double list markers on
-- lettered clauses; letterhead CIN and registered office now come from the registry instead of being typed in.
-- [DEMO - FOR LEGAL REVIEW] Seeded LIVE directly like 004 (no approval workflow in the prototype): counsel must still review.

INSERT INTO data_dictionary
  (token_name, category, data_type, pii_classification, deidentified_replacement, required_for_types, description)
VALUES
  ('probation_period',   'SCALAR_COMP', 'string', 'SAFE_METADATA', '{{probation_period}}',   '{FULL_TIME,FIXED_TERM_FT}', 'Probation length with unit, e.g. 1 month / 3 months'),
  ('contract_duration',  'SCALAR_COMP', 'string', 'SAFE_METADATA', '{{contract_duration}}',  '{FIXED_TERM_FT}',           'Fixed-term length with unit, e.g. 1 month / 6 months'),
  ('internship_duration','SCALAR_COMP', 'string', 'SAFE_METADATA', '{{internship_duration}}','{INTERNSHIP}',               'Internship length with unit, e.g. 1 month / 4 months')
ON CONFLICT (token_name) DO NOTHING;

-- archive v1 first: only one LIVE master per org x type is allowed
UPDATE template_masters SET status = 'ARCHIVED_READONLY' WHERE version_num = 1 AND status = 'LIVE';

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FULL_TIME', 2, 'LIVE', 'templates/FULL_TIME_GATI_v2.md', 'eff7bb74cf8d0434d8a2c1533f0b3a621e907e5700d62e70a6cdd661d4cdb9ca',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FIXED_TERM_FT', 2, 'LIVE', 'templates/FIXED_TERM_FT_GATI_v2.md', '4c7c5ca7da81d4794430cf7afcdfe3f8a5a77f69ea9b1bc07c1689b0eeda1825',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration,contract_end_date,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'INTERNSHIP', 2, 'LIVE', 'templates/INTERNSHIP_GATI_v2.md', '28ebba1e6dad8b99b99d64618185f720027595da4016cea18e41272946f75664',
   '{candidate_name,cin,department,designation,internship_duration,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FULL_TIME', 2, 'LIVE', 'templates/FULL_TIME_TCF_v2.md', 'bb04b75d73ea5ff291b8fdbc853c36f939c6cb258601ba339d1d848ce4e2c5ab',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FIXED_TERM_FT', 2, 'LIVE', 'templates/FIXED_TERM_FT_TCF_v2.md', '5f7011b36b85a9c9cd8240b7e3348701019367322a672a95e0fb5bae15317196',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration,contract_end_date,department,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'INTERNSHIP', 2, 'LIVE', 'templates/INTERNSHIP_TCF_v2.md', '3941a32b6f4863cd2f3ef981c1ce9a32017fd9bde8082a8438e12c154ec1e57a',
   '{candidate_name,cin,department,designation,internship_duration,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v2: plural-safe month phrases, no double list markers, letterhead CIN/office from registry. DEMO - for legal review.', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;
