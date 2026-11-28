-- Migration 007: master templates v3.
-- (1) the 'generated from master template ...' footer is now filled from the master actually used ({{ template_ref }}),
--     so a letter can never name the wrong template version; (2) the DEMO banners are removed from the letter text
--     (owner decision). Substantive text is unchanged. v2 is archived, v1 stays archived. Idempotent.
-- NOTE: the templates are still NOT legally reviewed: that is now tracked outside the letter. See templates/CHANGES_v3.md.

INSERT INTO data_dictionary
  (token_name, category, data_type, pii_classification, deidentified_replacement, required_for_types, description)
VALUES
  ('template_ref', 'SCALAR_ORG', 'string', 'SAFE_METADATA', '{{template_ref}}', '{FULL_TIME,FIXED_TERM_FT}', 'Name of the master template version the letter was built from, e.g. FULL_TIME_TCF_v3')
ON CONFLICT (token_name) DO NOTHING;

-- archive the previous LIVE version first: only one LIVE master per org x type is allowed
UPDATE template_masters SET status = 'ARCHIVED_READONLY' WHERE version_num = 2 AND status = 'LIVE';

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FULL_TIME', 3, 'LIVE', 'templates/FULL_TIME_GATI_v3.md', 'acf53b2b95e28f08407504a08896f512367a710e951c919da2965f4e597d76b4',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,template_ref,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'FIXED_TERM_FT', 3, 'LIVE', 'templates/FIXED_TERM_FT_GATI_v3.md', '07648319eaa9b543cba195ebdc080f4a90fa05137e1c307959aafe0d92c1868b',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration,contract_end_date,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,template_ref,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('gati', 'INTERNSHIP', 3, 'LIVE', 'templates/INTERNSHIP_GATI_v3.md', '1c5efccdd2b714429ddc5b9ac699d9c3d12422b3dee90b776e4d61cd22dea7b6',
   '{candidate_name,cin,department,designation,internship_duration,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_GATI', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FULL_TIME', 3, 'LIVE', 'templates/FULL_TIME_TCF_v3.md', '76e124e75db1898a835fb73b364981d89db55c7101015fa46bff919948f63756',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,department,designation,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,template_ref,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'FIXED_TERM_FT', 3, 'LIVE', 'templates/FIXED_TERM_FT_TCF_v3.md', '30212f12399055791277a4cf12b15f646d93a60cca10155c75834e0146e4f2ee',
   '{annual_ctc_formatted,annual_ctc_words,candidate_name,cin,contract_duration,contract_end_date,department,joining_date,leave_entitlement_days,letter_date,notice_period_days,org_legal_name,org_registered_address,permanent_address,probation_period,reporting_manager,role_title,signatory_designation,signatory_name,template_ref,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;

INSERT INTO template_masters
  (org_id, letter_type, version_num, status, storage_path, file_sha256, required_tokens,
   created_by_role_id, approved_by_role_id, reason_code, reason_note, published_at)
VALUES
  ('tcf', 'INTERNSHIP', 3, 'LIVE', 'templates/INTERNSHIP_TCF_v3.md', '584e3acc5de66721d590c083b87c8d81416f4bb96900ba4ef48670f497d8ca05',
   '{candidate_name,cin,department,designation,internship_duration,internship_end_date,joining_date,letter_date,org_legal_name,org_registered_address,permanent_address,reporting_manager,signatory_designation,signatory_name,stipend_monthly_formatted,work_location}',
   'ROLE_SYSTEM_SEED', 'ROLE_SIGNATORY_TCF', 'CORRECTION',
   'v3: footer names the master actually used; DEMO banners removed (owner decision).', now())
ON CONFLICT (org_id, letter_type, version_num) DO UPDATE SET status = 'LIVE', storage_path = EXCLUDED.storage_path,
  file_sha256 = EXCLUDED.file_sha256, required_tokens = EXCLUDED.required_tokens;
