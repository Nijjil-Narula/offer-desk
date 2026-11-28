-- Demo seed: 2 organisations x 3 letter types. ALL VALUES ARE SYNTHETIC PLACEHOLDERS.
-- CINs, addresses and signatories below are fake; replace from the real registry before any real use.
-- Idempotent: safe to re-run.

INSERT INTO letter_types (code, label, may_involve_minor) VALUES
  ('FULL_TIME',     'Full-Time Offer',      false),
  ('FIXED_TERM_FT', 'Fixed-Term Full-Time', false),
  ('INTERNSHIP',    'Internship',           true)
ON CONFLICT (code) DO NOTHING;

INSERT INTO org_registry
  (org_id, legal_name, cin, registered_address, umbrella_entity, mailbox_key, sender_display_name,
   signatory_role_id, signatory_name, signatory_designation, comp_rules_profile_id)
VALUES
  ('gati', 'GATI Foundation', 'U00000DL2026NPL000001',
   'PLACEHOLDER ADDRESS, New Delhi 110001',
   'SFI Impact Foundation', 'sfi-impact', 'GATI Foundation | Talent Acquisition',
   'ROLE_SIGNATORY_GATI', 'Demo Signatory (GATI)', 'Authorised Signatory', 'COMP_GATI_V1'),
  ('tcf', 'The Convergence Foundation', 'U00000DL2026NPL000002',
   'PLACEHOLDER ADDRESS, New Delhi 110001',
   'The Convergence Foundation', 'tcf', 'The Convergence Foundation | Talent Acquisition',
   'ROLE_SIGNATORY_TCF', 'Demo Signatory (TCF)', 'Authorised Signatory', 'COMP_TCF_V1')
ON CONFLICT (org_id) DO NOTHING;

-- Starter data dictionary. Refined in Phase 5 as the six templates are written.
INSERT INTO data_dictionary
  (token_name, category, data_type, pii_classification, deidentified_replacement, required_for_types, description)
VALUES
  ('candidate_name',      'SCALAR_PII',  'string',  'DIRECT_PII',    '{{candidate_name}}',    '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Candidate full name'),
  ('permanent_address',   'SCALAR_PII',  'string',  'DIRECT_PII',    '{{permanent_address}}', '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Candidate permanent address'),
  ('location',            'SCALAR_PII',  'string',  'DIRECT_PII',    '{{location}}',          '{}',                                   'Candidate current location'),
  ('phone',               'SCALAR_PII',  'string',  'DIRECT_PII',    '{{phone}}',             '{}',                                   'Candidate phone number'),
  ('email',               'SCALAR_PII',  'string',  'DIRECT_PII',    '{{email}}',             '{}',                                   'Candidate email address'),
  ('org_legal_name',      'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{org_legal_name}}',    '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Hiring organisation legal name'),
  ('org_cin',             'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{org_cin}}',           '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Hiring organisation CIN'),
  ('org_registered_address','SCALAR_ORG','string',  'SAFE_METADATA', '{{org_registered_address}}','{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}','Hiring organisation registered address'),
  ('signatory_name',      'SCALAR_ORG',  'string',  'SAFE_METADATA', '{{signatory_name}}',    '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Authorised signatory name'),
  ('signatory_designation','SCALAR_ORG', 'string',  'SAFE_METADATA', '{{signatory_designation}}','{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}','Authorised signatory designation'),
  ('letter_date',         'SCALAR_ORG',  'date',    'SAFE_METADATA', '{{letter_date}}',       '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Date of the letter'),
  ('role_title',          'SCALAR_COMP', 'string',  'SAFE_METADATA', '{{role_title}}',        '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Role or designation offered'),
  ('joining_date',        'SCALAR_COMP', 'date',    'SAFE_METADATA', '{{joining_date}}',      '{FULL_TIME,FIXED_TERM_FT,INTERNSHIP}', 'Proposed date of joining'),
  ('notice_period_days',  'SCALAR_COMP', 'integer', 'SAFE_METADATA', '{{notice_period_days}}','{FULL_TIME,FIXED_TERM_FT}',            'Notice period in days'),
  ('probation_months',    'SCALAR_COMP', 'integer', 'SAFE_METADATA', '{{probation_months}}',  '{FULL_TIME,FIXED_TERM_FT}',            'Probation period in months'),
  ('leave_entitlement_days','SCALAR_COMP','integer','SAFE_METADATA', '{{leave_entitlement_days}}','{FULL_TIME,FIXED_TERM_FT}',        'Annual leave entitlement in days'),
  ('contract_end_date',   'SCALAR_COMP', 'date',    'SAFE_METADATA', '{{contract_end_date}}', '{FIXED_TERM_FT}',                      'Fixed-term contract end date'),
  ('contract_duration_months','SCALAR_COMP','integer','SAFE_METADATA','{{contract_duration_months}}','{FIXED_TERM_FT}',              'Fixed-term contract duration in months'),
  ('internship_end_date', 'SCALAR_COMP', 'date',    'SAFE_METADATA', '{{internship_end_date}}','{INTERNSHIP}',                        'Internship end date'),
  ('internship_duration_months','SCALAR_COMP','integer','SAFE_METADATA','{{internship_duration_months}}','{INTERNSHIP}',              'Internship duration in months'),
  ('annual_ctc_formatted','SCALAR_COMP', 'money',   'SALARY_EXACT',  '{{annual_ctc_band}}',   '{FULL_TIME,FIXED_TERM_FT}',            'Annual CTC, formatted'),
  ('annual_ctc_words',    'SCALAR_COMP', 'string',  'SALARY_EXACT',  '{{annual_ctc_band}}',   '{FULL_TIME,FIXED_TERM_FT}',            'Annual CTC in words'),
  ('stipend_monthly_formatted','SCALAR_COMP','money','SALARY_EXACT', '{{stipend_band}}',      '{INTERNSHIP}',                         'Monthly stipend, formatted'),
  ('comp_rows',           'TABLE_ROW',   'table',   'SALARY_EXACT',  '{{comp_table}}',        '{FULL_TIME,FIXED_TERM_FT}',            'Compensation breakup table rows')
ON CONFLICT (token_name) DO NOTHING;
