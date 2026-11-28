-- Migration 010: only the owner's standardised templates remain.
-- v1-v3 (the earlier template pack, archived since migration 009) are retired. Drafts that were built from them keep
-- their own recorded fingerprint (offer_draft_versions.master_sha256) but no longer point at a master row, and cannot be
-- edited any more: regenerate them. Idempotent: with nothing archived, every statement does nothing.
UPDATE offer_draft_versions SET master_id = NULL
 WHERE master_id IN (SELECT master_id FROM template_masters WHERE status = 'ARCHIVED_READONLY' AND version_num <= 3);
UPDATE template_coverage_requests SET resolved_master_id = NULL
 WHERE resolved_master_id IN (SELECT master_id FROM template_masters WHERE status = 'ARCHIVED_READONLY' AND version_num <= 3);
DELETE FROM template_masters WHERE status = 'ARCHIVED_READONLY' AND version_num <= 3;
