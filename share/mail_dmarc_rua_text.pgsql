-- Room for a long list of report addresses. Databases created by Mail::DMARC
-- 2.20261229 or earlier hold 255 characters of it, so reports go only to the
-- addresses that fit. Safe to re-run.
--
--   psql dmarc_report < mail_dmarc_rua_text.pgsql

ALTER TABLE report_policy_published ALTER COLUMN rua TYPE text;
