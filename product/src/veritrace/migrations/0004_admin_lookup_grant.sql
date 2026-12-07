-- VERITRACE migration 0004 (MEC04.01, DEF-PUB-01): restore the intended EXECUTE privilege of the
-- owner-role administrative CLI on vt.admin_tenant_by_slug(text). Forward-only; 0001-0003 unchanged.
--
-- Root cause. 0001 ran as veritrace_owner, then the function's owner. It granted EXECUTE TO
-- veritrace_owner and then transferred ownership to veritrace_definer. ALTER ... OWNER rewrites every
-- ACL entry naming the old owner, as grantee as well as grantor, to the new owner. The intended entry
-- veritrace_owner=X/veritrace_owner therefore became veritrace_definer=X/veritrace_definer, and the
-- administrative CLI (principal create/set-state --tenant, audit verify --tenant) fails with SQLSTATE 42501.
--
-- Correction. Only the function owner may grant on it, so the grant is issued as veritrace_definer
-- (veritrace_owner holds SET, not INHERIT, on that role). Nothing else changes:
-- - the function stays SECURITY DEFINER, owned by veritrace_definer, with search_path pinned;
-- - PUBLIC and veritrace_app gain nothing;
-- - no role gains SUPERUSER, BYPASSRLS or ownership.
SET ROLE veritrace_definer;
GRANT EXECUTE ON FUNCTION vt.admin_tenant_by_slug(text) TO veritrace_owner;
RESET ROLE;
