-- 003_storage_adapter_contract.sql — schema version tracking + contract verification helper.
-- Run after 001 (and 002 on Supabase). The Worker calls `verifySchemaVersion()`
-- (`SELECT version FROM public.lec_schema_version WHERE id = 1`) and refuses to
-- archive unless version = 1.

CREATE TABLE IF NOT EXISTS public.lec_schema_version (
  id SMALLINT PRIMARY KEY CHECK (id = 1),
  version INT NOT NULL CHECK (version >= 1),
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO public.lec_schema_version (id, version) VALUES (1, 1)
ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, applied_at = pg_catalog.now();

ALTER TABLE public.lec_schema_version ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON TABLE public.lec_schema_version FROM PUBLIC, anon, authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON TABLE public.lec_schema_version TO service_role';
  END IF;
END
$$;

-- Contract check: returns one row per requirement; every row must have ok = true.
CREATE OR REPLACE FUNCTION public.lec_storage_contract_check()
RETURNS TABLE(check_name TEXT, ok BOOLEAN, detail TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_fn_oid oid;
  v_proconfig text[];
  v_secdef boolean;
BEGIN
  RETURN QUERY
    SELECT 'schema_version_1'::text,
           EXISTS (SELECT 1 FROM public.lec_schema_version v WHERE v.id = 1 AND v.version = 1),
           'version=1'::text;

  RETURN QUERY
    SELECT ('table_' || t.name)::text,
           (pg_catalog.to_regclass('public.' || t.name) IS NOT NULL),
           t.name::text
    FROM (VALUES
      ('epochs'), ('epoch_blocks'), ('nullifiers'), ('note_bundles'),
      ('archive_receipts'), ('peer_cards'), ('tlog_tiles'),
      ('sync_state'), ('pending_nullifiers'), ('lec_schema_version')
    ) AS t(name);

  SELECT p.oid, p.proconfig, p.prosecdef
    INTO v_fn_oid, v_proconfig, v_secdef
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public' AND p.proname = 'lec_append_epoch'
  LIMIT 1;

  RETURN QUERY SELECT 'rpc_exists'::text, v_fn_oid IS NOT NULL, coalesce(v_fn_oid::text, 'missing'::text);
  RETURN QUERY SELECT 'rpc_security_definer'::text, coalesce(v_secdef, false), 'SECURITY DEFINER required'::text;
  RETURN QUERY SELECT 'rpc_search_path_pinned'::text,
                      coalesce(v_proconfig @> ARRAY['search_path=pg_catalog, public'], false),
                      coalesce(pg_catalog.array_to_string(v_proconfig, ';'), ''::text);
  RETURN QUERY SELECT 'rpc_anon_no_execute'::text,
                      CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'anon')
                           THEN (v_fn_oid IS NOT NULL AND NOT pg_catalog.has_function_privilege('anon', v_fn_oid, 'EXECUTE'))
                           ELSE true END,
                      'anon must not execute lec_append_epoch'::text;
  RETURN QUERY SELECT 'rpc_authenticated_no_execute'::text,
                      CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'authenticated')
                           THEN (v_fn_oid IS NOT NULL AND NOT pg_catalog.has_function_privilege('authenticated', v_fn_oid, 'EXECUTE'))
                           ELSE true END,
                      'authenticated must not execute lec_append_epoch'::text;
  RETURN QUERY SELECT 'rpc_service_role_execute'::text,
                      CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'service_role')
                           THEN (v_fn_oid IS NOT NULL AND pg_catalog.has_function_privilege('service_role', v_fn_oid, 'EXECUTE'))
                           ELSE true END,
                      'service_role must execute lec_append_epoch'::text;
  RETURN QUERY SELECT 'rls_enabled_all'::text,
                      NOT EXISTS (
                        SELECT 1
                        FROM pg_catalog.pg_class c
                        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind = 'r' AND NOT c.relrowsecurity
                          AND c.relname IN (
                            'epochs', 'epoch_blocks', 'nullifiers', 'note_bundles',
                            'archive_receipts', 'peer_cards', 'tlog_tiles',
                            'sync_state', 'pending_nullifiers', 'lec_schema_version'
                          )
                      ),
                      'RLS enabled on every archive table'::text;
  RETURN QUERY SELECT 'rls_no_policies'::text,
                      NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_policies pol
                        WHERE pol.schemaname = 'public'
                          AND pol.tablename IN (
                            'epochs', 'epoch_blocks', 'nullifiers', 'note_bundles',
                            'archive_receipts', 'peer_cards', 'tlog_tiles',
                            'sync_state', 'pending_nullifiers', 'lec_schema_version'
                          )
                      ),
                      'deny-all: zero RLS policies'::text;
END;
$$;

REVOKE ALL ON FUNCTION public.lec_storage_contract_check() FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.lec_storage_contract_check() TO service_role';
  END IF;
END
$$;
