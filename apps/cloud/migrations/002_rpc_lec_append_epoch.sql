-- 002_rpc_lec_append_epoch.sql — Supabase hardened RPC (P0-02 + P0-03).
-- Adopts Jack #553 + all 4 adversarial fixes from Suçuk #554:
--   1. sync_state(id=1) is seeded here (001 also seeds it) and `IF NOT FOUND`
--      raises 'SYNC_STATE_MISSING' after the UPDATE — OK is never returned when
--      0 rows were updated.
--   2. No silent PVK / last_block_hash rewrite on replay:
--        * `pvk_sha256` is pinned on first append (zero seed -> p_pvk_sha256),
--          any different p_pvk_sha256 raises 'PVK_PIN_MISMATCH' (ERRCODE 22023);
--        * `last_block_hash` only moves when p_height_to > last_height (strict >);
--        * ON CONFLICT read-back also compares height_from/height_to, returning
--          'ARCHIVE_CONFLICT' even when the range differs with equal payload.
--   3. Explicit table-level REVOKE ALL ON TABLE ... FROM PUBLIC, anon, authenticated
--      (RLS alone can silently return 0 rows instead of 42501 under PostgREST).
--   4. Payload size/epoch/range checks run BEFORE pg_catalog.sha256(p_payload),
--      so oversized payloads cannot burn DB CPU on Supabase Free.
--
-- Hardening (blueprint v2.0): SECURITY DEFINER, SET search_path = pg_catalog, public
-- (pg_catalog FIRST, no pg_temp), all names schema-qualified, REVOKE ALL ON
-- FUNCTION ... FROM PUBLIC, anon, authenticated, GRANT EXECUTE ... TO service_role.
--
-- NOTE: Supabase-specific (references roles anon/authenticated/service_role).
-- On Neon run 001 + 003 only; NeonAdapter performs the read-back in the Worker.

CREATE OR REPLACE FUNCTION public.lec_append_epoch(
  p_epoch         BIGINT,
  p_height_from   BIGINT,
  p_height_to     BIGINT,
  p_bundle_sha256 BYTEA,
  p_payload       BYTEA,
  p_block_hash    BYTEA,
  p_pvk_sha256    BYTEA
)
RETURNS TABLE(status TEXT, stored_sha256 BYTEA, stored_byte_len INTEGER)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_calc_sha BYTEA;
  v_len      INTEGER;
  v_old_sha  BYTEA;
  v_old_len  INTEGER;
  v_old_from BIGINT;
  v_old_to   BIGINT;
  v_pin      BYTEA;
  v_zero_pin BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
  -- 1) Cheap argument validation FIRST (before any hashing).
  IF p_epoch IS NULL OR p_epoch < 0 THEN
    RAISE EXCEPTION 'LEC_BAD_EPOCH' USING ERRCODE = '22023';
  END IF;
  IF p_height_from IS NULL OR p_height_to IS NULL OR p_height_from < 0 OR p_height_to < p_height_from
     OR (p_height_to - p_height_from) >= 60 THEN
    RAISE EXCEPTION 'LEC_BAD_RANGE' USING ERRCODE = '22023';
  END IF;
  IF p_bundle_sha256 IS NULL OR pg_catalog.octet_length(p_bundle_sha256) <> 32
     OR p_block_hash IS NULL OR pg_catalog.octet_length(p_block_hash) <> 32
     OR p_pvk_sha256 IS NULL OR pg_catalog.octet_length(p_pvk_sha256) <> 32 THEN
    RAISE EXCEPTION 'LEC_BAD_HASH_LEN' USING ERRCODE = '22023';
  END IF;
  IF p_payload IS NULL OR pg_catalog.octet_length(p_payload) = 0
     OR pg_catalog.octet_length(p_payload) > 1048576 THEN
    RAISE EXCEPTION 'LEC_PAYLOAD_TOO_LARGE' USING ERRCODE = '22023';
  END IF;

  v_len := pg_catalog.octet_length(p_payload);
  v_calc_sha := pg_catalog.sha256(p_payload);
  IF v_calc_sha IS DISTINCT FROM p_bundle_sha256 THEN
    RAISE EXCEPTION 'PAYLOAD_SHA_MISMATCH' USING ERRCODE = '22023';
  END IF;

  -- 2) Single constant advisory lock for every append path (chunk = at most one epoch).
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('lec:append_epoch'));

  -- 3) The sync_state singleton must exist before we promise anything.
  SELECT ss.pvk_sha256 INTO v_pin FROM public.sync_state ss WHERE ss.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'SYNC_STATE_MISSING' USING ERRCODE = 'P0002';
  END IF;
  -- PVK pin is write-once: zero seed may be replaced once (deploy sets the real
  -- pinned PVK hash here), afterwards any different digest raises PVK_PIN_MISMATCH.
  IF v_pin IS DISTINCT FROM v_zero_pin AND v_pin IS DISTINCT FROM p_pvk_sha256 THEN
    RAISE EXCEPTION 'PVK_PIN_MISMATCH' USING ERRCODE = '22023';
  END IF;

  -- 4) Attempt the insert; conflict does NOT mean success.
  INSERT INTO public.note_bundles (epoch, height_from, height_to, bundle_sha256, byte_len, payload)
  VALUES (p_epoch, p_height_from, p_height_to, p_bundle_sha256, v_len, p_payload)
  ON CONFLICT (epoch) DO NOTHING;

  -- 5) Mandatory read-back of the stored row (P0-03), including the height range.
  SELECT nb.bundle_sha256, nb.byte_len, nb.height_from, nb.height_to
    INTO v_old_sha, v_old_len, v_old_from, v_old_to
  FROM public.note_bundles nb
  WHERE nb.epoch = p_epoch;

  IF v_old_sha IS DISTINCT FROM p_bundle_sha256
     OR v_old_len IS DISTINCT FROM v_len
     OR v_old_from IS DISTINCT FROM p_height_from
     OR v_old_to IS DISTINCT FROM p_height_to THEN
    RETURN QUERY SELECT 'ARCHIVE_CONFLICT'::TEXT, v_old_sha, v_old_len;
    RETURN;
  END IF;

  -- 6) Monotonic sync_state advancement (strict > for last_block_hash; PVK pin only fills zero seed).
  UPDATE public.sync_state
     SET last_epoch = GREATEST(last_epoch, p_epoch),
         last_height = GREATEST(last_height, p_height_to),
         last_block_hash = CASE WHEN p_height_to > last_height THEN p_block_hash ELSE last_block_hash END,
         pvk_sha256 = CASE WHEN pvk_sha256 = v_zero_pin THEN p_pvk_sha256 ELSE pvk_sha256 END,
         updated_at = pg_catalog.now()
   WHERE id = 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'SYNC_STATE_MISSING' USING ERRCODE = 'P0002';
  END IF;

  RETURN QUERY SELECT 'OK'::TEXT, v_old_sha, v_old_len;
END;
$$;

-- Ensure the singleton exists before the RPC can ever be called (idempotent).
INSERT INTO public.sync_state (id, last_epoch, last_height, last_block_hash, pvk_sha256)
VALUES (1, -1, 0, pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'), pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'))
ON CONFLICT (id) DO NOTHING;

-- ── Privilege lock-down (Postgres grants EXECUTE to PUBLIC by default!) ──────
REVOKE ALL ON FUNCTION public.lec_append_epoch(BIGINT,BIGINT,BIGINT,BYTEA,BYTEA,BYTEA,BYTEA) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lec_append_epoch(BIGINT,BIGINT,BIGINT,BYTEA,BYTEA,BYTEA,BYTEA) TO service_role;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON TABLE public.sync_state, public.pending_nullifiers, public.note_bundles FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.epochs, public.epoch_blocks, public.nullifiers, public.archive_receipts,
  public.peer_cards, public.tlog_tiles FROM PUBLIC, anon, authenticated;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated;

-- service_role is the only writer: least-privilege DML on archive tables.
GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO service_role;
