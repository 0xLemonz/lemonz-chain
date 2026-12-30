-- 001_archive_schema.sql — Cloud-LEC shared Postgres archive schema (Neon Free & Supabase Free).
-- Zero R2, zero credit card. Written only by the Worker service role; anon/authenticated
-- get 42501 permission denied via RLS (deny-all, no policies) + REVOKE, guarded so the
-- same file also runs on Neon where Supabase's anon/authenticated roles do not exist.

-- ── Epoch checkpoints ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.epochs (
  epoch BIGINT PRIMARY KEY CHECK (epoch >= 0),
  checkpoint_height BIGINT NOT NULL CHECK (checkpoint_height >= 0),
  checkpoint_hash BYTEA NOT NULL CHECK (octet_length(checkpoint_hash) = 32),
  prev_checkpoint_hash BYTEA CHECK (prev_checkpoint_hash IS NULL OR octet_length(prev_checkpoint_hash) = 32),
  state_root BYTEA NOT NULL CHECK (octet_length(state_root) = 32),
  sig_bundle JSONB NOT NULL,
  circuit_version SMALLINT NOT NULL CHECK (circuit_version >= 0),
  pvk_sha256 BYTEA NOT NULL CHECK (octet_length(pvk_sha256) = 32),
  block_count INT NOT NULL DEFAULT 0 CHECK (block_count >= 0 AND block_count <= 60),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Archival blocks (body_blob is the canonical compact-block bytes) ─────────
CREATE TABLE IF NOT EXISTS public.epoch_blocks (
  epoch BIGINT NOT NULL REFERENCES public.epochs(epoch) ON DELETE RESTRICT,
  height BIGINT NOT NULL CHECK (height >= 0),
  hash BYTEA NOT NULL CHECK (octet_length(hash) = 32),
  prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
  epoch_offset INT NOT NULL CHECK (epoch_offset >= 0 AND epoch_offset < 60),
  header BYTEA NOT NULL CHECK (octet_length(header) = 316),
  body_blob BYTEA NOT NULL CHECK (octet_length(body_blob) > 0 AND octet_length(body_blob) <= 32768),
  sha256 BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
  byte_len INT NOT NULL CHECK (byte_len > 0 AND byte_len = octet_length(body_blob)),
  PRIMARY KEY (epoch, height),
  UNIQUE (height),
  UNIQUE (hash)
);

-- ── Spent nullifiers: UNIQUE(nf) makes cross-epoch double spends detectable ──
CREATE TABLE IF NOT EXISTS public.nullifiers (
  nf BYTEA PRIMARY KEY CHECK (octet_length(nf) = 32),
  epoch BIGINT NOT NULL CHECK (epoch >= 0),
  height BIGINT NOT NULL CHECK (height >= 0),
  leaf_index BIGINT NOT NULL CHECK (leaf_index >= 0)
);
CREATE INDEX IF NOT EXISTS nullifiers_epoch_idx ON public.nullifiers (epoch);

-- ── Epoch note bundles (one row per epoch, P0-03 digest verified) ────────────
CREATE TABLE IF NOT EXISTS public.note_bundles (
  epoch BIGINT PRIMARY KEY CHECK (epoch >= 0),
  height_from BIGINT NOT NULL CHECK (height_from >= 0),
  height_to BIGINT NOT NULL CHECK (height_to >= height_from),
  bundle_sha256 BYTEA NOT NULL CHECK (octet_length(bundle_sha256) = 32),
  byte_len INTEGER NOT NULL CHECK (byte_len > 0 AND byte_len <= 1048576),
  payload BYTEA NOT NULL CHECK (octet_length(payload) = byte_len),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Archive receipts (UNIQUE(epoch) + prev_checkpoint_hash chain) ────────────
CREATE TABLE IF NOT EXISTS public.archive_receipts (
  epoch BIGINT PRIMARY KEY CHECK (epoch >= 0),
  sha256 BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
  prev_checkpoint_hash BYTEA CHECK (prev_checkpoint_hash IS NULL OR octet_length(prev_checkpoint_hash) = 32),
  byte_len BIGINT NOT NULL CHECK (byte_len >= 0),
  blocks_applied INT NOT NULL DEFAULT 0 CHECK (blocks_applied >= 0 AND blocks_applied <= 60),
  nullifiers_applied INT NOT NULL DEFAULT 0 CHECK (nullifiers_applied >= 0),
  tiles_applied INT NOT NULL DEFAULT 0 CHECK (tiles_applied >= 0 AND tiles_applied <= 256),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Signed PeerCards registry (data-only peers, no script hosts) ─────────────
CREATE TABLE IF NOT EXISTS public.peer_cards (
  node_id TEXT PRIMARY KEY CHECK (char_length(node_id) = 64),
  operator_id TEXT NOT NULL,
  url TEXT NOT NULL CHECK (url LIKE 'https://%'),
  genesis_hash BYTEA NOT NULL CHECK (octet_length(genesis_hash) = 32),
  chain_id TEXT NOT NULL,
  storage_backend TEXT NOT NULL CHECK (storage_backend IN ('neon', 'supabase', 'do', 'purecf')),
  capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
  height BIGINT NOT NULL CHECK (height >= 0),
  finalized_height BIGINT NOT NULL CHECK (finalized_height >= 0 AND finalized_height <= height),
  head_root BYTEA NOT NULL CHECK (octet_length(head_root) = 32),
  checkpoint_hash BYTEA NOT NULL CHECK (octet_length(checkpoint_hash) = 32),
  ts BIGINT NOT NULL,
  valid_until BIGINT NOT NULL,
  sig BYTEA NOT NULL CHECK (octet_length(sig) = 64),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (valid_until > ts AND valid_until - ts <= 3600)
);

-- ── Logical tlog tiles (each full tile = 256 hashes * 32 B = 8,192 B) ────────
CREATE TABLE IF NOT EXISTS public.tlog_tiles (
  level INT NOT NULL CHECK (level >= 0),
  idx BIGINT NOT NULL CHECK (idx >= 0),
  partial INT NOT NULL DEFAULT 0 CHECK (partial >= 0),
  data BYTEA NOT NULL CHECK (octet_length(data) <= 8192),
  sha256 BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
  byte_len INT NOT NULL CHECK (byte_len = octet_length(data)),
  PRIMARY KEY (level, idx, partial)
);

-- ── Sync state (single row, Jack #553) ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.sync_state (
  id SMALLINT PRIMARY KEY CHECK (id = 1),
  last_epoch BIGINT NOT NULL DEFAULT -1,
  last_height BIGINT NOT NULL DEFAULT 0,
  last_block_hash BYTEA NOT NULL CHECK (octet_length(last_block_hash) = 32),
  pvk_sha256 BYTEA NOT NULL CHECK (octet_length(pvk_sha256) = 32),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO public.sync_state (id, last_epoch, last_height, last_block_hash, pvk_sha256)
VALUES (1, -1, 0, pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'), pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'))
ON CONFLICT (id) DO NOTHING;

-- ── Pending nullifiers (Jack #553) ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.pending_nullifiers (
  nf BYTEA PRIMARY KEY CHECK (octet_length(nf) = 32),
  tx_hash BYTEA NOT NULL CHECK (octet_length(tx_hash) = 32),
  first_seen_h BIGINT NOT NULL CHECK (first_seen_h >= 0),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_nf_expires ON public.pending_nullifiers (expires_at);

-- ── Deny-all hardening (works on Supabase and is a no-op on plain Neon) ──────
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE CREATE ON SCHEMA public FROM PUBLIC';
    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated';
  END IF;
END
$$;

ALTER TABLE public.epochs             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.epoch_blocks       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.nullifiers         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.note_bundles       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.archive_receipts   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.peer_cards         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tlog_tiles         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_state         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pending_nullifiers ENABLE ROW LEVEL SECURITY;
-- No RLS policies are created: anon/authenticated are denied everything (42501).
