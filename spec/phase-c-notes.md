# Phase C — P2P, Dandelion++, OHTTP/Tor, Indexer & Encrypted Mempool Notes

## 1. `lec-net` (real libp2p, strict channels, buckets, Dandelion++, addrman, OHTTP)

* **Transport**: `libp2p 0.57.1` with `TCP + Noise_XX + Yamux` only; the `plaintext`
  feature is not enabled and there is no raw-TCP fallback. Peer identity is Ed25519.
* **Strict channel isolation**: one request-response `Behaviour` per protocol ID:
  `/lec/peer/v1`, `/lec/tx/v1`, `/lec/block/v1`, `/lec/finality/v1`,
  `/lec/encmempool/v1`, `/lec/dandelion/v1`. A stream's codec whitelists message kinds
  for its channel (`E-0702` otherwise) and the frame header carries the channel id.
* **Single-frame buckets** (`frame.rs`):
  * tx-sensitive channels (`Tx`, `Dandelion`, `EncMempool`) MUST encode exactly one
    bucket of **16,384 B** or **32,768 B**; any other length, non-zero padding,
    concatenated/trailing frames or >32,768 B payloads are rejected with `E-0201`.
  * General channels (`Peer`, `Block`, `Finality`) use canonical `LEC1` plain frames
    with an 8 MiB ceiling; bucket-only channels refuse plain frames (`E-0702`).
  * Frame header: `LECFRM1\0 | channel u8 | kind u8 | payload_len u16 | reserved u32`
    (16 B), payload, deterministic zero padding.
* **`wtxid` 64 B**: `Wtxid64 = txid(32) || wtxid(32)`; `TxDedup` is keyed on all 64 B.
  `/lec/tx/v1` supports `TxInv` (64 B keys), `TxGetData` and `TxPush`/`TxBatch`; the
  node only serves public mempool txs for `TxGetData`.
* **Dandelion++ state machine** (`dandelion.rs`):
  * private stempool (RAM, max 5,000, age/size eviction, no public entry accessor);
  * epoch rotation every **600 s**, `k = 2` outbound stem candidates selected per
    epoch by a deterministic daily nKey; one peer per stem tx (non-parallel);
  * p_fluff = **0.10** at origin and at each relay hop (`P_STEM = 0.90`);
  * embargo deadline = `now + 30 s + Uniform(0..15 s)` derived per `wtxid`
    (`30 <= delay < 45 s`); `tick(now)` is the only exit to fluff;
  * misbehavior score `>= 20` excludes a peer from the stem set (desync);
  * `StemTx` does not carry txid/wtxid in the clear.
* **`addrman`**: daily `nKey = BLAKE3("LEC-nKey-v1" || utc_day || peer_id)`, subnet
  bucketing `/16` IPv4, `/32` IPv6, separate Onion group; separate slots Clearnet
  `8 out / 24 in`, Onion/I2P `4 out`; max 1 peer/IP, max 4 peers/ASN, max 4 peers per
  nKey bucket; private temporary bans (no enumerator, `Debug` redacts peer IDs).
* **OHTTP (RFC 9458) / Tor Fail-Closed**:
  * `ohttp 0.9` + `bhttp 0.9` (`rust-hpke`) — HPKE `DHKEM(X25519, HKDF-SHA256)` /
    `HKDF-SHA256` / `ChaCha20Poly1305`; config list (`application/ohttp-keys`) is pinned.
  * Request and response are encrypted binary HTTP messages padded with zero bytes to
    the same **exact** bucket (16,384 or 32,768 B), no fragmentation. Outer request
    overhead 55 B, response overhead 48 B; payload overflow → `E-0201`.
  * `FailClosedTransport` modes: `LocalNode`, `Ohttp`, `TorArti`, `BlockedFailClosed`.
    Missing pinned config/relay URL, blocked mode, relay failure, missing `.onion` URL/
    SOCKS endpoint or unreachable Tor SOCKS all return `E-0202`; there is no clearnet
    code path (`clearnet_attempts == 0` by construction).
  * `TorArti` performs a real SOCKS5 CONNECT to the configured local Tor proxy using a
    `.onion` host only (non-.onion hosts are refused).
  * Gateway responses strip `Set-Cookie`/`X-Forwarded-For`/`Forwarded`, always add
    `Cache-Control: no-store`, and never log client IPs.

## 2. `lec-indexer` & `bin/lec-indexer`

* **Backends**: `StateBackend` (direct `lec-storage` blocks + state snapshots) and
  `FetchBackend` (node JSON-RPC `getinfo` + new `getindexdata`); both produce
  `lec_node::node::IndexBlockData`. `index_block_data_from_storage` reconstructs
  historical state from the latest snapshot ≤ height and replays blocks.
* **Ingest validation**: canonical header decode, height/epoch/timestamp/root field
  match, header hash match, parent link (`validate_link`), real Equihash PoW for
  height > 0, sequential depth-16 subtype indices (`leaf_count == (idx+1)*65536`),
  unique txid/nullifier. Any mismatch → `E-0801`.
* **`Fetch == State` parity**: `parity_check` compares header bytes, hash/prev/roots,
  finalized fields/record, turnstile snapshot, fee schedule snapshot, all subtree roots,
  `CompactBlock` bytes/actions and finality state; any difference → `E-0801`.
* **Indexed `SubtreeRoots` (depth 16)**: `BTreeMap<(pool_id, subtree_index), entry>`;
  a page is one range scan `O(log n + k)` — 10,000 roots served in 40 range queries
  in <200 ms (test measured; `subtree_queries == 40`, zero node RPC calls).
* **HTTP REST + OHTTP gateway** (`IndexerServer`, loopback default; no separate gRPC
  listener):
  * `GET /v1/tip`, `/v1/headers/{height}`, `/v1/compact?start=&count=`, `/v1/subtrees?pool=&start=&count=`,
    `/v1/nullifiers?start=&count=`, `/v1/fee-schedule`, `/v1/tx/{txid}`, `/v1/value-pools`,
    `/v1/turnstile`, `/v1/finality/{epoch}`, `/v1/mempool` (always empty),
    `/ohttp-config`, `POST /ohttp`.
  * Compact blocks include `height, hash, prev_hash, timestamp, metadata (tree sizes +
    roots), txs[].actions[] {cmx, nullifier, ephemeral_key, view_tag,
    enc_ciphertext_prefix}`.
  * Every block/tx response includes explicit `finality_state`: `"FINALIZED_QC"` or
    `"POW_UNFINALIZED"` (Steering #303/#305). The HTTP/OHTTP headers also carry
    `X-Lec-Snapshot`, `X-Lec-Provenance`, `X-Lec-Finality-State`.
  * **Strictly stateless**: no `Set-Cookie`, no `X-Forwarded-For`/`Forwarded` echo, no
    client IP stored/logged, `Cache-Control: no-store` on all responses.
  * Indexer holds no mempool/stempool data, so private/stem txs are never queryable.
* **CLI** `bin/lec-indexer` (package `lec-indexer-cli`, binary `lec-indexer`):
  `--version`, `sync`, `serve`, `parity`.

## 3. `lec-node` wiring

* `StateTx` gains `actions: Vec<StateAction>` (cmx/nullifier/ephemeral_key/view_tag/
  ciphertext prefix) carried in the canonical `LECSTX1` node tx codec and indexed into
  CompactBlocks. Existing Phase A/B state codec remains unchanged.
* `Node.stempool` (`Stempool`, RAM only) is separate from `Node.mempool`; RPC
  `getrawmempool`/`getmempoolinfo`, block templates and `/lec/tx/v1` only see public
  mempool. Private/stem submissions enter only `stempool`; `fluff_due_stempool(now)`
  moves due entries to the public mempool. Stempool and encrypted mempool are preserved
  across non-finalized `rollback_to` reorgs.
* `EncryptedMempool`: threshold (43-of-64) envelope queue; envelope bucket must be
  16,384 or 32,768 with ciphertext exactly `bucket - 16 (frame header) - 130 (envelope
  header)` = **16,238 B / 32,622 B** (so the encoded envelope fills one single-frame
  bucket; a raw 32,768 B ciphertext cannot fit with headers). Fixed escrow denominations
  `{0.01, 0.1, 1} LEC`, expiry/duplicate checks (`E-0203`), threshold decrypt shares.
* `NodeNetwork` (`lec-node::p2p`) wires `lec_net::P2PNode` channels into node state:
  block announce/get/data (`/lec/block/v1`), public tx inv/getdata/push (`/lec/tx/v1`),
  StemTx/FluffTx (`/lec/dandelion/v1`), finality QC/query (`/lec/finality/v1`), and
  encrypted envelopes/shares (`/lec/encmempool/v1`). `QuorumCertificate` has a canonical
  wire codec (`LECQC1`).
* New node RPC methods: `getrawmempool`, `getmempoolinfo`, `getindexdata`.

## 4. Tests (97 passed, 0 failed, 0 ignored)

Phase C added 13 tests (84 → 97):
* `lec-net` (7): strict bucket sizes/rejection/non-zero padding/no-split; 64 B wtxid
  dedup + inv/getdata; Dandelion++ epoch/fluff/embargo/desync; addrman buckets/slots/
  IP/ASN/private bans; OHTTP gateway roundtrip/padding/stateless/Set-Cookie strip;
  fail-closed OHTTP/Tor zero clearnet; real 2-node libp2p TCP+Noise+Yamux channel
  isolated exchange.
* `lec-node` (2): stempool isolation from RPC/template/public mempool + fluff + reorg
  preservation; encrypted mempool buckets/escrow/expiry/threshold.
* `lec-indexer` (4): 10k indexed SubtreeRoots <200 ms with 40 range queries (no N+1);
  finality_state transitions; parity E-0801 on mismatch; **real multi-node P2P**
  (2 libp2p nodes, mined blocks 1–2 via Equihash, block announce/pull, public tx,
  stem tx, encrypted envelope, finality QC, reorg + stempool preservation, indexer
  Fetch==State parity, HTTP/OHTTP gateway, statelessness).

## 5. Build environment / cross-compilation

* Linux toolchain used `zig cc`; `.cargo/config.toml` now sets:
  * `CC_x86_64_unknown_linux_gnu = .cargo/cc-linux.sh` (translates
    `--target=x86_64-unknown-linux-gnu` → `x86_64-linux-gnu` for `ring`);
  * `CC_x86_64_pc_windows_gnu = .cargo/cc-windows.sh` (strips Cargo's target flag
    before the MinGW zig wrapper);
  * Windows linker = `.cargo/ld-windows.sh` (drops `-Wl,*.def` arguments from
    `if-watch`'s cdylib link that zig's linker rejects, then invokes MinGW wrapper).
* Verified `cargo build --target x86_64-pc-windows-gnu --bin lemonzd --bin lemonz-miner
  --bin lec-indexer --offline` produces `lemonzd.exe`, `lemonz-miner.exe` and
  `lec-indexer.exe`.
* `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --offline` are clean (zero warnings).

## 6. Notes / follow-ups

* In-circuit Pedersen `cv` ECC gadget remains a **P0 Mainnet Blocker** logged for the
  dedicated Circuit Hardening / Audit phase before final release (Steering #305); not
  changed in Phase C.
* gRPC: the indexer exposes HTTP REST + the RFC 9458 OHTTP gateway endpoint; no
  separate HTTP/2 gRPC/protobuf listener is included in this phase.
* Encrypted envelope payload ceiling is 16,238 B / 32,622 B (single-frame bucket minus
  frame + envelope headers), as noted above; raw 32,768 B ciphertext is rejected so no
  split can occur.
* OHTTP bucket padding includes the 55 B request / 48 B response HPKE/OHTTP overhead
  inside the same 16,384/32,768 B bucket.
