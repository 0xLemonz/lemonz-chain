/* tslint:disable */
/* eslint-disable */

/**
 * Stateful vault session: keeps the DEK inside WASM linear memory only. JS sees
 * vault bytes (ciphertext) and the plaintext body after a successful unlock, never
 * the DEK. `lock()` zeroizes the DEK.
 */
export class LecVault {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    addPrfWrap(prf_out_hex: string, credential_id: string): number;
    add_password_wrap(password: string): number;
    add_recovery_wrap(phrase: string): number;
    /**
     * Create a new vault with OS-random DEK and the given wraps (empty strings skip
     * a wrap). The body is encrypted with the DEK and the DEK stays in WASM memory.
     */
    static create(created_at: bigint, password: string, recovery_phrase: string, prf_out_hex: string, credential_id: string, body_hex: string): LecVault;
    /**
     * Decrypt the body (hex) with the unlocked DEK.
     */
    decryptBodyHex(): string;
    /**
     * Load vault ciphertext bytes (starts locked).
     */
    static fromBytesHex(vault_hex: string): LecVault;
    /**
     * Inspect wrap slots + policy without secrets.
     */
    info_json(): string;
    is_unlocked(): boolean;
    /**
     * Zeroize the DEK and lock the vault.
     */
    lock(): void;
    openPrf(prf_out_hex: string, credential_id: string): void;
    open_password(password: string): void;
    open_recovery(phrase: string): void;
    /**
     * Seal a new body plaintext (hex) with the unlocked DEK.
     */
    seal_body(body_hex: string): void;
    /**
     * Vault ciphertext bytes (safe to persist in OPFS/IndexedDB).
     */
    toBytesHex(): string;
}

/**
 * Stateful wasm wallet: holds the derived account and scanner in WASM linear memory.
 */
export class LecWallet {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Public account path label (`m/32'/19525'/account'/0'`).
     */
    account_path(): string;
    /**
     * Spend-before-Sync anchor selection result.
     */
    anchor_before_sync_json(tip_height: bigint, tip_time: bigint): string;
    /**
     * Apply a `/v1/subtrees` response JSON page with Subtree Grafting (`VERIFY_EVERY=16`).
     * `dirty_json`: JSON array of subtree indexes containing wallet notes.
     * `local_leaves_json`: `{"<index>":[hex leaves…]}` for mandatory verified subtrees.
     */
    apply_subtrees_json(entries_json: string, dirty_json: string, local_leaves_json: string): string;
    /**
     * 4-state `Observed` balance + Spend-before-Sync anchor eligibility.
     */
    balance_json(tip_height: bigint, tip_time: bigint): string;
    /**
     * Build a 2-Action (`k = 13`) shielded transfer locally in WASM and verify it.
     *
     * `params_json`: `{ "recipient": "zu1…", "amount_lem": u64, "tip_height": u64,
     * "tip_time": u64, "expiry_height": u64, "change_index": u32, "memo": "text"? }`
     * Returns txid/wtxid/fee/change/proof size and the envelope actions (hex) — never
     * any key material.
     */
    build_transfer_2_json(params_json: string): string;
    /**
     * Create a wallet handle directly from a BIP-39 recovery phrase; the derived
     * seed stays inside WASM memory and is zeroized after account derivation.
     */
    static fromPhrase(phrase: string, account_index: number, network_id: number, consensus_branch: number): LecWallet;
    /**
     * Frontier/grafting status for the sync UI.
     */
    frontier_status_json(): string;
    /**
     * Network id byte.
     */
    network_id(): number;
    /**
     * Create a wallet handle from a 32-byte seed (hex). The seed itself is not stored.
     */
    constructor(seed_hex: string, account_index: number, network_id: number, consensus_branch: number);
    /**
     * Scan a `/v1/compact` response JSON page (compact block sync + view-tag scan).
     * `target_height > 0` marks the scan complete once that height is scanned.
     */
    scan_compact_page(compact_json: string, target_height: bigint): string;
    /**
     * Transparent address (`tu…`).
     */
    tu_address(): string;
    /**
     * Shielded address (`zu…`) at a diversifier index.
     */
    zu_address(diversifier_index: number): string;
}

/**
 * Address poisoning defense: compare a candidate address against the history of
 * previously used addresses; returns the best lookalike with a side-by-side red diff.
 */
export function address_poisoning_json(candidate: string, history_json: string): string;

/**
 * Canonical ZIP-321 URI builder. `amount_lem == 0` omits the amount; empty hex/message
 * omit those parameters.
 */
export function build_uri_json(address: string, network_id: number, amount_lem: bigint, memo_hex: string, message: string): string;

/**
 * Derive addresses for a seed/account — returns **only public** addresses and the
 * path labels (never the seed, spend key or viewing key material).
 */
export function derive_keys_json(seed_hex: string, account_index: number, network_id: number, diversifier_index: number): string;

/**
 * Re-export helpers used by JS glue for page serialization in tests.
 */
export function echo_compact_page_json(json: string): string;

/**
 * `Observed` view helper for the UI: format a balance bucket, `—` when unknown.
 */
export function format_observed_json(known: boolean, value: bigint, code: string): string;

/**
 * Generate a fresh BIP-39 24-word recovery phrase from OS randomness.
 *
 * Fail-closed: returns `Err("E-0304: …")` if the OS CSPRNG is unavailable (never an
 * empty string or a predictable phrase). `wasm-bindgen` turns `Err` into a JS exception.
 */
export function generate_recovery_phrase(): string;

/**
 * Graft report builder for JS tests: apply subtrees to a fresh frontier.
 */
export function graft_entries_json(entries_json: string, dirty_json: string, local_leaves_json: string): string;

/**
 * Version string of the WASM core.
 */
export function lec_wasm_version(): string;

/**
 * Abort/discard the pending OHTTP exchange `request_id` (network timeout/cancel) so it
 * frees its slot (max 16 pending) and drops/zeroizes its HPKE context.
 */
export function ohttp_abort_request(request_id: number): boolean;

/**
 * Open a single-frame OHTTP response for `request_id` into `{ok, status, headers, body_hex}`.
 */
export function ohttp_open_response_json(request_id: number, enc_response_hex: string): string;

/**
 * Seal one HTTP request into a single-frame OHTTP encapsulated request (16,384 or
 * 32,768 bytes). Returns `{ok, request_id, request_hex}` or `{ok:false, code}`.
 */
export function ohttp_seal_request_json(config_list_hex: string, bucket: number, method: string, authority: string, path: string, content_type: string, payload_hex: string): string;

/**
 * Seal one HTTP request while pinning the gateway `key_id` (fail-closed `E-0510` on a
 * config list that does not advertise that key id).
 */
export function ohttp_seal_request_pinned_json(config_list_hex: string, pinned_key_id: number, bucket: number, method: string, authority: string, path: string, content_type: string, payload_hex: string): string;

/**
 * Strict ZIP-321 (`lec-uri`) parser.
 */
export function parse_uri_json(uri: string, network_id: number): string;

/**
 * `SupportDataGenerator`: build a scrubbed support report (only whitelisted fields).
 */
export function scrub_diagnostics_json(message: string, env_json: string): string;

/**
 * Compute a depth-`SUBTREE_D` subtree root from its leaves (local verification helper).
 */
export function subtree_root_hex(leaves_json: string, subtree_depth: number): string;

/**
 * Compute sync progress (`first 3 s blocks-only`, `blocks_left < 100 → no ETA`).
 */
export function sync_progress_json(height: bigint, target_height: bigint, started_ms: bigint, now_ms: bigint): string;

/**
 * Validate a wallet destination (`zu…` shielded or `tu…` transparent) with actionable
 * errors: kind, wrong network, checksum, malformed.
 */
export function validate_address_json(address: string, network_id: number): string;

/**
 * Validate a recovery phrase (checksum + 24 words).
 */
export function validate_recovery_phrase(phrase: string): boolean;

/**
 * Vault helper (exposed for tests/UI): inspect a vault file's wrap slots without
 * returning secrets.
 */
export function vault_wrap_info_json(vault_bytes_hex: string): string;

/**
 * One-shot 1-byte view tag fast scan + decrypt (`Observed`: never returns 0 on error).
 */
export function view_tag_scan_json(seed_hex: string, account_index: number, network_id: number, consensus_branch: number, epk_hex: string, view_tag: number, cmx_hex: string, enc_ciphertext_hex: string, out_ciphertext_hex: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_lecvault_free: (a: number, b: number) => void;
    readonly __wbg_lecwallet_free: (a: number, b: number) => void;
    readonly address_poisoning_json: (a: number, b: number, c: number, d: number) => [number, number];
    readonly build_uri_json: (a: number, b: number, c: number, d: bigint, e: number, f: number, g: number, h: number) => [number, number];
    readonly derive_keys_json: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly echo_compact_page_json: (a: number, b: number) => [number, number];
    readonly format_observed_json: (a: number, b: bigint, c: number, d: number) => [number, number];
    readonly generate_recovery_phrase: () => [number, number, number, number];
    readonly graft_entries_json: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly lec_wasm_version: () => [number, number];
    readonly lecvault_addPrfWrap: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly lecvault_add_password_wrap: (a: number, b: number, c: number) => [number, number, number];
    readonly lecvault_add_recovery_wrap: (a: number, b: number, c: number) => [number, number, number];
    readonly lecvault_create: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number) => [number, number, number];
    readonly lecvault_decryptBodyHex: (a: number) => [number, number, number, number];
    readonly lecvault_fromBytesHex: (a: number, b: number) => [number, number, number];
    readonly lecvault_info_json: (a: number) => [number, number];
    readonly lecvault_is_unlocked: (a: number) => number;
    readonly lecvault_lock: (a: number) => void;
    readonly lecvault_openPrf: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly lecvault_open_password: (a: number, b: number, c: number) => [number, number];
    readonly lecvault_open_recovery: (a: number, b: number, c: number) => [number, number];
    readonly lecvault_seal_body: (a: number, b: number, c: number) => [number, number];
    readonly lecvault_toBytesHex: (a: number) => [number, number];
    readonly lecwallet_account_path: (a: number) => [number, number];
    readonly lecwallet_anchor_before_sync_json: (a: number, b: bigint, c: bigint) => [number, number];
    readonly lecwallet_apply_subtrees_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly lecwallet_balance_json: (a: number, b: bigint, c: bigint) => [number, number];
    readonly lecwallet_build_transfer_2_json: (a: number, b: number, c: number) => [number, number];
    readonly lecwallet_fromPhrase: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly lecwallet_frontier_status_json: (a: number) => [number, number];
    readonly lecwallet_network_id: (a: number) => number;
    readonly lecwallet_new: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly lecwallet_scan_compact_page: (a: number, b: number, c: number, d: bigint) => [number, number];
    readonly lecwallet_tu_address: (a: number) => [number, number, number, number];
    readonly lecwallet_zu_address: (a: number, b: number) => [number, number, number, number];
    readonly ohttp_abort_request: (a: number) => number;
    readonly ohttp_open_response_json: (a: number, b: number, c: number) => [number, number];
    readonly ohttp_seal_request_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => [number, number];
    readonly ohttp_seal_request_pinned_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => [number, number];
    readonly parse_uri_json: (a: number, b: number, c: number) => [number, number];
    readonly scrub_diagnostics_json: (a: number, b: number, c: number, d: number) => [number, number];
    readonly subtree_root_hex: (a: number, b: number, c: number) => [number, number];
    readonly sync_progress_json: (a: bigint, b: bigint, c: bigint, d: bigint) => [number, number];
    readonly validate_address_json: (a: number, b: number, c: number) => [number, number];
    readonly validate_recovery_phrase: (a: number, b: number) => number;
    readonly vault_wrap_info_json: (a: number, b: number) => [number, number];
    readonly view_tag_scan_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
