/**
 * Phase 22A — per-isolate registry of the pinned Groth16 gate wasm modules.
 *
 * Production (`src/entry.ts`) statically imports the three gate modules and calls
 * `registerGateModule()` once at module load. The Worker fetch isolate and the
 * Durable Object isolate(s) run the same script module, so the registry is populated
 * in both: the edge `/v1/block` / `/v1/sync` handlers keep using the per-env
 * `injectGate*Wasm()` slots, while the ChainDO alarm's node-to-node peer sync can
 * resolve the exact same wasm modules to re-verify peer proofs (never trusting a
 * peer's word).
 *
 * Tests either pass `GATE_WASM_MODULE` / `GATE_V2_WASM_MODULE` / `GATE_V3_WASM_MODULE`
 * on the DO env or call `registerGateModule()` directly, and reset with
 * `resetGateModulesForTest()`.
 */

export type GateModuleSlot = 'v1' | 'v2' | 'v3';

const gateModules: Partial<Record<GateModuleSlot, WebAssembly.Module>> = {};

/** Register the compiled gate wasm module for a circuit slot (`v1`/`v2`/`v3`). */
export function registerGateModule(slot: GateModuleSlot, mod: WebAssembly.Module): void {
  gateModules[slot] = mod;
}

/** Resolve a registered gate wasm module, or `null` when none was registered. */
export function getGateModule(slot: GateModuleSlot): WebAssembly.Module | null {
  return gateModules[slot] ?? null;
}

/** Test helper: drop every registered gate module. */
export function resetGateModulesForTest(): void {
  delete gateModules.v1;
  delete gateModules.v2;
  delete gateModules.v3;
}
