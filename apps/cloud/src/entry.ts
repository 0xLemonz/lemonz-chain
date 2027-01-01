/**
 * Cloudflare Workers production entry (`wrangler.toml`: `main = "src/entry.ts"`).
 *
 * The only difference from `src/worker.ts` is the static import of the pinned
 * `lec-groth16-gate` wasm module (bundled by wrangler as a CompiledWasm module and
 * registered once per isolate via `injectGateWasm`) plus, since Phase 9B Wave 2B,
 * the circuit-v2 `lec_groth16_gate_v2.wasm` (`LECS2`, zero imports, embedded
 * `vk2_v2_shielded.bin` / `vk8_v2_shielded.bin`) registered via `injectGateV2Wasm`.
 * Tests import `worker.ts` and `verifier.ts` directly and inject the wasm modules
 * themselves (`GATE_WASM_MODULE` / `GATE_V2_WASM_MODULE`).
 */
import gateWasm from '../wasm/lec_groth16_gate.wasm';
import gateV2Wasm from '../wasm/lec_groth16_gate_v2.wasm';
import gateV3Wasm from '../wasm/lec_groth16_gate_v3.wasm';
import worker, { injectGateV2Wasm, injectGateV3Wasm, injectGateWasm, type WorkerContextLike, type WorkerEnv } from './worker';
import { registerGateModule } from './gate-modules';

// Phase 22A — the Durable Object isolate loads this same module; registering the gate
// wasm modules here lets the ChainDO alarm's node-to-node peer sync re-verify peer
// shielded / MASP proofs through the pinned gates (never trusting a peer's word).
registerGateModule('v1', gateWasm as unknown as WebAssembly.Module);
registerGateModule('v2', gateV2Wasm as unknown as WebAssembly.Module);
registerGateModule('v3', gateV3Wasm as unknown as WebAssembly.Module);

// Wrangler requires the Durable Object class to be exported from the entry module.
export { ChainDO } from './chain-do';

function withGateModules<T extends WorkerEnv>(env: T): T {
  injectGateWasm(env, gateWasm as unknown as WebAssembly.Module);
  injectGateV2Wasm(env, gateV2Wasm as unknown as WebAssembly.Module);
  injectGateV3Wasm(env, gateV3Wasm as unknown as WebAssembly.Module);
  return env;
}

export default {
  async fetch(request: Request, env: WorkerEnv, ctx?: WorkerContextLike): Promise<Response> {
    return worker.fetch(request, withGateModules(env), ctx ?? {});
  },
  async scheduled(controller: unknown, env: WorkerEnv, ctx?: WorkerContextLike): Promise<void> {
    return worker.scheduled(controller, withGateModules(env), ctx ?? {});
  },
};
