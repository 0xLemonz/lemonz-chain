/**
 * Cloudflare Workers production entry (`wrangler.toml`: `main = "src/entry.ts"`).
 *
 * The only difference from `src/worker.ts` is the static import of the pinned
 * `lec-groth16-gate` wasm module (bundled by wrangler as a CompiledWasm module and
 * registered once per isolate via `injectGateWasm`). Tests import `worker.ts` and
 * `verifier.ts` directly and inject the wasm module themselves.
 */
import gateWasm from '../wasm/lec_groth16_gate.wasm';
import worker, { injectGateWasm, type WorkerContextLike, type WorkerEnv } from './worker';

// Wrangler requires the Durable Object class to be exported from the entry module.
export { ChainDO } from './chain-do';

export default {
  async fetch(request: Request, env: WorkerEnv, ctx?: WorkerContextLike): Promise<Response> {
    return worker.fetch(request, injectGateWasm(env, gateWasm as unknown as WebAssembly.Module), ctx ?? {});
  },
  async scheduled(controller: unknown, env: WorkerEnv, ctx?: WorkerContextLike): Promise<void> {
    return worker.scheduled(controller, injectGateWasm(env, gateWasm as unknown as WebAssembly.Module), ctx ?? {});
  },
};
