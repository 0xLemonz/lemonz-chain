// Wrangler bundles `.wasm` imports as compiled `WebAssembly.Module` objects
// (`[[rules]] type = "CompiledWasm"` in wrangler.toml).
declare module '*.wasm' {
  const mod: WebAssembly.Module;
  export default mod;
}
