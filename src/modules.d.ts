declare module "didcomm/index_bg.js";
declare module "*.wasm" {
  const binary: WebAssembly.Module;
  export default binary;
}
