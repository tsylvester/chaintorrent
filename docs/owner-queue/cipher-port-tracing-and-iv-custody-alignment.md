# `cipher-port` `tracing` manifest dependency and single-use IV custody alignment

- **Kind:** proposed correction
- **Source:** `gen-cipher-port-call` (`generate` on folder `cipher-port/call`):
  > `packages/cipher-port/Cargo.toml` omits `tracing = "0.1"` in `[dependencies]` (required for `cipher-port/call` family-call span instrumentation), and `cipher-port/acceptance` unconditionally refuses `declared_iv_single_use_form: Some(_)` whereas `cipher-port/port` admits `CipherIvSlotInput::SingleUseAllocation` for `PayloadCipherIv` on `Encrypt`. Add `tracing = "0.1"` via `frame` on `cipher-port` and align `CipherIvCustodyMode` (`MultiUseDeployment`, `SingleUseAllocation`) across `cipher-port/{declaration,error,acceptance,port}` before re-dispatching `generate` on `cipher-port/call`.
- **Blocks:** `packages/cipher-port/src/call`
- **Status:** `released`
- **Resolution:** Owner added `tracing = "0.1"` to `packages/cipher-port/Cargo.toml` and released `CipherIvCustodyMode` (`MultiUseDeployment`, `SingleUseAllocation`) alignment across `cipher-port/{declaration,error,acceptance,port}` (runs once in-flight `cipher-port/declaration` unit completes).
