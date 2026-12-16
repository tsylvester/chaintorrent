# Discovery: `KdfError` in `kdf-port/error` lacks infallible lifecycle-valid constructors (and `packages/kdf-port/Cargo.toml` omits `tracing`) for `call_kdf` and `IKdfPort::derive`

- **Kind:** proposed correction
- **Source:** `gen-kdf-port-call` (`generate` on `packages/kdf-port/src/call`):

  > ### Discovery
  >
  > - **Missing infallible `KdfError` constructors in built folder `kdf-port/error` (`packages/kdf-port/src/error/mod.rs`):**
  >   - Inspected `packages/kdf-port/src/error/mod.rs` (searching `KdfError` constructors across `packages/kdf-port/src/error/mod.rs`) and `packages/kdf-port/src/port/mod.rs`.
  >   - `KdfError` holds private validated fields (`disposition`, `member`, `domain_profile`, `stage_key`, `cause`, `unconsumed_inputs`) and exposes only the fallible constructor `KdfError::try_new(params: KdfErrorConstructorParams) -> KdfErrorTryNewReturn` (`Result<KdfError, KdfErrorTryNewError>`), with zero infallible constructors for structurally valid `KdfError` states.
  >   - `call_kdf` in `kdf-port/call` and `IKdfPort::derive` in `kdf-port/port` return `Result<KdfOutput, KdfError>` directly with no per-function return wrapper (`docs/agents/standards/code/composition/family-port-acceptance-signatures.md`, `docs/agents/standards/code/types/named-signatures.md`).
  >   - Root `Cargo.toml` enforces `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and `clippy::panic = "deny"`, and `docs/agents/process/proof/linting-proof/declared-lint-scope.md` prohibits `#[allow(...)]` attributes in production code outside test modules, `mock.rs`, and `bench.rs`.
  >   - Consequently, neither `call_kdf` (when returning `KdfRefusalDetail::UnselectedIdentifier`, `KdfRefusalDetail::KeyPayloadMismatch` on stateless `KdfInvocationEnvelope::ResumeByKey`, or `KdfRefusalDetail::ReceiptFormRefusal` on pre-dispatch `accept_kdf` or output-form conformance refusal) nor any `IKdfPort::derive` implementation can convert `Result<KdfError, KdfErrorTryNewError>` into `Err(KdfError)` in production code without a prohibited unwrap, expect, panic, or non-terminating loop.
  > - **Missing `tracing` dependency in `packages/kdf-port/Cargo.toml`:**
  >   - Inspected `packages/kdf-port/Cargo.toml` and searched `Cargo.lock` with patterns `^name = "tracing"$` and `"tracing"`.
  >   - `tracing` (`0.1.44` pinned in `Cargo.lock` and declared on sibling family-port packages) is absent from `[dependencies]` in `packages/kdf-port/Cargo.toml`, whereas `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/code/instrumentation/facade.md`, and `docs/planning/tech-stack.md` require every family call (`kdf-port/call`) to execute directly inside a `tracing` span carrying the run key, stage identifier, and member identifier and to emit a structured outcome event carrying call duration and secret-free disposition and refusal-detail identifiers and form descriptors.
  >
  > ### Impact
  >
  > - **`kdf-port/error` (built folder `packages/kdf-port/src/error`):** must add infallible type-safe `KdfError` constructors whose typed parameter structs make illegal `(disposition, member, cause, unconsumed_inputs)` combinations unrepresentable by construction (`docs/agents/standards/best-practices/correctness/illegal-states-are-unrepresentable.md`) while keeping `KdfError::try_new` for dynamic boundary validation.
  > - **`kdf-port/port` (`packages/kdf-port/src/port`):** `BRANCH-DERIVE-PRE-DECODE-REFUSAL-RECOVERING-SINGLE-USE-INPUTS` and `BRANCH-DERIVE-POST-ACCEPTANCE-MEMBER-REFUSAL-OPAQUE-SOURCE` in `packages/kdf-port/src/port/mod.rs` cite fallible `KdfError::try_new` and must cite the infallible `KdfError` constructors from `crate::error`.
  > - **`kdf-port` build manifest (`packages/kdf-port/Cargo.toml`):** must declare `tracing = { version = "0.1", default-features = false, features = ["std"] }` under `[dependencies]` so `kdf-port/call` instruments `call_kdf` directly through the workspace instrumentation facade.
  > - **`kdf-port/call` (`packages/kdf-port/src/call/mod.rs`) and downstream `IKdfPort` concretes (`concrete-kdf-kmac256`, `concrete-kdf-blake3-keyed`):** blocked until `packages/kdf-port/Cargo.toml`, `kdf-port/error`, and `kdf-port/port` expose infallible `KdfError` construction and `tracing`.
  >
  > ### Proposed planning update
  >
  > - **Build-manifest dependency (`packages/kdf-port/Cargo.toml`):**
  >   - Declare `tracing = { version = "0.1", default-features = false, features = ["std"] }` under `[dependencies]` (already pinned in `Cargo.lock`).
  > - **Built folder `kdf-port/error` (`packages/kdf-port/src/error/mod.rs`):**
  >   - Preserve existing module-documentation cross-references (`[`crate::declaration`]`, `[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`boundary_wrappers::idempotency_primitives`]`, `[`protocol_products::deployment_identity`]`, `[`protocol_products::piece_geometry`]`, `[`protocol_products::credential_forms`]`, `[`protocol_products::capsule_and_key_forms`]`, `[`protocol_products::compatibility_suite`]`).
  >   - Version requirement tags to `CR-05@v2` and `CR-07@v2`.
  >   - Declare closed pre-effect and post-custody disposition subsets `KdfPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`, `to_disposition`) and `KdfPostCustodyDisposition` (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `to_disposition`), closed protocol refusal subset `KdfPreEffectProtocolRefusalKind` (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `to_refusal_detail`), typed parameter structs (`KdfUnselectedIdentifierErrorParams`, `KdfReceiptFormRefusalErrorParams`, `KdfPreEffectProtocolRefusalParams`, `KdfPreEffectMemberErrorParams`, `KdfPostCustodyMemberErrorParams`) with matching `#[cfg(any(test, feature = "test-support"))]` `*Overrides` and `build_*` builders, and infallible `KdfError` constructors (`KdfError::unselected_identifier`, `KdfError::receipt_form_refusal`, `KdfError::pre_effect_protocol_refusal`, `KdfError::pre_effect_member_source`, `KdfError::post_custody_member_source`) returning `KdfError` directly.
  >   - Add branch contract entries in `packages/kdf-port/src/error/mod.rs`:
  >     - `BRANCH-KDF-ERROR-INFALLIBLE-UNSELECTED-IDENTIFIER`
  >     - `BRANCH-KDF-ERROR-INFALLIBLE-PRE-EFFECT-FAMILY-REFUSAL`
  >     - `BRANCH-KDF-ERROR-INFALLIBLE-MEMBER-SOURCE`
  > - **Folder `kdf-port/port` (`packages/kdf-port/src/port/mod.rs`):**
  >   - Preserve existing cross-references, version `CR-05` to `CR-05@v2` alongside `CR-11`, and version `BRANCH-DERIVE-PRE-DECODE-REFUSAL-RECOVERING-SINGLE-USE-INPUTS@v2` and `BRANCH-DERIVE-POST-ACCEPTANCE-MEMBER-REFUSAL-OPAQUE-SOURCE@v2` so their `Dependency:` clauses name `KdfError::{receipt_form_refusal, pre_effect_protocol_refusal, pre_effect_member_source}` from `[`crate::error`]` in place of fallible `KdfError::try_new`.
  > - **Planned folder `kdf-port/call` (`packages/kdf-port/src/call/mod.rs`):**
  >   - After the `Cargo.toml` update and `kdf-port/error` + `kdf-port/port` correction land, re-dispatch `generate` on `kdf-port/call`.
  >
  > Model: Claude Opus 4.6 (thinking)

- **Blocks:** `packages/kdf-port/src/call` (`kdf-port/call`), `concrete-kdf-kmac256`, and `concrete-kdf-blake3-keyed`
- **Status:** `released`
- **Resolution:** Released by owner (`Approved/released.`); queued for `correction` (`applyCorrection`) and `revise` on `kdf-port/error`, `kdf-port/port`, and `packages/kdf-port/Cargo.toml` once in-flight `kdf-port/port` and `Cargo.lock` units finish.
