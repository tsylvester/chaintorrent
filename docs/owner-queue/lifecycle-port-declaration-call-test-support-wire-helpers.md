# Proposed correction: `lifecycle-port/declaration` `test-support` wire-byte projection, `MemoryOnly` authorization wrapper, and out-of-bounds fixture helpers for `lifecycle-port/call`

- **Kind:** proposed correction
- **Source:** `corr-lifecycle-port-decl` (`c97d7f48`, `correction` on `packages/lifecycle-port/src/declaration` and `packages/lifecycle-port/src/call`, following `impl-lifecycle-port-call` `3cb131c4` discovery halt in `.agent/worktrees/impl-lifecycle-port-call`):

  > ### Proposed Planning Update (Route: Owner Queue — `proposed correction`)
  >
  > - **Blocks:** `packages/lifecycle-port/src/declaration`, `packages/lifecycle-port/src/call`, `packages/lifecycle-port/src/reconcile`, `packages/lifecycle-port/src/port_substitute`.
  > - **Research-area changes (`docs/research`):** None.
  > - **Planning-document edits (`docs/planning`):** None.
  > - **Package build-manifest and package-root changes (`packages/lifecycle-port/Cargo.toml`, `packages/lifecycle-port/src/lib.rs`):** None.
  > - **Coupled revision set:** **No** (`Coupled:` line: none). `packages/lifecycle-port/src/declaration` is the sole built folder requiring revision (`revise`), and all additions to `declaration` are strictly additive behind `#[cfg(any(test, feature = "test-support"))]`, preserving every existing production and `test-support` type and signature consumed by built siblings `error`, `port`, and `acceptance`. `packages/lifecycle-port/src/call` is plan-only in the main checkout and builds via `implement` after `declaration`'s revision commit and `call`'s updated module-documentation commit land.
  >
  > #### 1. Built Folder Update: `packages/lifecycle-port/src/declaration` (`packages/lifecycle-port/src/declaration/mod.rs`)
  >
  > - **`Requirements:` tags (`@vN`-versioned):** `SI-06` → `SI-06@v2`, `IC-03` → `IC-03@v2`
  > - **Architectural surface and `#[cfg(any(test, feature = "test-support"))]` export additions:**
  >   - Borrow-only `test-support` raw-byte projections on owned input product wrappers:
  >     - `LifecycleCommandProduct::encoded_bytes(&self) -> &[u8]` (`#[cfg(any(test, feature = "test-support"))]`), borrowing `&self.encoding` in place without cloning or decoding.
  >     - `SingleUseLifecycleAuthorizationProduct::encoded_bytes(&self) -> &[u8]` (`#[cfg(any(test, feature = "test-support"))]`), delegating to `self.wrapper.expose_secret_bytes()` from `boundary_wrappers::single_use_wrapper` without cloning, decoding, or consuming move-only `self`.
  >   - Custom `SingleUseWrapper` / `SingleUseFormDescriptor` and `SecretCustodyClass::MemoryOnly` authorization `test-support` constructors re-exported from `declaration`:
  >     - `wrap_single_use_lifecycle_authorization_wrapper(form_descriptor: LifecycleAuthorizationFormDescriptor, wrapper: SingleUseWrapper) -> SingleUseLifecycleAuthorizationProduct`
  >     - `build_memory_only_single_use_lifecycle_authorization_product(form_descriptor: LifecycleAuthorizationFormDescriptor) -> SingleUseLifecycleAuthorizationProduct`
  >     - `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(form_descriptor: LifecycleAuthorizationFormDescriptor, single_use_form_descriptor: SingleUseFormDescriptor, raw_bytes: &[u8]) -> SingleUseLifecycleAuthorizationTryNewReturn`
  >   - Deterministic just-out-of-bounds `LifecycleEncodingVersion::V1` wire-frame fixture builders re-exported from `declaration`:
  >     - `build_out_of_bounds_lifecycle_command_products(base_view: &LifecycleCommandView) -> Vec<LifecycleCommandProduct>`
  >     - `build_out_of_bounds_single_use_lifecycle_authorizations(base_view: &LifecycleAuthorizationView) -> Vec<SingleUseLifecycleAuthorizationProduct>`
  > - **Branch contract additions (`packages/lifecycle-port/src/declaration/mod.rs`):**
  >   - `BRANCH-TEST-SUPPORT-ENCODED-BYTES-BORROW`
  >   - `BRANCH-TEST-SUPPORT-AUTHORIZATION-WRAPPER-AND-MEMORY-ONLY`
  >   - `BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-REFUSAL`
  >   - `BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-VALID`
  >   - `BRANCH-TEST-SUPPORT-OUT-OF-BOUNDS-WIRE-FIXTURES`
  >
  > #### 2. Plan-Only Folder Update: `packages/lifecycle-port/src/call` (`packages/lifecycle-port/src/call/mod.rs`)
  >
  > - `LifecycleContractRegressionCase`: add `pub authorization_single_use_form: Option<SingleUseFormDescriptor>`, with `pub authorization_single_use_form: Option<Option<SingleUseFormDescriptor>>` on `LifecycleContractRegressionCaseOverrides`; populate default `raw_command_bytes` and `raw_authorization_bytes` in `build_lifecycle_contract_regression_case` via `encoded_bytes` from `crate::declaration`; reconstruct authorizations during replay via `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` when `authorization_single_use_form` is `Some(single_use_form)` and via `wrap_untrusted_single_use_lifecycle_authorization_bytes` when `None`.
  > - `LifecycleContractError`: add `InvalidRegressionCase { check: LifecycleContractCheck, declaration_error: Option<LifecycleDeclarationError> }` delegating `std::error::Error::source` to `Some(err)` when `declaration_error` is `Some(err)`.
  > - `run_lifecycle_producer_contract` and `run_lifecycle_consumer_contract`: snapshot `encoded_bytes` and `single_use_form_descriptor` before moving `LifecyclePayload`; construct `SecretCustodyClass::MemoryOnly` and mismatched-wrapper authorization refusal cases via `build_memory_only_single_use_lifecycle_authorization_product` and `wrap_single_use_lifecycle_authorization_wrapper`, and construct deterministic just-out-of-bounds command and authorization wire-frame cases via `build_out_of_bounds_lifecycle_command_products` and `build_out_of_bounds_single_use_lifecycle_authorizations`.

- **Blocks:** `packages/lifecycle-port/src/declaration`, `packages/lifecycle-port/src/call`, `packages/lifecycle-port/src/reconcile`, `packages/lifecycle-port/src/port_substitute`
- **Status:** `open`
- **Resolution:** pending owner release (`Status: released`)
