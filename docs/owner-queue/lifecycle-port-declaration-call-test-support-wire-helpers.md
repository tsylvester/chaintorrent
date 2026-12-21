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
- **Status:** `released`
- **Resolution:** owner complete planning update provided in `## Complete planning update` below


## Problems in the proposal as written
1. None of the five `declaration` branch tags has a condition, decision, dependency or outcome. Neither out-of-bounds builder says which cases it emits.
2. `call`'s branch edits are missing:
   - No branch says when `InvalidRegressionCase` is returned.
   - `BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING` (`call/mod.rs:95`) delegates `source` only for `OutcomeConformanceFailure`.
   - The dependency lists don't name the new helpers.
   - No defaults are given for the regression case.
3. `wrap_single_use_lifecycle_authorization_wrapper` is redundant:
   - `SingleUseWrapper::try_new` admits a wrapper only when its material agrees with its descriptor (`single_use_wrapper/mod.rs:224–296`).
   - `SecretWrapper::try_new` builds any secret form from in-range bytes of its declared length.
   - So every constructible wrapper is reachable from a descriptor plus raw bytes through `try_wrap_untrusted_…_with_single_use_form`.
4. `build_memory_only_…(form_descriptor)` would have to synthesize a principal of the descriptor's width, plus a unit name, nonce, token and timestamp. Taking a valid `base_view` instead means the memory-only case differs from a known-valid authorization only in custody class.
5. Smaller points:
   - `reconcile` doesn't cross-reference `crate::call`. It is held only because it cross-references `crate::declaration`, whose docs change.
   - Source IDs `c97d7f48` and `3cb131c4` are run IDs, not commits, which matches the handoff format.

## Complete planning update

### A. `packages/lifecycle-port/src/declaration` (built, `revise`)
- `Requirements:` `SI-06@v2`, `IC-03@v2`. Cross-references are unchanged; `boundary_wrappers::secret_wrapper` and `single_use_wrapper` are already named.
- `test-support` additions, strictly additive. `error`, `port` and `acceptance` are untouched, so this is not a coupled set.
  - `LifecycleCommandProduct::encoded_bytes(&self) -> &[u8]`
  - `SingleUseLifecycleAuthorizationProduct::encoded_bytes(&self) -> &[u8]`
  - `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(form_descriptor, single_use_form_descriptor: SingleUseFormDescriptor, raw_bytes: &[u8]) -> SingleUseLifecycleAuthorizationTryNewReturn`
  - `build_memory_only_single_use_lifecycle_authorization_product(base_view: &LifecycleAuthorizationView) -> SingleUseLifecycleAuthorizationProduct`
  - `build_out_of_bounds_lifecycle_command_products(base_view: &LifecycleCommandView) -> Vec<LifecycleCommandProduct>`
  - `build_out_of_bounds_single_use_lifecycle_authorizations(base_view: &LifecycleAuthorizationView) -> Vec<SingleUseLifecycleAuthorizationProduct>`
  - `wrap_single_use_lifecycle_authorization_wrapper` is not added.
  - The out-of-bounds builders reuse the offset computation already in the `corrupt_*_frame` helpers.

- **`BRANCH-TEST-SUPPORT-ENCODED-BYTES-BORROW`**
  - **Condition:** either product is borrowed for `encoded_bytes`.
  - **Decision:**
    - The command borrows `self.encoding.as_slice()`.
    - The authorization delegates to `self.wrapper.expose_secret_bytes()`.
    - Neither copies, decodes or consumes.
  - **Dependency:** `SingleUseWrapper::expose_secret_bytes`.
  - **Outcome:** returns `&[u8]`, which is:
    - the canonical V1 frame for products from `try_new`;
    - the wrapped bytes for products from `wrap_untrusted_*` or `try_wrap_…`;
    - `[0_u8]` for an authorization `wrap_untrusted_…` built from empty bytes or bytes over `MAX_SINGLE_USE_BYTE_LENGTH`.
- **`BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-REFUSAL`**
  - **Condition:** either of these refuses:
    - `SecretWrapper::try_new { form_descriptor: secret_form, secret_bytes: raw_bytes.to_vec() }`, for an `Unscoped`, `AssetScoped` or `EntitlementScoped { secret_form }` descriptor;
    - `SingleUseWrapper::try_new`, for a `PublicUnscoped` declared length outside `[MIN, MAX]` or not equal to `raw_bytes.len()`.
  - **Decision:** selects `SingleUseMaterial::Secret` for the secret-backed variants and `Public(raw_bytes.to_vec())` for `PublicUnscoped`, so the payload kind always agrees.
  - **Dependency:** `SecretWrapper::try_new` and `SingleUseWrapper::try_new`.
  - **Outcome:** returns `Err(LifecycleDeclarationError::SecretWrapper(e))` or `Err(LifecycleDeclarationError::SingleUseWrapper(e))`.
- **`BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-VALID`**
  - **Condition:** both constructors admit the bytes.
  - **Decision:** pairs `form_descriptor` with the wrapper without decoding the frame.
  - **Dependency:** the same two constructors.
  - **Outcome:** returns `Ok(product)`, whose `single_use_form_descriptor()` equals the argument and whose `encoded_bytes()` equals `raw_bytes`.
- **`BRANCH-TEST-SUPPORT-MEMORY-ONLY-AUTHORIZATION`**
  - **Condition:** `try_new` accepts `base_view` under `base_view.form_descriptor()`.
  - **Decision:** encodes through `try_new` and re-wraps the frame under `Unscoped { secret_form: VerificationSecret { declared_byte_length: form.encoded_byte_length() } }`, which is `MemoryOnly`. One fixed kind keeps saved fixtures deterministic.
  - **Dependency:** `SingleUseLifecycleAuthorizationProduct::try_new` and `try_wrap_…`.
  - **Outcome:** returns a product with a canonical V1 frame and custody class `Some(MemoryOnly)`. It is refused:
    - by `accept_lifecycle` with `MemoryOnlySingleUseCustodyRefused` (`acceptance/evaluate.rs:391`);
    - by standalone `decode_receipt` with `SingleUseWrapper(ReceiptFormMismatch)`.
- **`BRANCH-TEST-SUPPORT-OUT-OF-BOUNDS-WIRE-FIXTURES`**
  - **Condition:** `try_new` accepts `base_view`.
  - **Decision:** encodes through `try_new`, then emits one frame per declared bound, stepped exactly one unit outside it, in the fixed order below. Field cases keep the exact frame length.
    - Commands are wrapped by `wrap_untrusted_lifecycle_command_bytes`.
    - Authorizations are wrapped by `wrap_untrusted_single_use_lifecycle_authorization_bytes`, which declares `PublicUnscoped { PresenceConfirmationNonce, frame.len() }`.
  - **Dependency:** both `try_new` constructors and both `wrap_untrusted_*` helpers.
  - **Outcome:** the vector below, where each element is refused by `decode_receipt` under the base form with the stated error.
  - **Command**, with `L` the encoded length:

    | # | Mutation | Refusal |
    |---|---|---|
    | 1 | unit-name length byte `0`, slot zeroed | `InvalidUnitName { byte_length: 0 }` |
    | 2 | unit-name length byte `65` | `InvalidUnitName { byte_length: 65 }` |
    | 3 | unit name `a..b` | `InvalidUnitName { byte_length: 4 }` |
    | 4 | length `1`, slot `a`, then a nonzero padding byte | `NonCanonicalUnitNamePadding` |
    | 5 | fencing token `0` | `IdempotencyPrimitive(ZeroFencingToken)` |
    | 6 | lock: lease `999`; service: deadline `499` | `LeaseTtlOutOfBounds` / `OperationDeadlineOutOfBounds` |
    | 7 | lock: lease `86_400_001`; service: deadline `300_001` | same as row 6 |
    | 8 | frame truncated to `L-1` | `InvalidEncodedFrameLength { L, L-1 }` |
    | 9 | frame extended to `L+1` | `InvalidEncodedFrameLength { L, L+1 }` |
    | 10 | frame zero-extended to `513` | `EncodedFrameExceedsMaximum { 513, 512 }` |
  - **Authorization**, with `L` the encoded length:

    | # | Mutation | Refusal |
    |---|---|---|
    | 1–4 | the same four unit-name cases as commands | the same refusals as commands |
    | 5 | all-zero nonce | `ZeroConfirmationNonce` |
    | 6 | `minimum_fencing_token` `0` | `IdempotencyPrimitive(ZeroFencingToken)` |
    | 7 | `issued_at_unix_millis` `0` | `ZeroTimestamp` |
    | 8–9 | frame `L-1` / `L+1` | `SingleUseWrapper(ReceiptFormMismatch { expected: PublicUnscoped{…, L}, actual: PublicUnscoped{…, L∓1} })` |

    Rows 8–9 fail at the wrapper check because the wrapper records the frame length. Authorizations have no outer size ceiling, so there is no 513-byte case. Commands carry no nonce or timestamp.

### B. `packages/lifecycle-port/src/call` (plan-only, module docs, then `implement`)
- `Requirements:` and cross-references are unchanged.
- **New regression-case field:**
  - `LifecycleContractRegressionCase` gains `pub authorization_single_use_form: Option<SingleUseFormDescriptor>`.
  - Its Overrides gains `Option<Option<SingleUseFormDescriptor>>`.
- **Replay** (replaces the "via `wrap_untrusted_*`" sentence):
  - Command: `wrap_untrusted_lifecycle_command_bytes(case.command_form, case.raw_command_bytes.clone())`.
  - Authorization: absent when `raw_authorization_bytes` is `None`.
  - Otherwise, under `authorization_slot == Required(form)`, which is the supplied authorization's form:
    - `try_wrap_…(form, f, &bytes)` when `authorization_single_use_form` is `Some(f)`;
    - `wrap_untrusted_single_use_lifecycle_authorization_bytes(form, bytes)` when it is `None`.
  - The product is move-only, so it is rebuilt on every pass.
- **Defaults** (verified consistent against the builders):

  | Field | Default |
  |---|---|
  | `check` | `ProducerAcceptedCallSucceeds` |
  | `plan_params` | `build_lifecycle_stage_plan_params(Default::default())`: `CompensableMutation`, `InstallService`, requiring `PresenceConfirmedMutation` with `MatchingPrincipalUnitAndFencingFloor` |
  | `idempotency_key` | `build_execution_stage_idempotency_key(Default::default())`, scope `StageExecution` |
  | `command_form` | `plan_params.expected_command_form()` |
  | `raw_command_bytes` | `build_lifecycle_command_product(Default::default()).encoded_bytes().to_vec()` |
  | `authorization_slot` | `plan_params.authorization_slot()` |
  | `raw_authorization_bytes` | `Some(build_single_use_lifecycle_authorization_product(Default::default()).encoded_bytes().to_vec())` |
  | `authorization_single_use_form` | `None` |
  | `resume_by_key` | `false` |

  The default command and authorization views share the default principal, unit name and fencing token, so the slot relation holds.
- **Runner capture:** before `LifecyclePayload` moves, the runners record:
  - the command's `encoded_bytes()`;
  - the authorization's `encoded_bytes()`;
  - `Some(authorization.single_use_form_descriptor())`.
  
  With these recorded, memory-only, mismatched-wrapper and sentinel cases replay byte-for-byte.
- **New error variant:** `LifecycleContractError` gains `InvalidRegressionCase { check, declaration_error: Option<LifecycleDeclarationError> }`.
- **`BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING`:**
  - `source` returns `Some(err)` for `OutcomeConformanceFailure` or `InvalidRegressionCase` with `declaration_error: Some(err)`, and `None` otherwise.
  - `Display` renders the check name plus the declaration error.
- **`BRANCH-TEST-SUPPORT-BUILDERS-AND-MOCKS` dependency list** adds:
  - `build_single_use_lifecycle_authorization_product`;
  - both `encoded_bytes` projections;
  - `LifecycleStagePlanParams::expected_command_form`;
  - `LifecycleStagePlanParams::authorization_slot`.
- **New branches `BRANCH-PRODUCER-CONTRACT-REGRESSION-CASE-INVALID` and `BRANCH-CONSUMER-CONTRACT-REGRESSION-CASE-INVALID`:**
  - **Condition:** preconditions pass, and the first regression case, in payload order, has any of:
    - `raw_authorization_bytes: Some` with `authorization_slot: Absent`;
    - `authorization_single_use_form: Some` with `raw_authorization_bytes: None`;
    - `try_wrap_…` returning `Err(e)`.
  - **Decision:** every case's reconstruction is validated before any `call_lifecycle` or `invoke`.
  - **Dependency:** `try_wrap_…`.
  - **Outcome:** returns `Err(InvalidRegressionCase { check: case.check, declaration_error })`, with `Some(e)` for a constructor refusal and `None` for the two field-shape conflicts.
- **Consumer refusals for unaccepted wrapper forms:**
  - Cases:
    - the memory-only product from `build_memory_only_…`, refused as `MemoryOnlySingleUseCustodyRefused`;
    - `try_wrap_…(form, PublicUnscoped { SignedIntent, form.encoded_byte_length() }, valid.encoded_bytes())`, refused as `SingleUseAuthorizationWrapperFormMismatch`.
  - Each must fail with `(ValueRefusal, ReceiptFormRefusal { expected_slot: Authorization })`, both through `call_lifecycle` and through direct `registered.port.invoke`, and return the authorization unconsumed.
- **Consumer boundary extremes:**
  - The just-outside frames are exactly the outputs of the two `build_out_of_bounds_*` builders over each accepted form's boundary view. Each fails with `ValueRefusal` and returns the authorization unconsumed.
  - A superseded fencing token is a relation between command and authorization, not a frame property. It comes from a `try_new`-valid pair with the authorization's `minimum_fencing_token` advanced past the command's token, and falls under `ConsumerRelationalMismatchRefused`.
- **Dependency lists for the remaining branches:**
  - `BRANCH-CONSUMER-CONTRACT-VIOLATION` and `-SUCCESS` add:
    - both `encoded_bytes` projections;
    - `single_use_form_descriptor`;
    - `try_wrap_…`;
    - `build_memory_only_…`;
    - both `build_out_of_bounds_*` builders.
  - `BRANCH-PRODUCER-CONTRACT-VIOLATION` and `-SUCCESS` add both `encoded_bytes` projections and `single_use_form_descriptor`.

### C. Held paths
- `reconcile` is held only because it cross-references `crate::declaration`.
- `port_substitute` cross-references `crate::call` and `crate::reconcile`.