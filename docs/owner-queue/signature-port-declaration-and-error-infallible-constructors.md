# Proposed correction: add `signature-port/declaration` narrowed slot/scheme forms and infallible constructors (`CR-03@v2`) and `signature-port/error` infallible `SignatureError::new` and `ObservedSettlementOutcome` (`CR-03@v2`)

- **Kind:** proposed correction
- **Source:** `val-r1-signature-port-call` (`validate` on `signature-port/call` in `.agent/worktrees/gen-signature-port-call-v2`) and `corr-propose-signature-port-error` (`correction` on the discovery report):

  > ### Discovery (`val-r1-signature-port-call`)
  >
  > - **Discovery:** Built folder `signature-port/error` (`packages/signature-port/src/error/mod.rs` line 27) exposes `SignatureError::try_new(...) -> Result<SignatureError, SignatureErrorBuildError>` as the sole producer of `SignatureError`, and `SignatureRefusalDetail::ReplayedFailure` (line 21) holds the wider `SettlementOutcomeEnvelope` rather than the narrowed `ObservedSettlementOutcome` exported by `packages/boundary-wrappers/src/idempotency_primitives/mod.rs`. Under `docs/agents/standards/code/composition/classes.md` and `docs/agents/standards/code/types/strict-typing.md`, `signature-port/call` (`call_signature` and `DeterministicTestSignaturePort`) and `ISignaturePort` concrete implementers cannot construct `SignatureError`, `SignatureMemberDeclaration`, or `SignatureStagePlanParams` from already-typed state via fallible `try_new` or `unwrap`/`expect`.
  > - **Impact:** Holds built folders `signature-port/declaration` and `signature-port/error`, plan-only `signature-port/call`, and downstream `concrete-signature-ml-dsa-87` (currently plan-only with zero built files). Built `signature-port/port` and `signature-port/acceptance` require zero edits.
  >
  > ### Proposed Planning Update (`corr-propose-signature-port-error`)
  >
  > #### 1. Planning Documents, Build Manifest, and Coupled Revision Set
  >
  > - **`docs/planning` and `docs/research`:** None required.
  > - **`packages/signature-port/Cargo.toml` and `packages/signature-port/src/lib.rs`:** None required (`tracing` landed in `ee88325a` and `ObservedSettlementOutcome` landed in `00989bba`; `signature-port/declaration` already exports all `arb_*` `proptest` product form generators and `run_signature_declaration_form_conformance`).
  > - **Coupled revision set:** **No** (`signature-port/declaration` additions are strictly additive and revise first; `signature-port/error` revises second; `signature-port/call` then updates via `fix` / `generate` to cite `SignatureError::new`).
  >
  > #### 2. Built Folder 1: `signature-port/declaration` (`packages/signature-port/src/declaration/mod.rs`)
  >
  > - **Cross-references:** Unchanged.
  > - **`Requirements:` tag versioned:** `CR-03` -> `CR-03@v2` (retaining `LC08`, `S40`, `X33`).
  > - **Owned types, narrowings, infallible constructors, and `test-support` builders added:**
  >   - **Narrowed operation-specific input-slot closed sets and consuming narrowings on `SignatureInputSlot`:**
  >     - `SignatureSignInputSlot` (`SigningKey`, `MessageTranscript`; `ALL`, `name`, `into_input_slot`), `SignatureSignInputSlotNarrowing` (`Admitted`, `Disallowed`), and `const fn SignatureInputSlot::narrow_for_sign(self) -> SignatureSignInputSlotNarrowing`.
  >     - `SignatureVerifyInputSlot` (`VerifyingKey`, `MessageTranscript`, `DigitalSignature`; `ALL`, `name`, `into_input_slot`), `SignatureVerifyInputSlotNarrowing` (`Admitted`, `Disallowed`), and `const fn SignatureInputSlot::narrow_for_verify(self) -> SignatureVerifyInputSlotNarrowing`.
  >   - **Infallible exact-width constructor on `SignatureByteWidthBounds`:**
  >     - `SignatureExactByteWidthParams { pub exact_bytes: usize }` and `pub const fn SignatureByteWidthBounds::exact(params: SignatureExactByteWidthParams) -> Self`.
  >   - **Typed stage-context and component-exclusion types plus infallible `SignatureStagePlanParams::new`:**
  >     - `NonEmptyDomainContextBounds` (`1 <= min_bytes <= max_bytes <= 255`; infallible `full_policy_range(FullNonEmptyDomainContextBoundsParams)`, infallible `exact(ExactNonEmptyDomainContextBoundsParams)`, boundary `try_new(NonEmptyDomainContextBoundsConstructorParams)`, `min_bytes`, `max_bytes`, `into_byte_width_bounds`).
  >     - `SignatureContextPolicyBounds` (`RequiredNonEmpty { declared_bounds: NonEmptyDomainContextBounds }`, `EmptyExternalStandard`; `context_policy`, `declared_context_bounds`).
  >     - `DeclaredComponentExclusions` (`0..=MAX_DECLARED_COMPONENT_EXCLUSIONS` non-zero `64`-byte commitments; infallible `empty(EmptyDeclaredComponentExclusionsParams)`, boundary `try_new(DeclaredComponentExclusionsConstructorParams)`, `commitments`, `into_commitments`).
  >     - `SignatureStagePlanParamsFromTypedParams` and `pub fn SignatureStagePlanParams::new(params: SignatureStagePlanParamsFromTypedParams) -> Self`.
  >   - **Narrowed scheme-scoped form closed sets and infallible `SignatureMemberDeclaration::new`:**
  >     - Narrowed scheme-scoped signing-key form enums (`MlDsa87SigningKeyForm`, `MlDsa65SigningKeyForm`, `CompositeMlDsa87P384SigningKeyForm`, `CompositeMlDsa65P384SigningKeyForm`) and accepted message-form enums (`MlDsa87AcceptedMessageForm`, `MlDsa65AcceptedMessageForm`, `CompositeP384AcceptedMessageForm`, `Ed25519AcceptedMessageForm`, `Secp256k1AcceptedMessageForm`, `EcdsaNistAcceptedMessageForm`).
  >     - Closed eight-scheme declaration sum `SignatureSchemeDeclarationForms`, `SignatureMemberDeclarationFromSchemeParams`, and `pub fn SignatureMemberDeclaration::new(params: SignatureMemberDeclarationFromSchemeParams) -> Self` (decoupled from matching on `member_identifier`).
  >   - **`#[cfg(any(test, feature = "test-support"))]` builders:** `<Type>Overrides` and `build_<type>` for all added parameter and domain-bounds/exclusion structs.
  > - **Branch contract updates:** Add `BRANCH-BYTE-WIDTH-BOUNDS-EXACT`, `BRANCH-INPUT-SLOT-NARROW-FOR-SIGN`, `BRANCH-INPUT-SLOT-NARROW-FOR-VERIFY`, `BRANCH-NON-EMPTY-CONTEXT-BOUNDS-CONSTRUCT-AND-TRY-NEW`, `BRANCH-DECLARED-COMPONENT-EXCLUSIONS-EMPTY-AND-TRY-NEW`, `BRANCH-STAGE-PLAN-PARAMS-INFALLIBLE-NEW`, and `BRANCH-MEMBER-DECLARATION-INFALLIBLE-NEW`, and version `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > #### 3. Built Folder 2: `signature-port/error` (`packages/signature-port/src/error/mod.rs`)
  >
  > - **Cross-references:** Unchanged.
  > - **`Requirements:` tag versioned:** `CR-03` -> `CR-03@v2`.
  > - **Owned types, narrowings, infallible constructor, and `test-support` builders added/updated:**
  >   - Change `SignatureRefusalDetail::ReplayedFailure { outcome: SettlementOutcomeEnvelope }` to `SignatureRefusalDetail::ReplayedFailure { outcome: ObservedSettlementOutcome }` over `boundary_wrappers::idempotency_primitives`, removing `SignatureErrorValidationReason::ReplayedFailureCarriesOutputProducts`.
  >   - Add `SignaturePreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL`, `name`, `into_disposition`), `SignatureDispositionNarrowing` (`AdmittedForSingleUseRecovery`, `ForbidsSingleUseRecovery`), and `pub const fn SignatureDisposition::into_narrowing(self) -> SignatureDispositionNarrowing`.
  >   - Add `SignatureRecoverableSignCause`, `SignatureSignCause`, `SignatureVerifyCause`, `SignatureErrorClassification` (`SignPreEffect`, `SignWithoutRecovery`, `Verify`), `SignatureErrorParams`, and `pub fn SignatureError::new(params: SignatureErrorParams) -> Self` (plus `SignatureErrorParamsOverrides` and `build_signature_error_params` under `test-support`).
  > - **Branch contract updates:** Add `BRANCH-DISPOSITION-NARROWING-AND-PROJECTIONS`, `BRANCH-NEW-SIGN-PRE-EFFECT`, `BRANCH-NEW-SIGN-WITHOUT-RECOVERY`, and `BRANCH-NEW-VERIFY`; remove `BRANCH-TRY-NEW-REPLAYED-FAILURE-OUTPUT-PRODUCTS`; version `BRANCH-REFUSAL-DETAIL-KIND@v2`, `BRANCH-TRY-NEW-SLOT-DISALLOWED-FOR-OPERATION@v2`, `BRANCH-TRY-NEW-VERIFY-REJECTS-SIGNING-MATERIAL@v2`, `BRANCH-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY@v2`, `BRANCH-TRY-NEW-REFUSAL-KIND-FORBIDS-SINGLE-USE-RECOVERY@v2`, `BRANCH-TRY-NEW-VALID@v2`, `BRANCH-OUTER-EQUALITY-MATCH@v2`, `BRANCH-OUTER-EQUALITY-MISMATCH@v2`, `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE@v2`, `BRANCH-BUILD-ERROR-INSPECT-RECOVER-AND-FORMAT@v2`, and `BRANCH-CLOSED-SET-ORDER@v2`.
  >
  > #### 4. Plan-Only Folder: `signature-port/call` (`packages/signature-port/src/call/mod.rs`)
  >
  > - Once `signature-port/declaration` and `signature-port/error` are revised and committed, specify `SignatureError::new` over `SignaturePreEffectDisposition`, `SignatureSignInputSlot`, and `SignatureVerifyInputSlot` in `BRANCH-CALL-UNSELECTED-MEMBER`, `BRANCH-CALL-RESUME-BY-KEY-UNSUPPORTED`, `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSED`, and `DeterministicTestSignaturePort` (`packages/signature-port/src/call/mod.rs` is currently a 1-line plan-only stub on the main checkout, with its validated draft preserved in `.agent/worktrees/gen-signature-port-call-v2`).

- **Blocks:** `packages/signature-port/src/declaration` (`signature-port/declaration`), `packages/signature-port/src/error` (`signature-port/error`), `packages/signature-port/src/call` (`signature-port/call`), and `packages/concrete-signature-ml-dsa-87` (`concrete-signature-ml-dsa-87`)
- **Status:** `released`
- **Resolution:** approved and released by owner in turn.
