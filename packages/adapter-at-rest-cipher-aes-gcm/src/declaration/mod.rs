//! Static `AtRestCipherDeclaration` for `AtRestCipherIdentifier::Aes256Gcm` refusing `MemoryOnly` secrets and declaring inner `entropy-port` and `clock-port` selections.
//!
//! Cross-references [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`entropy_port::declaration`], [`clock_port::declaration`], and [`at_rest_cipher_port::declaration`].
//!
//! This adapter declaration folder binds an admitted holder-scoped `Aes256GcmAtRestSettings` from [`crate::settings`] to its family port's `AtRestCipherDeclaration` (`AtRestCipherIdentifier::Aes256Gcm`, `AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`), enforces unconditional refusal of `SecretCustodyClass::MemoryOnly` secrets (`CR-07`) and `DeviceCustodyRole::Reader` / `PairwiseReaderSync` role confinement (`IW-05`), and declares the adapter's fixed least-authority inner `entropy-port` (`EntropyIdentifier::Os`) and `clock-port` (`ClockIdentifier::OsClock`) selections for pre-run DAG fold validation without leaking any vendor or runtime types (`aes-gcm`, `tokio`, `zeroize`).
//!
//! Requirements:
//! - `CR-07@v3`
//! - `IW-05@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` impls):
//! - Declared inner-selection and least-authority bound constants:
//!   - `AES_256_GCM_NONCE_ENTROPY_BYTES: usize` (equal to `AES_256_GCM_NONCE_BYTES`, `12` from [`protocol_products::envelope_and_pop_forms`]), `96`-bit fresh per-seal `AES-256-GCM` nonce width drawn from `entropy-port`.
//!   - `AES_256_GCM_KEY_SLOT_ENTROPY_BYTES: usize` (equal to `AT_REST_AES_256_KEY_BYTES`, `32` from [`at_rest_cipher_port::declaration`]), `256`-bit managed key-slot key width drawn from `entropy-port` for `AtRestKeyBindingMode::HolderManagedSlot` purposes.
//!   - `AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES: usize` (equal to `BYTES64_IDENTIFIER_BYTES`, `64` from [`protocol_products::deployment_identity`]), `512`-bit `ciphertext_custody_id` and `key_slot_id` identifier width drawn from `entropy-port`.
//!   - `AES_256_GCM_MIN_ENTROPY_DRAW_BYTES: usize` (`12`, equal to `AES_256_GCM_NONCE_ENTROPY_BYTES`) and `AES_256_GCM_MAX_ENTROPY_DRAW_BYTES: usize` (`64`, equal to `AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES`), narrowing the inner `EntropyHandleScope` strictly to `[12, 64]` bytes rather than the family's `1..=4096` byte ceiling so the adapter receives only the draw widths required for nonces, symmetric keys, and custody identifiers.
//!   - `AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE: ClockAuthorityScope` (`ClockAuthorityScope::MonotonicReadOnly` from [`clock_port::declaration`]) and `AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM: ClockRequestForm` (`ClockRequestForm::MonotonicSample`), granting read-only monotonic tick authority for `call_deadline_millis` deadline tracking without granting wall-clock observation or retry-wait sleep authority.
//! - Immutable inner family selection records (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private validated fields constructed exclusively through `declare_aes_256_gcm_at_rest_cipher`):
//!   - `Aes256GcmInnerEntropySelection` holding fixed `member_identifier: EntropyIdentifier` (`EntropyIdentifier::Os`), `required_draw_bounds: EntropyDrawBounds` (`[12, 64]`), `required_handle_scope: EntropyHandleScope` (`[12, 64]`), `required_request_forms: BTreeSet<EntropyRequestFormDescriptor>` (`{ FreshDraw { 12 }, FreshDraw { 32 }, FreshDraw { 64 } }` when `settings.has_holder_managed_slot_purpose()` holds, or `{ FreshDraw { 12 }, FreshDraw { 64 } }` for `PairwiseReaderSync`-only scopes because `Q17g` pairwise sync uses caller-derived `PairwiseSessionDerived` keys exclusively and never generates `32`-byte managed keys), and matching `expected_draw_forms: BTreeSet<EntropyDrawFormDescriptor>` (`SecretRandomBytes` forms):
//!     Exposes `const fn member_identifier(&self) -> EntropyIdentifier`, `const fn required_draw_bounds(&self) -> EntropyDrawBounds`, `const fn required_handle_scope(&self) -> EntropyHandleScope`, `fn required_request_forms(&self) -> &BTreeSet<EntropyRequestFormDescriptor>`, `fn expected_draw_forms(&self) -> &BTreeSet<EntropyDrawFormDescriptor>`, and `fn validate_entropy_declaration(&self, entropy_declaration: &EntropyDeclaration) -> Aes256GcmInnerEntropyDeclarationReturn`.
//!   - `Aes256GcmInnerClockSelection` holding fixed `member_identifier: ClockIdentifier` (`ClockIdentifier::OsClock`), `required_authority_scope: ClockAuthorityScope` (`ClockAuthorityScope::MonotonicReadOnly`), `required_request_forms: BTreeSet<ClockRequestForm>` (`{ ClockRequestForm::MonotonicSample }`), `expected_output_forms: BTreeSet<ClockTimestampForm>` (`{ ClockTimestampForm::Monotonic }`), and `stage_plan_params: ClockStagePlanParams` (`{ required_authority_scope: ClockAuthorityScope::MonotonicReadOnly, requested_form: ClockRequestForm::MonotonicSample }`):
//!     Exposes `const fn member_identifier(&self) -> ClockIdentifier`, `const fn required_authority_scope(&self) -> ClockAuthorityScope`, `fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm>`, `fn expected_output_forms(&self) -> &BTreeSet<ClockTimestampForm>`, `const fn stage_plan_params(&self) -> ClockStagePlanParams`, and `fn validate_clock_declaration(&self, clock_declaration: &ClockDeclaration) -> Aes256GcmInnerClockDeclarationReturn`.
//! - Plaintext admission parameter record `Aes256GcmPlaintextAdmissionParams { pub plaintext_form: AtRestPlaintextFormDescriptor, pub context_form: AtRestContextFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`).
//! - Immutable holder-scoped adapter declaration `Aes256GcmAtRestDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields `member_declaration: AtRestCipherDeclaration`, `settings: Aes256GcmAtRestSettings`, `inner_entropy_selection: Aes256GcmInnerEntropySelection`, `inner_clock_selection: Aes256GcmInnerClockSelection`, constructed exclusively through `declare_aes_256_gcm_at_rest_cipher`):
//!   - Rationale: `member_declaration` keeps `accepted_operations` equal to `BTreeSet::from(AtRestCipherOperation::ALL)` (`{ Seal, Open, Erase }`) because `AtRestCipherDeclaration::try_new` in [`at_rest_cipher_port::declaration`] requires full cohesive port-trait operation coverage, while narrowing `accepted_context_forms` (`settings.admitted_context_forms()`), non-`MemoryOnly` `accepted_plaintext_target_kinds`, and `max_plaintext_bytes` (`settings.max_plaintext_bytes()`); `Aes256GcmAtRestDeclaration` enforces the holder's narrowed `settings.allowed_operations()` through `admits_operation` and `validate_stage_plan_params`.
//!   - Projection accessors: `const fn member_identifier(&self) -> AtRestCipherIdentifier` (`AtRestCipherIdentifier::Aes256Gcm`), `const fn supported_suite(&self) -> AtRestCipherSuiteIdentifier` (`AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`), `const fn member_declaration(&self) -> &AtRestCipherDeclaration`, `const fn settings(&self) -> &Aes256GcmAtRestSettings`, `const fn inner_entropy_selection(&self) -> &Aes256GcmInnerEntropySelection`, `const fn inner_clock_selection(&self) -> &Aes256GcmInnerClockSelection`, `fn admits_operation(&self, operation: AtRestCipherOperation) -> bool`, `fn admits_context_form(&self, context_form: AtRestContextFormDescriptor) -> bool`, and `fn admits_plaintext_target_kind(&self, target_kind: AtRestPlaintextTargetKind) -> bool`.
//!   - Validation methods: `fn validate_inner_entropy_declaration(&self, entropy_declaration: &EntropyDeclaration) -> Aes256GcmInnerEntropyDeclarationReturn`, `fn validate_inner_clock_declaration(&self, clock_declaration: &ClockDeclaration) -> Aes256GcmInnerClockDeclarationReturn`, `fn validate_stage_plan_params(&self, plan_params: AtRestCipherPlanParams) -> Aes256GcmPlanAdmissionReturn`, and `fn validate_plaintext_for_context(&self, params: Aes256GcmPlaintextAdmissionParams) -> Aes256GcmPlaintextAdmissionReturn`.
//! - Primary trusted four-slot standalone declaration function `declare_aes_256_gcm_at_rest_cipher(deps: &DeclareAes256GcmAtRestCipherDeps, params: DeclareAes256GcmAtRestCipherParams, payload: DeclareAes256GcmAtRestCipherPayload) -> DeclareAes256GcmAtRestCipherReturn` (`DeclareAes256GcmAtRestCipherFn`):
//!   - `DeclareAes256GcmAtRestCipherDeps` and `DeclareAes256GcmAtRestCipherParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless structs supplying the four-slot standalone signature with zero unused collaborator handles and zero production `Default`).
//!   - `DeclareAes256GcmAtRestCipherPayload { pub settings: Aes256GcmAtRestSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; trusted admitted settings from [`crate::settings`], zero production `Default`).
//!   - `DeclareAes256GcmAtRestCipherSuccessReturn { pub declaration: Aes256GcmAtRestDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `DeclareAes256GcmAtRestCipherErrorReturn = Aes256GcmAtRestDeclarationError`, and `DeclareAes256GcmAtRestCipherReturn = Result<DeclareAes256GcmAtRestCipherSuccessReturn, DeclareAes256GcmAtRestCipherErrorReturn>`.
//!   - Named method return aliases: `Aes256GcmInnerEntropyDeclarationReturn = Result<EntropyDeclaration, Aes256GcmAtRestDeclarationError>`, `Aes256GcmInnerClockDeclarationReturn = Result<ClockDeclaration, Aes256GcmAtRestDeclarationError>`, `Aes256GcmPlanAdmissionReturn = Result<AtRestCipherPlanParams, Aes256GcmAtRestDeclarationError>`, and `Aes256GcmPlaintextAdmissionReturn = Result<AtRestPlaintextFormDescriptor, Aes256GcmAtRestDeclarationError>`.
//! - Uniquely owned secret-free pre-run declaration refusal `Aes256GcmAtRestDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `AtRestCipherError` and runtime value refusals):
//!   - Upstream error-preserving variants surfaced via `std::error::Error::source`: `PortDeclaration(AtRestCipherDeclarationError)`, `InnerEntropyDeclaration(EntropyDeclarationError)`, and `InnerClockDeclaration(ClockDeclarationError)`.
//!   - Local holder-scope and inner-clock refusal variants (`Error::source` returning `None`): `OperationNotAdmittedByHolderScope { operation: AtRestCipherOperation }`, `PurposeNotAdmittedByHolderScope { purpose: AtRestCustodyPurpose }`, `DeviceRoleNotAdmittedByHolderScope { role: DeviceCustodyRole }`, `ContextFormNotAdmittedByHolderScope { context_form: AtRestContextFormDescriptor }`, `PlaintextExceedsHolderMaxBytes { required_max_bytes: usize, holder_max_plaintext_bytes: usize }`, `InsufficientInnerClockAuthorityScope { required_scope: ClockAuthorityScope, granted_scope: ClockAuthorityScope }`, and `UnsupportedInnerClockRequestForm { required_form: ClockRequestForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders (`Default`-derived overrides structs + `build_*` functions) for every owned object type: `DeclareAes256GcmAtRestCipherDepsOverrides` / `build_declare_aes_256_gcm_at_rest_cipher_deps`, `DeclareAes256GcmAtRestCipherParamsOverrides` / `build_declare_aes_256_gcm_at_rest_cipher_params`, `DeclareAes256GcmAtRestCipherPayloadOverrides` / `build_declare_aes_256_gcm_at_rest_cipher_payload`, `Aes256GcmPlaintextAdmissionParamsOverrides` / `build_aes_256_gcm_plaintext_admission_params`, `Aes256GcmInnerEntropySelectionOverrides` / `build_aes_256_gcm_inner_entropy_selection`, `Aes256GcmInnerClockSelectionOverrides` / `build_aes_256_gcm_inner_clock_selection`, `Aes256GcmAtRestDeclarationOverrides` / `build_aes_256_gcm_at_rest_declaration`, and `DeclareAes256GcmAtRestCipherSuccessReturnOverrides` / `build_declare_aes_256_gcm_at_rest_cipher_success_return`, plus typed function mock `mock_declare_aes_256_gcm_at_rest_cipher` matching `DeclareAes256GcmAtRestCipherFn`.
//!
//! Branches (`declare_aes_256_gcm_at_rest_cipher`):
//! - `BRANCH-DECLARE-HOLDER-MANAGED-SLOT-SCOPE`: Condition: `payload.settings.has_holder_managed_slot_purpose()` is `true` (admitting one or more of `HolderKeyring`, `InFlightLease`, or `SettledOutcomeSlot`, with or without `PairwiseReaderSync`).
//!   Decision: derives the non-empty, `MemoryOnly`-free `accepted_plaintext_target_kinds` union across `payload.settings.allowed_purposes()` and `payload.settings.allowed_device_roles()` (`{ SecretBuffer, EnvelopeSecretKey, IssuanceSecret }` for `HolderKeyring` with `Root`; `{ SecretBuffer, EnvelopeSecretKey }` for `HolderKeyring` with `Reader` only and for `PairwiseReaderSync`; `{ SingleUseBuffer, IssuanceSecret, AllocatedDeploymentId, SignedIntent, ClaimVoucher }` for `InFlightLease`; all seven non-`MemoryOnly` kinds for `SettledOutcomeSlot`), and builds the cohesive holder-scoped `AtRestCipherDeclaration` via `AtRestCipherDeclaration::try_new` (`Aes256Gcm`, `Aes256Gcm96Nonce128Tag`, `AtRestCipherOperation::ALL`, `settings.admitted_context_forms()`, `settings.max_plaintext_bytes()`, `AtRestSlotRelationRule::ALL`, `AtRestInnerDependencyKind::ALL`, non-irreversible with `FreshNoncePerSealIdempotentErase` and post-admission failure capability).
//!   Also builds `Aes256GcmInnerEntropySelection` for `EntropyIdentifier::Os` with `[12, 64]` `EntropyDrawBounds` and `EntropyHandleScope` plus `{ 12, 32, 64 }` request and draw forms, and builds `Aes256GcmInnerClockSelection` for `ClockIdentifier::OsClock` with `ClockAuthorityScope::MonotonicReadOnly` and `{ ClockRequestForm::MonotonicSample }` (propagating any upstream `try_new` refusal intact via `?` with zero `unwrap`, `expect`, or `panic!`).
//!   Dependency: `Aes256GcmAtRestSettings` accessors in [`crate::settings`], `AtRestCipherDeclaration::try_new` in [`at_rest_cipher_port::declaration`], `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` in [`entropy_port::declaration`], and `ClockAuthorityScope` / `ClockRequestForm` in [`clock_port::declaration`].
//!   Outcome: returns `Ok(DeclareAes256GcmAtRestCipherSuccessReturn { declaration })`.
//! - `BRANCH-DECLARE-PAIRWISE-ONLY-SCOPE`: Condition: `payload.settings.has_holder_managed_slot_purpose()` is `false` (`allowed_purposes == { PairwiseReaderSync }`, `allowed_device_roles == { Reader }`, `max_managed_key_slots == 0`).
//!   Decision: derives `accepted_plaintext_target_kinds = { SecretBuffer, EnvelopeSecretKey }` (excluding `IssuanceSecret`, all single-use kinds, and all five always-`MemoryOnly` kinds per `CR-07` and `IW-05`), builds the cohesive holder-scoped `AtRestCipherDeclaration` via `AtRestCipherDeclaration::try_new` restricted strictly to `PairwiseReaderSync` `Reader` context forms, builds `Aes256GcmInnerEntropySelection` for `EntropyIdentifier::Os` with `[12, 64]` `EntropyDrawBounds` and `EntropyHandleScope` plus `{ 12, 64 }` request and draw forms (omitting `32`-byte managed key generation because `Q17g` pairwise sync uses caller-derived `PairwiseSessionDerived` keys exclusively), and builds `Aes256GcmInnerClockSelection` for `ClockIdentifier::OsClock` with `ClockAuthorityScope::MonotonicReadOnly` and `{ ClockRequestForm::MonotonicSample }`.
//!   Dependency: `Aes256GcmAtRestSettings` accessors in [`crate::settings`], `AtRestCipherDeclaration::try_new` in [`at_rest_cipher_port::declaration`], `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` in [`entropy_port::declaration`], and `ClockAuthorityScope` / `ClockRequestForm` in [`clock_port::declaration`].
//!   Outcome: returns `Ok(DeclareAes256GcmAtRestCipherSuccessReturn { declaration })`.
//!
//! Branches (`Aes256GcmAtRestDeclaration`, `Aes256GcmInnerEntropySelection`, and `Aes256GcmInnerClockSelection` accessors):
//! - `BRANCH-DECLARATION-ACCESSOR-PROJECTIONS`: Condition: any read-only accessor (`member_identifier`, `supported_suite`, `member_declaration`, `settings`, `inner_entropy_selection`, `inner_clock_selection`, `admits_operation`, `admits_context_form`, `admits_plaintext_target_kind`) on `Aes256GcmAtRestDeclaration`, or field accessor on `Aes256GcmInnerEntropySelection` or `Aes256GcmInnerClockSelection`, is called.
//!   Decision: projects the fixed identifier, immutable field reference, scalar, or membership check (`admits_operation` delegating to `self.settings.admits_operation(operation)`, and `admits_context_form` / `admits_plaintext_target_kind` delegating to `self.member_declaration`).
//!   Dependency: `Aes256GcmAtRestSettings::admits_operation` in [`crate::settings`] and `AtRestCipherDeclaration::admits_context_form` / `admits_plaintext_target_kind` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns the exact projected identifier, reference, scalar, or `bool`.
//!
//! Branches (`Aes256GcmInnerEntropySelection::validate_entropy_declaration` and `Aes256GcmAtRestDeclaration::validate_inner_entropy_declaration`):
//! - `BRANCH-INNER-ENTROPY-REFUSE-INSUFFICIENT-BOUNDS`: Condition: `entropy_declaration.draw_bounds()` does not enclose `self.required_draw_bounds` (`[12, 64]`).
//!   Decision: delegates narrowing to `entropy_declaration.try_with_handle_scope(self.required_handle_scope)` and surfaces `EntropyDeclarationError::HandleScopeExceedsBounds` intact.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope` in [`entropy_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(error))`.
//! - `BRANCH-INNER-ENTROPY-ADMIT-NARROWED`: Condition: `entropy_declaration.identifier()` matches `EntropyIdentifier::Os` exhaustively and `entropy_declaration.draw_bounds()` encloses `self.required_draw_bounds` (`[12, 64]`).
//!   Decision: narrows `entropy_declaration` via `try_with_handle_scope(self.required_handle_scope)` so the adapter receives least-authority `[12, 64]`-byte entropy bounds.
//!   Dependency: `EntropyDeclaration::identifier` and `EntropyDeclaration::try_with_handle_scope` in [`entropy_port::declaration`].
//!   Outcome: returns `Ok(EntropyDeclaration)` narrowed to `[12, 64]` bytes.
//!
//! Branches (`Aes256GcmInnerClockSelection::validate_clock_declaration` and `Aes256GcmAtRestDeclaration::validate_inner_clock_declaration`):
//! - `BRANCH-INNER-CLOCK-REFUSE-INSUFFICIENT-SCOPE`: Condition: `!clock_declaration.granted_authority_scope().permits_scope(self.required_authority_scope)` (`ClockAuthorityScope::MonotonicReadOnly`, such as `WallClockReadOnly`).
//!   Decision: refuses an inner clock declaration lacking read-only monotonic authority before constructing a narrowed declaration.
//!   Dependency: `ClockDeclaration::granted_authority_scope` and `ClockAuthorityScope::permits_scope` in [`clock_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope { required_scope: self.required_authority_scope, granted_scope: clock_declaration.granted_authority_scope() })`.
//! - `BRANCH-INNER-CLOCK-REFUSE-MISSING-FORM`: Condition: `clock_declaration.granted_authority_scope().permits_scope(self.required_authority_scope)` holds and `!clock_declaration.accepts_request_form(ClockRequestForm::MonotonicSample)`.
//!   Decision: refuses an inner clock declaration that does not declare acceptance of `ClockRequestForm::MonotonicSample`.
//!   Dependency: `ClockDeclaration::accepts_request_form` in [`clock_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::UnsupportedInnerClockRequestForm { required_form: ClockRequestForm::MonotonicSample })`.
//! - `BRANCH-INNER-CLOCK-ADMIT-NARROWED`: Condition: `clock_declaration.identifier()` matches `ClockIdentifier::OsClock` exhaustively, `granted_authority_scope().permits_scope(ClockAuthorityScope::MonotonicReadOnly)` holds, and `accepts_request_form(ClockRequestForm::MonotonicSample)` holds.
//!   Decision: constructs a least-authority narrowed `ClockDeclaration` via `ClockDeclaration::try_new` scoped strictly to `ClockAuthorityScope::MonotonicReadOnly` and `{ ClockRequestForm::MonotonicSample }` (propagating any `ClockDeclarationError` intact as `Err(InnerClockDeclaration(_))`).
//!   Dependency: `ClockDeclaration::identifier`, `ClockDeclaration::can_raise_post_admission_refusal_or_failure`, and `ClockDeclaration::try_new` in [`clock_port::declaration`].
//!   Outcome: returns `Ok(ClockDeclaration)` narrowed to `ClockAuthorityScope::MonotonicReadOnly` and `{ ClockRequestForm::MonotonicSample }`.
//!
//! Branches (`Aes256GcmAtRestDeclaration::validate_stage_plan_params`):
//! - `BRANCH-PLAN-PARAMS-REFUSE-PORT-INVARIANT`: Condition: `plan_params.validate()` refuses inconsistent `(purpose, key_binding_mode, device_role)` in [`at_rest_cipher_port::declaration`].
//!   Decision: runs port-level plan parameter validation ahead of holder-scope checks and surfaces `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestCipherPlanParams::validate` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::PortDeclaration(error))`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-HOLDER-SCOPE`: Condition: `plan_params.validate()` succeeds and `!self.settings.admits_operation(plan_params.operation)`, `!self.settings.allowed_purposes().contains(&plan_params.purpose)`, or `plan_params.device_role` is `Some(role)` absent from `self.settings.allowed_device_roles()`.
//!   Decision: enforces holder-scoped operation, purpose, and `DeviceCustodyRole` least-authority boundaries (`IW-05`).
//!   Dependency: `Aes256GcmAtRestSettings::admits_operation`, `allowed_purposes`, and `allowed_device_roles` in [`crate::settings`].
//!   Outcome: returns `Err(OperationNotAdmittedByHolderScope { operation })`, `Err(PurposeNotAdmittedByHolderScope { purpose })`, or `Err(DeviceRoleNotAdmittedByHolderScope { role })`.
//! - `BRANCH-PLAN-PARAMS-ADMITTED`: Condition: `plan_params.validate()` succeeds, `plan_params.suite` matches `AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag` exhaustively, and `plan_params.operation`, `plan_params.purpose`, and any `plan_params.device_role` are all admitted by `self.settings`.
//!   Decision: admits `plan_params` under both port invariants and holder scope.
//!   Dependency: `AtRestCipherPlanParams::validate` in [`at_rest_cipher_port::declaration`] and `Aes256GcmAtRestSettings` accessors in [`crate::settings`].
//!   Outcome: returns `Ok(plan_params)`.
//!
//! Branches (`Aes256GcmAtRestDeclaration::validate_plaintext_for_context`):
//! - `BRANCH-PLAINTEXT-REFUSE-UNADMITTED-CONTEXT`: Condition: `!self.admits_context_form(params.context_form)`.
//!   Decision: refuses context forms outside the holder's admitted `AtRestContextFormDescriptor` set ahead of plaintext policy validation (`IW-05`).
//!   Dependency: `AtRestCipherDeclaration::admits_context_form` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::ContextFormNotAdmittedByHolderScope { context_form: params.context_form })`.
//! - `BRANCH-PLAINTEXT-REFUSE-MEMORY-ONLY-OR-POLICY`: Condition: `self.admits_context_form(params.context_form)` holds and `params.plaintext_form.validate_for_context_form(params.context_form)` refuses the descriptor (covering all five always-`MemoryOnly` target kinds, all nine `MemoryOnly` `SecretMaterialKind` variants, `Q17g` pairwise `dk_pair`, `Root`-confined secrets on `Reader` keyrings, non-`RecipientEnvelopeSecret` on `PairwiseReaderSync`, and out-of-range pairwise or family byte bounds per `CR-07` and `IW-05`).
//!   Decision: delegates custody-class, role-confinement, and purpose-multiplicity enforcement to [`at_rest_cipher_port::declaration`] and surfaces `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestPlaintextFormDescriptor::validate_for_context_form` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::PortDeclaration(error))`.
//! - `BRANCH-PLAINTEXT-REFUSE-EXCEEDS-HOLDER-MAX-BYTES`: Condition: `self.admits_context_form(params.context_form)` and `params.plaintext_form.validate_for_context_form(params.context_form)` succeed, and `params.plaintext_form.declared_plaintext_byte_bounds()` yields `max_bytes > self.member_declaration.max_plaintext_bytes()`.
//!   Decision: enforces the holder's narrowed `max_plaintext_bytes` ceiling from admitted settings (`CR-07`).
//!   Dependency: `AtRestPlaintextFormDescriptor::declared_plaintext_byte_bounds` and `AtRestCipherDeclaration::max_plaintext_bytes` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(Aes256GcmAtRestDeclarationError::PlaintextExceedsHolderMaxBytes { required_max_bytes: bounds.max_bytes, holder_max_plaintext_bytes: self.member_declaration.max_plaintext_bytes() })`.
//! - `BRANCH-PLAINTEXT-ADMITTED`: Condition: `self.admits_context_form(params.context_form)` holds, `params.plaintext_form.validate_for_context_form(params.context_form)` succeeds, and `declared_plaintext_byte_bounds().max_bytes <= self.member_declaration.max_plaintext_bytes()`.
//!   Decision: confirms `(params.plaintext_form, params.context_form)` satisfies both family-port custody policy and holder-scoped bounds.
//!   Dependency: `AtRestCipherDeclaration::admits_context_form` and `max_plaintext_bytes`, plus `AtRestPlaintextFormDescriptor::validate_for_context_form` and `declared_plaintext_byte_bounds` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Ok(params.plaintext_form)`.
//!
//! Branches (`Aes256GcmAtRestDeclarationError` `Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `Aes256GcmAtRestDeclarationError` variant is formatted via `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostics using closed identifier `name()` spellings (`ClockRequestForm::operation_kind().name()` for clock request forms) and numeric bounds across all variants, and `Error::source` returns `Some(source)` on `PortDeclaration`, `InnerEntropyDeclaration`, and `InnerClockDeclaration` and `None` on all local variants.
//!   Dependency: `AtRestCipherOperation::name`, `AtRestCustodyPurpose::name`, `DeviceCustodyRole::name`, `AtRestContextFormDescriptor::name`, and `AtRestCipherDeclarationError` in [`at_rest_cipher_port::declaration`], `EntropyDeclarationError` in [`entropy_port::declaration`], and `ClockAuthorityScope::name`, `ClockRequestForm::operation_kind`, `ClockOperationKind::name`, and `ClockDeclarationError` in [`clock_port::declaration`].
//!   Outcome: writes secret-free `Display` output (`std::fmt::Result`) and returns `Option<&(dyn std::error::Error + 'static)>`.

mod error_fmt;
mod inner_selections;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders_and_errors;
#[cfg(test)]
mod test_validation;

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParams, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
    AtRestContextFormDescriptor, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestInnerDependencyKind, AtRestPlaintextTargetKind, AtRestSlotRelationRule,
    DeviceCustodyRole,
};
use clock_port::declaration::ClockDeclaration;
use entropy_port::declaration::EntropyDeclaration;

use crate::settings::Aes256GcmAtRestSettings;

use self::inner_selections::{build_inner_clock_selection, build_inner_entropy_selection};

pub use self::interface::{
    AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES, AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_NONCE_ENTROPY_BYTES, AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
    AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM, Aes256GcmAtRestDeclaration,
    Aes256GcmAtRestDeclarationError, Aes256GcmInnerClockDeclarationReturn,
    Aes256GcmInnerClockSelection, Aes256GcmInnerEntropyDeclarationReturn,
    Aes256GcmInnerEntropySelection, Aes256GcmPlaintextAdmissionParams,
    Aes256GcmPlaintextAdmissionReturn, Aes256GcmPlanAdmissionReturn,
    DeclareAes256GcmAtRestCipherDeps, DeclareAes256GcmAtRestCipherErrorReturn,
    DeclareAes256GcmAtRestCipherFn, DeclareAes256GcmAtRestCipherParams,
    DeclareAes256GcmAtRestCipherPayload, DeclareAes256GcmAtRestCipherReturn,
    DeclareAes256GcmAtRestCipherSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Aes256GcmAtRestDeclarationOverrides, Aes256GcmInnerClockSelectionOverrides,
    Aes256GcmInnerEntropySelectionOverrides, Aes256GcmPlaintextAdmissionParamsOverrides,
    DeclareAes256GcmAtRestCipherDepsOverrides, DeclareAes256GcmAtRestCipherParamsOverrides,
    DeclareAes256GcmAtRestCipherPayloadOverrides,
    DeclareAes256GcmAtRestCipherSuccessReturnOverrides, build_aes_256_gcm_at_rest_declaration,
    build_aes_256_gcm_inner_clock_selection, build_aes_256_gcm_inner_entropy_selection,
    build_aes_256_gcm_plaintext_admission_params, build_declare_aes_256_gcm_at_rest_cipher_deps,
    build_declare_aes_256_gcm_at_rest_cipher_params,
    build_declare_aes_256_gcm_at_rest_cipher_payload,
    build_declare_aes_256_gcm_at_rest_cipher_success_return,
    mock_declare_aes_256_gcm_at_rest_cipher,
};

impl Aes256GcmAtRestDeclaration {
    /// Returns the fixed [`AtRestCipherIdentifier`] (`AtRestCipherIdentifier::Aes256Gcm`).
    #[must_use]
    pub const fn member_identifier(&self) -> AtRestCipherIdentifier {
        self.member_declaration.member_identifier()
    }

    /// Returns the fixed [`AtRestCipherSuiteIdentifier`] (`Aes256Gcm96Nonce128Tag`).
    #[must_use]
    pub const fn supported_suite(&self) -> AtRestCipherSuiteIdentifier {
        self.member_declaration.supported_suite()
    }

    /// Borrows the validated family-port [`AtRestCipherDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &AtRestCipherDeclaration {
        &self.member_declaration
    }

    /// Borrows the admitted holder-scoped [`Aes256GcmAtRestSettings`].
    #[must_use]
    pub const fn settings(&self) -> &Aes256GcmAtRestSettings {
        &self.settings
    }

    /// Borrows the fixed inner `entropy-port` selection (`EntropyIdentifier::Os`, `[12, 64]` bytes).
    #[must_use]
    pub const fn inner_entropy_selection(&self) -> &Aes256GcmInnerEntropySelection {
        &self.inner_entropy_selection
    }

    /// Borrows the fixed inner `clock-port` selection (`ClockIdentifier::OsClock`, `MonotonicReadOnly`).
    #[must_use]
    pub const fn inner_clock_selection(&self) -> &Aes256GcmInnerClockSelection {
        &self.inner_clock_selection
    }

    /// Reports whether `operation` is admitted by the holder's narrowed settings.
    #[must_use]
    pub fn admits_operation(&self, operation: AtRestCipherOperation) -> bool {
        self.settings.admits_operation(operation)
    }

    /// Reports whether `context_form` is admitted by `member_declaration`.
    #[must_use]
    pub fn admits_context_form(&self, context_form: AtRestContextFormDescriptor) -> bool {
        self.member_declaration.admits_context_form(context_form)
    }

    /// Reports whether `target_kind` is admitted by `member_declaration`.
    #[must_use]
    pub fn admits_plaintext_target_kind(&self, target_kind: AtRestPlaintextTargetKind) -> bool {
        self.member_declaration
            .admits_plaintext_target_kind(target_kind)
    }

    /// Validates and narrows an inner [`EntropyDeclaration`] via [`Aes256GcmInnerEntropySelection::validate_entropy_declaration`].
    pub fn validate_inner_entropy_declaration(
        &self,
        entropy_declaration: &EntropyDeclaration,
    ) -> Aes256GcmInnerEntropyDeclarationReturn {
        self.inner_entropy_selection
            .validate_entropy_declaration(entropy_declaration)
    }

    /// Validates and narrows an inner [`ClockDeclaration`] via [`Aes256GcmInnerClockSelection::validate_clock_declaration`].
    pub fn validate_inner_clock_declaration(
        &self,
        clock_declaration: &ClockDeclaration,
    ) -> Aes256GcmInnerClockDeclarationReturn {
        self.inner_clock_selection
            .validate_clock_declaration(clock_declaration)
    }

    /// Validates stage plan parameters against port invariants first and then against the holder's narrowed operation, purpose, and device-role scope (`IW-05`).
    pub fn validate_stage_plan_params(
        &self,
        plan_params: AtRestCipherPlanParams,
    ) -> Aes256GcmPlanAdmissionReturn {
        let validated = plan_params
            .validate()
            .map_err(Aes256GcmAtRestDeclarationError::PortDeclaration)?;
        if !self.settings.admits_operation(validated.operation) {
            return Err(
                Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
                    operation: validated.operation,
                },
            );
        }
        if !self
            .settings
            .allowed_purposes()
            .contains(&validated.purpose)
        {
            return Err(
                Aes256GcmAtRestDeclarationError::PurposeNotAdmittedByHolderScope {
                    purpose: validated.purpose,
                },
            );
        }
        if let Some(role) = validated.device_role
            && !self.settings.allowed_device_roles().contains(&role)
        {
            return Err(
                Aes256GcmAtRestDeclarationError::DeviceRoleNotAdmittedByHolderScope { role },
            );
        }
        match validated.suite {
            AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag => Ok(validated),
        }
    }

    /// Validates a `(plaintext_form, context_form)` pair against holder context admission, family `MemoryOnly` and role/purpose custody policy, and the holder's narrowed `max_plaintext_bytes` ceiling (`CR-07`, `IW-05`).
    pub fn validate_plaintext_for_context(
        &self,
        params: Aes256GcmPlaintextAdmissionParams,
    ) -> Aes256GcmPlaintextAdmissionReturn {
        if !self.admits_context_form(params.context_form) {
            return Err(
                Aes256GcmAtRestDeclarationError::ContextFormNotAdmittedByHolderScope {
                    context_form: params.context_form,
                },
            );
        }
        let validated_plaintext = params
            .plaintext_form
            .validate_for_context_form(params.context_form)
            .map_err(Aes256GcmAtRestDeclarationError::PortDeclaration)?;
        let bounds = validated_plaintext
            .declared_plaintext_byte_bounds()
            .map_err(Aes256GcmAtRestDeclarationError::PortDeclaration)?;
        let holder_max_plaintext_bytes = self.member_declaration.max_plaintext_bytes();
        if bounds.max_bytes > holder_max_plaintext_bytes {
            return Err(
                Aes256GcmAtRestDeclarationError::PlaintextExceedsHolderMaxBytes {
                    required_max_bytes: bounds.max_bytes,
                    holder_max_plaintext_bytes,
                },
            );
        }
        Ok(validated_plaintext)
    }
}

pub(super) fn derive_accepted_plaintext_target_kinds(
    settings: &Aes256GcmAtRestSettings,
) -> BTreeSet<AtRestPlaintextTargetKind> {
    let mut kinds = BTreeSet::new();
    for purpose in settings.allowed_purposes() {
        match purpose {
            AtRestCustodyPurpose::HolderKeyring => {
                for role in settings.allowed_device_roles() {
                    match role {
                        DeviceCustodyRole::Root => {
                            kinds.insert(AtRestPlaintextTargetKind::SecretBuffer);
                            kinds.insert(AtRestPlaintextTargetKind::EnvelopeSecretKey);
                            kinds.insert(AtRestPlaintextTargetKind::IssuanceSecret);
                        }
                        DeviceCustodyRole::Reader => {
                            kinds.insert(AtRestPlaintextTargetKind::SecretBuffer);
                            kinds.insert(AtRestPlaintextTargetKind::EnvelopeSecretKey);
                        }
                    }
                }
            }
            AtRestCustodyPurpose::PairwiseReaderSync => {
                kinds.insert(AtRestPlaintextTargetKind::SecretBuffer);
                kinds.insert(AtRestPlaintextTargetKind::EnvelopeSecretKey);
            }
            AtRestCustodyPurpose::InFlightLease => {
                kinds.insert(AtRestPlaintextTargetKind::SingleUseBuffer);
                kinds.insert(AtRestPlaintextTargetKind::IssuanceSecret);
                kinds.insert(AtRestPlaintextTargetKind::AllocatedDeploymentId);
                kinds.insert(AtRestPlaintextTargetKind::SignedIntent);
                kinds.insert(AtRestPlaintextTargetKind::ClaimVoucher);
            }
            AtRestCustodyPurpose::SettledOutcomeSlot => {
                kinds.insert(AtRestPlaintextTargetKind::SecretBuffer);
                kinds.insert(AtRestPlaintextTargetKind::SingleUseBuffer);
                kinds.insert(AtRestPlaintextTargetKind::EnvelopeSecretKey);
                kinds.insert(AtRestPlaintextTargetKind::IssuanceSecret);
                kinds.insert(AtRestPlaintextTargetKind::AllocatedDeploymentId);
                kinds.insert(AtRestPlaintextTargetKind::SignedIntent);
                kinds.insert(AtRestPlaintextTargetKind::ClaimVoucher);
            }
        }
    }
    kinds
}

/// Builds the static holder-scoped [`Aes256GcmAtRestDeclaration`] for `AtRestCipherIdentifier::Aes256Gcm`, refusing `MemoryOnly` secrets and declaring fixed least-authority inner `entropy-port` and `clock-port` selections (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARE-HOLDER-MANAGED-SLOT-SCOPE
/// // Contract: declare_aes_256_gcm_at_rest_cipher binds HolderKeyring Root settings to a non-MemoryOnly AtRestCipherDeclaration with {12, 32, 64} Os entropy and MonotonicReadOnly OsClock selections.
/// // Arrange: admitted HolderKeyring Root settings with max_plaintext_bytes = 2_048.
/// // Act: call declare_aes_256_gcm_at_rest_cipher with fieldless deps, params, and payload.
/// // Assert: returned declaration advertises Aes256Gcm with max_plaintext_bytes = 2_048, includes IssuanceSecret and excludes DecryptedCredential, requires {12, 32, 64} entropy draws, and narrows clock scope to MonotonicReadOnly.
/// use std::collections::BTreeSet;
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     Aes256GcmAtRestDeclarationError, DeclareAes256GcmAtRestCipherDeps,
///     DeclareAes256GcmAtRestCipherParams, DeclareAes256GcmAtRestCipherPayload,
///     declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{AtRestCipherIdentifier, AtRestPlaintextTargetKind};
/// use clock_port::declaration::ClockAuthorityScope;
/// use entropy_port::declaration::EntropyRequestFormDescriptor;
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({
///         "schema_version": "v1",
///         "allowed_purposes": ["holder_keyring"],
///         "allowed_device_roles": ["root"],
///         "max_plaintext_bytes": 2048
///     }),
/// )
/// .expect("valid root keyring settings")
/// .settings;
///
/// // Act
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// )?
/// .declaration;
///
/// // Assert
/// assert_eq!(declaration.member_identifier(), AtRestCipherIdentifier::Aes256Gcm);
/// assert_eq!(declaration.member_declaration().max_plaintext_bytes(), 2_048);
/// assert!(declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::IssuanceSecret));
/// assert!(!declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::DecryptedCredential));
/// assert_eq!(
///     declaration.inner_entropy_selection().required_request_forms(),
///     &BTreeSet::from([
///         EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: 12 },
///         EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: 32 },
///         EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: 64 },
///     ])
/// );
/// assert_eq!(
///     declaration.inner_clock_selection().required_authority_scope(),
///     ClockAuthorityScope::MonotonicReadOnly
/// );
/// Ok::<(), Aes256GcmAtRestDeclarationError>(())
/// ```
pub fn declare_aes_256_gcm_at_rest_cipher(
    deps: &DeclareAes256GcmAtRestCipherDeps,
    params: DeclareAes256GcmAtRestCipherParams,
    payload: DeclareAes256GcmAtRestCipherPayload,
) -> DeclareAes256GcmAtRestCipherReturn {
    let DeclareAes256GcmAtRestCipherDeps {} = *deps;
    let DeclareAes256GcmAtRestCipherParams {} = params;

    let settings = payload.settings;
    let accepted_plaintext_target_kinds = derive_accepted_plaintext_target_kinds(&settings);
    let member_declaration =
        AtRestCipherDeclaration::try_new(AtRestCipherDeclarationConstructorParams {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            supported_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            accepted_operations: BTreeSet::from(AtRestCipherOperation::ALL),
            accepted_context_forms: settings.admitted_context_forms(),
            accepted_plaintext_target_kinds,
            max_plaintext_bytes: settings.max_plaintext_bytes(),
            required_slot_relations: BTreeSet::from(AtRestSlotRelationRule::ALL),
            declared_inner_dependencies: BTreeSet::from(AtRestInnerDependencyKind::ALL),
            performs_irreversible_side_effect: false,
            finality_mode: None,
            crash_repetition_policy: AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase,
            can_raise_runtime_refusal_or_failure: true,
            can_refuse_after_irreversible_effect: false,
        })
        .map_err(Aes256GcmAtRestDeclarationError::PortDeclaration)?;

    let inner_entropy_selection =
        build_inner_entropy_selection(settings.has_holder_managed_slot_purpose())?;
    let inner_clock_selection = build_inner_clock_selection();

    Ok(DeclareAes256GcmAtRestCipherSuccessReturn {
        declaration: Aes256GcmAtRestDeclaration {
            member_declaration,
            settings,
            inner_entropy_selection,
            inner_clock_selection,
        },
    })
}

const _: DeclareAes256GcmAtRestCipherFn = declare_aes_256_gcm_at_rest_cipher;
