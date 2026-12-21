//! Dynamically dispatchable `Send`-future upstream ingest port (`IIngestPort`) fetching upstream tarballs and signed `ECDSA P-256` release attestations under declared size and deadline bounds over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!
//! This family-port folder owns the dynamically dispatchable upstream ingest boundary trait (`IIngestPort`), its direct `Send`-future return aliases (`IngestPortReturn`, `IngestCallFuture`), and the concrete-independent boundary request, output, form-descriptor, envelope, parameter, payload, and pre-decode validation types exchanged across sibling `ingest-port` folders (`call`, `port_substitute`), `adapter-ingest-npm`, `first-finder-stage-port`, `resolution-stage-port`, and `publish-stage-port` with zero concrete, adapter, vendor, or `package-host-port` dependencies.
//! Rationale: unifying bounded upstream tarball fetch (`FF-01`), `ECDSA P-256` / `P-384` release-attestation verification (`FF-01`, `PC-02`, `LC08`, `S30`), and zero-maintainer-commitment First Finder escrow provenance binding (`PC-02`) behind one cohesive three-argument `IIngestPort::invoke(&self, params, payload)` trait method returning `Pin<Box<dyn Future<Output = IngestPortReturn> + Send + '_>>` keeps `Box<dyn IIngestPort>` and `&dyn IIngestPort` object-safe and `Send + Sync` without `async fn` trait deselection or per-operation partial implementers.
//! Rationale: `ingest-port` declares `IngestEffectPosture::ReadOnlyNonIrreversible` with zero durable idempotency-store custody, zero single-use input slots, and zero `reconcile` surface, so `IngestInvocationEnvelope` carries `Fresh(IngestInput)` alone and omits `ResumeByKey`, making unfulfillable key-only store resumption unrepresentable at compile time rather than forcing every `IIngestPort` implementer to refuse an unsupported envelope arm by construction.
//! Rationale: synchronous pre-decode port boundary guards return the compact `Copy` `IngestPortValidationError` and provide total infallible conversion into `RecoverableIngestRefusalDetail` and `IngestError` (`IngestError::from_recoverable_refusal`), keeping synchronous `Result` error arms small while preserving full `IngestError` metadata and single-use wrapper move recovery.
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed slot-form descriptor sums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), ordering deterministically by variant in declared order then carried descriptor from [`crate::declaration`]:
//!   - `IngestInputFormDescriptor`:
//!     - Variants: `TarballFetch(UpstreamTarballFormDescriptor)` (`FF-01`), `AttestationQuery(ReleaseAttestationFormDescriptor)` (`FF-01`, `PC-02`, `LC08`, `S30`), and `EscrowBinding(EscrowProvenanceFormDescriptor)` (`PC-02`).
//!     - Total projections: `const fn input_slot(self) -> IngestInputSlot`, `const fn operation_kind(self) -> IngestOperationKind`, `const fn source_id(self) -> IngestIdentifier`, `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` (delegating to the carried descriptor's `single_use_form_descriptor`, returning `None` over [`boundary_wrappers::single_use_wrapper`]), and `const fn is_request_form(self) -> bool` (`true` on `FetchRequest`, `VerificationQuery`, and `BindingInput`; `false` on output-arm descriptors).
//!   - `IngestOutputFormDescriptor`:
//!     - Variants: `VerifiedTarball(UpstreamTarballFormDescriptor)` (`FF-01`), `ValidatedAttestation(ReleaseAttestationFormDescriptor)` (`FF-01`, `PC-02`, `LC08`, `S30`), and `EscrowRecord(EscrowProvenanceFormDescriptor)` (`PC-02`).
//!     - Total projections: `const fn output_slot(self) -> IngestOutputSlot`, `const fn operation_kind(self) -> IngestOperationKind`, `const fn source_id(self) -> IngestIdentifier`, `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` (returning `None` over [`boundary_wrappers::single_use_wrapper`]), and `const fn is_output_form(self) -> bool` (`true` on `VerifiedTarball`, `ValidatedAttestation`, and `EscrowRecord`; `false` on request-arm descriptors).
//! - Family boundary input and output product sums (`Clone`, `Debug`, `PartialEq`, `Eq`) wrapping the private-encoding product wrappers from [`crate::declaration`] so callers and `IIngestPort` implementers exchange validated products without concrete or vendor types:
//!   - `IngestInput`:
//!     - Variants: `TarballFetchRequest(UpstreamTarballProduct)` for bounded immutable upstream tarball fetch requests (`FF-01`), `AttestationVerificationQuery(ReleaseAttestationProduct)` for `name@version:integrity` `ECDSA P-256` / `P-384` `PublishedSourceKey` verification queries (`FF-01`, `PC-02`, `LC08`, `S30`), and `EscrowProvenanceBindingInput(EscrowProvenanceProduct)` for zero-maintainer-commitment First Finder escrow provenance binding (`PC-02`).
//!     - Projections, fingerprinting, and pre-decode form check: `const fn input_slot(&self) -> IngestInputSlot`, `const fn operation_kind(&self) -> IngestOperationKind`, `form_descriptor(&self) -> IngestInputFormDescriptor` (reading the carried wrapper's pre-decode `form_descriptor` without touching private canonical bytes), `source_id(&self) -> IngestIdentifier`, and `const fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor>` (`None`).
//!       Also exposes `fingerprint(&self, params: IngestProductFingerprintParams<'_>) -> IngestProductFingerprintReturn` (delegating to the carried product wrapper's `fingerprint` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]) and `verify_for_port_params(&self, port_params: IngestPortParams) -> IngestInputFormVerificationReturn` (`Result<IngestInputFormDescriptor, IngestPortValidationError>`).
//!   - `IngestOutput`:
//!     - Variants: `VerifiedUpstreamTarball(UpstreamTarballProduct)` carrying immutable verified tarball bytes under universal Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` with zero tarball-interior metadata extracted (`FF-01`), `ValidatedReleaseAttestation(ReleaseAttestationProduct)` carrying verified `ECDSA P-256` / `P-384` `UpstreamReleaseAttestation::VerifiedSignature` or `RecordedAbsence` (`FF-01`, `PC-02`, `LC08`, `S30`), and `EscrowProvenanceRecord(EscrowProvenanceProduct)` carrying zero-maintainer-commitment First Finder escrow provenance with dead-root separation and zero finder publisher rights (`PC-02`).
//!     - Projections, fingerprinting, and pre-decode form check: `const fn output_slot(&self) -> IngestOutputSlot`, `const fn operation_kind(&self) -> IngestOperationKind`, `form_descriptor(&self) -> IngestOutputFormDescriptor`, `source_id(&self) -> IngestIdentifier`, `const fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor>` (`None`), `fingerprint(&self, params: IngestProductFingerprintParams<'_>) -> IngestProductFingerprintReturn`, and `verify_for_port_params(&self, port_params: IngestPortParams) -> IngestOutputFormVerificationReturn` (`Result<IngestOutputFormDescriptor, IngestPortValidationError>`).
//! - Read-only stage invocation envelope `IngestInvocationEnvelope` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - Single closed arm `Fresh(IngestInput)`, exposing `const fn input(&self) -> &IngestInput`, `into_input(self) -> IngestInput`, `const fn input_slot(&self) -> IngestInputSlot`, `const fn operation_kind(&self) -> IngestOperationKind`, `form_descriptor(&self) -> IngestInputFormDescriptor`, and `fingerprint(&self, params: IngestProductFingerprintParams<'_>) -> IngestProductFingerprintReturn`.
//! - Port call parameters, execution payload, and pre-decode invocation validation records:
//!   - `IngestPortParams { pub plan_params: IngestStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` over `IngestStagePlanParams` from [`crate::declaration`]):
//!     - Projections and deterministic form computation: `const fn operation_kind(&self) -> IngestOperationKind`, `const fn source_id(&self) -> IngestIdentifier`, `const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor` and `const fn parameter_set_form(&self) -> ParameterSetDigestFormDescriptor` over [`protocol_products::deployment_identity`], `const fn expected_input_slot(&self) -> IngestInputSlot`, `const fn expected_output_slot(&self) -> IngestOutputSlot`, `const fn expected_input_form(&self) -> IngestInputFormDescriptor`, and `const fn expected_output_form(&self) -> IngestOutputFormDescriptor` (computed strictly from `self.plan_params` with zero payload inspection).
//!     - Protocol-form and attestation-scheme guards: `const fn validate_protocol_forms(&self) -> IngestProtocolFormsCheckReturn` (`Result<IngestOutputFormDescriptor, IngestPortValidationError>`, enforcing universal Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` from [`protocol_products::merkle_commitment`] and `0-RTT`-rejecting `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` from [`protocol_products::key_commitment`]) and `const fn verify_attestation_scheme(&self, scheme_id: SignatureSchemeId) -> IngestSchemeVerificationReturn` (`Result<SignatureSchemeId, IngestPortValidationError>` over `SignatureSchemeId` from [`protocol_products::key_commitment`] and `IngestAttestationSchemePolicy::admits_signature_scheme` from [`crate::declaration`], `LC08`, `S30`).
//!   - `IngestPortPayload { pub stage_idempotency_key: StageIdempotencyKey, pub envelope: IngestInvocationEnvelope }` (`Clone`, `Debug`, `PartialEq`, `Eq` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]):
//!     - Execution-scope admission, fingerprinting, and pre-decode invocation validation: `admit_execution_scope(&self, declaration: &IngestMemberDeclaration) -> IngestExecutionScopeAdmissionReturn` (`Result<ExecutionStageIdempotencyKey, IngestPortValidationError>`, narrowing `StageIdempotencyKey::into_narrowing` and checking `IngestMemberDeclaration::admits_execution_key` to admit `StageExecution` and `InnerFamilyCall` while refusing `SagaRun`, `SagaCompensation`, and `SagaFinalizer`), `fingerprint(&self, params: IngestProductFingerprintParams<'_>) -> IngestProductFingerprintReturn`, and `validate_invocation(&self, params: ValidateIngestInvocationParams<'_>) -> IngestInvocationValidationReturn` (`Result<ValidatedIngestInvocation, IngestPortValidationError>`).
//!   - `ValidateIngestInvocationParams<'a> { pub declaration: &'a IngestMemberDeclaration, pub port_params: IngestPortParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) and `ValidatedIngestInvocation { pub execution_key: ExecutionStageIdempotencyKey, pub input_form: IngestInputFormDescriptor, pub expected_output_form: IngestOutputFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//! - Compact pre-decode port boundary validation error `IngestPortValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!   - Variants: `DisallowedIdempotencyScope { scope_kind: IdempotencyScopeKind }` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], `DisallowedTlsProfile { actual_form: TlsProfileDescriptorFormDescriptor }` over `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`], `NonCtMerkle512CommitmentScheme { actual_scheme: CommitmentSchemeId }` over `CommitmentSchemeId` from [`protocol_products::merkle_commitment`], `DisallowedAttestationScheme { policy: IngestAttestationSchemePolicy, scheme_id: SignatureSchemeId }` (`LC08`, `S30`), and `ReceiptFormMismatch { slot: IngestBoundarySlot }` over `IngestBoundarySlot` from [`crate::error`].
//!   - Total infallible family-error conversions: `into_recoverable_refusal_detail(self) -> RecoverableIngestRefusalDetail` and `into_ingest_error(self, params: PortValidationIntoIngestErrorParams) -> IngestError` over move-only `PortValidationIntoIngestErrorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`, `Eq`), delegating to `IngestError::from_recoverable_refusal` from [`crate::error`] and preserving unconsumed `SingleUseWrapper` custody from [`boundary_wrappers::single_use_wrapper`] by move.
//! - Dynamically dispatchable `Send`-future port trait and direct return aliases (`FF-01`, `PC-02`, `LC08`, `S30`):
//!   - `IngestPortReturn = Result<IngestOutput, IngestError>` and `IngestCallFuture<'a> = Pin<Box<dyn Future<Output = IngestPortReturn> + Send + 'a>>` returning `IngestOutput` or `IngestError` directly with zero per-function return wrapper structs.
//!   - `IIngestPort: Send + Sync` declaring `fn invoke<'a>(&'a self, params: IngestPortParams, payload: IngestPortPayload) -> IngestCallFuture<'a>` (`dyn`-compatible with no `Sized` bound, zero associated constants or types, zero generic methods, zero `async fn`, and zero `impl Trait`, usable behind `&dyn IIngestPort` and `Box<dyn IIngestPort>` across threads without holding lock guards across `.await` points).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (with zero enum builders and zero stateless `IIngestPort` stub, leaving the stateful port substitute and port-contract runner exclusively to `port_substitute`):
//!   - `IngestPortParamsOverrides` and `build_ingest_port_params`, `IngestPortPayloadOverrides` and `build_ingest_port_payload`, `ValidateIngestInvocationParamsOverrides` and `build_validate_ingest_invocation_params` (taking handed `declaration: &'a IngestMemberDeclaration` ahead of `overrides`), `ValidatedIngestInvocationOverrides` and `build_validated_ingest_invocation`, and `PortValidationIntoIngestErrorParamsOverrides` and `build_port_validation_into_ingest_error_params`.
//!
//! Branches (canonical closed-set ordering across `IngestInputFormDescriptor`, `IngestOutputFormDescriptor`, `IngestPortParams`, and `ValidatedIngestInvocation`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: instances across all variants and single-field parameter differences of `IngestInputFormDescriptor` (`TarballFetch`, `AttestationQuery`, `EscrowBinding`), `IngestOutputFormDescriptor` (`VerifiedTarball`, `ValidatedAttestation`, `EscrowRecord`), `IngestPortParams`, and `ValidatedIngestInvocation` are compared via `PartialOrd` / `Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` orders `IngestInputFormDescriptor` and `IngestOutputFormDescriptor` strictly by variant in declared order then by carried descriptor from [`crate::declaration`], and orders `IngestPortParams` and `ValidatedIngestInvocation` deterministically by fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: variant ordering (`TarballFetch < AttestationQuery < EscrowBinding` and `VerifiedTarball < ValidatedAttestation < EscrowRecord`), single-field ordering, and `BTreeSet` iteration order match deterministically across runs.
//!
//! Branches (`IngestInputFormDescriptor` and `IngestOutputFormDescriptor` slot, operation, source, single-use, and arm-direction projections):
//! - `BRANCH-INPUT-FORM-DESCRIPTOR-PROJECTIONS`:
//!   Condition: `input_slot`, `operation_kind`, `source_id`, `single_use_form_descriptor`, or `is_request_form` is queried across `TarballFetch`, `AttestationQuery`, and `EscrowBinding` carrying both request-arm (`FetchRequest`, `VerificationQuery`, `BindingInput`) and output-arm (`VerifiedTarball`, `ValidatedAttestation`, `EscrowRecord`) descriptors.
//!   Decision: exhaustive `match` maps each arm onto its matching `(IngestInputSlot, IngestOperationKind)`, delegates `source_id` and `single_use_form_descriptor` (`None`) to the carried descriptor from [`crate::declaration`], and evaluates `is_request_form` to `true` solely on `FetchRequest`, `VerificationQuery`, and `BindingInput`.
//!   Dependency: `UpstreamTarballFormDescriptor::source_id`, `ReleaseAttestationFormDescriptor::source_id`, `EscrowProvenanceFormDescriptor::source_id`, and `single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns the exact `(IngestInputSlot, IngestOperationKind, IngestIdentifier)`, `None` for `Option<SingleUseFormDescriptor>`, and `is_request_form` boolean (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-OUTPUT-FORM-DESCRIPTOR-PROJECTIONS`:
//!   Condition: `output_slot`, `operation_kind`, `source_id`, `single_use_form_descriptor`, or `is_output_form` is queried across `VerifiedTarball`, `ValidatedAttestation`, and `EscrowRecord` carrying both output-arm and request-arm descriptors.
//!   Decision: exhaustive `match` maps each arm onto its matching `(IngestOutputSlot, IngestOperationKind)`, delegates `source_id` and `single_use_form_descriptor` (`None`) to the carried descriptor from [`crate::declaration`], and evaluates `is_output_form` to `true` solely on `VerifiedTarball`, `ValidatedAttestation`, and `EscrowRecord`.
//!   Dependency: `UpstreamTarballFormDescriptor::source_id`, `ReleaseAttestationFormDescriptor::source_id`, `EscrowProvenanceFormDescriptor::source_id`, and `single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns the exact `(IngestOutputSlot, IngestOperationKind, IngestIdentifier)`, `None` for `Option<SingleUseFormDescriptor>`, and `is_output_form` boolean (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Branches (`IngestInput`, `IngestOutput`, `IngestInvocationEnvelope`, and `IngestPortPayload` projections and `KMAC256` fingerprinting):
//! - `BRANCH-BOUNDARY-PRODUCT-AND-ENVELOPE-PROJECTIONS`:
//!   Condition: `input_slot` / `output_slot`, `operation_kind`, `form_descriptor`, `source_id`, `single_use_form_descriptor`, or `IngestInvocationEnvelope::input` / `into_input` is called across all three `IngestInput` arms, all three `IngestOutput` arms, and `IngestInvocationEnvelope::Fresh`.
//!   Decision: exhaustive `match` projects each arm's slot, operation kind, and pre-decode product `form_descriptor` without decoding private canonical bytes, reports `None` for `single_use_form_descriptor`, and borrows or moves the carried `IngestInput` from `IngestInvocationEnvelope::Fresh`.
//!   Dependency: `UpstreamTarballProduct::form_descriptor`, `ReleaseAttestationProduct::form_descriptor`, and `EscrowProvenanceProduct::form_descriptor` from [`crate::declaration`].
//!   Outcome: returns the exact slot, operation kind, `IngestInputFormDescriptor` or `IngestOutputFormDescriptor`, `IngestIdentifier`, `None`, or `&IngestInput` / `IngestInput` (`FF-01`, `PC-02`).
//! - `BRANCH-BOUNDARY-PRODUCT-FINGERPRINT-REFUSAL`:
//!   Condition: `fingerprint` on `IngestInput`, `IngestOutput`, `IngestInvocationEnvelope`, or `IngestPortPayload` receives `IngestProductFingerprintParams` with `context.len() > MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` or an empty or over-ceiling `digest_key`.
//!   Decision: exhaustive `match` delegates to the carried product wrapper's `fingerprint` from [`crate::declaration`] and surfaces `IngestDeclarationError` unchanged without exposing raw secret bytes or private canonical encodings.
//!   Dependency: `UpstreamTarballProduct::fingerprint`, `ReleaseAttestationProduct::fingerprint`, and `EscrowProvenanceProduct::fingerprint` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestDeclarationError)` (`FingerprintContextExceedsMaximum`, `SecretWrapper`, or `IdempotencyPrimitive`).
//! - `BRANCH-BOUNDARY-PRODUCT-FINGERPRINT-SUCCESS`:
//!   Condition: `fingerprint` on `IngestInput`, `IngestOutput`, `IngestInvocationEnvelope`, or `IngestPortPayload` receives valid `IngestProductFingerprintParams` (with `secret: None` or `secret: Some(&SecretWrapper)` from [`boundary_wrappers::secret_wrapper`]).
//!   Decision: exhaustive `match` delegates to the carried product wrapper's domain-separated `NIST SP 800-185` `KMAC256` fingerprinter, producing distinct `InputFingerprint` digests across distinct product arms, form-descriptor bounds, and caller contexts without copying or exposing raw secret bytes.
//!   Dependency: `UpstreamTarballProduct::fingerprint`, `ReleaseAttestationProduct::fingerprint`, and `EscrowProvenanceProduct::fingerprint` from [`crate::declaration`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)` (`FF-01`, `PC-02`).
//!
//! Branches (`IngestPortParams` deterministic slot/form computation, protocol-form validation, and attestation-scheme checks):
//! - `BRANCH-PORT-PARAMS-EXPECTED-SLOTS-AND-FORMS`:
//!   Condition: `operation_kind`, `source_id`, `deployment_id_form`, `parameter_set_form`, `expected_input_slot`, `expected_output_slot`, `expected_input_form`, or `expected_output_form` is queried on `IngestPortParams` across `FetchUpstreamTarball`, `VerifyReleaseAttestation`, and `BindEscrowProvenance`.
//!   Decision: exhaustive `match` over `self.plan_params.operation_kind` projects expected slots and constructs the exact expected `IngestInputFormDescriptor` and `IngestOutputFormDescriptor` arms deterministically from `self.plan_params` (including `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`]) with zero payload inspection.
//!   Dependency: none.
//!   Outcome: returns the exact expected slot, form descriptor, or identity-form projection fixed by `self.plan_params` (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-PORT-PARAMS-NON-CT-MERKLE-COMMITMENT-REFUSAL`:
//!   Condition: `IngestPortParams::validate_protocol_forms` runs when `self.plan_params.commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1` (such as `CommitmentSchemeId::Blake3Bao1k` from [`protocol_products::merkle_commitment`]).
//!   Decision: refuses non-`CtMerkle512_4kV1` plaintext commitment schemes under universal Option C1 public upstream tarball ingest ahead of payload decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme { actual_scheme: self.plan_params.commitment_scheme })` (`FF-01`, `PC-02`).
//! - `BRANCH-PORT-PARAMS-DISALLOWED-TLS-PROFILE-REFUSAL`:
//!   Condition: `IngestPortParams::validate_protocol_forms` runs with `self.plan_params.commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1` and `self.plan_params.tls_profile_form != TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (such as `TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel` from [`protocol_products::key_commitment`]).
//!   Decision: refuses non-`WebPkiBrowserEndpoint` upstream TLS transport profiles ahead of payload decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestPortValidationError::DisallowedTlsProfile { actual_form: self.plan_params.tls_profile_form })` (`FF-01`).
//! - `BRANCH-PORT-PARAMS-PROTOCOL-FORMS-VALID`:
//!   Condition: `IngestPortParams::validate_protocol_forms` runs with `self.plan_params.commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1` and `self.plan_params.tls_profile_form == TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint`.
//!   Decision: admits the stage plan parameters' protocol forms and computes `self.expected_output_form()`.
//!   Dependency: `IngestPortParams::expected_output_form`.
//!   Outcome: returns `Ok(IngestOutputFormDescriptor)` (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-VERIFY-ATTESTATION-SCHEME-DISALLOWED`:
//!   Condition: `IngestPortParams::verify_attestation_scheme(scheme_id)` runs with `!self.plan_params.scheme_policy.admits_signature_scheme(scheme_id)` (including `EcdsaP384` under `EcdsaP256Only` and protocol-owned handshake or anchor schemes outside `{EcdsaP256, EcdsaP384}`).
//!   Decision: refuses unconfigured curves and protocol-owned signature schemes on the external upstream registry attestation surface (`LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestPortValidationError::DisallowedAttestationScheme { policy: self.plan_params.scheme_policy, scheme_id })` (`LC08`, `S30`).
//! - `BRANCH-VERIFY-ATTESTATION-SCHEME-ADMITTED`:
//!   Condition: `IngestPortParams::verify_attestation_scheme(scheme_id)` runs with `self.plan_params.scheme_policy.admits_signature_scheme(scheme_id)` (`EcdsaP256` under `EcdsaP256Only`; `EcdsaP256` or `EcdsaP384` under `EcdsaP256OrP384`).
//!   Decision: admits the external upstream registry attestation signature scheme under `self.plan_params.scheme_policy`.
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme` from [`crate::declaration`].
//!   Outcome: returns `Ok(scheme_id)` (`LC08`, `S30`).
//!
//! Branches (`IngestInput::verify_for_port_params`, `IngestOutput::verify_for_port_params`, `IngestPortPayload::admit_execution_scope`, and `IngestPortPayload::validate_invocation`):
//! - `BRANCH-VERIFY-INPUT-FORM-MISMATCH-OR-PROTOCOL-REFUSAL`:
//!   Condition: `IngestInput::verify_for_port_params(port_params)` encounters a `port_params.validate_protocol_forms()` refusal, or `self.form_descriptor() != port_params.expected_input_form()` (mismatched operation arm, output-arm product wrapped inside `IngestInput`, or mismatched ceiling, call-budget, or policy parameters).
//!   Decision: propagates the protocol-form refusal unchanged or refuses the received input descriptor before touching private canonical bytes.
//!   Dependency: `IngestPortParams::validate_protocol_forms`, `IngestPortParams::expected_input_form`, and `IngestInput::form_descriptor`.
//!   Outcome: returns `Err(IngestPortValidationError)` (`NonCtMerkle512CommitmentScheme`, `DisallowedTlsProfile`, or `ReceiptFormMismatch { slot: IngestBoundarySlot::Input(self.input_slot()) }`) (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-VERIFY-INPUT-FORM-VALID`:
//!   Condition: `port_params.validate_protocol_forms()` succeeds and `self.form_descriptor() == port_params.expected_input_form()`.
//!   Decision: admits the pre-decode `IngestInputFormDescriptor` matching `port_params`.
//!   Dependency: `IngestPortParams::validate_protocol_forms`, `IngestPortParams::expected_input_form`, and `IngestInput::form_descriptor`.
//!   Outcome: returns `Ok(IngestInputFormDescriptor)` (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-VERIFY-OUTPUT-FORM-MISMATCH-OR-PROTOCOL-REFUSAL`:
//!   Condition: `IngestOutput::verify_for_port_params(port_params)` encounters a `port_params.validate_protocol_forms()` refusal, or `self.form_descriptor() != port_params.expected_output_form()` (mismatched operation arm, request-arm product wrapped inside `IngestOutput`, or mismatched descriptor parameters).
//!   Decision: propagates the protocol-form refusal unchanged or refuses the emitted output descriptor before receipt decoding.
//!   Dependency: `IngestPortParams::validate_protocol_forms`, `IngestPortParams::expected_output_form`, and `IngestOutput::form_descriptor`.
//!   Outcome: returns `Err(IngestPortValidationError)` (`NonCtMerkle512CommitmentScheme`, `DisallowedTlsProfile`, or `ReceiptFormMismatch { slot: IngestBoundarySlot::Output(self.output_slot()) }`) (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-VERIFY-OUTPUT-FORM-VALID`:
//!   Condition: `port_params.validate_protocol_forms()` succeeds and `self.form_descriptor() == port_params.expected_output_form()`.
//!   Decision: admits the pre-decode `IngestOutputFormDescriptor` matching `port_params`.
//!   Dependency: `IngestPortParams::validate_protocol_forms`, `IngestPortParams::expected_output_form`, and `IngestOutput::form_descriptor`.
//!   Outcome: returns `Ok(IngestOutputFormDescriptor)` (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-ADMIT-EXECUTION-SCOPE-REFUSED`:
//!   Condition: `IngestPortPayload::admit_execution_scope(declaration)` narrows `self.stage_idempotency_key` via `StageIdempotencyKey::into_narrowing` to `StageIdempotencyKeyNarrowing::SagaRun(_)`, or to `StageIdempotencyKeyNarrowing::Execution(exec_key)` where `!declaration.admits_execution_key(&exec_key)` (`SagaCompensation` or `SagaFinalizer`).
//!   Decision: refuses `SagaRun`, `SagaCompensation`, and `SagaFinalizer` keys incompatible with a read-only non-irreversible upstream ingest member.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `IngestMemberDeclaration::admits_execution_key` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestPortValidationError::DisallowedIdempotencyScope { scope_kind })`.
//! - `BRANCH-ADMIT-EXECUTION-SCOPE-ADMITTED`:
//!   Condition: `self.stage_idempotency_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::Execution(exec_key)` and `declaration.admits_execution_key(&exec_key)` returns `true` (`StageExecution` or `InnerFamilyCall`).
//!   Decision: admits the narrowed `ExecutionStageIdempotencyKey` for read-only upstream ingest execution.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `IngestMemberDeclaration::admits_execution_key` from [`crate::declaration`].
//!   Outcome: returns `Ok(ExecutionStageIdempotencyKey)`.
//! - `BRANCH-VALIDATE-INVOCATION-PRE-DECODE-REFUSAL`:
//!   Condition: `IngestPortPayload::validate_invocation(params)` encounters an `admit_execution_scope(params.declaration)` refusal or a `self.envelope.input().verify_for_port_params(params.port_params)` refusal.
//!   Decision: fails closed ahead of private canonical byte decoding and surfaces the triggered `IngestPortValidationError` unchanged.
//!   Dependency: `IngestPortPayload::admit_execution_scope` and `IngestInput::verify_for_port_params`.
//!   Outcome: returns `Err(IngestPortValidationError)` (`DisallowedIdempotencyScope`, `NonCtMerkle512CommitmentScheme`, `DisallowedTlsProfile`, or `ReceiptFormMismatch`).
//! - `BRANCH-VALIDATE-INVOCATION-ADMITTED`:
//!   Condition: `self.admit_execution_scope(params.declaration)` admits `execution_key` and `self.envelope.input().verify_for_port_params(params.port_params)` admits `input_form`.
//!   Decision: pairs `(execution_key, input_form, params.port_params.expected_output_form())` into `ValidatedIngestInvocation`.
//!   Dependency: `IngestPortPayload::admit_execution_scope`, `IngestInput::verify_for_port_params`, and `IngestPortParams::expected_output_form`.
//!   Outcome: returns `Ok(ValidatedIngestInvocation { execution_key, input_form, expected_output_form })` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Branches (`IngestPortValidationError` infallible `IngestError` conversions, secret-free `Display`, and `std::error::Error::source`):
//! - `BRANCH-VALIDATION-ERROR-INTO-INGEST-ERROR`:
//!   Condition: any of the five `IngestPortValidationError` variants is converted via `into_recoverable_refusal_detail(self)` and `into_ingest_error(self, params: PortValidationIntoIngestErrorParams)` (across empty and non-empty `unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>`).
//!   Decision: exhaustive `match` maps `DisallowedIdempotencyScope` (`PreEffectFailure`), `DisallowedTlsProfile` (`ValueRefusal`), `NonCtMerkle512CommitmentScheme` (`DeclarationOrProductValidation { error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 { actual_scheme } }`, `ValueRefusal`), `DisallowedAttestationScheme` (`ValueRefusal`), and `ReceiptFormMismatch` (`ReceiptFormRefusal`, `ValueRefusal`) onto `RecoverableIngestRefusalDetail`, and delegates `into_ingest_error` to `IngestError::from_recoverable_refusal` moving `params.unconsumed_single_use_inputs` intact.
//!   Dependency: `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `RecoverableIngestRefusalDetail` or `IngestError` preserving canonical pre-effect disposition, failed capability, fail-closed recovery action, and recoverable `SingleUseWrapper` custody (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - `BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `IngestPortValidationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats canonical identifier spellings (`IdempotencyScopeKind::name`, `TlsProfileDescriptorFormDescriptor::name`, `CommitmentSchemeId::name`, `IngestAttestationSchemePolicy::name`, `SignatureSchemeId::name`, and `IngestBoundarySlot::name`) with zero raw secret bytes and zero TLS, digest, or attestation bypass guidance, and reports `None` for `Error::source`.
//!   Dependency: `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `TlsProfileDescriptorFormDescriptor::name` and `SignatureSchemeId::name` from [`protocol_products::key_commitment`], `CommitmentSchemeId::name` from [`protocol_products::merkle_commitment`], `IngestAttestationSchemePolicy::name` from [`crate::declaration`], and `IngestBoundarySlot::name` from [`crate::error`].
//!   Outcome: writes a secret-free diagnostic message returning `std::fmt::Result`, and returns `None` from `std::error::Error::source`.

mod forms_and_products;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_and_trait;
#[cfg(test)]
mod test_invocation;
#[cfg(test)]
mod test_params;
#[cfg(test)]
mod test_products_and_fingerprint;
#[cfg(test)]
mod test_validation;
mod validation;

pub use interface::{
    IIngestPort, IngestCallFuture, IngestExecutionScopeAdmissionReturn, IngestInput,
    IngestInputFormDescriptor, IngestInputFormVerificationReturn, IngestInvocationEnvelope,
    IngestInvocationValidationReturn, IngestOutput, IngestOutputFormDescriptor,
    IngestOutputFormVerificationReturn, IngestPortParams, IngestPortPayload, IngestPortReturn,
    IngestPortValidationError, IngestProtocolFormsCheckReturn, IngestSchemeVerificationReturn,
    PortValidationIntoIngestErrorParams, ValidateIngestInvocationParams, ValidatedIngestInvocation,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    IngestPortParamsOverrides, IngestPortPayloadOverrides,
    PortValidationIntoIngestErrorParamsOverrides, ValidateIngestInvocationParamsOverrides,
    ValidatedIngestInvocationOverrides, build_ingest_port_params, build_ingest_port_payload,
    build_port_validation_into_ingest_error_params, build_validate_ingest_invocation_params,
    build_validated_ingest_invocation,
};
