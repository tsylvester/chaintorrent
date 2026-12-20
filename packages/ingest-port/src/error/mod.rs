//! Concrete-independent upstream ingest failure dispositions (`IngestDisposition`), upstream fetch and `ECDSA P-256` attestation refusal details (`IngestRefusalDetail`), and thread-safe `IngestError` carrying opaque member sources and single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!
//! This family-error folder owns the single concrete-independent failure surface of `ingest-port` with zero concrete, adapter, vendor, or `package-host-port` dependencies (`XA-04`).
//! It pairs closed four-arm failure dispositions (`IngestDisposition`) with typed failed-capability and fail-closed safe-recovery-action identifiers (`IngestFailedCapability`, `IngestRecoveryAction`), uniquely owned thread-safe opaque member error sources (`Box<dyn std::error::Error + Send + Sync + 'static>` recoverable by reference without `Arc`/`Rc`), closed upstream fetch, `CT-MERKLE-512-4K-V1` tarball integrity, `ECDSA P-256` / `P-384` release-attestation (`FF-01`, `LC08`, `S30`), and zero-maintainer-commitment escrow-provenance (`PC-02`) refusal details (`IngestRefusalDetail`), and pre-effect move recovery of unconsumed `SingleUseWrapper` inputs keyed by `IngestInputSlot`.
//! Rationale: separating narrowed pre-effect dispositions and recoverable refusal details (`PreEffectIngestDisposition`, `RecoverableIngestRefusalDetail`) from post-custody dispositions and replay/claimed-output refusals (`PostCustodyIngestDisposition`, `NonRecoverableIngestRefusalDetail`) lets production callers construct every valid `IngestError` infallibly without runtime checks while making single-use wrapper attachment on post-custody or `ReplayedFailure` errors unrepresentable at compile time.
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `XA-04`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, disposition, capability, recovery-action, and boundary-slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each parameterless wire-coded identifier exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, IngestErrorValidationError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed or uninitialized framing bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `IngestErrorDomain` (`IngestErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `FailedCapability`, `RecoveryAction`, spellings `"domain"`, `"disposition"`, `"failed_capability"`, `"recovery_action"`, wire codes `1_u8..=4_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `IngestDisposition` (`IngestDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`) classifying every failure in concrete-independent terms (`XA-04`), exposing `const fn admits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`; `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), `const fn is_admitted_for_effect_posture(self, posture: IngestEffectPosture) -> bool` over `IngestEffectPosture` from [`crate::declaration`] (`true` solely on `ValueRefusal` and `PreEffectFailure` under `ReadOnlyNonIrreversible`), and consuming narrowing `const fn into_narrowing(self) -> IngestDispositionNarrowing`.
//!   - Narrowed disposition subsets `PreEffectIngestDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`, `const fn name(self) -> &'static str`, `const fn into_disposition(self) -> IngestDisposition`) and `PostCustodyIngestDisposition` (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 2]`, `const fn name(self) -> &'static str`, `const fn into_disposition(self) -> IngestDisposition`), paired with closed consuming sum `IngestDispositionNarrowing` (`PreEffect(PreEffectIngestDisposition)`, `PostCustody(PostCustodyIngestDisposition)`) partitioning `IngestDisposition` via one exhaustive `match` checking nothing again.
//!   - `IngestFailedCapability` (`IngestFailedCapabilityAdmissionReturn`; `FamilyDispatch`, `ReceiptValidation`, `UpstreamTransport`, `TarballIntegrity`, `AttestationVerification`, `EscrowProvenanceBinding`, spellings `"family_dispatch"`, `"receipt_validation"`, `"upstream_transport"`, `"tarball_integrity"`, `"attestation_verification"`, `"escrow_provenance_binding"`, wire codes `1_u8..=6_u8`) identifying the failed ingest capability without parsing `Debug` or `Display` strings (`XA-04`).
//!   - `IngestRecoveryAction` (`IngestRecoveryActionAdmissionReturn`; `FallbackToSwarmGrantOrCache`, `MarkRootDeadAndBootstrapFreshAlias`, `InspectPackageSpecifierAndLockfile`, `RefreshGovernanceSourceKeys`, `ReconcileOrEscalateInFlightKey`, `CorrectAdmittedPlanSelection`, spellings `"fallback_to_swarm_grant_or_cache"`, `"mark_root_dead_and_bootstrap_fresh_alias"`, `"inspect_package_specifier_and_lockfile"`, `"refresh_governance_source_keys"`, `"reconcile_or_escalate_in_flight_key"`, `"correct_admitted_plan_selection"`, wire codes `1_u8..=6_u8`) naming fail-closed safe recovery actions across CLI, desktop, extension, and API diagnostics with zero insecure TLS, digest, or attestation bypasses (`FF-01`, `PC-02`, `XA-04`).
//!   - `IngestBoundarySlot` (`Input(IngestInputSlot)`, `Output(IngestOutputSlot)` over `IngestInputSlot` and `IngestOutputSlot` from [`crate::declaration`], exposing `const fn name(self) -> &'static str` delegating to the carried slot's canonical spelling) typing receipt form refusals without holding slot names as `&'static str`.
//! - Closed family-level refusal detail `IngestRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying zero vendor or concrete types and exposing `canonical_disposition(&self) -> IngestDisposition`, `failed_capability(&self) -> IngestFailedCapability`, `recovery_action(&self) -> IngestRecoveryAction`, `admits_single_use_recovery(&self) -> bool`, and consuming narrowing `into_narrowing(self) -> IngestRefusalDetailNarrowing`:
//!   - Standard family dispatch, receipt, and idempotency refusal variants (`XA-04`):
//!     - `ReceiptFormRefusal { slot: IngestBoundarySlot }` (`ValueRefusal`, `ReceiptValidation`, `CorrectAdmittedPlanSelection`).
//!     - `DeclarationOrProductValidation { error: IngestDeclarationError }` carrying `IngestDeclarationError` from [`crate::declaration`] unchanged (`ValueRefusal`, mapping tarball byte/integrity variants to `TarballIntegrity`, source-key/attestation variants to `AttestationVerification`, escrow dead-root/provenance variants to `EscrowProvenanceBinding`, and framing/form/identifier variants to `ReceiptValidation`, with deterministic fail-closed `IngestRecoveryAction` classification over `IngestDeclarationError` variants).
//!     - `UnselectedIdentifier { identifier: IngestIdentifier }` over `IngestIdentifier` from [`crate::declaration`] (`PreEffectFailure`, `FamilyDispatch`, `CorrectAdmittedPlanSelection`).
//!     - `DisallowedIdempotencyScope { scope_kind: IdempotencyScopeKind }` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] when a stage key carries `SagaRun`, `SagaCompensation`, or `SagaFinalizer` (`PreEffectFailure`, `FamilyDispatch`, `CorrectAdmittedPlanSelection`).
//!     - `ReplayedFailure { outcome: ObservedSettlementOutcome }` carrying data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] (`ValueRefusal` when `outcome.observation().fact_kind() == ObservedSettlementFactKind::NoEffectObserved` and `SettledPostEffectFailure` otherwise, `FamilyDispatch`, `ReconcileOrEscalateInFlightKey`, `admits_single_use_recovery == false`).
//!     - `LiveLeaseConflict { active_fencing_token: Option<FencingToken> }` over `FencingToken` from [`boundary_wrappers::idempotency_primitives`] (`PreEffectFailure`, `FamilyDispatch`, `ReconcileOrEscalateInFlightKey`).
//!     - `KeyPayloadMismatch { expected_fingerprint: InputFingerprint, actual_fingerprint: InputFingerprint }` over `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] (`ValueRefusal`, `FamilyDispatch`, `ReconcileOrEscalateInFlightKey`).
//!     - `AlreadyClaimedSingleUseOutput` (`SettledPostEffectFailure`, `FamilyDispatch`, `ReconcileOrEscalateInFlightKey`, `admits_single_use_recovery == false`).
//!   - Upstream tarball fetch, TLS 1.3 transport, deadline/retry, mutability, byte-ceiling, and `CT-MERKLE-512-4K-V1` commitment refusal variants (`FF-01`, `PC-02`, `XA-04`):
//!     - `UpstreamPackageNotFound { source_id: IngestIdentifier }` for non-retryable upstream HTTP `404` package/version absence (`ValueRefusal`, `UpstreamTransport`, `FallbackToSwarmGrantOrCache`).
//!     - `TransientUpstreamExhausted { last_failure: IngestTransientFailureKind, attempts_made: u8, budget: IngestCallBudget }` over `IngestTransientFailureKind` and `IngestCallBudget` from [`crate::declaration`] when connect/read deadlines, `429` rate limits, or `5xx` gateway outages exhaust the declared retry/deadline budget (`PreEffectFailure`, `UpstreamTransport`, `FallbackToSwarmGrantOrCache`).
//!     - `DisallowedTlsProfile { actual_form: TlsProfileDescriptorFormDescriptor }` over `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`] refusing non-`WebPkiBrowserEndpoint` (`0-RTT`-enabled or pinned-channel) TLS profiles (`ValueRefusal`, `UpstreamTransport`, `CorrectAdmittedPlanSelection`).
//!     - `MutableUpstreamResponse { source_id: IngestIdentifier }` refusing upstream responses violating immutable tarball posture (`ValueRefusal`, `TarballIntegrity`, `InspectPackageSpecifierAndLockfile`).
//!     - `TarballByteBoundViolation { actual_bytes: u64, declared_content_length: Option<u64>, ceiling: UpstreamTarballSizeCeiling }` over `UpstreamTarballSizeCeiling` from [`crate::declaration`] refusing `0`-byte, truncated/over-read `Content-Length`, or over-ceiling responses ahead of CAS commit (`ValueRefusal`, `TarballIntegrity`, `InspectPackageSpecifierAndLockfile`).
//!     - `TarballCommitmentMismatch { expected_root: Option<CtMerkle512Root>, computed_root: CtMerkle512Root, required_scheme: CommitmentSchemeId }` over `CtMerkle512Root` and `CommitmentSchemeId` from [`protocol_products::merkle_commitment`] refusing corrupted tarballs or non-`CtMerkle512_4kV1` root schemes (`ValueRefusal`, `TarballIntegrity`, `MarkRootDeadAndBootstrapFreshAlias` when `expected_root.is_some()` and `InspectPackageSpecifierAndLockfile` when `expected_root.is_none()`).
//!   - `ECDSA P-256` / `P-384` release-attestation (`FF-01`, `LC08`, `S30`) and `PC-02` zero-maintainer-commitment escrow-provenance refusal variants:
//!     - `DisallowedAttestationScheme { policy: IngestAttestationSchemePolicy, scheme_id: SignatureSchemeId }` over `IngestAttestationSchemePolicy` from [`crate::declaration`] and `SignatureSchemeId` from [`protocol_products::key_commitment`] refusing curves or protocol-owned handshake/anchor schemes outside `LC08`/`S30` policy (`ValueRefusal`, `AttestationVerification`, `InspectPackageSpecifierAndLockfile`).
//!     - `UntrustedOrInactiveSourceKey { source_key_id: [u8; BYTES64_IDENTIFIER_BYTES], observed_at_unix_millis: u64 }` over `BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`] refusing unpublished, not-yet-active, or revoked governance `SourceKey`s (`ValueRefusal`, `AttestationVerification`, `RefreshGovernanceSourceKeys`).
//!     - `InvalidReleaseAttestationSignature { scheme_id: SignatureSchemeId, source_key_id: [u8; BYTES64_IDENTIFIER_BYTES] }` refusing forged `ECDSA P-256` / `P-384` signatures or genuine signatures over a mismatched `name@version:integrity` preimage (`ValueRefusal`, `AttestationVerification`, `InspectPackageSpecifierAndLockfile`).
//!     - `EscrowDeadRootConflict { offending_root: CtMerkle512Root }` refusing `PC-02` escrow provenance records whose live `asset_root` collides with `superseded_dead_roots` (`ValueRefusal`, `EscrowProvenanceBinding`, `MarkRootDeadAndBootstrapFreshAlias`).
//!     - `EscrowIdentityFormMismatch { deployment_id_form: DeploymentIdFormDescriptor, parameter_set_form: ParameterSetDigestFormDescriptor }` over `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`] refusing non-`CanonicalBytes64` escrow identity forms (`ValueRefusal`, `EscrowProvenanceBinding`, `CorrectAdmittedPlanSelection`).
//!   - Narrowed refusal-detail subsets `RecoverableIngestRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`; the 17 pre-effect variants above, exposing `canonical_pre_effect_disposition(&self) -> PreEffectIngestDisposition`, `failed_capability(&self) -> IngestFailedCapability`, `recovery_action(&self) -> IngestRecoveryAction`, and `into_refusal_detail(self) -> IngestRefusalDetail`) and `NonRecoverableIngestRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ReplayedFailure { outcome: ObservedSettlementOutcome }` and `AlreadyClaimedSingleUseOutput`, exposing `canonical_disposition(&self) -> IngestDisposition`, `failed_capability(&self) -> IngestFailedCapability`, `recovery_action(&self) -> IngestRecoveryAction`, and `into_refusal_detail(self) -> IngestRefusalDetail`), paired with closed consuming sum `IngestRefusalDetailNarrowing` (`Recoverable(RecoverableIngestRefusalDetail)`, `NonRecoverable(NonRecoverableIngestRefusalDetail)`).
//! - Uniquely owned thread-safe family error `IngestError` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes outside `SingleUseWrapper` custody, `XA-04`):
//!   - Private fields: `source_id: IngestIdentifier`, `operation_kind: IngestOperationKind`, `stage_idempotency_key: Option<StageIdempotencyKey>`, `disposition: IngestDisposition`, `failed_capability: IngestFailedCapability`, `recovery_action: IngestRecoveryAction`, private two-arm cause (`MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)` or `RefusalDetail(IngestRefusalDetail)`), and `unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>` over `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   - Typed infallible constructors for production callers (zero runtime checks, `unwrap`, `expect`, `panic!`, or hidden defaults):
//!     - `IngestError::from_pre_effect_member_source(params: PreEffectMemberIngestErrorParams) -> Self` (`PreEffectMemberIngestErrorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub disposition: PreEffectIngestDisposition, pub failed_capability: IngestFailedCapability, pub recovery_action: IngestRecoveryAction, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>, pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper> }`).
//!     - `IngestError::from_post_custody_member_source(params: PostCustodyMemberIngestErrorParams) -> Self` (`PostCustodyMemberIngestErrorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub disposition: PostCustodyIngestDisposition, pub failed_capability: IngestFailedCapability, pub recovery_action: IngestRecoveryAction, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static> }`, sealing an empty single-use input map by post-custody invariant).
//!     - `IngestError::from_recoverable_refusal(params: RecoverableRefusalIngestErrorParams) -> Self` (`RecoverableRefusalIngestErrorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub detail: RecoverableIngestRefusalDetail, pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper> }`, projecting `(disposition, failed_capability, recovery_action)` directly from `params.detail`).
//!     - `IngestError::from_non_recoverable_refusal(params: NonRecoverableRefusalIngestErrorParams) -> Self` (`NonRecoverableRefusalIngestErrorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub detail: NonRecoverableIngestRefusalDetail }`, projecting `(disposition, failed_capability, recovery_action)` from `params.detail` and sealing an empty single-use input map so `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` yield zero single-use wrappers).
//!   - Boundary constructor and move-preserving validation errors:
//!     - `IngestError::try_new(params: IngestErrorConstructorParams) -> IngestErrorTryNewReturn` (`Result<IngestError, IngestErrorConstructionError>`) over `IngestErrorConstructorParams { pub source_id: IngestIdentifier, pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub disposition: IngestDisposition, pub failed_capability: IngestFailedCapability, pub recovery_action: IngestRecoveryAction, pub cause: IngestErrorCauseInput, pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper> }` and `IngestErrorCauseInput` (`MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`, `RefusalDetail(IngestRefusalDetail)`).
//!     - `IngestErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`): `UnknownIdentifierName { domain: IngestErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: IngestErrorDomain, wire_code: u8 }`, `SingleUseInputsForbiddenForDisposition { disposition: IngestDisposition, slot_count: usize }`, `SingleUseInputsForbiddenForRefusalDetail { slot_count: usize }`, and `RefusalDetailMetadataMismatch { expected_disposition: IngestDisposition, actual_disposition: IngestDisposition, expected_capability: IngestFailedCapability, actual_capability: IngestFailedCapability, expected_recovery: IngestRecoveryAction, actual_recovery: IngestRecoveryAction }`.
//!     - `IngestErrorConstructionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, form-descriptor-only `Debug` and `Display`, `std::error::Error` delegating `source()` to `Some(&self.reason)`) pairing `reason: IngestErrorValidationError` with `unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>` and exposing `reason(&self) -> &IngestErrorValidationError`, `unconsumed_single_use_forms(&self) -> BTreeMap<IngestInputSlot, SingleUseFormDescriptor>`, and `into_unconsumed_single_use_inputs(self) -> BTreeMap<IngestInputSlot, SingleUseWrapper>`.
//!   - Metadata, opaque-source reference recovery, single-use input extraction, outer equality, and secret-free formatting:
//!     - Metadata readers: `const fn source_id(&self) -> IngestIdentifier`, `const fn operation_kind(&self) -> IngestOperationKind`, `const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey>`, `const fn disposition(&self) -> IngestDisposition`, `const fn failed_capability(&self) -> IngestFailedCapability`, and `const fn recovery_action(&self) -> IngestRecoveryAction`.
//!     - Cause and opaque-source downcasting: borrowed `IngestErrorCauseRef<'a>` (`MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static))`, `RefusalDetail(&'a IngestRefusalDetail)`), `cause(&self) -> IngestErrorCauseRef<'_>`, `refusal_detail(&self) -> Option<&IngestRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, and `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//!     - Non-consuming descriptor inspection and consuming by-move recovery: `has_unconsumed_single_use_inputs(&self) -> bool`, `unconsumed_single_use_slot_count(&self) -> usize`, `unconsumed_single_use_forms(&self) -> BTreeMap<IngestInputSlot, SingleUseFormDescriptor>`, `unconsumed_secret_forms(&self) -> BTreeMap<IngestInputSlot, SecretFormDescriptor>` over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `into_unconsumed_single_use_inputs(self) -> BTreeMap<IngestInputSlot, SingleUseWrapper>`, and `decompose(self) -> DecomposedIngestError` (`DecomposedIngestError` holding every owned metadata field, `cause: IngestErrorCauseInput`, and `unconsumed_single_use_inputs`).
//!     - Outer `PartialEq` and `Eq` comparing `source_id`, `operation_kind`, `stage_idempotency_key`, `disposition`, `failed_capability`, `recovery_action`, `RefusalDetail` equality versus `MemberSource` arm presence, and `unconsumed_single_use_inputs` (comparing `(slot, wrapper)` constant-time equality under `#[cfg(any(test, feature = "test-support"))]` and `(slot, wrapper.form_descriptor())` in non-test builds), plus form-descriptor-only secret-free `Debug` and `Display` and `std::error::Error::source` chaining (`Some(source)` on `MemberSource`, `Some(error)` on `DeclarationOrProductValidation { error }`, `None` otherwise).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Secret-free synthetic member error `SyntheticIngestMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding `pub failed_operation: IngestOperationKind` and `pub detail_code: u16`) with `SyntheticIngestMemberErrorOverrides` and `build_synthetic_ingest_member_error`.
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `IngestErrorConstructorParams` (`build_ingest_error_constructor_params` and `build_ingest_error` constructing a real `IngestError` via `IngestError::try_new`), `PreEffectMemberIngestErrorParams` (`build_pre_effect_member_ingest_error_params`, `build_pre_effect_member_ingest_error`), `PostCustodyMemberIngestErrorParams` (`build_post_custody_member_ingest_error_params`, `build_post_custody_member_ingest_error`), `RecoverableRefusalIngestErrorParams` (`build_recoverable_refusal_ingest_error_params`, `build_recoverable_refusal_ingest_error`), `NonRecoverableRefusalIngestErrorParams` (`build_non_recoverable_refusal_ingest_error_params`, `build_non_recoverable_refusal_ingest_error`), `IngestErrorConstructionError` (`build_ingest_error_construction_error`), and `DecomposedIngestError` (`build_decomposed_ingest_error`).
//!
//! Branches (canonical closed-set ordering across domain, disposition, capability, recovery-action, and boundary-slot identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `ALL` slices on `IngestErrorDomain`, `IngestDisposition`, `PreEffectIngestDisposition`, `PostCustodyIngestDisposition`, `IngestFailedCapability`, and `IngestRecoveryAction`, together with `IngestDispositionNarrowing` (`PreEffect` and `PostCustody`) and `IngestBoundarySlot` (`Input` across `IngestInputSlot::ALL` and `Output` across `IngestOutputSlot::ALL`), are compared across adjacent pairs and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order (matching strictly ascending nonzero `wire_code` `1_u8..=N_u8` on wire-coded sets and widened `IngestDisposition` order on `PreEffectIngestDisposition` and `PostCustodyIngestDisposition`) and orders `IngestDispositionNarrowing` and `IngestBoundarySlot` deterministically by variant then carried value.
//!   Dependency: `Ord::cmp`, `<Identifier>::wire_code`, `PreEffectIngestDisposition::into_disposition`, `PostCustodyIngestDisposition::into_disposition`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes and deterministic composite ordering.
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `admits_single_use_recovery`, `is_admitted_for_effect_posture`, and `IngestDisposition::into_narrowing`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any variant of `IngestErrorDomain`, `IngestDisposition`, `PreEffectIngestDisposition`, `PostCustodyIngestDisposition`, `IngestFailedCapability`, `IngestRecoveryAction`, or `IngestBoundarySlot` is queried via `name(self)` (and `wire_code(self)` on wire-coded identifiers).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`IngestBoundarySlot::name` delegating to `IngestInputSlot::name` and `IngestOutputSlot::name` from [`crate::declaration`]) and distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: `IngestInputSlot::name` and `IngestOutputSlot::name` from [`crate::declaration`].
//!   Outcome: returns the variant's distinct static `&'static str` spelling or nonzero `u8` wire code (`XA-04`).
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME-AND-WIRE-CODE`:
//!   Condition: boundary `name` or `wire_code` passed to `try_from_name` (`TryFrom<&str>`) or `try_from_wire_code` (`TryFrom<u8>`) on `IngestErrorDomain`, `IngestDisposition`, `IngestFailedCapability`, or `IngestRecoveryAction` matches a declared variant in that type's `ALL` slice.
//!   Decision: total scan over `ALL` for `name` or exhaustive `match` for nonzero `wire_code` selects the unique matching variant.
//!   Dependency: `<Identifier>::name`, `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no variant spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed without defaulting.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IngestErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no declared variant in the target identifier's `ALL` slice (including reserved `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IngestErrorValidationError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-DISPOSITION-NARROWING-AND-POSTURE-GATES`:
//!   Condition: `IngestDisposition::admits_single_use_recovery`, `IngestDisposition::is_admitted_for_effect_posture`, or `IngestDisposition::into_narrowing` (alongside `PreEffectIngestDisposition::into_disposition` and `PostCustodyIngestDisposition::into_disposition`) is evaluated across all four `IngestDisposition::ALL` variants and `IngestEffectPosture::ReadOnlyNonIrreversible`.
//!   Decision: exhaustive `match` classifies `ValueRefusal` and `PreEffectFailure` into `IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition)` with `admits_single_use_recovery() == true` and `is_admitted_for_effect_posture(ReadOnlyNonIrreversible) == true`, and classifies `SettledPostEffectFailure` and `AmbiguousInFlightFailure` into `IngestDispositionNarrowing::PostCustody(PostCustodyIngestDisposition)` with `admits_single_use_recovery() == false` and `is_admitted_for_effect_posture(ReadOnlyNonIrreversible) == false`.
//!   Dependency: `IngestEffectPosture::performs_irreversible_effect` from [`crate::declaration`].
//!   Outcome: returns the exact boolean gate or lossless `IngestDispositionNarrowing` arm without runtime checks (`FF-01`, `XA-04`).
//!
//! Branches (`IngestRefusalDetail` canonical metadata projections and `into_narrowing`):
//! - `BRANCH-REFUSAL-DETAIL-DISPATCH-AND-CUSTODY-CLASSIFICATION`:
//!   Condition: `IngestRefusalDetail` is `ReceiptFormRefusal`, `DeclarationOrProductValidation`, `UnselectedIdentifier`, `DisallowedIdempotencyScope`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`, and `canonical_disposition`, `failed_capability`, `recovery_action`, `admits_single_use_recovery`, or `into_narrowing` is evaluated.
//!   Decision: exhaustive `match` maps `ReceiptFormRefusal`, `DeclarationOrProductValidation`, and `KeyPayloadMismatch` to `ValueRefusal`; `UnselectedIdentifier`, `DisallowedIdempotencyScope`, and `LiveLeaseConflict` to `PreEffectFailure`; `AlreadyClaimedSingleUseOutput` to `SettledPostEffectFailure`; and `ReplayedFailure { outcome }` to `ValueRefusal` when `outcome.observation().fact_kind() == ObservedSettlementFactKind::NoEffectObserved` and `SettledPostEffectFailure` otherwise, placing `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` in `IngestRefusalDetailNarrowing::NonRecoverable` (`admits_single_use_recovery() == false`) and the remaining six variants in `IngestRefusalDetailNarrowing::Recoverable` (`admits_single_use_recovery() == true`) while classifying `DeclarationOrProductValidation` capability and safe recovery by exhaustive `match` over `IngestDeclarationError` variants.
//!   Dependency: `ObservedSettlementOutcome::observation` and `ObservedServiceSettlement::fact_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns the exact `(IngestDisposition, IngestFailedCapability, IngestRecoveryAction)` metadata, single-use admissibility flag, or `IngestRefusalDetailNarrowing` arm (`XA-04`).
//! - `BRANCH-REFUSAL-DETAIL-UPSTREAM-FETCH-AND-TARBALL-CLASSIFICATION`:
//!   Condition: `IngestRefusalDetail` is `UpstreamPackageNotFound`, `TransientUpstreamExhausted`, `DisallowedTlsProfile`, `MutableUpstreamResponse`, `TarballByteBoundViolation`, or `TarballCommitmentMismatch`, and its classification or `into_narrowing` is evaluated.
//!   Decision: exhaustive `match` maps `TransientUpstreamExhausted` to `(PreEffectFailure, UpstreamTransport, FallbackToSwarmGrantOrCache)` (`FF-01` bounded retry/deadline exhaustion), `UpstreamPackageNotFound` to `(ValueRefusal, UpstreamTransport, FallbackToSwarmGrantOrCache)`, `DisallowedTlsProfile` to `(ValueRefusal, UpstreamTransport, CorrectAdmittedPlanSelection)`, `MutableUpstreamResponse` and `TarballByteBoundViolation` to `(ValueRefusal, TarballIntegrity, InspectPackageSpecifierAndLockfile)`, and `TarballCommitmentMismatch` to `(ValueRefusal, TarballIntegrity, MarkRootDeadAndBootstrapFreshAlias)` when `expected_root.is_some()` or `InspectPackageSpecifierAndLockfile` when `expected_root.is_none()`, placing all six in `IngestRefusalDetailNarrowing::Recoverable`.
//!   Dependency: none.
//!   Outcome: returns the deterministic upstream fetch or tarball integrity classification and `IngestRefusalDetailNarrowing::Recoverable` arm with zero verification bypass (`FF-01`, `PC-02`, `XA-04`).
//! - `BRANCH-REFUSAL-DETAIL-ATTESTATION-AND-ESCROW-CLASSIFICATION`:
//!   Condition: `IngestRefusalDetail` is `DisallowedAttestationScheme`, `UntrustedOrInactiveSourceKey`, `InvalidReleaseAttestationSignature`, `EscrowDeadRootConflict`, or `EscrowIdentityFormMismatch`, and its classification or `into_narrowing` is evaluated.
//!   Decision: exhaustive `match` maps `DisallowedAttestationScheme` (`LC08`, `S30`) and `InvalidReleaseAttestationSignature` (`FF-01`, `LC08`) to `(ValueRefusal, AttestationVerification, InspectPackageSpecifierAndLockfile)`, `UntrustedOrInactiveSourceKey` to `(ValueRefusal, AttestationVerification, RefreshGovernanceSourceKeys)` (`PC-02`, `LC08`), `EscrowDeadRootConflict` to `(ValueRefusal, EscrowProvenanceBinding, MarkRootDeadAndBootstrapFreshAlias)` (`PC-02`), and `EscrowIdentityFormMismatch` to `(ValueRefusal, EscrowProvenanceBinding, CorrectAdmittedPlanSelection)`, placing all five in `IngestRefusalDetailNarrowing::Recoverable`.
//!   Dependency: none.
//!   Outcome: returns the deterministic `LC08`/`S30` attestation or `PC-02` escrow-provenance classification and `IngestRefusalDetailNarrowing::Recoverable` arm (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//!
//! Branches (`IngestError` infallible constructors and `try_new` boundary validation):
//! - `BRANCH-FROM-PRE-EFFECT-MEMBER-SOURCE`:
//!   Condition: `IngestError::from_pre_effect_member_source(params: PreEffectMemberIngestErrorParams)` is called with `PreEffectIngestDisposition` (`ValueRefusal` or `PreEffectFailure`), uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>`, and `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
//!   Decision: widens `params.disposition.into_disposition()`, stores `params.member_source` unchanged as an opaque source, and moves `params.unconsumed_single_use_inputs` into private custody with zero runtime checks.
//!   Dependency: `PreEffectIngestDisposition::into_disposition`.
//!   Outcome: returns `IngestError` preserving the opaque member source and all unconsumed `SingleUseWrapper` inputs (`XA-04`).
//! - `BRANCH-FROM-POST-CUSTODY-MEMBER-SOURCE`:
//!   Condition: `IngestError::from_post_custody_member_source(params: PostCustodyMemberIngestErrorParams)` is called with `PostCustodyIngestDisposition` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>`.
//!   Decision: widens `params.disposition.into_disposition()`, stores `params.member_source` unchanged as an opaque source, and seals an empty `BTreeMap` for `unconsumed_single_use_inputs` by post-custody invariant.
//!   Dependency: `PostCustodyIngestDisposition::into_disposition`.
//!   Outcome: returns `IngestError` carrying the opaque member source and zero unconsumed single-use inputs (`XA-04`).
//! - `BRANCH-FROM-RECOVERABLE-REFUSAL`:
//!   Condition: `IngestError::from_recoverable_refusal(params: RecoverableRefusalIngestErrorParams)` is called with `RecoverableIngestRefusalDetail` and `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
//!   Decision: projects `(disposition, failed_capability, recovery_action)` exhaustively from `params.detail`, widens `params.detail.into_refusal_detail()`, and moves `params.unconsumed_single_use_inputs` into private custody with zero runtime checks.
//!   Dependency: `RecoverableIngestRefusalDetail::canonical_pre_effect_disposition`, `RecoverableIngestRefusalDetail::failed_capability`, `RecoverableIngestRefusalDetail::recovery_action`, `RecoverableIngestRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `IngestError` pairing the canonical pre-effect metadata, refusal detail, and unconsumed `SingleUseWrapper` inputs (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//! - `BRANCH-FROM-NON-RECOVERABLE-REFUSAL`:
//!   Condition: `IngestError::from_non_recoverable_refusal(params: NonRecoverableRefusalIngestErrorParams)` is called with `NonRecoverableIngestRefusalDetail` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Decision: projects `(disposition, failed_capability, recovery_action)` exhaustively from `params.detail`, widens `params.detail.into_refusal_detail()`, and seals an empty `BTreeMap` for `unconsumed_single_use_inputs` so replay and already-claimed refusals carry zero single-use wrappers.
//!   Dependency: `NonRecoverableIngestRefusalDetail::canonical_disposition`, `NonRecoverableIngestRefusalDetail::failed_capability`, `NonRecoverableIngestRefusalDetail::recovery_action`, `NonRecoverableIngestRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `IngestError` carrying `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` with zero unconsumed single-use inputs (`XA-04`).
//! - `BRANCH-TRY-NEW-SINGLE-USE-FORBIDDEN-FOR-DISPOSITION`:
//!   Condition: `IngestError::try_new(params)` receives `!params.unconsumed_single_use_inputs.is_empty()` alongside `!params.disposition.admits_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses attaching unconsumed single-use wrappers to a post-custody disposition and preserves `params.unconsumed_single_use_inputs` by move inside `IngestErrorConstructionError`.
//!   Dependency: `IngestDisposition::admits_single_use_recovery`.
//!   Outcome: returns `Err(IngestErrorConstructionError)` with `reason() == &IngestErrorValidationError::SingleUseInputsForbiddenForDisposition { disposition: params.disposition, slot_count }` and recoverable `into_unconsumed_single_use_inputs(self)` (`XA-04`).
//! - `BRANCH-TRY-NEW-SINGLE-USE-FORBIDDEN-FOR-REFUSAL-DETAIL`:
//!   Condition: `params.disposition.admits_single_use_recovery()` holds, `!params.unconsumed_single_use_inputs.is_empty()`, and `params.cause` is `IngestErrorCauseInput::RefusalDetail(detail)` where `!detail.admits_single_use_recovery()`.
//!   Decision: refuses attaching unconsumed single-use wrappers to `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` and preserves `params.unconsumed_single_use_inputs` by move inside `IngestErrorConstructionError`.
//!   Dependency: `IngestRefusalDetail::admits_single_use_recovery`.
//!   Outcome: returns `Err(IngestErrorConstructionError)` with `reason() == &IngestErrorValidationError::SingleUseInputsForbiddenForRefusalDetail { slot_count }` and recoverable `into_unconsumed_single_use_inputs(self)` (`XA-04`).
//! - `BRANCH-TRY-NEW-REFUSAL-DETAIL-METADATA-MISMATCH`:
//!   Condition: single-use admissibility holds, and `params.cause` is `IngestErrorCauseInput::RefusalDetail(detail)` where `params.disposition != detail.canonical_disposition()`, `params.failed_capability != detail.failed_capability()`, or `params.recovery_action != detail.recovery_action()`.
//!   Decision: refuses contradictory `(disposition, failed_capability, recovery_action)` metadata on a family-level refusal detail and preserves `params.unconsumed_single_use_inputs` by move inside `IngestErrorConstructionError`.
//!   Dependency: `IngestRefusalDetail::canonical_disposition`, `IngestRefusalDetail::failed_capability`, `IngestRefusalDetail::recovery_action`.
//!   Outcome: returns `Err(IngestErrorConstructionError)` with `reason() == &IngestErrorValidationError::RefusalDetailMetadataMismatch { expected_disposition, actual_disposition, expected_capability, actual_capability, expected_recovery, actual_recovery }` and recoverable `into_unconsumed_single_use_inputs(self)` (`XA-04`).
//! - `BRANCH-TRY-NEW-VALID`:
//!   Condition: `params` satisfies single-use recovery admissibility and, when `params.cause` is `RefusalDetail(detail)`, agrees with `(detail.canonical_disposition(), detail.failed_capability(), detail.recovery_action())`.
//!   Decision: seals all metadata fields, cause arm, and `params.unconsumed_single_use_inputs` into `IngestError`.
//!   Dependency: `IngestDisposition::admits_single_use_recovery`, `IngestRefusalDetail::admits_single_use_recovery`.
//!   Outcome: returns `Ok(IngestError)` (`XA-04`).
//!
//! Branches (`IngestError` inspection, opaque-source downcasting, single-use input recovery, outer equality, secret-free formatting, and `std::error::Error::source`):
//! - `BRANCH-CAUSE-AND-OPAQUE-MEMBER-DOWNCAST`:
//!   Condition: `source_id`, `operation_kind`, `stage_idempotency_key`, `disposition`, `failed_capability`, `recovery_action`, `cause`, `refusal_detail`, `member_source`, and `downcast_member_source::<E>()` are called on `IngestError` carrying either an opaque `MemberSource` of concrete type `E` (queried with matching `E` and non-matching `OtherE`) or a `RefusalDetail`.
//!   Decision: projects exact owned metadata, exposes `IngestErrorCauseRef::MemberSource` or `IngestErrorCauseRef::RefusalDetail`, and delegates `downcast_member_source::<E>()` to `<(dyn std::error::Error + 'static)>::downcast_ref::<E>` on `MemberSource`, returning `Some(&E)` when `E` matches and `None` on type mismatch or `RefusalDetail`.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: recovers `&E` intact by reference solely when the caller names the concrete member error type (`XA-04`).
//! - `BRANCH-SINGLE-USE-INSPECTION-AND-CONSUMING-RECOVERY`:
//!   Condition: `has_unconsumed_single_use_inputs`, `unconsumed_single_use_slot_count`, `unconsumed_single_use_forms`, `unconsumed_secret_forms`, and consuming `into_unconsumed_single_use_inputs` or `decompose` are called on `IngestError` carrying empty, public-backed, and secret-backed `SingleUseWrapper` entries.
//!   Decision: non-consuming inspectors borrow each `SingleUseWrapper::form_descriptor` and project `SingleUseFormDescriptor::secret_form` (`SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]) without touching payload bytes, while `into_unconsumed_single_use_inputs(self)` and `decompose(self)` move `BTreeMap<IngestInputSlot, SingleUseWrapper>` out by value.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: inspects descriptors without consuming custody and recovers all unconsumed `SingleUseWrapper` inputs by move (`XA-04`).
//! - `BRANCH-OUTER-EQUALITY`:
//!   Condition: two `IngestError` (or `IngestErrorConstructionError`) instances are compared via `PartialEq::eq` across matching and differing metadata fields, `RefusalDetail` versus `MemberSource` cause arms, and `unconsumed_single_use_inputs`.
//!   Decision: compares every owned metadata field, compares `RefusalDetail` values structurally while treating two `MemberSource` arms as outer-equal and `MemberSource` versus `RefusalDetail` as unequal, and compares `unconsumed_single_use_inputs` by `(slot, wrapper)` constant-time equality under `#[cfg(any(test, feature = "test-support"))]` and by `(slot, wrapper.form_descriptor())` in non-test builds.
//!   Dependency: `SingleUseWrapper::form_descriptor` (and `#[cfg(any(test, feature = "test-support"))]` `SingleUseWrapper::eq`) from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` solely when all non-opaque outer properties (and test-configuration single-use wrapper contents) match (`XA-04`).
//! - `BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE`:
//!   Condition: `IngestError`, `IngestErrorConstructionError`, and `IngestErrorValidationError` (including errors holding secret-backed unconsumed `SingleUseWrapper` inputs) are formatted via `std::fmt::Display` and `std::fmt::Debug`.
//!   Decision: renders canonical identifier spellings (`name()`), refusal details or member-error summaries, and `SingleUseFormDescriptor` / `SecretFormDescriptor` metadata alone without reading or emitting any byte of private secret buffers and without suggesting any TLS, digest, or attestation bypass.
//!   Dependency: `<Identifier>::name`, `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`], `IngestDeclarationError::fmt` from [`crate::declaration`].
//!   Outcome: writes secret-free, bypass-free diagnostic output and returns `std::fmt::Result` (`XA-04`).
//! - `BRANCH-ERROR-SOURCE-CHAIN`:
//!   Condition: `std::error::Error::source` is queried on `IngestError` (across `MemberSource`, `RefusalDetail(DeclarationOrProductValidation { error })`, and standalone `RefusalDetail` variants), `IngestErrorConstructionError`, and `IngestErrorValidationError`.
//!   Decision: returns `Some(source)` on `MemberSource(source)`, `Some(error)` on `RefusalDetail(IngestRefusalDetail::DeclarationOrProductValidation { error })`, `Some(&self.reason)` on `IngestErrorConstructionError`, and `None` on standalone refusal details and `IngestErrorValidationError`.
//!   Dependency: none.
//!   Outcome: preserves standard `std::error::Error::source` traversal across opaque member errors and `IngestDeclarationError` causes without lossy conversion (`XA-04`).

mod error_fmt;
mod identifiers;
mod ingest_error;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod refusal_narrowed;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_constructors;
#[cfg(test)]
mod test_inspection_and_traits;
#[cfg(test)]
mod test_refusal_detail;

#[cfg(any(test, feature = "test-support"))]
pub use interface::SyntheticIngestMemberError;
pub use interface::{
    DecomposedIngestError, IngestBoundarySlot, IngestDisposition, IngestDispositionAdmissionReturn,
    IngestDispositionNarrowing, IngestError, IngestErrorCauseInput, IngestErrorCauseRef,
    IngestErrorConstructionError, IngestErrorConstructorParams, IngestErrorDomain,
    IngestErrorDomainAdmissionReturn, IngestErrorTryNewReturn, IngestErrorValidationError,
    IngestFailedCapability, IngestFailedCapabilityAdmissionReturn, IngestRecoveryAction,
    IngestRecoveryActionAdmissionReturn, IngestRefusalDetail, IngestRefusalDetailNarrowing,
    NonRecoverableIngestRefusalDetail, NonRecoverableRefusalIngestErrorParams,
    PostCustodyIngestDisposition, PostCustodyMemberIngestErrorParams, PreEffectIngestDisposition,
    PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    DecomposedIngestErrorOverrides, IngestErrorConstructionErrorOverrides,
    IngestErrorConstructorParamsOverrides, NonRecoverableRefusalIngestErrorParamsOverrides,
    PostCustodyMemberIngestErrorParamsOverrides, PreEffectMemberIngestErrorParamsOverrides,
    RecoverableRefusalIngestErrorParamsOverrides, SyntheticIngestMemberErrorOverrides,
    build_decomposed_ingest_error, build_ingest_error, build_ingest_error_construction_error,
    build_ingest_error_constructor_params, build_non_recoverable_refusal_ingest_error,
    build_non_recoverable_refusal_ingest_error_params, build_post_custody_member_ingest_error,
    build_post_custody_member_ingest_error_params, build_pre_effect_member_ingest_error,
    build_pre_effect_member_ingest_error_params, build_recoverable_refusal_ingest_error,
    build_recoverable_refusal_ingest_error_params, build_synthetic_ingest_member_error,
};
