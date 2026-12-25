//! Concrete-independent `ClaimStageDisposition`, `ClaimStageRefusalDetail`, closed failed-capability and safe-recovery-action identifiers, move-only unconsumed single-use input containers, unconsumed-input form summary, and uniquely owned thread-safe `ClaimStageError` carrying opaque member sources and returning unconsumed single-use voucher and key inputs by move on pre-effect refusal (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-error folder owns the sole concrete-independent error surface shared across `claim-stage-port` (`port`, `call`, and `reconcile`), claim-stage concretes, and `plan-orchestrator` with zero concrete, adapter, vendor, or process-boundary dependencies and zero `port_substitute`.
//! Every `ClaimStageError` is uniquely owned (omitting `Clone` and `Copy`, zero `Arc` or `Rc`), crosses thread boundaries (`Send + Sync + 'static`), and pairs a concrete-independent failure disposition (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`), a closed failed-capability identifier, and a closed secret-free and bypass-free safe recovery action (`XA-04`) with either a uniquely owned opaque member source (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference via standard `std::error::Error::source` downcasting solely by code naming that member error) or a closed `ClaimStageRefusalDetail` variant, never enumerating concrete-specific error variants, never reconstructing member errors from stored outcome records, and never exposing raw secret bytes in diagnostics or stored records.
//! Infallible typed constructors render illegal disposition, cause, recovery-action, and single-use recovery combinations unrepresentable by construction: `ValueRefusal` and `PreEffectFailure` carry all unconsumed single-use voucher, signed-intent, escrow handover-secret, successor deployment-allocation and piece-group-key, or voluntary replacement-delivery wrappers by move for consuming by-value extraction via `into_unconsumed_inputs`, whereas `SettledPostEffectFailure` (including `ReplayedFailure` carrying a narrowed data-only `ObservedSettlementOutcome` and `AlreadyClaimedSingleUseOutput`) and `AmbiguousInFlightFailure` fix `ClaimStageUnconsumedInputs::None`.
//! No production type in this folder implements `Default`.
//!
//! Requirements:
//! - `PC-03`
//! - `PC-04`
//! - `PC-05`
//! - `PC-06`
//! - `PC-07`
//! - `CD-06`
//! - `XA-04`
//! - `X33`
//!
//! Architectural surface — recovery bounds, closed identifiers, narrowed disposition and recovery subsets, refusal details, and boundary identifier error (with zero shared prefix or suffix across any closed enum's variants):
//! - Bounded pre-effect single-use recovery constant:
//!   - `MAX_RECOVERED_PIECE_GROUP_KEYS` (`1_024_usize`), bounding per-error heap allocation of recovered `SingleUsePieceGroupKeyProduct` wrappers on `PublishSuccessor` pre-effect refusal while providing fourfold headroom over a `1 GiB` successor deployment partitioned at `PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`4 MiB`, `256` piece groups) from [`protocol_products::piece_geometry`].
//! - Closed boundary-admitted identifier and policy enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each publishing `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=N_u8`, reserving `0_u8` outside `ALL` so zero-initialized memory and padding bytes never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning `<Identifier>AdmissionReturn = Result<<Identifier>, ClaimStageErrorIdentifierError>`:
//!   - `ClaimStageErrorDomain` (`ClaimStageErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `PreEffectDisposition`, `PostEffectDisposition`, `FailedCapability`, `RecoveryAction`, `PreEffectRecoveryAction`, `SettledRecoveryAction`, `RefusalDetailKind`; lowercase snake-case spellings; wire codes `1_u8..=9_u8`) typing unknown-spelling and invalid-wire-code refusals without holding closed-set names as text.
//!   - `ClaimStageDisposition` (`ClaimStageDispositionAdmissionReturn`; `ALL: [Self; 4]`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; wire codes `1_u8..=4_u8`):
//!     Exposes `const fn permits_unconsumed_input_recovery(self) -> bool` (`true` solely on `ValueRefusal` and `PreEffectFailure`) and total consuming narrowing `const fn into_narrowing(self) -> ClaimStageDispositionNarrowing`.
//!   - Narrowed disposition subsets preserving derived `Ord` agreement with `ClaimStageDisposition`:
//!     - `ClaimStagePreEffectDisposition` (`ClaimStagePreEffectDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`; wire codes `1_u8`, `2_u8`), exposing total infallible widening `const fn into_disposition(self) -> ClaimStageDisposition`.
//!     - `ClaimStagePostEffectDisposition` (`ClaimStagePostEffectDispositionAdmissionReturn`; `SettledPostEffect`, `AmbiguousInFlight`; spellings `"settled_post_effect"`, `"ambiguous_in_flight"`; wire codes `1_u8`, `2_u8`), exposing total infallible widening `const fn into_disposition(self) -> ClaimStageDisposition` mapping onto `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!     - Closed consuming narrowing sum `ClaimStageDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `BeforeCustody(ClaimStagePreEffectDisposition)`, `SettledOrInFlight(ClaimStagePostEffectDisposition)`), exposing `const fn into_disposition(self) -> ClaimStageDisposition`.
//!   - `ClaimStageFailedCapability` (`ClaimStageFailedCapabilityAdmissionReturn`; `StageDispatch`, `ReceiptValidation`, `IdempotencyCustody`, `ClaimVoucherVerification`, `VoucherNonceSpend`, `EscrowClaimSettlement`, `IssuanceSecretHandover`, `SidecarAddition`, `SuccessorDeploymentPublication`, `VoluntaryCredentialReplacement`, `ParameterSetRetirement`; lowercase snake-case spellings; wire codes `1_u8..=11_u8`):
//!     Identifies the concrete-independent claim-stage capability that failed across `CT-CLAIM-VOUCHER-V1` dual/PQ verification (`PC-03`, `PC-06`, `PC-07`, `X33`, [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`]), explicit `VoucherNonce` anti-replay spend (`PC-03`, `PC-07`, `X33`), First-Finder-independent escrow settlement and claimant parameter-set registration (`PC-04`, `PC-05`, `CD-06`), optional encrypted handover with compatibility proof (`CD-06`, [`protocol_products::delivery_statements`]), zero-re-encryption sidecar append and successor live-set coverage (`PC-05`, `CD-06`, [`protocol_products::swarm_locators`], [`protocol_products::compatibility_suite`]), voluntary credential replacement (`CD-06`), and zero-entitlement parameter-set retirement (`CD-06`) without naming any concrete or adapter package (`XA-04`).
//!     Exposes total `const fn from_operation(operation: ClaimStageOperation) -> Self` mapping all five `ClaimStageOperation` variants from [`crate::declaration`] (`ClaimEscrow -> EscrowClaimSettlement`, `AddSidecar -> SidecarAddition`, `PublishSuccessor -> SuccessorDeploymentPublication`, `ReplaceCredential -> VoluntaryCredentialReplacement`, `RetireParameterSet -> ParameterSetRetirement`).
//!   - `ClaimStageRecoveryAction` (`ClaimStageRecoveryActionAdmissionReturn`; `FixPlanOrReceiptForm`, `RequestFreshClaimVoucher`, `VerifyClaimantAnchorAndParameterSet`, `ReverifyHandoverProofOrOmitHandover`, `CompleteLiveSetSidecarCoverage`, `VerifyReplacementOrZeroEntitlementRetirement`, `RetryAfterResolvingDependency`, `ReconcileInFlightClaim`, `InspectSettledOutcomeAndReplan`, `UseExistingSettledOutput`; lowercase snake-case spellings; wire codes `1_u8..=10_u8`):
//!     Exposes `const fn guidance(self) -> &'static str` returning a non-empty, concrete-independent, secret-free safe recovery instruction that never suggests signature-byte replay workarounds, First-Finder fallback, skipping verifier-key revocation or sidecar coverage checks, or any other insecure bypass (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//!   - Narrowed recovery-action subsets preserving derived `Ord` agreement with `ClaimStageRecoveryAction` so pre-effect and settled recovery remain mutually consistent with failure disposition by construction:
//!     - `ClaimStagePreEffectRecoveryAction` (`ClaimStagePreEffectRecoveryActionAdmissionReturn`; `FixPlanOrReceiptForm`, `RequestFreshClaimVoucher`, `VerifyClaimantAnchorAndParameterSet`, `ReverifyHandoverProofOrOmitHandover`, `CompleteLiveSetSidecarCoverage`, `VerifyReplacementOrZeroEntitlementRetirement`, `RetryAfterResolvingDependency`; lowercase snake-case spellings; wire codes `1_u8..=7_u8`), exposing total infallible widening `const fn into_recovery_action(self) -> ClaimStageRecoveryAction`.
//!     - `ClaimStageSettledRecoveryAction` (`ClaimStageSettledRecoveryActionAdmissionReturn`; `VerifyClaimantAnchorAndParameterSet`, `CompleteLiveSetSidecarCoverage`, `VerifyReplacementOrZeroEntitlementRetirement`, `InspectSettledOutcomeAndReplan`, `UseExistingSettledOutput`; lowercase snake-case spellings; wire codes `1_u8..=5_u8`), exposing total infallible widening `const fn into_recovery_action(self) -> ClaimStageRecoveryAction`.
//!   - `ClaimStageRefusalDetailKind` (`ClaimStageRefusalDetailKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`; lowercase snake-case spellings; wire codes `1_u8..=6_u8`) identifying the closed family-level refusal detail arm without relying on `Debug` text.
//! - Closed slot union, family-level refusal detail, constructor input sums, and boundary identifier error:
//!   - `ClaimStageSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Input(ClaimStageInputSlot)`, `Output(ClaimStageOutputSlot)` over [`crate::declaration`]), exposing `const fn name(self) -> &'static str` delegating to `ClaimStageInputSlot::name` or `ClaimStageOutputSlot::name` so receipt form refusals name exact declared input or output slots without free-form strings.
//!   - `ClaimStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero concrete variants, zero stored error objects or error codes): `ReceiptFormRefusal { operation: ClaimStageOperation, expected_slot: ClaimStageSlot }`, `UnselectedIdentifier { identifier: ClaimStageIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying the narrowed lease-fenced data-only settled-failure record from [`boundary_wrappers::idempotency_primitives`] so output-product envelopes are unrepresentable in `ReplayedFailure`), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`, exposing `const fn kind(&self) -> ClaimStageRefusalDetailKind`.
//!   - `ClaimStagePreEffectRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): narrowed closed sum admitting `ReceiptFormRefusal { operation: ClaimStageOperation, expected_slot: ClaimStageSlot }`, `UnselectedIdentifier { identifier: ClaimStageIdentifier }`, `KeyPayloadMismatch`, and `LiveLeaseConflictBeforeCustody` (pre-custody lease conflict returning the caller's unconsumed `Fresh` single-use inputs by move).
//!   - `ClaimStageSettledOrInFlightRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`): narrowed closed sum admitting `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `AlreadyClaimedSingleUseOutput`, and `LiveLeaseConflictInFlight` (in-flight lease conflict on key-only `ResumeByKey` or reconciliation with zero single-use inputs).
//!   - `ClaimStagePostEffectMemberOutcome` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): narrowed closed sum admitting `SettledPostEffect { recovery_action: ClaimStageSettledRecoveryAction }` and `AmbiguousInFlight` (fixing `ClaimStageRecoveryAction::ReconcileInFlightClaim` by construction).
//!   - `ClaimStageErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles and zero raw secret bytes): `UnrecognizedName { domain: ClaimStageErrorDomain, unrecognized_name: String }` and `InvalidWireCode { domain: ClaimStageErrorDomain, wire_code: u8 }`, with `std::error::Error::source` returning `None`.
//!
//! Architectural surface — move-only single-use unconsumed inputs, `ClaimStageError`, infallible constructors, recovery accessors, and `test-support` builders:
//! - Move-only bounded recovered piece-group key container (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display` rendering zero secret bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - `BoundedRecoveredPieceGroupKeys`: holds private `piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>` over [`protocol_products::capsule_and_key_forms`] (move-only zeroize-on-drop memory-only wrapper over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]) bounded to `0..=MAX_RECOVERED_PIECE_GROUP_KEYS` (admitting `0`-group empty successor deployments and multi-group deployments up to `1_024` keys while bounding per-error allocation).
//!     Constructed via boundary `BoundedRecoveredPieceGroupKeys::try_new(params: BoundedRecoveredPieceGroupKeysConstructorParams) -> BoundedRecoveredPieceGroupKeysReturn` (`Result<BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysOverflowError>` over `BoundedRecoveredPieceGroupKeysConstructorParams { pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct> }`), infallible `BoundedRecoveredPieceGroupKeys::empty() -> Self`, or infallible `BoundedRecoveredPieceGroupKeys::from_single(params: SingleRecoveredPieceGroupKeyParams) -> Self` (`SingleRecoveredPieceGroupKeyParams { pub piece_group_key: SingleUsePieceGroupKeyProduct }`).
//!     Exposes `fn len(&self) -> usize`, `fn is_empty(&self) -> bool`, `fn as_slice(&self) -> &[SingleUsePieceGroupKeyProduct]`, `fn form_descriptors(&self) -> Vec<PieceGroupKeyFormDescriptor>` (preserving caller piece-group submission order, where repeated `PieceGroupKeyFormDescriptor` members are permitted across distinct piece groups), and consuming `fn into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct>`.
//!   - `BoundedRecoveredPieceGroupKeysOverflowError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error` with `source()` returning `None`, unconditional outer `PartialEq` and `Eq` over `actual_count`, `max_count`, and `form_descriptors()`): holds private `actual_count: usize`, `max_count: usize`, and `unconsumed_piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>` so overflowing `try_new` never drops moved single-use piece-group keys, exposing `const fn actual_count(&self) -> usize`, `const fn max_count(&self) -> usize`, `fn form_descriptors(&self) -> Vec<PieceGroupKeyFormDescriptor>` (preserving caller piece-group submission order, where repeated `PieceGroupKeyFormDescriptor` members are permitted across distinct piece groups), and consuming `fn into_unconsumed_piece_group_keys(self) -> Vec<SingleUsePieceGroupKeyProduct>`.
//! - Move-only unconsumed single-use input bundles and closed form-descriptor summary (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` delegating to the inner single-use wrappers' constant-time equality):
//!   - `ClaimEscrowUnconsumedInputs { pub voucher: ClaimVoucherProduct, pub intent: SignedIntentProduct, pub handover_secret: Option<IssuanceSecretProduct> }` over [`protocol_products::intent_and_voucher_forms`] and [`protocol_products::credential_forms`] (`PC-03`, `PC-06`, `PC-07`, `CD-06`, `X33`).
//!   - `PublishSuccessorUnconsumedInputs { pub intent: SignedIntentProduct, pub deployment_id: SingleUseDeploymentId, pub piece_group_keys: BoundedRecoveredPieceGroupKeys }` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::deployment_identity`], and [`protocol_products::capsule_and_key_forms`] (`PC-05`, `CD-06`).
//!   - `ReplaceCredentialUnconsumedInputs { pub intent: SignedIntentProduct, pub credential: SingleUseCredentialProduct, pub witness: ReissueWitnessProduct, pub wrap_coins: WrapCoinsProduct }` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`] (`CD-06`).
//!   - `ClaimStageUnconsumedInputs` (boxing each populated arm via uniquely owned `Box` so `ClaimStageError` stays word-sized without `clippy::large_enum_variant` stack inflation): `None`, `ClaimEscrow(Box<ClaimEscrowUnconsumedInputs>)`, `SignedIntentOnly(Box<SignedIntentProduct>)`, `PublishSuccessor(Box<PublishSuccessorUnconsumedInputs>)`, and `ReplaceCredential(Box<ReplaceCredentialUnconsumedInputs>)`.
//!     Exposes `fn form_summary(&self) -> ClaimStageUnconsumedInputForm`, `const fn is_empty(&self) -> bool`, and `fn recovered_count(&self) -> usize` (computed via `usize::saturating_add` with explicit saturating overflow behavior, exact across `0..=MAX_RECOVERED_PIECE_GROUP_KEYS`).
//!   - `ClaimStageUnconsumedInputForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `None`, `ClaimEscrow { voucher_form: ClaimVoucherFormDescriptor, intent_form: SignedIntentFormDescriptor, handover_secret_form: Option<IssuanceSecretFormDescriptor> }`, `SignedIntentOnly { intent_form: SignedIntentFormDescriptor }`, `PublishSuccessor { intent_form: SignedIntentFormDescriptor, deployment_id_form: DeploymentIdFormDescriptor, piece_group_key_forms: Vec<PieceGroupKeyFormDescriptor> }` (where `piece_group_key_forms` preserves caller piece-group submission order and permits repeated `PieceGroupKeyFormDescriptor` members across distinct piece groups), and `ReplaceCredential { intent_form: SignedIntentFormDescriptor, credential_form: CredentialProductFormDescriptor, witness_form: ReissueWitnessFormDescriptor, wrap_coins_form: WrapCoinsFormDescriptor }`.
//!     Exposes `fn from_unconsumed_inputs(inputs: &ClaimStageUnconsumedInputs) -> Self` and `const fn is_empty(&self) -> bool` so production outer equality and diagnostics inspect unconsumed single-use forms without reading secret or single-use payload bytes.
//! - Uniquely owned, thread-safe, concrete-independent family error `ClaimStageError` (omitting `Clone` and `Copy`, zero `Arc`/`Rc`, `Send + Sync + 'static`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`):
//!   - Private fields hold `disposition: ClaimStageDisposition`, `failed_capability: ClaimStageFailedCapability`, `recovery_action: ClaimStageRecoveryAction`, a private closed two-arm cause (`RefusalDetail(ClaimStageRefusalDetail)` or `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`), and `unconsumed_inputs: ClaimStageUnconsumedInputs`.
//!   - Four infallible typed constructors (making every production family error reachable without `try_new`, runtime checks, `unwrap`, `expect`, or `panic!` while rendering every illegal disposition, cause, recovery-action, and single-use recovery pairing unrepresentable):
//!     - `ClaimStageError::pre_effect_refusal(params: ClaimStagePreEffectRefusalParams) -> Self` over `ClaimStagePreEffectRefusalParams { pub detail: ClaimStagePreEffectRefusalDetail, pub unconsumed_inputs: ClaimStageUnconsumedInputs }` (omitting `Clone`/`Copy`, form-descriptor-only `Debug`), mapping `ReceiptFormRefusal { operation, expected_slot }` (`ValueRefusal`, `ClaimStageFailedCapability::from_operation(operation)`, `FixPlanOrReceiptForm`), `UnselectedIdentifier { identifier }` (`ValueRefusal`, `StageDispatch`, `FixPlanOrReceiptForm`), `KeyPayloadMismatch` (`ValueRefusal`, `IdempotencyCustody`, `FixPlanOrReceiptForm`), and `LiveLeaseConflictBeforeCustody` (`PreEffectFailure`, `IdempotencyCustody`, `ReconcileInFlightClaim`) while retaining `params.unconsumed_inputs` by move.
//!     - `ClaimStageError::settled_or_in_flight_refusal(params: ClaimStageSettledOrInFlightRefusalParams) -> Self` over `ClaimStageSettledOrInFlightRefusalParams { pub detail: ClaimStageSettledOrInFlightRefusalDetail, pub failed_capability: ClaimStageFailedCapability }` (`Clone`, `Debug`, `PartialEq`, `Eq`), mapping `ReplayedFailure { outcome }` (`SettledPostEffectFailure`, `InspectSettledOutcomeAndReplan`), `AlreadyClaimedSingleUseOutput` (`SettledPostEffectFailure`, `UseExistingSettledOutput`), and `LiveLeaseConflictInFlight` (`AmbiguousInFlightFailure`, `ReconcileInFlightClaim`) while fixing `unconsumed_inputs: ClaimStageUnconsumedInputs::None`.
//!     - `ClaimStageError::from_pre_effect_member_source(params: ClaimStagePreEffectMemberErrorParams) -> Self` over `ClaimStagePreEffectMemberErrorParams { pub disposition: ClaimStagePreEffectDisposition, pub failed_capability: ClaimStageFailedCapability, pub recovery_action: ClaimStagePreEffectRecoveryAction, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>, pub unconsumed_inputs: ClaimStageUnconsumedInputs }` (omitting `Clone`/`Copy`, secret-safe `Debug`), widening `disposition` and `recovery_action` infallibly and retaining `member_source` unchanged alongside moved `unconsumed_inputs`.
//!     - `ClaimStageError::from_post_effect_member_source(params: ClaimStagePostEffectMemberErrorParams) -> Self` over `ClaimStagePostEffectMemberErrorParams { pub outcome: ClaimStagePostEffectMemberOutcome, pub failed_capability: ClaimStageFailedCapability, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static> }` (omitting `Clone`/`Copy`, secret-safe `Debug`), mapping `SettledPostEffect { recovery_action }` (`SettledPostEffectFailure`, `recovery_action.into_recovery_action()`) and `AmbiguousInFlight` (`AmbiguousInFlightFailure`, `ReconcileInFlightClaim`) while retaining `member_source` unchanged and fixing `unconsumed_inputs: ClaimStageUnconsumedInputs::None`.
//!   - Inspection, opaque-source downcasting, and consuming by-value single-use recovery:
//!     - `const fn disposition(&self) -> ClaimStageDisposition`, `const fn failed_capability(&self) -> ClaimStageFailedCapability`, `const fn recovery_action(&self) -> ClaimStageRecoveryAction`, `fn refusal_detail(&self) -> Option<&ClaimStageRefusalDetail>`, and `const fn has_member_source(&self) -> bool`.
//!     - `const fn refusal_detail_label(detail: Option<&ClaimStageRefusalDetail>) -> &'static str`, the one owner of the label `claim-stage-port/call` and `claim-stage-port/reconcile` render for an optional refusal detail: the detail's `ClaimStageRefusalDetailKind::name`, or `"<opaque_member_source>"` when no detail is carried, the member-source arm. The `Display` and `Debug` below match the cause arm themselves.
//!     - `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` returning `Some(source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`, plus typed helper `fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` delegating directly to `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref::<E>`.
//!     - `fn unconsumed_input_form(&self) -> ClaimStageUnconsumedInputForm`, `const fn has_unconsumed_inputs(&self) -> bool`, and consuming by-value extractor `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning moved voucher, signed-intent, handover-secret, successor-deployment, or replacement-delivery wrappers on pre-effect refusal and `ClaimStageUnconsumedInputs::None` on `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, or pre-effect refusals without single-use wrappers.
//!   - Outer equality (`PartialEq`, `Eq`): compares `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, and cause arm (`RefusalDetail(lhs) == RefusalDetail(rhs)`, `MemberSource(_) == MemberSource(_)` ignoring opaque source identity, differing cause arms unequal) with identical semantics in production and test builds (because `ClaimStageUnconsumedInputs` exposes constant-time byte equality strictly under `#[cfg(any(test, feature = "test-support"))]` after `into_unconsumed_inputs()`).
//!   - Secret-safe, bypass-free `Display` and `Debug`: renders closed identifier `name()` spellings, `recovery_action.guidance()`, `ClaimStageUnconsumedInputForm` form descriptors, and refusal-detail metadata or an `<opaque_member_source>` marker without reading secret or single-use payload bytes, leaking concrete type names, or suggesting insecure bypasses (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned concrete-independent test member error `StubClaimStageMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; private `label: String` and `detail_code: u16`, constructed via `StubClaimStageMemberError::new(params: StubClaimStageMemberErrorParams) -> Self` over `StubClaimStageMemberErrorParams { pub label: String, pub detail_code: u16 }` deriving `Clone`, `Debug`, `PartialEq`, `Eq`, exposing `fn label(&self) -> &str` and `const fn detail_code(&self) -> u16`) for exercising opaque-source downcasting and outer-equality independence across `error`, `port`, `call`, and `reconcile` tests without importing any concrete package.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every public-field owned struct (`BoundedRecoveredPieceGroupKeysConstructorParams`, `SingleRecoveredPieceGroupKeyParams`, `ClaimEscrowUnconsumedInputs`, `PublishSuccessorUnconsumedInputs`, `ReplaceCredentialUnconsumedInputs`, `ClaimStagePreEffectRefusalParams`, `ClaimStageSettledOrInFlightRefusalParams`, `ClaimStagePreEffectMemberErrorParams`, `ClaimStagePostEffectMemberErrorParams`, and `StubClaimStageMemberErrorParams`, omitting enum builders on closed sums), composing upstream builders from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - Real-instance builders reusing their constructor-params overrides: `build_bounded_recovered_piece_group_keys`, `build_stub_claim_stage_member_error`, `build_claim_stage_error` (over `ClaimStagePreEffectRefusalParamsOverrides` via `ClaimStageError::pre_effect_refusal`), `build_claim_stage_settled_or_in_flight_refusal_error`, `build_claim_stage_pre_effect_member_error`, and `build_claim_stage_post_effect_member_error`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across all closed identifier, policy, narrowing, slot, and form-summary enums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier and policy enum (`ClaimStageErrorDomain`, `ClaimStageDisposition`, `ClaimStagePreEffectDisposition`, `ClaimStagePostEffectDisposition`, `ClaimStageFailedCapability`, `ClaimStageRecoveryAction`, `ClaimStagePreEffectRecoveryAction`, `ClaimStageSettledRecoveryAction`, and `ClaimStageRefusalDetailKind`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized closed enums (`ClaimStageDispositionNarrowing`, `ClaimStageSlot`, `ClaimStagePreEffectRefusalDetail`, `ClaimStagePostEffectMemberOutcome`, and `ClaimStageUnconsumedInputForm`) are compared across variants and carried fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and nonzero `wire_code` order (`1_u8..=N_u8`, preserving widened parent order on narrowed subsets) and orders parameterized closed enums deterministically by declared variant then declared field order.
//!   Dependency: `Ord::cmp` and each parameterless identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes and deterministic parameterized-enum ordering.
//!
//! Branches (`name` and `wire_code` across all parameterless closed enums and `ClaimStageSlot::name`):
//! - `BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE`: Condition: any variant of the nine parameterless closed enums is queried via `name(self)` or `wire_code(self)`, or any `ClaimStageSlot` variant (`Input` or `Output`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each parameterless closed variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`), and delegates `ClaimStageSlot::name` to `ClaimStageInputSlot::name` or `ClaimStageOutputSlot::name` from [`crate::declaration`].
//!   Dependency: `ClaimStageInputSlot::name` and `ClaimStageOutputSlot::name`.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all nine parameterless closed enums):
//! - `BRANCH-TRY-FROM-NAME-ADMITTED`: Condition: boundary text `name` equals the declared `name()` spelling of a variant in the target closed enum's `ALL`.
//!   Decision: total spelling comparison across `ALL` locates the unique matching variant.
//!   Dependency: each closed enum's `name`.
//!   Outcome: returns `Ok(<Identifier>)` for the matched variant.
//! - `BRANCH-TRY-FROM-NAME-UNRECOGNIZED`: Condition: boundary text `name` matches no variant spelling in `ALL`.
//!   Decision: spelling scan exhausts `ALL` without match and refuses unrecognized text fail-closed.
//!   Dependency: each closed enum's `name`.
//!   Outcome: returns `Err(ClaimStageErrorIdentifierError::UnrecognizedName { domain, unrecognized_name })`.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` across all nine parameterless closed enums):
//! - `BRANCH-TRY-FROM-WIRE-CODE-ADMITTED`: Condition: boundary `wire_code` equals the declared nonzero `wire_code()` of a variant in the target closed enum's `ALL`.
//!   Decision: total wire-code comparison across `ALL` locates the unique matching variant.
//!   Dependency: each closed enum's `wire_code`.
//!   Outcome: returns `Ok(<Identifier>)` for the matched variant.
//! - `BRANCH-TRY-FROM-WIRE-CODE-INVALID`: Condition: boundary `wire_code` is `0_u8` or matches no variant in `ALL`.
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero-initialized or unrecognized codes fail-closed.
//!   Dependency: each closed enum's `wire_code`.
//!   Outcome: returns `Err(ClaimStageErrorIdentifierError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`ClaimStageDisposition::permits_unconsumed_input_recovery`, `ClaimStageDisposition::into_narrowing`, `ClaimStagePreEffectDisposition::into_disposition`, `ClaimStagePostEffectDisposition::into_disposition`, and `ClaimStageDispositionNarrowing::into_disposition`):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE`: Condition: `ClaimStageDisposition` is `ValueRefusal` or `PreEffectFailure`, or `ClaimStagePreEffectDisposition` / `ClaimStageDispositionNarrowing::BeforeCustody` is widened.
//!   Decision: exhaustive `match` classifies pre-custody failures as eligible for by-move single-use input recovery (`permits_unconsumed_input_recovery() == true`), narrows onto `ClaimStageDispositionNarrowing::BeforeCustody(ClaimStagePreEffectDisposition::{ValueRefusal, PreEffectFailure})`, and widens back losslessly.
//!   Dependency: none.
//!   Outcome: returns `true`, `BeforeCustody(_)`, or the matching `ClaimStageDisposition`.
//! - `BRANCH-DISPOSITION-SETTLED-OR-IN-FLIGHT`: Condition: `ClaimStageDisposition` is `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, or `ClaimStagePostEffectDisposition` / `ClaimStageDispositionNarrowing::SettledOrInFlight` is widened.
//!   Decision: exhaustive `match` classifies settled or in-flight failures as ineligible for single-use input recovery (`permits_unconsumed_input_recovery() == false`), narrows onto `ClaimStageDispositionNarrowing::SettledOrInFlight(ClaimStagePostEffectDisposition::{SettledPostEffect, AmbiguousInFlight})`, and widens back losslessly.
//!   Dependency: none.
//!   Outcome: returns `false`, `SettledOrInFlight(_)`, or the matching `ClaimStageDisposition`.
//!
//! Branches (`ClaimStageFailedCapability::from_operation`, `ClaimStageRecoveryAction::guidance`, `ClaimStagePreEffectRecoveryAction::into_recovery_action`, and `ClaimStageSettledRecoveryAction::into_recovery_action`):
//! - `BRANCH-FAILED-CAPABILITY-FROM-OPERATION`: Condition: any closed `ClaimStageOperation` variant from [`crate::declaration`] is mapped onto its primary concrete-independent capability.
//!   Decision: exhaustive `match` maps `ClaimEscrow` to `EscrowClaimSettlement`, `AddSidecar` to `SidecarAddition`, `PublishSuccessor` to `SuccessorDeploymentPublication`, `ReplaceCredential` to `VoluntaryCredentialReplacement`, and `RetireParameterSet` to `ParameterSetRetirement`.
//!   Dependency: none.
//!   Outcome: returns the matching `ClaimStageFailedCapability`.
//! - `BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING`: Condition: any closed `ClaimStageRecoveryAction` variant is queried via `guidance(self)`, or any `ClaimStagePreEffectRecoveryAction` / `ClaimStageSettledRecoveryAction` variant is widened via `into_recovery_action(self)`.
//!   Decision: exhaustive `match` returns a distinct non-empty, secret-free, concrete-independent safe recovery guidance string with zero insecure bypasses (`XA-04`, `PC-03` to `PC-07`, `CD-06`, `X33`) and widens every narrowed recovery variant identically onto its parent `ClaimStageRecoveryAction` variant.
//!   Dependency: none.
//!   Outcome: returns the variant's `&'static str` guidance or widened `ClaimStageRecoveryAction`.
//!
//! Branches (`ClaimStageRefusalDetail::kind` and `ClaimStageError::refusal_detail_label`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: any closed `ClaimStageRefusalDetail` variant is inspected via `kind(&self)`.
//!   Decision: exhaustive `match` maps each refusal-detail arm to its corresponding `ClaimStageRefusalDetailKind` variant without cloning payload data.
//!   Dependency: none.
//!   Outcome: returns the matching `ClaimStageRefusalDetailKind`.
//! - `BRANCH-ERROR-REFUSAL-DETAIL-LABEL`: Condition: `ClaimStageError::refusal_detail_label(detail)` is called with `Some(&ClaimStageRefusalDetail)` or `None`.
//!   Decision: exhaustive `match` renders a carried detail as its `kind().name()` and an absent detail as the member-source marker, reading no member source.
//!   Dependency: `ClaimStageRefusalDetail::kind` and `ClaimStageRefusalDetailKind::name`.
//!   Outcome: returns the `ClaimStageRefusalDetailKind` spelling, or `"<opaque_member_source>"`.
//!
//! Branches (`BoundedRecoveredPieceGroupKeys` and `BoundedRecoveredPieceGroupKeysOverflowError`):
//! - `BRANCH-RECOVERED-KEYS-TRY-NEW-VALID`: Condition: `params.piece_group_keys.len() <= MAX_RECOVERED_PIECE_GROUP_KEYS` (`1_024`).
//!   Decision: admits the move-only `SingleUsePieceGroupKeyProduct` vector into private bounded custody without copying secret bytes and exposes `len`, `is_empty`, `as_slice`, `form_descriptors`, and `into_vec`.
//!   Dependency: `SingleUsePieceGroupKeyProduct::form_descriptor`.
//!   Outcome: returns `Ok(BoundedRecoveredPieceGroupKeys)`.
//! - `BRANCH-RECOVERED-KEYS-TRY-NEW-OVERFLOW`: Condition: `params.piece_group_keys.len() > MAX_RECOVERED_PIECE_GROUP_KEYS`.
//!   Decision: refuses the oversized vector ahead of unbounded error allocation while preserving all moved `SingleUsePieceGroupKeyProduct` wrappers inside `BoundedRecoveredPieceGroupKeysOverflowError`.
//!   Dependency: none.
//!   Outcome: returns `Err(BoundedRecoveredPieceGroupKeysOverflowError)` holding `actual_count`, `max_count: MAX_RECOVERED_PIECE_GROUP_KEYS`, and `unconsumed_piece_group_keys`.
//! - `BRANCH-RECOVERED-KEYS-EMPTY-AND-SINGLE`: Condition: caller constructs via `BoundedRecoveredPieceGroupKeys::empty()` or `BoundedRecoveredPieceGroupKeys::from_single(params)`.
//!   Decision: constructs an admitted `0`-element or `1`-element `BoundedRecoveredPieceGroupKeys` infallibly within `0..=MAX_RECOVERED_PIECE_GROUP_KEYS`.
//!   Dependency: none.
//!   Outcome: returns `BoundedRecoveredPieceGroupKeys` of length `0` or `1`.
//! - `BRANCH-RECOVERED-KEYS-OVERFLOW-ERROR-RECOVERY-AND-DISPLAY`: Condition: `BoundedRecoveredPieceGroupKeysOverflowError` is inspected via `actual_count`, `max_count`, `form_descriptors`, `PartialEq`/`Eq`, `Display`, `Debug`, `std::error::Error::source`, or consumed via `into_unconsumed_piece_group_keys`.
//!   Decision: compares `actual_count`, `max_count`, and ordered `PieceGroupKeyFormDescriptor` summaries without reading secret bytes, renders form descriptors and counts alone in `Display`/`Debug`, returns `None` from `source()`, and moves the intact `Vec<SingleUsePieceGroupKeyProduct>` out via `into_unconsumed_piece_group_keys`.
//!   Dependency: `SingleUsePieceGroupKeyProduct::form_descriptor` and `std::fmt::Formatter`.
//!   Outcome: returns exact counts, form descriptors, `None` on `source()`, secret-free formatting, and intact moved `Vec<SingleUsePieceGroupKeyProduct>`.
//!
//! Branches (`ClaimStageUnconsumedInputs` and `ClaimStageUnconsumedInputForm`):
//! - `BRANCH-UNCONSUMED-INPUTS-FORM-SUMMARY-NONE`: Condition: `inputs` is `ClaimStageUnconsumedInputs::None`.
//!   Decision: `form_summary()` / `ClaimStageUnconsumedInputForm::from_unconsumed_inputs` returns `ClaimStageUnconsumedInputForm::None`, `is_empty()` returns `true`, and `recovered_count()` returns `0`.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageUnconsumedInputForm::None`, `is_empty() == true`, and `recovered_count() == 0`.
//! - `BRANCH-UNCONSUMED-INPUTS-FORM-SUMMARY-POPULATED`: Condition: `inputs` is `ClaimEscrow`, `SignedIntentOnly`, `PublishSuccessor`, or `ReplaceCredential`.
//!   Decision: projects each moved single-use wrapper's closed form descriptor without reading payload or secret bytes (preserving caller piece-group submission order with repeated `PieceGroupKeyFormDescriptor` members permitted across distinct piece groups), sets `is_empty() == false`, and computes `recovered_count()` via `usize::saturating_add` with explicit saturating overflow behavior (`2` or `3` for `ClaimEscrow`, `1` for `SignedIntentOnly`, `2_usize.saturating_add(piece_group_keys.len())` exact across `0..=MAX_RECOVERED_PIECE_GROUP_KEYS` for `PublishSuccessor`, `4` for `ReplaceCredential`).
//!   Dependency: `ClaimVoucherProduct::form_descriptor`, `SignedIntentProduct::form_descriptor`, `IssuanceSecretProduct::form_descriptor`, `SingleUseDeploymentId::form_descriptor`, `BoundedRecoveredPieceGroupKeys::form_descriptors`, `SingleUseCredentialProduct::form_descriptor`, `ReissueWitnessProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, and `usize::saturating_add`.
//!   Outcome: returns the matching populated `ClaimStageUnconsumedInputForm`, `is_empty() == false`, and exact recovered-wrapper count.
//! - `BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-ONLY`: Condition: `ClaimStageUnconsumedInputs` or any inner bundle (`ClaimEscrowUnconsumedInputs`, `PublishSuccessorUnconsumedInputs`, `ReplaceCredentialUnconsumedInputs`) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders form descriptors alone via `form_summary()` and inner wrappers' form-descriptor-only `Debug`/`Display` without reading secret or single-use payload bytes (`XA-04`).
//!   Dependency: `ClaimStageUnconsumedInputs::form_summary` and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`ClaimStageError::pre_effect_refusal`):
//! - `BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL`: Condition: `params.detail` is `ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal { operation, expected_slot }`.
//!   Decision: assigns `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::from_operation(operation)`, `ClaimStageRecoveryAction::FixPlanOrReceiptForm`, `ClaimStageRefusalDetail::ReceiptFormRefusal { operation, expected_slot }`, and retains `params.unconsumed_inputs` by move.
//!   Dependency: `ClaimStageFailedCapability::from_operation`.
//!   Outcome: returns `ClaimStageError` holding `ValueRefusal`, `ReceiptFormRefusal`, and moved unconsumed inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-UNSELECTED-IDENTIFIER`: Condition: `params.detail` is `ClaimStagePreEffectRefusalDetail::UnselectedIdentifier { identifier }`.
//!   Decision: assigns `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::StageDispatch`, `ClaimStageRecoveryAction::FixPlanOrReceiptForm`, `ClaimStageRefusalDetail::UnselectedIdentifier { identifier }`, and retains `params.unconsumed_inputs` by move.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `ValueRefusal`, `UnselectedIdentifier`, and moved unconsumed inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-KEY-PAYLOAD-MISMATCH`: Condition: `params.detail` is `ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch`.
//!   Decision: assigns `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::IdempotencyCustody`, `ClaimStageRecoveryAction::FixPlanOrReceiptForm`, `ClaimStageRefusalDetail::KeyPayloadMismatch`, and retains `params.unconsumed_inputs` by move.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `ValueRefusal`, `KeyPayloadMismatch`, and moved unconsumed inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-LIVE-LEASE-CONFLICT`: Condition: `params.detail` is `ClaimStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody`.
//!   Decision: assigns `ClaimStageDisposition::PreEffectFailure`, `ClaimStageFailedCapability::IdempotencyCustody`, `ClaimStageRecoveryAction::ReconcileInFlightClaim`, `ClaimStageRefusalDetail::LiveLeaseConflict`, and retains `params.unconsumed_inputs` by move.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `PreEffectFailure`, `LiveLeaseConflict`, and moved unconsumed inputs.
//!
//! Branches (`ClaimStageError::settled_or_in_flight_refusal`):
//! - `BRANCH-ERROR-SETTLED-REPLAYED-FAILURE`: Condition: `params.detail` is `ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure { outcome }` with `params.failed_capability`.
//!   Decision: assigns `ClaimStageDisposition::SettledPostEffectFailure`, `params.failed_capability`, `ClaimStageRecoveryAction::InspectSettledOutcomeAndReplan`, `ClaimStageRefusalDetail::ReplayedFailure { outcome }`, and fixes `ClaimStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `SettledPostEffectFailure`, data-only `ObservedSettlementOutcome`, and `ClaimStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-SETTLED-ALREADY-CLAIMED-OUTPUT`: Condition: `params.detail` is `ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput` with `params.failed_capability`.
//!   Decision: assigns `ClaimStageDisposition::SettledPostEffectFailure`, `params.failed_capability`, `ClaimStageRecoveryAction::UseExistingSettledOutput`, `ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput`, and fixes `ClaimStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `SettledPostEffectFailure`, `AlreadyClaimedSingleUseOutput`, and `ClaimStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-IN-FLIGHT-LIVE-LEASE-CONFLICT`: Condition: `params.detail` is `ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight` with `params.failed_capability`.
//!   Decision: assigns `ClaimStageDisposition::AmbiguousInFlightFailure`, `params.failed_capability`, `ClaimStageRecoveryAction::ReconcileInFlightClaim`, `ClaimStageRefusalDetail::LiveLeaseConflict`, and fixes `ClaimStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `AmbiguousInFlightFailure`, `LiveLeaseConflict`, and `ClaimStageUnconsumedInputs::None`.
//!
//! Branches (`ClaimStageError::from_pre_effect_member_source` and `ClaimStageError::from_post_effect_member_source`):
//! - `BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE`: Condition: member raises its own opaque source under `ClaimStagePreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`), `failed_capability`, `ClaimStagePreEffectRecoveryAction`, and `unconsumed_inputs`.
//!   Decision: widens `params.disposition` and `params.recovery_action` infallibly, stores `params.member_source` unchanged as `MemberSource`, and retains `params.unconsumed_inputs` by move.
//!   Dependency: `ClaimStagePreEffectDisposition::into_disposition` and `ClaimStagePreEffectRecoveryAction::into_recovery_action`.
//!   Outcome: returns `ClaimStageError` holding the widened pre-effect disposition, opaque member source (`refusal_detail() == None`, `has_member_source() == true`), and moved unconsumed single-use inputs.
//! - `BRANCH-ERROR-POST-EFFECT-SETTLED-MEMBER-SOURCE`: Condition: member raises its own opaque source under `ClaimStagePostEffectMemberOutcome::SettledPostEffect { recovery_action }` with `failed_capability`.
//!   Decision: fixes `ClaimStageDisposition::SettledPostEffectFailure`, widens `recovery_action` infallibly, stores `params.member_source` unchanged, and fixes `ClaimStageUnconsumedInputs::None`.
//!   Dependency: `ClaimStageSettledRecoveryAction::into_recovery_action`.
//!   Outcome: returns `ClaimStageError` holding `SettledPostEffectFailure`, opaque member source, and `ClaimStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-POST-EFFECT-AMBIGUOUS-MEMBER-SOURCE`: Condition: member raises its own opaque source under `ClaimStagePostEffectMemberOutcome::AmbiguousInFlight` with `failed_capability`.
//!   Decision: fixes `ClaimStageDisposition::AmbiguousInFlightFailure`, `ClaimStageRecoveryAction::ReconcileInFlightClaim`, stores `params.member_source` unchanged, and fixes `ClaimStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `ClaimStageError` holding `AmbiguousInFlightFailure`, `ReconcileInFlightClaim`, opaque member source, and `ClaimStageUnconsumedInputs::None`.
//!
//! Branches (`ClaimStageError` source downcasting and consuming single-use recovery):
//! - `BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH`: Condition: `self` carries an opaque `MemberSource` whose concrete dynamic type equals `E`.
//!   Decision: `std::error::Error::source` returns `Some(source.as_ref())` and `downcast_member_source_ref::<E>` downcasts by shared reference without cloning or altering the member error.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref`.
//!   Outcome: returns `Some(&E)` matching the original member error intact.
//! - `BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MISMATCH`: Condition: `self` carries an opaque `MemberSource` whose dynamic type differs from `E`.
//!   Decision: `std::error::Error::source` returns `Some(source.as_ref())` and `downcast_member_source_ref::<E>` fails to match `E`.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL`: Condition: `self` carries a family-level `RefusalDetail` rather than a `MemberSource`.
//!   Decision: `refusal_detail()` returns `Some(&detail)`, `has_member_source()` returns `false`, `std::error::Error::source` returns `None`, and `downcast_member_source_ref::<E>` returns `None`.
//!   Dependency: none.
//!   Outcome: returns `Some(&ClaimStageRefusalDetail)` from `refusal_detail()` and `None` from `source()` / `downcast_member_source_ref::<E>()`.
//! - `BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT`: Condition: `self` is a `ValueRefusal` or `PreEffectFailure` carrying `ClaimEscrow`, `SignedIntentOnly`, `PublishSuccessor`, or `ReplaceCredential` unconsumed single-use inputs.
//!   Decision: `unconsumed_input_form()` returns the non-empty descriptor, `has_unconsumed_inputs()` returns `true`, and consuming `into_unconsumed_inputs(self)` moves the intact single-use wrappers out unchanged without copying or zeroizing them (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//!   Dependency: `ClaimStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns the intact populated `ClaimStageUnconsumedInputs` arm by value.
//! - `BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE`: Condition: `self` holds `ClaimStageUnconsumedInputs::None` (including every `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, and non-single-use pre-effect refusal).
//!   Decision: `unconsumed_input_form()` returns `ClaimStageUnconsumedInputForm::None`, `has_unconsumed_inputs()` returns `false`, and consuming `into_unconsumed_inputs(self)` returns `ClaimStageUnconsumedInputs::None`.
//!   Dependency: `ClaimStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns `ClaimStageUnconsumedInputs::None`.
//!
//! Branches (`ClaimStageError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-EQ-REFUSAL-DETAIL`: Condition: both `ClaimStageError` values hold `RefusalDetail` with identical `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, and equal `ClaimStageRefusalDetail`.
//!   Decision: compares every owned outer field and refusal detail by value without reading secret or single-use payload bytes.
//!   Dependency: `ClaimStageUnconsumedInputForm::from_unconsumed_inputs` and `ClaimStageRefusalDetail::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-OPAQUE-MEMBER-SOURCE`: Condition: both `ClaimStageError` values hold `MemberSource` with identical `disposition`, `failed_capability`, `recovery_action`, and `unconsumed_input_form()` (even when their inner opaque member errors differ in type or fields).
//!   Decision: compares every owned outer field while treating the `MemberSource` arm identically across opaque sources so outer equality remains concrete-independent and member equality is asserted after downcasting.
//!   Dependency: `ClaimStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-MISMATCH`: Condition: two `ClaimStageError` values differ in `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, cause arm (`RefusalDetail` vs `MemberSource`), or `ClaimStageRefusalDetail` value.
//!   Decision: detects the outer field, form, cause-arm, or refusal-detail difference.
//!   Dependency: `ClaimStageUnconsumedInputForm::from_unconsumed_inputs` and `ClaimStageRefusalDetail::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (`ClaimStageError` `Display`/`Debug` and `ClaimStageErrorIdentifierError` `Display`/`std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: any `ClaimStageError` (whether carrying `RefusalDetail` or `MemberSource`, and whether holding `None`, `ClaimEscrow`, `SignedIntentOnly`, `PublishSuccessor`, or `ReplaceCredential` unconsumed inputs) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: renders `disposition.name()`, `failed_capability.name()`, `recovery_action.name()`, `recovery_action.guidance()`, `unconsumed_input_form()`, and refusal-detail metadata (using closed identifier `name()` methods and `ObservedSettlementOutcome` non-secret metadata) or `<opaque_member_source>`, never reading secret or single-use payload bytes, never emitting concrete type names, and never suggesting insecure bypasses (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//!   Dependency: closed identifier `name()` methods, `ClaimStageRecoveryAction::guidance`, `ClaimStageUnconsumedInputForm::from_unconsumed_inputs`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free, concrete-independent, bypass-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE`: Condition: `ClaimStageErrorIdentifierError` (`UnrecognizedName` or `InvalidWireCode`) is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: formats `domain.name()` alongside `unrecognized_name` or `wire_code` without secret material and returns `None` from `source(&self)`.
//!   Dependency: `ClaimStageErrorDomain::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `std::fmt::Result` on `fmt` and `None` on `source`.

mod claim_stage_error;
mod diagnostics_and_equality;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_constructors_and_recovery;
#[cfg(test)]
mod test_error_equality_and_diagnostics;
#[cfg(test)]
mod test_inputs_and_overflow;
mod unconsumed_inputs;

pub use self::interface::{
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredPieceGroupKeysOverflowError, BoundedRecoveredPieceGroupKeysReturn,
    ClaimEscrowUnconsumedInputs, ClaimStageDisposition, ClaimStageDispositionAdmissionReturn,
    ClaimStageDispositionNarrowing, ClaimStageError, ClaimStageErrorDomain,
    ClaimStageErrorDomainAdmissionReturn, ClaimStageErrorIdentifierError,
    ClaimStageFailedCapability, ClaimStageFailedCapabilityAdmissionReturn,
    ClaimStagePostEffectDisposition, ClaimStagePostEffectDispositionAdmissionReturn,
    ClaimStagePostEffectMemberErrorParams, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectDispositionAdmissionReturn,
    ClaimStagePreEffectMemberErrorParams, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRecoveryActionAdmissionReturn, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageRecoveryAction,
    ClaimStageRecoveryActionAdmissionReturn, ClaimStageRefusalDetail, ClaimStageRefusalDetailKind,
    ClaimStageRefusalDetailKindAdmissionReturn, ClaimStageSettledOrInFlightRefusalDetail,
    ClaimStageSettledOrInFlightRefusalParams, ClaimStageSettledRecoveryAction,
    ClaimStageSettledRecoveryActionAdmissionReturn, ClaimStageSlot, ClaimStageUnconsumedInputForm,
    ClaimStageUnconsumedInputs, MAX_RECOVERED_PIECE_GROUP_KEYS, PublishSuccessorUnconsumedInputs,
    ReplaceCredentialUnconsumedInputs, SingleRecoveredPieceGroupKeyParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides, ClaimEscrowUnconsumedInputsOverrides,
    ClaimStagePostEffectMemberErrorParamsOverrides, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStagePreEffectRefusalParamsOverrides, ClaimStageSettledOrInFlightRefusalParamsOverrides,
    PublishSuccessorUnconsumedInputsOverrides, ReplaceCredentialUnconsumedInputsOverrides,
    SingleRecoveredPieceGroupKeyParamsOverrides, StubClaimStageMemberError,
    StubClaimStageMemberErrorParams, StubClaimStageMemberErrorParamsOverrides,
    build_bounded_recovered_piece_group_keys,
    build_bounded_recovered_piece_group_keys_constructor_params,
    build_claim_escrow_unconsumed_inputs, build_claim_stage_error,
    build_claim_stage_post_effect_member_error, build_claim_stage_post_effect_member_error_params,
    build_claim_stage_pre_effect_member_error, build_claim_stage_pre_effect_member_error_params,
    build_claim_stage_pre_effect_refusal_params,
    build_claim_stage_settled_or_in_flight_refusal_error,
    build_claim_stage_settled_or_in_flight_refusal_params,
    build_publish_successor_unconsumed_inputs, build_replace_credential_unconsumed_inputs,
    build_single_recovered_piece_group_key_params, build_stub_claim_stage_member_error,
    build_stub_claim_stage_member_error_params,
};
