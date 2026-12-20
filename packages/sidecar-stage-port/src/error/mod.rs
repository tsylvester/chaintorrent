//! Concrete-independent `SidecarStageDisposition` failure dispositions, `SidecarStageRefusalDetail` family-level refusal causes, and secret-safe thread-safe `SidecarStageError` with opaque member sources and pre-effect single-use piece-group key recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Owns closed `SidecarStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`), closed `SidecarStageRefusalDetail` covering receipt-form, pre-decapsulation manifest, hash-card, parameter-set liveness, and sidecar-root refusals, unselected `SidecarStageIdentifier` members, data-only replayed-failure outcome records, live-lease conflicts, key-payload mismatches, and already-claimed single-use outputs, and uniquely owned `SidecarStageError` carrying opaque member sources.
//! Preserves secret-free diagnostics and returns unconsumed move-only single-use piece-group key and encapsulated-key wrappers by move on pre-effect refusal over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-06`
//! - `EC-01`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every enum's variants):
//! - Closed disposition, narrowed disposition, cause-arm, and single-use descriptor types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each parameterless closed set exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`; errors are live in-memory typed values that never enter outcome records or wire frames, so no error or disposition declares a wire code or untrusted text/byte parser):
//!   - `SidecarStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]`, `name` `"value_refusal"` / `"pre_effect_failure"` / `"settled_post_effect_failure"` / `"ambiguous_in_flight_failure"`), exposing `const fn permits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`, `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and consuming narrowing `const fn into_narrowing(self) -> SidecarStageDispositionNarrowing`.
//!   - `PreEffectSidecarDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`, `name` `"value_refusal"` / `"pre_effect_failure"`), narrowed pre-effect subset of `SidecarStageDisposition` under which unconsumed single-use inputs may be returned by move, exposing total infallible widening `const fn into_disposition(self) -> SidecarStageDisposition`.
//!   - `PostCustodySidecarDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; `ALL: [Self; 2]`, `name` `"settled_post_effect_failure"` / `"ambiguous_in_flight_failure"`), narrowed post-custody subset of `SidecarStageDisposition` under which zero unconsumed single-use inputs remain outside store custody, exposing total infallible widening `const fn into_disposition(self) -> SidecarStageDisposition` (`SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!   - `SidecarStageDispositionNarrowing` (`PreEffect(PreEffectSidecarDisposition)`, `PostCustody(PostCustodySidecarDisposition)`), closed consuming narrowing sum returned by `SidecarStageDisposition::into_narrowing` via one exhaustive `match` checking nothing again.
//!   - `SidecarStageCauseKind` (`MemberSource`, `RefusalDetail`; `ALL: [Self; 2]`, `name` `"member_source"` / `"refusal_detail"`), closed discriminator distinguishing opaque concrete member sources from closed family-level refusal details.
//!   - `NonRecoverableSidecarRefusalKind` (`ReplayedFailure`, `AlreadyClaimedSingleUseOutput`; `ALL: [Self; 2]`, `name` `"replayed_failure"` / `"already_claimed_single_use_output"`), closed identifier classifying family-level refusal details that yield zero unconsumed single-use wrappers even under pre-effect dispositions because any single-use inputs were returned on initial refusal or erased upon committed settlement.
//!   - `SidecarUnconsumedItemDescriptor` (`EncapsulatedKey(EncapsulatedKeyFormDescriptor)`, `PieceGroupKey(PieceGroupKeyFormDescriptor)`, `DeploymentIdentity(DeploymentIdFormDescriptor)`, `CapsuleCoins(SingleUseFormDescriptor)` over [`protocol_products::capsule_and_key_forms`], [`protocol_products::deployment_identity`], and [`boundary_wrappers::single_use_wrapper`]), closed secret-free descriptor projection exposing `SidecarUnconsumedItemDescriptor::from_item(item: &SidecarUnconsumedSingleUseItem) -> Self` over `SidecarUnconsumedSingleUseItem` from [`crate::declaration`] without reading or comparing secret bytes.
//! - Closed family-level refusal details, narrowed refusal subsets, and opaque member-source cause sum (holding zero `Arc`/`Rc` handles, zero concrete-specific variants, and zero raw secret bytes):
//!   - `SidecarStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`):
//!     - Family-dispatch, slot-receipt, and idempotency variants: `ReceiptFormRefusal { expected_slot: SidecarInputSlot }` (typed `SidecarInputSlot` from [`crate::declaration`] rather than text so closed-set slot identity is never compared as strings), `UnselectedIdentifier { identifier: SidecarStageIdentifier }` (from [`crate::declaration`]), `ReplayedFailure { outcome: ObservedSettlementOutcome }` (narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] holding zero stored error or error code), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!     - Pre-decapsulation hash-card, manifest, parameter-set liveness, sidecar-root, locator, and entry/capsule variants (`CR-06`, `EC-01`, aligned with `SidecarValidationPhase` from [`crate::declaration`]):
//!       - `PreDecapsulationHashCardRefusal { deployment_id: DeploymentId, suite_id: CompatibilitySuiteId, authority_posture: DeploymentAuthorityPosture, disclosure_mode: PlaintextRootDisclosureMode }` (`ReleaseAndHashCardAdmission`, over [`protocol_products::deployment_identity`], [`protocol_products::compatibility_suite`], and [`protocol_products::merkle_commitment`]).
//!       - `ManifestBoundsRefusal { counter_layout: CounterLayout, group_count: u64, max_admitted_groups: u64, offending_group_index: Option<GroupIndex> }` (`ManifestGeometryAndExtentBounds`, over [`protocol_products::piece_geometry`]).
//!       - `ParameterSetNotLive { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, credential_form: CredentialForm, identity_scope: IdentityScope }` (`LiveParameterSetAndSidecarRoot`, over [`protocol_products::deployment_identity`] and [`protocol_products::credential_forms`]).
//!       - `SidecarRootMismatch { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, commitment_scheme: CommitmentSchemeId, expected_sidecar_root: MerkleRoot, actual_sidecar_root: MerkleRoot }` (`LiveParameterSetAndSidecarRoot`, over [`protocol_products::deployment_identity`] and [`protocol_products::merkle_commitment`]).
//!       - `SidecarLocatorBindingMismatch { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, locator_kind: SwarmLocatorKind, locator_scope: SwarmLocatorScope }` (`LiveParameterSetAndSidecarRoot`, over [`protocol_products::deployment_identity`] and [`protocol_products::swarm_locators`]).
//!       - `PreDecapsulationEntryOrCapsuleRefusal { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, group_index: GroupIndex, entry_form: SidecarEntryFormDescriptor, wrap_suite: SidecarWrapSuiteIdentifier, capability_choice: AlgebraicCapabilityChoice }` (`EntryAndCapsuleWellFormedness`, over [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::credential_forms`]).
//!     - Upstream product-decoder, wrapper, and declaration callee-error variants surfaced intact:
//!       `Declaration(SidecarStageDeclarationError)` ([`crate::declaration`]), `SecretWrapper(SecretWrapperError)` ([`boundary_wrappers::secret_wrapper`]), `SingleUseWrapper(SingleUseWrapperError)` ([`boundary_wrappers::single_use_wrapper`]), `DeploymentIdentity(DeploymentIdentityError)` ([`protocol_products::deployment_identity`]), `PieceGeometry(PieceGeometryError)` ([`protocol_products::piece_geometry`]), `MerkleCommitment(MerkleCommitmentError)` ([`protocol_products::merkle_commitment`]), `SwarmLocators(SwarmLocatorsError)` ([`protocol_products::swarm_locators`]), `CredentialForms(CredentialFormsError)` ([`protocol_products::credential_forms`]), `CapsuleAndKeyForms(CapsuleAndKeyFormsError)` ([`protocol_products::capsule_and_key_forms`]), and `CompatibilitySuite(CompatibilitySuiteError)` ([`protocol_products::compatibility_suite`]).
//!     - Projections and narrowing: `validation_phase(&self) -> Option<SidecarValidationPhase>`, `const fn forbids_unconsumed_single_use_recovery(&self) -> bool` (`true` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, `false` otherwise), `callee_source(&self) -> Option<&(dyn std::error::Error + 'static)>`, and consuming narrowing `into_narrowing(self) -> SidecarStageRefusalDetailNarrowing`.
//!   - `PreEffectSidecarRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), narrowed subset of `SidecarStageRefusalDetail` omitting `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` (retaining all twenty pre-effect-recoverable family and callee variants identically), exposing `validation_phase(&self) -> Option<SidecarValidationPhase>`, `callee_source(&self) -> Option<&(dyn std::error::Error + 'static)>`, and total infallible widening `into_refusal_detail(self) -> SidecarStageRefusalDetail`.
//!   - `NonRecoverableSidecarRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`; `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `AlreadyClaimedSingleUseOutput`), exposing `const fn kind(&self) -> NonRecoverableSidecarRefusalKind` and total infallible widening `into_refusal_detail(self) -> SidecarStageRefusalDetail`.
//!   - `SidecarStageRefusalDetailNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`; `PreEffect(PreEffectSidecarRefusalDetail)`, `NonRecoverable(NonRecoverableSidecarRefusalDetail)`), returned by `SidecarStageRefusalDetail::into_narrowing` via one exhaustive `match` checking nothing again.
//!   - `OpaqueMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`, zero `Arc`/`Rc` and zero `Box<dyn Any>`) and closed two-arm `SidecarStageCause` (`MemberSource(OpaqueMemberError)`, `RefusalDetail(SidecarStageRefusalDetail)`, move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, outer `PartialEq` and `Eq` ignoring opaque member-source payloads while distinguishing `MemberSource` from `RefusalDetail`, exposing `const fn kind(&self) -> SidecarStageCauseKind`, `const fn refusal_detail(&self) -> Option<&SidecarStageRefusalDetail>`, and `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`).
//! - Uniquely owned thread-safe secret-safe family error `SidecarStageError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, holding private `disposition: SidecarStageDisposition`, `operation: Option<SidecarStageOperationKind>`, `member_identifier: Option<SidecarStageIdentifier>`, `cause: SidecarStageCause`, and `unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>`):
//!   - Rationale for `Vec` single-use recovery and descriptor sequences (`unconsumed_single_use_inputs`, `Vec<SidecarUnconsumedItemDescriptor>` from `unconsumed_single_use_descriptors`, and the four lists of `SidecarRecoveredSingleUseInputs`): preserves caller slot-submission order across multi-slot `WrapPieceGroupKey` and multi-group `BuildHeaderSidecar` calls, where distinct move-only wrappers and their closed `SidecarUnconsumedItemDescriptor` values may repeat across group slots sharing a form.
//!   - Fallible boundary constructor and pre-effect recovery validation error:
//!     - `SidecarStageError::try_new(params: SidecarStageErrorConstructorParams) -> SidecarStageErrorTryNewReturn` (`Result<SidecarStageError, SidecarStageErrorTryNewError>`) over `SidecarStageErrorConstructorParams { pub disposition: SidecarStageDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub cause: SidecarStageCause, pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, unconditional outer `PartialEq` and `Eq`).
//!     - `SidecarStageErrorTryNewError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, unconditional outer `PartialEq` and `Eq`):
//!       Enumerates `DisallowedForPostCustodyDisposition { disposition: PostCustodySidecarDisposition, unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }` and `ForbiddenOnReplayOrClaimedOutput { refusal_kind: NonRecoverableSidecarRefusalKind, unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }`, exposing `unconsumed_single_use_count(&self) -> usize`, `unconsumed_single_use_descriptors(&self) -> Vec<SidecarUnconsumedItemDescriptor>`, and `into_unconsumed_single_use_inputs(self) -> Vec<SidecarUnconsumedSingleUseItem>` so rejected move-only inputs are never silently dropped.
//!   - Infallible typed-state constructors returning `SidecarStageError` directly (making post-custody and replay/claimed-output recovery violations unrepresentable at compile time on production call paths through exhaustive mappings over narrowed closed sets with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulted or backfilled fields):
//!     - `SidecarStageError::from_pre_effect_member_source(params: PreEffectMemberSourceErrorParams) -> Self` over `PreEffectMemberSourceErrorParams { pub disposition: PreEffectSidecarDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub source: OpaqueMemberError, pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, unconditional outer `PartialEq` and `Eq`).
//!     - `SidecarStageError::from_post_custody_member_source(params: PostCustodyMemberSourceErrorParams) -> Self` over `PostCustodyMemberSourceErrorParams { pub disposition: PostCustodySidecarDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub source: OpaqueMemberError }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, unconditional outer `PartialEq` and `Eq`).
//!     - `SidecarStageError::from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self` over `PreEffectRefusalErrorParams { pub disposition: PreEffectSidecarDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub detail: PreEffectSidecarRefusalDetail, pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, unconditional outer `PartialEq` and `Eq`).
//!     - `SidecarStageError::from_refusal_without_recovery(params: RefusalWithoutRecoveryErrorParams) -> Self` over `RefusalWithoutRecoveryErrorParams { pub disposition: SidecarStageDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub detail: SidecarStageRefusalDetail }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - Non-consuming inspection and typed member-source downcasting:
//!     - `const fn disposition(&self) -> SidecarStageDisposition`, `const fn operation(&self) -> Option<SidecarStageOperationKind>`, `const fn member_identifier(&self) -> Option<SidecarStageIdentifier>`, `const fn cause_kind(&self) -> SidecarStageCauseKind`, `const fn refusal_detail(&self) -> Option<&SidecarStageRefusalDetail>`, and `validation_phase(&self) -> Option<SidecarValidationPhase>`.
//!     - `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>` (recovering a concrete's typed member error by reference via standard `std::error::Error` downcasting), `unconsumed_single_use_count(&self) -> usize`, `has_unconsumed_single_use_inputs(&self) -> bool`, and `unconsumed_single_use_descriptors(&self) -> Vec<SidecarUnconsumedItemDescriptor>`.
//!   - Consuming by-value single-use recovery and decomposition:
//!     - `into_unconsumed_single_use_inputs(self) -> Vec<SidecarUnconsumedSingleUseItem>`, `into_recovered_keys(self) -> SidecarRecoveredSingleUseInputs`, and `into_parts(self) -> SidecarStageErrorParts`.
//!     - `SidecarRecoveredSingleUseInputs { pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>, pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>, pub deployment_identities: Vec<SingleUseDeploymentId>, pub capsule_coins: Vec<SingleUseWrapper> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static` over [`protocol_products::capsule_and_key_forms`], [`protocol_products::deployment_identity`], and [`boundary_wrappers::single_use_wrapper`]):
//!       Exposes `is_empty(&self) -> bool`, `total_count(&self) -> usize` summing the four vector lengths via `usize::saturating_add` (rationale: all four vectors hold live in-memory non-zero-sized heap wrappers in one address space so their combined element count stays strictly below `isize::MAX < usize::MAX`, making `usize::saturating_add` exact without bare `+` or an unreachable overflow arm), form-descriptor-only `Debug` and `Display` over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], and `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`.
//!     - `SidecarStageErrorParts { pub disposition: SidecarStageDisposition, pub operation: Option<SidecarStageOperationKind>, pub member_identifier: Option<SidecarStageIdentifier>, pub cause: SidecarStageCause, pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, unconditional outer `PartialEq` and `Eq`).
//!   - Unconditional outer equality, secret-free diagnostics, and `std::error::Error`:
//!     - Rationale for configuration-split unconsumed-item equality inside unconditional `PartialEq` and `Eq` on `SidecarStageError`, `SidecarStageErrorParts`, `SidecarStageErrorTryNewError`, `SidecarStageErrorConstructorParams`, `PreEffectMemberSourceErrorParams`, and `PreEffectRefusalErrorParams`:
//!       Outer family errors remain `PartialEq + Eq` in production builds so concrete member errors carrying `SidecarStageError` unchanged can derive `PartialEq` and `Eq`, comparing secret-free `SidecarUnconsumedItemDescriptor` sequences in non-test builds (keeping secret-content equality absent outside test builds) and delegating to constant-time `SidecarUnconsumedSingleUseItem` equality under `#[cfg(any(test, feature = "test-support"))]`, while ignoring opaque member-source payloads (including on `PostCustodyMemberSourceErrorParams`).
//!     - Form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` rendering zero raw secret bytes, and `std::error::Error::source` returning `Some(&**source)` on `MemberSource`, delegating to `SidecarStageRefusalDetail::callee_source` on `RefusalDetail`, and returning `None` on `SidecarStageErrorTryNewError`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `SyntheticSidecarMemberError { pub operation: SidecarStageOperationKind, pub group_index: GroupIndex }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SyntheticSidecarMemberErrorOverrides` (`#[derive(Default)]`) and `build_synthetic_sidecar_member_error` enabling self-contained opaque member-source downcasting proofs without coupling `sidecar-stage-port` to concrete packages.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `SidecarStageErrorConstructorParams`, `PreEffectMemberSourceErrorParams`, `PostCustodyMemberSourceErrorParams`, `PreEffectRefusalErrorParams`, `RefusalWithoutRecoveryErrorParams`, `SidecarRecoveredSingleUseInputs`, and `SidecarStageErrorParts`, plus `build_sidecar_stage_error` constructing a real `SidecarStageError` via `SidecarStageError::try_new` (with zero enum builders on closed or sum enums).
//!
//! Branches (closed disposition, narrowed disposition, cause-arm, and single-use descriptor canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `SidecarStageDisposition`, `PreEffectSidecarDisposition`, `PostCustodySidecarDisposition`, `SidecarStageCauseKind`, and `NonRecoverableSidecarRefusalKind` is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized `SidecarStageDispositionNarrowing` and `SidecarUnconsumedItemDescriptor` values are compared across variants and carried form descriptors.
//!   Decision: derived `Ord` ranks every parameterless variant in strictly ascending `ALL` order (matching widened `SidecarStageDisposition` order on `PreEffectSidecarDisposition` and `PostCustodySidecarDisposition`) and orders parameterized closed-set enums deterministically by declared variant discriminant then carried descriptor field.
//!   Dependency: `Ord::cmp`, `PreEffectSidecarDisposition::into_disposition`, and `PostCustodySidecarDisposition::into_disposition`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending, `BTreeSet` iteration matching `ALL`, and parameterized descriptor sums strictly ordered.
//!
//! Branches (closed identifier `name` spellings and disposition recovery, narrowing, and widening projections):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `SidecarStageDisposition`, `PreEffectSidecarDisposition`, `PostCustodySidecarDisposition`, `SidecarStageCauseKind`, or `NonRecoverableSidecarRefusalKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-DISPOSITION-PERMITS-RECOVERY-PRE-EFFECT`: Condition: `SidecarStageDisposition::permits_single_use_recovery` or `SidecarStageDisposition::into_narrowing` receives `ValueRefusal` or `PreEffectFailure`, or `PreEffectSidecarDisposition::into_disposition` widens `ValueRefusal` or `PreEffectFailure`.
//!   Decision: exhaustive `match` classifies `ValueRefusal` and `PreEffectFailure` as pre-effect dispositions eligible to return unconsumed single-use inputs by move with zero irreversible effect performed and zero credential exercised (`CR-06`, `EC-01`).
//!   Dependency: none.
//!   Outcome: returns `true`, `SidecarStageDispositionNarrowing::PreEffect(PreEffectSidecarDisposition)`, or the matching `SidecarStageDisposition`.
//! - `BRANCH-DISPOSITION-FORBIDS-RECOVERY-POST-CUSTODY`: Condition: `SidecarStageDisposition::permits_single_use_recovery` or `SidecarStageDisposition::into_narrowing` receives `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, or `PostCustodySidecarDisposition::into_disposition` widens `SettledPostEffect` or `AmbiguousInFlight`.
//!   Decision: exhaustive `match` classifies `SettledPostEffectFailure` and `AmbiguousInFlightFailure` as post-custody dispositions under which single-use inputs are in store custody or already consumed.
//!   Dependency: none.
//!   Outcome: returns `false`, `SidecarStageDispositionNarrowing::PostCustody(PostCustodySidecarDisposition)`, or the matching `SidecarStageDisposition`.
//!
//! Branches (`SidecarUnconsumedItemDescriptor::from_item`):
//! - `BRANCH-UNCONSUMED-ITEM-DESCRIPTOR-PROJECTION`: Condition: `SidecarUnconsumedItemDescriptor::from_item` inspects `&SidecarUnconsumedSingleUseItem` across `EncapsulatedKey`, `PieceGroupKey`, `DeploymentIdentity`, or `CapsuleCoins`.
//!   Decision: exhaustive `match` reads the borrowed wrapper's public closed form descriptor without exposing, copying, or comparing private secret or public payload bytes.
//!   Dependency: `SingleUseEncapsulatedKeyProduct::form_descriptor` and `SingleUsePieceGroupKeyProduct::form_descriptor` from [`protocol_products::capsule_and_key_forms`], `SingleUseDeploymentId::form_descriptor` from [`protocol_products::deployment_identity`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SidecarUnconsumedItemDescriptor` matching the item's variant and closed form descriptor.
//!
//! Branches (`SidecarStageRefusalDetail` and `PreEffectSidecarRefusalDetail` `validation_phase` and `callee_source` projections):
//! - `BRANCH-REFUSAL-PHASE-RELEASE-AND-HASH-CARD`: Condition: `validation_phase` inspects `PreDecapsulationHashCardRefusal`, `CompatibilitySuite`, or `Declaration(SidecarStageDeclarationError::ValidationPhaseInvariantFailed { phase: SidecarValidationPhase::ReleaseAndHashCardAdmission })` on `SidecarStageRefusalDetail` or `PreEffectSidecarRefusalDetail`.
//!   Decision: exhaustive `match` maps hash-card, compatibility-statement, and release-set admission refusals to `SidecarValidationPhase::ReleaseAndHashCardAdmission` (`CR-06`, `EC-01`).
//!   Dependency: none.
//!   Outcome: returns `Some(SidecarValidationPhase::ReleaseAndHashCardAdmission)`.
//! - `BRANCH-REFUSAL-PHASE-MANIFEST-GEOMETRY-AND-BOUNDS`: Condition: `validation_phase` inspects `ManifestBoundsRefusal`, `PieceGeometry`, or `Declaration(SidecarStageDeclarationError::ValidationPhaseInvariantFailed { phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds })` on `SidecarStageRefusalDetail` or `PreEffectSidecarRefusalDetail`.
//!   Decision: exhaustive `match` maps manifest counter-layout, group-count, and piece-geometry bound refusals to `SidecarValidationPhase::ManifestGeometryAndExtentBounds` (`CR-06`, `EC-01`).
//!   Dependency: none.
//!   Outcome: returns `Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds)`.
//! - `BRANCH-REFUSAL-PHASE-LIVE-SET-AND-SIDECAR-ROOT`: Condition: `validation_phase` inspects `ParameterSetNotLive`, `SidecarRootMismatch`, `SidecarLocatorBindingMismatch`, `DeploymentIdentity`, `MerkleCommitment`, `SwarmLocators`, `CredentialForms`, or `Declaration(SidecarStageDeclarationError::ValidationPhaseInvariantFailed { phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot })` on `SidecarStageRefusalDetail` or `PreEffectSidecarRefusalDetail`.
//!   Decision: exhaustive `match` maps parameter-set liveness, `bytes64` `sidecar_root` authentication, and per-live-set sidecar locator binding refusals to `SidecarValidationPhase::LiveParameterSetAndSidecarRoot` (`CR-06`, `EC-01`).
//!   Dependency: none.
//!   Outcome: returns `Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot)`.
//! - `BRANCH-REFUSAL-PHASE-ENTRY-AND-CAPSULE-WELL-FORMEDNESS`: Condition: `validation_phase` inspects `PreDecapsulationEntryOrCapsuleRefusal`, `CapsuleAndKeyForms`, `SecretWrapper`, `SingleUseWrapper`, or `Declaration(SidecarStageDeclarationError::ValidationPhaseInvariantFailed { phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness })` on `SidecarStageRefusalDetail` or `PreEffectSidecarRefusalDetail`.
//!   Decision: exhaustive `match` maps sidecar-entry, capsule, key-slot, and wrapper well-formedness refusals ahead of credential exercise to `SidecarValidationPhase::EntryAndCapsuleWellFormedness` (`CR-06`, `EC-01`).
//!   Dependency: none.
//!   Outcome: returns `Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness)`.
//! - `BRANCH-REFUSAL-PHASE-NONE-DISPATCH-OR-IDEMPOTENCY`: Condition: `validation_phase` inspects `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, or any non-phase `Declaration` variant.
//!   Decision: exhaustive `match` classifies family-call dispatch, slot-descriptor, idempotency, and static declaration refusals as outside the four pre-decapsulation content-validation phases.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-REFUSAL-CALLEE-SOURCE-PROJECTION`: Condition: `callee_source` inspects `SidecarStageRefusalDetail` or `PreEffectSidecarRefusalDetail` across the ten upstream callee-error variants (`Declaration`, `SecretWrapper`, `SingleUseWrapper`, `DeploymentIdentity`, `PieceGeometry`, `MerkleCommitment`, `SwarmLocators`, `CredentialForms`, `CapsuleAndKeyForms`, `CompatibilitySuite`) or the twelve direct family-originated variants.
//!   Decision: exhaustive `match` borrows the intact upstream typed error as `Some(&(dyn std::error::Error + 'static))` on callee variants and returns `None` on family-originated variants.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` or `None`.
//!
//! Branches (`SidecarStageRefusalDetail` recovery gating, `into_narrowing`, and narrowed refusal widenings):
//! - `BRANCH-REFUSAL-NARROWING-RECOVERABLE-PRE-EFFECT`: Condition: `SidecarStageRefusalDetail::forbids_unconsumed_single_use_recovery` or `into_narrowing` inspects any of the twenty pre-effect-recoverable variants (all variants other than `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`), or `PreEffectSidecarRefusalDetail::into_refusal_detail` widens a narrowed pre-effect detail.
//!   Decision: exhaustive `match` classifies the detail as eligible to carry unconsumed single-use inputs under `PreEffectSidecarDisposition` and maps losslessly between `SidecarStageRefusalDetail` and `PreEffectSidecarRefusalDetail`.
//!   Dependency: none.
//!   Outcome: returns `false`, `SidecarStageRefusalDetailNarrowing::PreEffect(PreEffectSidecarRefusalDetail)`, or the widened `SidecarStageRefusalDetail`.
//! - `BRANCH-REFUSAL-NARROWING-NON-RECOVERABLE-REPLAY-OR-CLAIM`: Condition: `SidecarStageRefusalDetail::forbids_unconsumed_single_use_recovery` or `into_narrowing` inspects `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`, or `NonRecoverableSidecarRefusalDetail` is queried via `kind(&self)` or widened via `into_refusal_detail(self)`.
//!   Decision: exhaustive `match` classifies `ReplayedFailure` (whose unconsumed inputs were returned on initial refusal) and `AlreadyClaimedSingleUseOutput` (whose input was erased upon committed settlement) as forbidding unconsumed single-use wrappers.
//!   Dependency: none.
//!   Outcome: returns `true`, `SidecarStageRefusalDetailNarrowing::NonRecoverable(NonRecoverableSidecarRefusalDetail)`, `NonRecoverableSidecarRefusalKind`, or the widened `SidecarStageRefusalDetail`.
//!
//! Branches (`SidecarStageCause` projections and outer `PartialEq`):
//! - `BRANCH-CAUSE-PROJECTIONS-AND-OUTER-EQUALITY`: Condition: `SidecarStageCause` (`MemberSource` or `RefusalDetail`) is queried via `kind`, `refusal_detail`, `member_source`, or `PartialEq::eq`.
//!   Decision: exhaustive `match` projects `SidecarStageCauseKind::MemberSource`, `None` for `refusal_detail`, and `Some(&**source)` for `member_source` on `MemberSource`, projects `SidecarStageCauseKind::RefusalDetail`, `Some(detail)`, and `None` for `member_source` on `RefusalDetail`, compares two `MemberSource` arms as `true` (ignoring opaque boxed member errors), compares two `RefusalDetail` arms via `SidecarStageRefusalDetail::eq`, and compares mixed arms as `false`.
//!   Dependency: `SidecarStageRefusalDetail::eq`.
//!   Outcome: returns `SidecarStageCauseKind`, `Option<&SidecarStageRefusalDetail>`, `Option<&(dyn std::error::Error + Send + Sync + 'static)>`, or `bool`.
//!
//! Branches (`SidecarStageError::try_new` and infallible typed-state constructors):
//! - `BRANCH-ERROR-TRY-NEW-REFUSE-POST-CUSTODY-UNCONSUMED`: Condition: `SidecarStageError::try_new` receives `!params.unconsumed_single_use_inputs.is_empty()` and `params.disposition.into_narrowing()` yields `SidecarStageDispositionNarrowing::PostCustody(disposition)` (`SettledPostEffect` or `AmbiguousInFlight`).
//!   Decision: rejects unconsumed single-use recovery under a post-custody disposition and returns the moved wrappers inside `SidecarStageErrorTryNewError` without dropping or exposing them.
//!   Dependency: `SidecarStageDisposition::into_narrowing`.
//!   Outcome: returns `Err(SidecarStageErrorTryNewError::DisallowedForPostCustodyDisposition { disposition, unconsumed_single_use_inputs })`.
//! - `BRANCH-ERROR-TRY-NEW-REFUSE-REPLAY-OR-CLAIMED-UNCONSUMED`: Condition: `SidecarStageError::try_new` receives `!params.unconsumed_single_use_inputs.is_empty()`, `params.disposition.into_narrowing()` yields `PreEffect(_)`, and `params.cause` is `SidecarStageCause::RefusalDetail(detail)` whose `into_narrowing()` yields `SidecarStageRefusalDetailNarrowing::NonRecoverable(non_recoverable)` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Decision: rejects unconsumed single-use recovery on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` and returns the moved wrappers inside `SidecarStageErrorTryNewError`.
//!   Dependency: `SidecarStageDisposition::into_narrowing`, `SidecarStageRefusalDetail::into_narrowing`, and `NonRecoverableSidecarRefusalDetail::kind`.
//!   Outcome: returns `Err(SidecarStageErrorTryNewError::ForbiddenOnReplayOrClaimedOutput { refusal_kind: non_recoverable.kind(), unconsumed_single_use_inputs })`.
//! - `BRANCH-ERROR-CONSTRUCT-ADMITTED`: Condition: `SidecarStageError::try_new` receives `unconsumed_single_use_inputs.is_empty()` across any `(disposition, cause)` pair or receives `PreEffect` disposition with `MemberSource` or `PreEffectSidecarRefusalDetail`, or production code calls `from_pre_effect_member_source`, `from_post_custody_member_source`, `from_pre_effect_refusal`, or `from_refusal_without_recovery`.
//!   Decision: stores private `disposition`, `operation`, `member_identifier`, `cause`, and `unconsumed_single_use_inputs` directly, widening narrowed dispositions and refusal details via `into_disposition` and `into_refusal_detail` with zero runtime checks on the infallible constructors.
//!   Dependency: `PreEffectSidecarDisposition::into_disposition`, `PostCustodySidecarDisposition::into_disposition`, and `PreEffectSidecarRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `Ok(SidecarStageError)` from `try_new` or `SidecarStageError` directly from the infallible constructors.
//!
//! Branches (`SidecarStageError` non-consuming accessors and `downcast_member_source`):
//! - `BRANCH-ERROR-INSPECTION-AND-METADATA`: Condition: `&SidecarStageError` is queried via `disposition`, `operation`, `member_identifier`, `cause_kind`, `refusal_detail`, `validation_phase`, `member_source`, `unconsumed_single_use_count`, `has_unconsumed_single_use_inputs`, or `unconsumed_single_use_descriptors`, or `&SidecarStageErrorTryNewError` is queried via `unconsumed_single_use_count` or `unconsumed_single_use_descriptors`.
//!   Decision: projects private stage metadata, delegates `cause_kind`, `refusal_detail`, and `member_source` to `SidecarStageCause`, delegates `validation_phase` to `SidecarStageRefusalDetail::validation_phase` (`None` on `MemberSource`), and maps borrowed `unconsumed_single_use_inputs` through `SidecarUnconsumedItemDescriptor::from_item` without moving wrappers or exposing secret bytes.
//!   Dependency: `SidecarStageCause::kind`, `SidecarStageCause::refusal_detail`, `SidecarStageCause::member_source`, `SidecarStageRefusalDetail::validation_phase`, and `SidecarUnconsumedItemDescriptor::from_item`.
//!   Outcome: returns `SidecarStageDisposition`, `Option<SidecarStageOperationKind>`, `Option<SidecarStageIdentifier>`, `SidecarStageCauseKind`, `Option<&SidecarStageRefusalDetail>`, `Option<SidecarValidationPhase>`, `Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `usize`, `bool`, or `Vec<SidecarUnconsumedItemDescriptor>`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH`: Condition: `SidecarStageError::downcast_member_source::<E>()` is called on a `MemberSource` error whose boxed concrete member error has dynamic type `E`.
//!   Decision: delegates to `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref::<E>()` over the borrowed `OpaqueMemberError`.
//!   Dependency: `SidecarStageCause::member_source` and `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref`.
//!   Outcome: returns `Some(&E)` borrowing the concrete's typed member error intact.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISS`: Condition: `SidecarStageError::downcast_member_source::<E>()` is called on a `RefusalDetail` error or a `MemberSource` error whose boxed member error has a dynamic type other than `E`.
//!   Decision: `member_source` returns `None` or `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref::<E>()` returns `None` without panicking or altering the error.
//!   Dependency: `SidecarStageCause::member_source` and `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref`.
//!   Outcome: returns `None`.
//!
//! Branches (`SidecarStageError`, `SidecarStageErrorTryNewError`, and `SidecarRecoveredSingleUseInputs` consuming single-use move recovery):
//! - `BRANCH-ERROR-RECOVER-SINGLE-USE-INPUTS`: Condition: `SidecarStageError` is consumed via `into_unconsumed_single_use_inputs`, `into_recovered_keys`, or `into_parts`, `SidecarStageErrorTryNewError` is consumed via `into_unconsumed_single_use_inputs`, or `&SidecarRecoveredSingleUseInputs` is queried via `is_empty` or `total_count`.
//!   Decision: moves `unconsumed_single_use_inputs` out by value (partitioning `EncapsulatedKey`, `PieceGroupKey`, `DeploymentIdentity`, and `CapsuleCoins` items in slot order into `SidecarRecoveredSingleUseInputs` on `into_recovered_keys`, and returning empty vectors when zero single-use inputs were carried) and computes `total_count` via `usize::saturating_add` across all four vector lengths (`CR-06`, `EC-01`).
//!   Dependency: `usize::saturating_add`.
//!   Outcome: returns `Vec<SidecarUnconsumedSingleUseItem>`, `SidecarRecoveredSingleUseInputs`, `SidecarStageErrorParts`, `bool`, or `usize`.
//!
//! Branches (outer `PartialEq`, secret-free `Debug`/`Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS`: Condition: `SidecarStageError`, `SidecarStageErrorParts`, `SidecarStageErrorTryNewError`, `SidecarRecoveredSingleUseInputs`, or any error constructor-parameter struct (`SidecarStageErrorConstructorParams`, `PreEffectMemberSourceErrorParams`, `PostCustodyMemberSourceErrorParams`, `PreEffectRefusalErrorParams`, `RefusalWithoutRecoveryErrorParams`) is compared via `PartialEq::eq`, formatted via `std::fmt::Debug` or `std::fmt::Display`, or queried via `std::error::Error::source` (including `SidecarStageRefusalDetail`, `PreEffectSidecarRefusalDetail`, and `NonRecoverableSidecarRefusalDetail` `Display`).
//!   Decision: compares disposition, stage context (`operation`, `member_identifier`), `SidecarStageCause` or `OpaqueMemberError` (ignoring opaque member-source payloads), and unconsumed single-use items (via `SidecarUnconsumedItemDescriptor` sequences in non-test builds and constant-time wrapper equality under `#[cfg(any(test, feature = "test-support"))]`), formats closed identifiers and form descriptors alone with zero raw secret bytes, and returns `Some(&**source)` on `MemberSource`, `detail.callee_source()` on `RefusalDetail`, and `None` on `SidecarStageErrorTryNewError`.
//!   Dependency: `SidecarStageCause::eq`, `SidecarUnconsumedItemDescriptor::from_item`, `SidecarStageRefusalDetail::callee_source`, `SecretWrapper::fmt` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `bool`, secret-free `std::fmt::Result`, or `Option<&(dyn std::error::Error + 'static)>`.

mod descriptors;
mod diagnostics_and_equality;
mod interface;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_error_recovery_and_diagnostics;
#[cfg(test)]
mod test_refusal;
#[cfg(test)]
mod test_refusal_narrowing;

use std::error::Error;

use crate::declaration::{
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarUnconsumedSingleUseItem,
    SidecarValidationPhase,
};

use self::diagnostics_and_equality::project_unconsumed_descriptors;

pub use self::interface::{
    NonRecoverableSidecarRefusalDetail, NonRecoverableSidecarRefusalKind, OpaqueMemberError,
    PostCustodyMemberSourceErrorParams, PostCustodySidecarDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, PreEffectSidecarDisposition,
    PreEffectSidecarRefusalDetail, RefusalWithoutRecoveryErrorParams,
    SidecarRecoveredSingleUseInputs, SidecarStageCause, SidecarStageCauseKind,
    SidecarStageDisposition, SidecarStageDispositionNarrowing, SidecarStageError,
    SidecarStageErrorConstructorParams, SidecarStageErrorParts, SidecarStageErrorTryNewError,
    SidecarStageErrorTryNewReturn, SidecarStageRefusalDetail, SidecarStageRefusalDetailNarrowing,
    SidecarUnconsumedItemDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PostCustodyMemberSourceErrorParamsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, RefusalWithoutRecoveryErrorParamsOverrides,
    SidecarRecoveredSingleUseInputsOverrides, SidecarStageErrorConstructorParamsOverrides,
    SidecarStageErrorPartsOverrides, SyntheticSidecarMemberError,
    SyntheticSidecarMemberErrorOverrides, build_post_custody_member_source_error_params,
    build_pre_effect_member_source_error_params, build_pre_effect_refusal_error_params,
    build_refusal_without_recovery_error_params, build_sidecar_recovered_single_use_inputs,
    build_sidecar_stage_error, build_sidecar_stage_error_constructor_params,
    build_sidecar_stage_error_parts, build_synthetic_sidecar_member_error,
};

impl SidecarStageError {
    /// Validates single-use recovery custody invariants and constructs [`SidecarStageError`], returning rejected unconsumed wrappers intact inside [`SidecarStageErrorTryNewError`] on violation.
    pub fn try_new(params: SidecarStageErrorConstructorParams) -> SidecarStageErrorTryNewReturn {
        let SidecarStageErrorConstructorParams {
            disposition,
            operation,
            member_identifier,
            cause,
            unconsumed_single_use_inputs,
        } = params;
        if unconsumed_single_use_inputs.is_empty() {
            return Ok(Self {
                disposition,
                operation,
                member_identifier,
                cause,
                unconsumed_single_use_inputs,
            });
        }
        let pre_disposition = match disposition.into_narrowing() {
            SidecarStageDispositionNarrowing::PreEffect(pre) => pre,
            SidecarStageDispositionNarrowing::PostCustody(post) => {
                return Err(
                    SidecarStageErrorTryNewError::DisallowedForPostCustodyDisposition {
                        disposition: post,
                        unconsumed_single_use_inputs,
                    },
                );
            }
        };
        let admitted_cause = match cause {
            SidecarStageCause::MemberSource(source) => SidecarStageCause::MemberSource(source),
            SidecarStageCause::RefusalDetail(detail) => match detail.into_narrowing() {
                SidecarStageRefusalDetailNarrowing::PreEffect(pre_detail) => {
                    SidecarStageCause::RefusalDetail(pre_detail.into_refusal_detail())
                }
                SidecarStageRefusalDetailNarrowing::NonRecoverable(non_recoverable) => {
                    return Err(
                        SidecarStageErrorTryNewError::ForbiddenOnReplayOrClaimedOutput {
                            refusal_kind: non_recoverable.kind(),
                            unconsumed_single_use_inputs,
                        },
                    );
                }
            },
        };
        Ok(Self {
            disposition: pre_disposition.into_disposition(),
            operation,
            member_identifier,
            cause: admitted_cause,
            unconsumed_single_use_inputs,
        })
    }

    /// Infallibly constructs a pre-effect [`SidecarStageError`] carrying an opaque concrete member error and any unconsumed single-use inputs.
    #[must_use]
    pub fn from_pre_effect_member_source(params: PreEffectMemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            member_identifier: params.member_identifier,
            cause: SidecarStageCause::MemberSource(params.source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a post-custody [`SidecarStageError`] carrying an opaque concrete member error and zero unconsumed single-use inputs.
    #[must_use]
    pub fn from_post_custody_member_source(params: PostCustodyMemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            member_identifier: params.member_identifier,
            cause: SidecarStageCause::MemberSource(params.source),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a pre-effect [`SidecarStageError`] carrying a narrowed [`PreEffectSidecarRefusalDetail`] and any unconsumed single-use inputs.
    #[must_use]
    pub fn from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            member_identifier: params.member_identifier,
            cause: SidecarStageCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a [`SidecarStageError`] carrying any [`SidecarStageRefusalDetail`] with zero unconsumed single-use inputs.
    #[must_use]
    pub fn from_refusal_without_recovery(params: RefusalWithoutRecoveryErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            operation: params.operation,
            member_identifier: params.member_identifier,
            cause: SidecarStageCause::RefusalDetail(params.detail),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Returns this error's concrete-independent [`SidecarStageDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> SidecarStageDisposition {
        self.disposition
    }

    /// Returns the optional [`SidecarStageOperationKind`] active when this error arose.
    #[must_use]
    pub const fn operation(&self) -> Option<SidecarStageOperationKind> {
        self.operation
    }

    /// Returns the optional [`SidecarStageIdentifier`] naming the member involved.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<SidecarStageIdentifier> {
        self.member_identifier
    }

    /// Returns the closed [`SidecarStageCauseKind`] classifying this error's cause arm.
    #[must_use]
    pub const fn cause_kind(&self) -> SidecarStageCauseKind {
        self.cause.kind()
    }

    /// Borrows `Some(&SidecarStageRefusalDetail)` when this error carries a family-level refusal detail, or `None` on an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&SidecarStageRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Projects the governing pre-decapsulation [`SidecarValidationPhase`] when this error carries a content-validation refusal detail, or `None` otherwise.
    #[must_use]
    pub const fn validation_phase(&self) -> Option<SidecarValidationPhase> {
        match self.cause.refusal_detail() {
            Some(detail) => detail.validation_phase(),
            None => None,
        }
    }

    /// Borrows the opaque thread-safe concrete member error trait object when present, or `None` on a family-level refusal detail.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.cause.member_source()
    }

    /// Recovers a typed shared reference `Some(&E)` when this error carries an opaque concrete member error of dynamic type `E`, or `None` otherwise.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self.cause.member_source() {
            Some(source) => source.downcast_ref::<E>(),
            None => None,
        }
    }

    /// Returns the count of unconsumed single-use inputs preserved inside this error.
    #[must_use]
    pub fn unconsumed_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Returns `true` when at least one unconsumed single-use input is preserved inside this error.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_inputs.is_empty()
    }

    /// Projects secret-free [`SidecarUnconsumedItemDescriptor`] values for every unconsumed single-use input in caller slot-submission order.
    #[must_use]
    pub fn unconsumed_single_use_descriptors(&self) -> Vec<SidecarUnconsumedItemDescriptor> {
        project_unconsumed_descriptors(&self.unconsumed_single_use_inputs)
    }

    /// Consumes this error and returns all unconsumed single-use inputs by move in caller slot-submission order.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this error and partitions all unconsumed single-use inputs by move in caller slot-submission order into [`SidecarRecoveredSingleUseInputs`].
    #[must_use]
    pub fn into_recovered_keys(self) -> SidecarRecoveredSingleUseInputs {
        let mut piece_group_keys = Vec::new();
        let mut encapsulated_keys = Vec::new();
        let mut deployment_identities = Vec::new();
        let mut capsule_coins = Vec::new();
        for item in self.unconsumed_single_use_inputs {
            match item {
                SidecarUnconsumedSingleUseItem::PieceGroupKey(key) => piece_group_keys.push(key),
                SidecarUnconsumedSingleUseItem::EncapsulatedKey(encap) => {
                    encapsulated_keys.push(encap)
                }
                SidecarUnconsumedSingleUseItem::DeploymentIdentity(deploy) => {
                    deployment_identities.push(deploy)
                }
                SidecarUnconsumedSingleUseItem::CapsuleCoins(coins) => capsule_coins.push(coins),
            }
        }
        SidecarRecoveredSingleUseInputs {
            piece_group_keys,
            encapsulated_keys,
            deployment_identities,
            capsule_coins,
        }
    }

    /// Consumes this error into its owned [`SidecarStageErrorParts`] decomposition.
    #[must_use]
    pub fn into_parts(self) -> SidecarStageErrorParts {
        SidecarStageErrorParts {
            disposition: self.disposition,
            operation: self.operation,
            member_identifier: self.member_identifier,
            cause: self.cause,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
        }
    }
}

impl SidecarStageErrorTryNewError {
    /// Returns the count of rejected unconsumed single-use inputs preserved inside this validation error.
    #[must_use]
    pub fn unconsumed_single_use_count(&self) -> usize {
        match self {
            Self::DisallowedForPostCustodyDisposition {
                unconsumed_single_use_inputs,
                ..
            }
            | Self::ForbiddenOnReplayOrClaimedOutput {
                unconsumed_single_use_inputs,
                ..
            } => unconsumed_single_use_inputs.len(),
        }
    }

    /// Projects secret-free [`SidecarUnconsumedItemDescriptor`] values for every rejected unconsumed single-use input in caller slot-submission order.
    #[must_use]
    pub fn unconsumed_single_use_descriptors(&self) -> Vec<SidecarUnconsumedItemDescriptor> {
        match self {
            Self::DisallowedForPostCustodyDisposition {
                unconsumed_single_use_inputs,
                ..
            }
            | Self::ForbiddenOnReplayOrClaimedOutput {
                unconsumed_single_use_inputs,
                ..
            } => project_unconsumed_descriptors(unconsumed_single_use_inputs),
        }
    }

    /// Consumes this validation error and returns all rejected unconsumed single-use inputs by move without dropping them.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::DisallowedForPostCustodyDisposition {
                unconsumed_single_use_inputs,
                ..
            }
            | Self::ForbiddenOnReplayOrClaimedOutput {
                unconsumed_single_use_inputs,
                ..
            } => unconsumed_single_use_inputs,
        }
    }
}

impl SidecarRecoveredSingleUseInputs {
    /// Returns `true` when zero unconsumed single-use wrappers were recovered across all four slots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.piece_group_keys.is_empty()
            && self.encapsulated_keys.is_empty()
            && self.deployment_identities.is_empty()
            && self.capsule_coins.is_empty()
    }

    /// Returns the total count of recovered unconsumed single-use wrappers across all four slots using `usize::saturating_add`.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.piece_group_keys
            .len()
            .saturating_add(self.encapsulated_keys.len())
            .saturating_add(self.deployment_identities.len())
            .saturating_add(self.capsule_coins.len())
    }
}
