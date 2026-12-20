//! Pre-run DAG fold and on-receipt header-sidecar commitment-scheme, parameter-set liveness, geometry-alignment, and wrapping-suite KDF form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Owns the single family acceptance function and typed composition-refusal surface checking member declarations, stage plan parameters, and input slot form descriptors (without reading runtime payload values) across Option C1 universal `CT-MERKLE-512-4K-V1` versus deployment commitment-scheme forms, live parameter-set coverage, checked-overflow piece-group geometry, and Option H1 `KMAC256` versus classical `BLAKE3` wrapping-key KDF forms.
//! Computes admitted output form descriptors for pre-run DAG fold admission and pre-decode receipt validation over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `IC-05`
//! - `CR-06`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Canonical sidecar byte-floor sizing constants (all production arithmetic uses checked operations `checked_add`, `checked_sub`, `checked_mul`, `usize::try_from`, `u64::try_from`, and `u8::try_from` with zero bare integer operators):
//!   - `MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES` (`4_673`, `1`-byte `CapsuleAndKeyFormsEncodingVersion` wire tag plus `384`-byte `12`-word (`10`-field) `EvmAbiCodec` static head plus `4_128`-byte `MIN_C12_MP_CAPSULE_C_A_BYTES` tail and `160`-byte `MIN_C12_MP_CAPSULE_C_U_BYTES` tail from [`protocol_products::capsule_and_key_forms`], establishing the exact minimum canonical byte width of a valid `C12MpCat5AssetKmac256` or `C12MpCat3AssetKmac256` `SidecarEntryProduct` without false-rejecting `45.6–75.8 KiB` runtime capsules that sit below `MAX_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES`).
//!   - `MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES` (`5_377`, `MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES` plus `704` bytes for the three `BLS12-381` `G2`/`G1`/`G1` dynamic head-offset words, length words, and padded coordinate words on `AlternativeDDualEntitlementKmac256` from [`protocol_products::capsule_and_key_forms`]).
//!   - `MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES` (`4_657`, `SIDECAR_OBJECT_VERSION_TAG_BYTES` plus `u32le`-framed `DeploymentId`, `ParameterSetDigest`, `SidecarWrapSuiteIdentifier`, `32`-byte `VERIFICATION_SECRET_BYTE_LENGTH` mask, and `u32le`-framed minimum `4_481`-byte `C12-MP` `CapsuleProduct` in `KeyedVerificationSidecarEntry` from [`crate::declaration`]) and `MIN_ALTERNATIVE_D_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES` (`5_361`, matching `AlternativeDDualEntitlement` minimum `5_185`-byte `CapsuleProduct` framing).
//! - Closed parameter-set liveness, planned-geometry, custody-projection, and unmet-constraint types (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, deriving `Copy` on every type that holds no `BTreeSet` and using ordered `BTreeSet` collections across every closed member set):
//!   - `SidecarParameterSetLifecycleState` (`Copy`; `Unregistered` at `1_u8`, `Live` at `2_u8`, `RetiredZeroLiveEntitlements` at `3_u8`; `ALL: [Self; 3]` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str` mapping onto `"unregistered"`, `"live"`, and `"retired_zero_live_entitlements"`, and `const fn wire_code(self) -> u8` reserving `0_u8` so zero-initialized bytes never alias a valid lifecycle state).
//!   - `SidecarAssetParameterSetSlot` (`Copy`; `pub slot_ordinal: u8`, `pub credential_form: CredentialForm`, `pub wrap_suite: SidecarWrapSuiteIdentifier`, `pub lifecycle_state: SidecarParameterSetLifecycleState`, `pub has_live_entitlements: bool`) representing one asset parameter-set registration slot without reading runtime `ParameterSetDigest` payload bytes (`slot_ordinal` bounded strictly below `32_u8` matching `MAX_HASH_CARD_LIVE_PARAMETER_SETS` from [`protocol_products::compatibility_suite`] so coexisting escrow and claimant parameter sets sharing a `CredentialForm` remain distinct).
//!   - `SidecarParameterSetLivenessPolicy` (`SingleTargetActiveSet` for single-set stage or pre-decode receipt validation; `AssetRosterCoverage { registered_sets: BTreeSet<SidecarAssetParameterSetSlot>, covered_live_set_ordinals: BTreeSet<u8>, target_slot_ordinal: u8 }` for pre-run DAG fold and deployment/claim coverage validation enforcing complete live-set sidecar coverage, zero extra or retired sidecars, and zero retirement while live entitlements remain).
//!   - `SidecarPlannedGeometryBounds` (`Copy`; `pub piece_size_bytes: u32`, `pub piece_group_size_bytes: u32`, `pub total_extent_bytes: u128`, `pub target_group_index: Option<u64>`) and `SidecarGeometryPlanPolicy` (`Copy`; `DescriptorFormAlignmentOnly` when only slot form descriptors are fixed ahead of receipt decode, and `PlannedDeploymentGeometry(SidecarPlannedGeometryBounds)` when pre-run plan parameters fix deployment geometry dimensions for checked-overflow piece, group, counter-extent, group-ceiling, canonical sidecar swarm-object, and Merkle-outboard byte-ceiling admission).
//!   - `SidecarUnmetDeclarationConstraint` (`Copy`; `Operation(SidecarStageOperationKind)`, `CredentialForm(CredentialForm)`, `WrapSuite(SidecarWrapSuiteIdentifier)`, `CounterLayout(CounterLayout)`, `CommitmentScheme(CommitmentSchemeId)`, `PlaintextDisclosure(PlaintextRootDisclosureMode)`, `AuthorityPosture(DeploymentAuthorityPosture)`, `HashCardForm(DeploymentHashCardFormDescriptor)`, `ReleaseSetForm(ReleaseCompatibilitySetFormDescriptor)`, `MerkleCodec(MerkleCodecKind)`, `GeometryWireEncoding(PieceGeometryWireEncoding)`, `ExtentWireWidth(ExtentWireWidth)`, `SwarmLocatorKind(SwarmLocatorKind)`, `CrossSlotRelation(SidecarCrossSlotRelation)`) typing member-declaration rejections without carrying closed-set names as text.
//!   - `SidecarUnmetInnerCapability` (`Copy`; `RequiredFamily(SidecarRequiredInnerFamily)`, `KemConstruction(SuiteKemConstructionIdentifier)`, `WrappingKdf(SuiteKdfIdentifier)`, `PayloadCipher(SuitePayloadCipherIdentifier)`) typing unmet `SidecarInnerCapabilityExpectations` requirements from [`crate::declaration`] and [`protocol_products::compatibility_suite`].
//!   - `SidecarMemoryOnlySecretSlotBinding` (`Copy`; `pub slot: SidecarInputSlot`, `pub secret_form: SecretFormDescriptor` over [`boundary_wrappers::secret_wrapper`] with `SecretCustodyClass::MemoryOnly`) and `SidecarSingleUseInputBinding` (`Copy`; `pub slot: SidecarInputSlot`, `pub single_use_form: SingleUseFormDescriptor` over [`boundary_wrappers::single_use_wrapper`]) recording deterministic secret and move-only single-use custody obligations computed strictly from plan parameters and slot form descriptors.
//! - Four-slot family acceptance signature, computed output form record, and distinct composition-refusal error surface (returning `SidecarStageAcceptedForms` or `SidecarStageCompositionRefusal` directly with zero per-function return wrapper):
//!   - `SidecarStageAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless unit struct `pub struct SidecarStageAcceptanceDeps;` holding zero unused collaborator handles because acceptance evaluates declarations, stage plan parameters, and form descriptors deterministically in memory).
//!   - `SidecarStageAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub stage_plan_params: SidecarStagePlanParams`, `pub liveness_policy: SidecarParameterSetLivenessPolicy`, `pub geometry_policy: SidecarGeometryPlanPolicy`) holding pre-run control and stage plan parameters.
//!   - `SidecarStageAcceptancePayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub declaration: &'a SidecarStageMemberDeclaration`, `pub input_form: SidecarStageInputForm`) holding the borrowed member declaration and the declared or received input slot form descriptors without reading runtime payload values.
//!   - `SidecarStageAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying:
//!     - `pub admitted_member: SidecarStageIdentifier`, `pub operation_kind: SidecarStageOperationKind`, and `pub output_form: SidecarStageOutputForm` (exposing `pub const fn inherited_slot_bindings(&self) -> &'static [SidecarOutputFieldInheritance]` delegating to `SidecarStageOutputForm::inherited_slot_bindings`);
//!     - `pub deployment_commitment_scheme: CommitmentSchemeId` and Option C1 decoupled `pub plaintext_commitment_scheme: Option<CommitmentSchemeId>` (`Some(CommitmentSchemeId::CtMerkle512_4kV1)` universally under `PlaintextRootDisclosureMode::Public` regardless of `deployment_commitment_scheme`, `Some(deployment_commitment_scheme)` under `PlaintextRootDisclosureMode::Keyed`, and `None` under `PlaintextRootDisclosureMode::Absent`);
//!     - `pub resolved_suite_kem: SuiteKemConstructionIdentifier`, `pub resolved_suite_kdf: SuiteKdfIdentifier`, and `pub resolved_payload_cipher: SuitePayloadCipherIdentifier` over [`protocol_products::compatibility_suite`];
//!     - `pub memory_only_secret_inputs: BTreeSet<SidecarMemoryOnlySecretSlotBinding>`, `pub emitted_memory_only_secret_form: Option<SecretFormDescriptor>`, `pub single_use_input_bindings: BTreeSet<SidecarSingleUseInputBinding>`, and `pub emitted_single_use_output_form: Option<SingleUseFormDescriptor>` (empty across `ValidateManifestAndSidecar` because pre-decapsulation validation touches zero credentials or secrets);
//!     - `pub computed_group_count: Option<u64>` (`Some(group_count)` under `SidecarGeometryPlanPolicy::PlannedDeploymentGeometry`, `None` under `DescriptorFormAlignmentOnly`) and `pub admitted_live_set_count: Option<usize>` (`Some(live_count)` under `SidecarParameterSetLivenessPolicy::AssetRosterCoverage`, `None` under `SingleTargetActiveSet`).
//!   - Direct return alias `SidecarStageAcceptanceReturn = Result<SidecarStageAcceptedForms, SidecarStageCompositionRefusal>`, function pointer alias `AcceptSidecarStageFormsFn = fn(&SidecarStageAcceptanceDeps, SidecarStageAcceptanceParams, SidecarStageAcceptancePayload<'_>) -> SidecarStageAcceptanceReturn`, and primary family acceptance function `accept_sidecar_stage_forms(deps: &SidecarStageAcceptanceDeps, params: SidecarStageAcceptanceParams, payload: SidecarStageAcceptancePayload<'_>) -> SidecarStageAcceptanceReturn`.
//!   - Uniquely owned secret-free thread-safe composition-refusal error `SidecarStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `SidecarStageError` and runtime value refusals):
//!     - Callee-error variants surfaced intact via `std::error::Error::source`: `Declaration(SidecarStageDeclarationError)` from [`crate::declaration`] and `PieceGeometry(PieceGeometryError)` from [`protocol_products::piece_geometry`].
//!     - Member-declaration and inner-capability variants: `UnacceptedMemberConstraint { member: SidecarStageIdentifier, unmet: SidecarUnmetDeclarationConstraint }` and `UnsupportedInnerCapability { member: SidecarStageIdentifier, unmet: SidecarUnmetInnerCapability }`.
//!     - Parameter-set liveness roster, Option H1, Option C1, and coverage variants: `ParameterSetRosterCountOutOfBounds { actual_sets: usize, max_sets: usize }`, `ZeroLiveParameterSetsInRoster`, `ParameterSetSlotOrdinalOutOfRange { slot_ordinal: u8, max_sets: usize }`, `DuplicateParameterSetSlotOrdinal { slot_ordinal: u8 }`, `UnregisteredParameterSetInRoster { slot_ordinal: u8 }`, and `RetiredParameterSetRetainsLiveEntitlements { slot_ordinal: u8 }`,
//!       together with `DisallowedLiveSlotOptionH1Suite { slot_ordinal: u8, credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier }`, `LiveSlotIncompatibleWithDeploymentCommitment { slot_ordinal: u8, credential_form: CredentialForm, deployment_commitment_scheme: CommitmentSchemeId }`, `MissingLiveParameterSetSidecarCoverage { uncovered_live_slot_ordinal: u8 }`, `NonLiveOrUnknownCoveredParameterSetSlot { slot_ordinal: u8 }`, and `TargetParameterSetNotLiveOrMismatched { target_slot_ordinal: u8 }`.
//!     - Checked-overflow planned geometry and canonical sidecar byte-ceiling variants: `PlannedExtentExceedsUint64WireWidth { total_extent_bytes: u128 }`, `TargetGroupIndexPresenceMismatch { operation: SidecarStageOperationKind, has_target_group_index: bool }`, `PlannedGroupCountExceedsMemberCeiling { planned_groups: u64, member_max_groups: usize }`, `PlannedSidecarObjectExceedsByteCeiling { planned_groups: u64, min_canonical_bytes: Option<usize>, max_object_bytes: usize }`, and `PlannedSidecarOutboardExceedsByteCeiling { planned_groups: u64, min_outboard_bytes: Option<usize>, max_outboard_bytes: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `SidecarStageAcceptanceDepsOverrides` and `build_sidecar_stage_acceptance_deps`, `SidecarAssetParameterSetSlotOverrides` and `build_sidecar_asset_parameter_set_slot`, `SidecarPlannedGeometryBoundsOverrides` and `build_sidecar_planned_geometry_bounds`, `SidecarMemoryOnlySecretSlotBindingOverrides` and `build_sidecar_memory_only_secret_slot_binding`, `SidecarSingleUseInputBindingOverrides` and `build_sidecar_single_use_input_binding`,
//!     together with `SidecarStageAcceptanceParamsOverrides` and `build_sidecar_stage_acceptance_params`, `SidecarStageAcceptancePayloadOverrides` and `build_sidecar_stage_acceptance_payload` (taking handed borrow `declaration: &'a SidecarStageMemberDeclaration` ahead of `overrides`), and `SidecarStageAcceptedFormsOverrides` and `build_sidecar_stage_accepted_forms`.
//!   - Standalone function mock `mock_accept_sidecar_stage_forms` implementing `AcceptSidecarStageFormsFn` with identical signature and zero extra parameters, returning `Ok(build_sidecar_stage_accepted_forms(Default::default()))`.
//!
//! Branches (closed-set identifier, policy, unmet-constraint, and form-bundle canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `SidecarParameterSetLifecycleState::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized `SidecarAssetParameterSetSlot`, `SidecarParameterSetLivenessPolicy`, `SidecarPlannedGeometryBounds`, `SidecarGeometryPlanPolicy`, `SidecarUnmetDeclarationConstraint`, `SidecarUnmetInnerCapability`, `SidecarMemoryOnlySecretSlotBinding`, `SidecarSingleUseInputBinding`, `SidecarStageAcceptanceDeps`, `SidecarStageAcceptanceParams`, and `SidecarStageAcceptedForms` values are compared across variants and differing fields.
//!   Decision: derived `Ord` ranks `SidecarParameterSetLifecycleState::ALL` in strictly ascending variant and nonzero `wire_code` order (`1_u8..=3_u8`, reserving `0_u8`) and orders parameterized closed-set enums and structs deterministically by declared variant discriminant then declared field order.
//!   Dependency: `Ord::cmp` and `SidecarParameterSetLifecycleState::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with `SidecarParameterSetLifecycleState::ALL` and `BTreeSet` iteration orders matching identically, `wire_code` strictly ascending, and parameterized closed sets and records totally ordered.
//!
//! Branches (`SidecarParameterSetLifecycleState::name` and `SidecarParameterSetLifecycleState::wire_code`):
//! - `BRANCH-LIFECYCLE-STATE-SPELLING-AND-WIRE-CODE`: Condition: any closed `SidecarParameterSetLifecycleState` variant (`Unregistered`, `Live`, or `RetiredZeroLiveEntitlements`) is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps `Unregistered` to `"unregistered"` (`1_u8`), `Live` to `"live"` (`2_u8`), and `RetiredZeroLiveEntitlements` to `"retired_zero_live_entitlements"` (`3_u8`), reserving `0_u8` outside `ALL`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical lowercase snake-case `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`SidecarStageAcceptedForms::inherited_slot_bindings`):
//! - `BRANCH-ACCEPTED-FORMS-INHERITED-SLOT-BINDINGS`: Condition: `&SidecarStageAcceptedForms` across any admitted `SidecarStageOperationKind` (`WrapPieceGroupKey`, `UnwrapPieceGroupKey`, `BuildHeaderSidecar`, or `ValidateManifestAndSidecar`) is queried for its output-to-input slot inheritance table.
//!   Decision: delegates directly to `self.output_form.inherited_slot_bindings()` without reading runtime payload values.
//!   Dependency: `SidecarStageOutputForm::inherited_slot_bindings` from [`crate::declaration`].
//!   Outcome: returns `&'static [SidecarOutputFieldInheritance]` naming the authoritative `SidecarInputSlot` for every inherited `SidecarInheritedProperty` of `self.output_form`.
//!
//! Branches (`accept_sidecar_stage_forms`):
//! - `BRANCH-DECLARATION-OR-SLOT-FORM-REFUSAL`: Condition: `params.stage_plan_params.resolve_output_form(payload.input_form)` or `output_form.validate()` encounters mismatched `operation_kind()`, disallowed Option H1 `(credential_form, wrap_suite)` pairing (`Blake3KeyedClassical` paired with `C12MpCat5Asset`, `C12MpCat3Asset`, or `AlternativeDDualEntitlement`), disallowed Option C1 commitment or disclosure pairing (`Blake3Bao1k` paired with lattice or hybrid capability, confidential `Keyed`/`Absent` disclosure without lattice capability, or mismatched `PlaintextPublic` / `PlaintextKeyed` / `PlaintextAbsent` / `KeyedVerificationSecret` slots), disallowed `FirstFinderEscrow` posture, invalid `DerivationContextForm` role, incompatible `ReleaseCompatibilitySetFormDescriptor` vs `CompatibilityStatementFormDescriptor`, or cross-slot `SidecarInputSlot` descriptor disagreement.
//!   Decision: delegates structural plan-parameter validation, input-slot descriptor validation, cross-slot property parity, and output-form computation to `SidecarStagePlanParams::resolve_output_form` and `SidecarStageOutputForm::validate`, failing closed before member capability or geometry admission.
//!   Dependency: `SidecarStagePlanParams::resolve_output_form` and `SidecarStageOutputForm::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal::Declaration(err))` carrying `SidecarStageDeclarationError` unchanged.
//! - `BRANCH-LIVENESS-ROSTER-BOUNDS-OR-STATE-REFUSAL`: Condition: `params.liveness_policy` is `SidecarParameterSetLivenessPolicy::AssetRosterCoverage { registered_sets, covered_live_set_ordinals, target_slot_ordinal }` and `registered_sets.is_empty()`, `registered_sets.len() > MAX_HASH_CARD_LIVE_PARAMETER_SETS` (`32`), zero entries carry `SidecarParameterSetLifecycleState::Live`, any ordinal across `registered_sets`, `covered_live_set_ordinals`, or `target_slot_ordinal` is `>= 32_u8`, or two entries in `registered_sets` share `slot_ordinal`.
//!   Or an entry carries `SidecarParameterSetLifecycleState::Unregistered`, carries `SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements` while `has_live_entitlements == true`, violates `!slot.wrap_suite.admits_credential_form(slot.credential_form)`, or pairs `deployment_commitment_scheme == CommitmentSchemeId::Blake3Bao1k` with a `Live` entry using lattice algebra (`slot.credential_form.capability_choice().uses_lattice_algebra()`).
//!   Decision: validates bounded `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS` roster cardinality, non-empty `Live` set presence, `0..32_u8` ordinal range, unique `slot_ordinal` ownership, registration and zero-live-entitlement retirement invariants, Option H1 wrapping-suite compatibility, and Option C1 `CtMerkle512_4kV1` commitment compatibility ahead of member-declaration iteration (so oversized or protocol-invalid rosters never iterate unboundedly or get shadowed by member capability checks) without reading runtime payload bytes.
//!   Dependency: `u8::try_from`, `CredentialForm::capability_choice` and `AlgebraicCapabilityChoice::uses_lattice_algebra` from [`protocol_products::credential_forms`], and `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal)` (`ParameterSetRosterCountOutOfBounds`, `ZeroLiveParameterSetsInRoster`, `ParameterSetSlotOrdinalOutOfRange`, `DuplicateParameterSetSlotOrdinal`, `UnregisteredParameterSetInRoster`, `RetiredParameterSetRetainsLiveEntitlements`, `DisallowedLiveSlotOptionH1Suite`, or `LiveSlotIncompatibleWithDeploymentCommitment`).
//! - `BRANCH-LIVENESS-COVERAGE-OR-TARGET-REFUSAL`: Condition: `params.liveness_policy` is `SidecarParameterSetLivenessPolicy::AssetRosterCoverage { registered_sets, covered_live_set_ordinals, target_slot_ordinal }` passing roster bounds and state checks, and any `SidecarParameterSetLifecycleState::Live` entry's `slot_ordinal` is absent from `covered_live_set_ordinals`, `covered_live_set_ordinals` contains an unknown or `RetiredZeroLiveEntitlements` ordinal, or `target_slot_ordinal` fails to match a `Live` entry in `registered_sets` whose `(credential_form, wrap_suite)` equals `params.stage_plan_params`'s `(credential_form, wrap_suite)`.
//!   Decision: enforces exact set equality between `Live` roster ordinals and `covered_live_set_ordinals` (refusing missing live sidecars and extra or retired sidecars) and verifies that `target_slot_ordinal` selects an active `Live` parameter set matching the stage's planned `(credential_form, wrap_suite)` ahead of member capability checks.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(SidecarStageCompositionRefusal)` (`MissingLiveParameterSetSidecarCoverage`, `NonLiveOrUnknownCoveredParameterSetSlot`, or `TargetParameterSetNotLiveOrMismatched`).
//! - `BRANCH-MEMBER-DECLARATION-CONSTRAINT-REFUSAL`: Condition: `payload.declaration` omits the operation's `SidecarStageOperationKind`, target or validated live-roster `CredentialForm`, target or validated live-roster `SidecarWrapSuiteIdentifier`, `CounterLayout`, `deployment_commitment_scheme`, Option C1 universal `CommitmentSchemeId::CtMerkle512_4kV1` under `PlaintextRootDisclosureMode::Public` on `BuildHeaderSidecar` or `ValidateManifestAndSidecar`, `PlaintextRootDisclosureMode`, or `DeploymentAuthorityPosture`.
//!   Or `payload.declaration` omits `DeploymentHashCardFormDescriptor` (on `ValidateManifestAndSidecar`), `ReleaseCompatibilitySetFormDescriptor` (under `SidecarReleaseAdmissionPolicy::EnforceReleaseSet`), `MerkleCodecKind`, `PieceGeometryWireEncoding` (across `PieceGeometryForm` and `GroupIndexForm`), `ExtentWireWidth`, any `SwarmLocatorKind` admitted by `SidecarLocatorSetKind`, or a required `SidecarCrossSlotRelation`.
//!   Required relations comprise `OptionH1WrapSuiteCapability`, `OptionC1CommitmentAndDisclosure`, and `DeploymentParameterSetAndGroupParity` across all operations; `ContiguousGroupAndKeyedSlotCoverage` on `BuildHeaderSidecar` and `ValidateManifestAndSidecar`; `StrictPreDecapsulationPhaseOrder` on `ValidateManifestAndSidecar`; `LiveSetMembershipAndSidecarLocators` on `ValidateManifestAndSidecar` and under `AssetRosterCoverage`; and `PreEffectSingleUseMoveRecovery` whenever any input or output slot uses `KeyCustodyLifecycleMode::SingleUseMoveOnly`.
//!   Decision: checks every required closed-set membership against `payload.declaration`'s ordered `BTreeSet`s and fails closed naming `payload.declaration.identifier()` and the first unmet `SidecarUnmetDeclarationConstraint`.
//!   Dependency: `SidecarStageMemberDeclaration` getters and `SidecarLocatorSetKind::admits_locator_kind` from [`crate::declaration`], `GroupIndexForm::wire_encoding` from [`protocol_products::piece_geometry`], and `DeploymentHashCardFormDescriptor::authority_posture` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint { member, unmet })`.
//! - `BRANCH-INNER-CAPABILITY-REFUSAL`: Condition: `payload.declaration.inner_capabilities()` omits a required `SidecarRequiredInnerFamily` (`Kdf` and `PayloadCipher` on `WrapPieceGroupKey` and `UnwrapPieceGroupKey`; `Hashing` and `PayloadCipher`, plus `Kem` and `Kdf` whenever `SidecarBuildSourceMode::EncapsulateAndWrap` or `PlaintextRootDisclosureMode::Keyed` is selected, on `BuildHeaderSidecar`; `Hashing`, `Kdf`, `Kem`, and `PayloadCipher` on `ValidateManifestAndSidecar`), omits the `SuiteKemConstructionIdentifier` mapped from the target `CredentialForm` or any validated `Live` slot in `AssetRosterCoverage` (`C12Mp`, `Bb1DepthOne`, or `AlternativeDDualC12MpBb1`), omits the `SuiteKdfIdentifier` mapped from the target `SidecarWrapSuiteIdentifier` or any validated `Live` slot in `AssetRosterCoverage` (`Kmac256` for `Kmac256OptionH1`, `Blake3Keyed` for `Blake3KeyedClassical`), or omits `SuitePayloadCipherIdentifier::Aes256Ctr`.
//!   Decision: maps closed `CredentialForm` and `SidecarWrapSuiteIdentifier` selections onto `SuiteKemConstructionIdentifier`, `SuiteKdfIdentifier`, and `SuitePayloadCipherIdentifier` via exhaustive `match` arms without wildcards and verifies membership in `payload.declaration.inner_capabilities()`.
//!   Dependency: `SidecarStageMemberDeclaration::inner_capabilities` from [`crate::declaration`] and `SuiteKemConstructionIdentifier::admits_credential_form` plus `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability { member, unmet })`.
//! - `BRANCH-PLANNED-GEOMETRY-OR-GROUP-INDEX-REFUSAL`: Condition: `params.geometry_policy` is `SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(bounds)` and `bounds.target_group_index.is_some()` disagrees with single-group (`WrapPieceGroupKey`, `UnwrapPieceGroupKey`, `ValidateManifestAndSidecar` under `SingleGroupVerifiedSlice` requiring `Some`) versus full-bundle (`BuildHeaderSidecar`, `ValidateManifestAndSidecar` under `FullSidecarBundle` requiring `None`) targeting; `ExtentWireWidth::SixtyFour` is selected on `BuildHeaderSidecar` or `ValidateManifestAndSidecar` while `u64::try_from(bounds.total_extent_bytes)` fails; or `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`, `GroupIndex::try_new`, or `PieceGeometry::resolve_group` rejects misaligned piece/group byte widths, counter-layout extent overflow above `counter_layout.max_addressable_bytes()`, or out-of-range `target_group_index`.
//!   Decision: checks target-group presence parity and `ExtentWireWidth::SixtyFour` `u64::try_from` bounds first, then constructs `PieceSize`, `PieceGroupSize`, `AddressableExtent`, `PieceGeometry`, and (where `Some`) `GroupIndex` + `PieceGeometry::resolve_group` under checked integer arithmetic, carrying any `PieceGeometryError` unchanged.
//!   Dependency: `u64::try_from` and `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`, `GroupIndex::try_new`, plus `PieceGeometry::resolve_group` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch { .. })`, `Err(SidecarStageCompositionRefusal::PlannedExtentExceedsUint64WireWidth { .. })`, or `Err(SidecarStageCompositionRefusal::PieceGeometry(err))`.
//! - `BRANCH-PLANNED-SIDECAR-CEILING-OR-OVERFLOW-REFUSAL`: Condition: `params.geometry_policy` is `SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(bounds)` on `BuildHeaderSidecar` or `ValidateManifestAndSidecar` (`FullSidecarBundle`) passing `PieceGeometry::try_new`, and `usize::try_from(geometry.group_count())` fails or exceeds `payload.declaration.max_groups_per_build()`; checked minimum canonical sidecar swarm-object byte sizing `SIDECAR_OBJECT_HEADER_FIXED_BYTES.checked_add(group_count_usize.checked_mul(SIDECAR_ENTRY_LENGTH_PREFIX_BYTES.checked_add(min_entry_encoded_bytes)))` (plus `SIDECAR_ENTRY_LENGTH_PREFIX_BYTES.checked_add(min_keyed_entry_encoded_bytes)` under `PlaintextRootDisclosureMode::Keyed`) returns `None` or exceeds `MAX_SIDECAR_SWARM_OBJECT_BYTES` (`67_108_864`); or `u64::try_from(min_canonical_bytes)` / `deployment_commitment_scheme.expected_outboard_byte_length(min_canonical_bytes_u64)` returns `None` or exceeds `MAX_OUTBOARD_PAYLOAD_BYTES` (`2_096_128`).
//!   Decision: evaluates member group-count ceiling, checked minimum canonical sidecar swarm-object byte floor across `MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES`, `MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES`, `BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES`, and `BN254_SIDECAR_ENTRY_ENCODED_BYTES`, and checked Bao outboard byte ceiling without bare integer operators.
//!   Dependency: `usize::try_from`, `u64::try_from`, `usize::checked_add`, `usize::checked_mul`, `SidecarStageMemberDeclaration::max_groups_per_build` from [`crate::declaration`], and `CommitmentSchemeId::expected_outboard_byte_length` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(SidecarStageCompositionRefusal::PlannedGroupCountExceedsMemberCeiling { .. })`, `Err(SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling { .. })`, or `Err(SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling { .. })`.
//! - `BRANCH-ACCEPT-SIDECAR-FORMS-ADMITTED`: Condition: `params` and `payload` satisfy `SidecarStagePlanParams::resolve_output_form`, `SidecarStageOutputForm::validate`, `SidecarParameterSetLivenessPolicy` (`SingleTargetActiveSet` or `AssetRosterCoverage`), all `SidecarStageMemberDeclaration` closed-set and `SidecarInnerCapabilityExpectations` checks, and `SidecarGeometryPlanPolicy` (`DescriptorFormAlignmentOnly` or `PlannedDeploymentGeometry`) across `WrapPieceGroupKey`, `UnwrapPieceGroupKey`, `BuildHeaderSidecar`, or `ValidateManifestAndSidecar`.
//!   Decision: binds `admitted_member` from `payload.declaration.identifier()`, computes Option C1 `plaintext_commitment_scheme` (`Some(CommitmentSchemeId::CtMerkle512_4kV1)` under `Public`, `Some(deployment_commitment_scheme)` under `Keyed`, `None` under `Absent`), resolves `(resolved_suite_kem, resolved_suite_kdf, SuitePayloadCipherIdentifier::Aes256Ctr)`, and projects `SecretCustodyClass::MemoryOnly` `SecretFormDescriptor` and `SingleUseFormDescriptor` slot bindings (leaving secret and single-use sets empty on pre-decapsulation `ValidateManifestAndSidecar`).
//!   Dependency: `SidecarStagePlanParams::resolve_output_form`, `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`], `IdentityScope::to_single_use_form_descriptor` from [`protocol_products::credential_forms`], and `EncapsulatedKeyFormDescriptor::key_byte_length` plus `PieceGroupKeyFormDescriptor::key_byte_length` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(SidecarStageAcceptedForms)` carrying `admitted_member`, `operation_kind`, `output_form`, `deployment_commitment_scheme`, `plaintext_commitment_scheme`, `resolved_suite_kem`, `resolved_suite_kdf`, `resolved_payload_cipher`, `memory_only_secret_inputs`, `emitted_memory_only_secret_form`, `single_use_input_bindings`, `emitted_single_use_output_form`, `computed_group_count`, and `admitted_live_set_count`.
//!
//! Branches (`SidecarStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-ERROR-SOURCE`: Condition: any `SidecarStageCompositionRefusal` variant (`Declaration`, `PieceGeometry`, or any of the `18` direct member-constraint, inner-capability, liveness-roster, or planned-geometry refusal variants) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics using closed identifier `.name()` spellings and numeric bounds alone, and delegates `Error::source` to `Some(inner)` on `Declaration` and `PieceGeometry` while returning `None` on all `18` direct composition-refusal variants.
//!   Dependency: closed identifier `name` accessors across [`crate::declaration`] and `protocol-products`, `SidecarStageDeclarationError::fmt`, and `PieceGeometryError::fmt`.
//!   Outcome: writes a secret-free diagnostic message returning `std::fmt::Result`, or returns `Some(&(dyn std::error::Error + 'static))` on `Declaration` and `PieceGeometry` and `None` on direct refusal variants.
//!
//! Branches (test-support `*Overrides`, `build_*` builders, and `mock_accept_sidecar_stage_forms`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK`: Condition: test or downstream `test-support` caller invokes `build_sidecar_stage_acceptance_deps`, `build_sidecar_asset_parameter_set_slot`, `build_sidecar_planned_geometry_bounds`, `build_sidecar_memory_only_secret_slot_binding`, `build_sidecar_single_use_input_binding`, `build_sidecar_stage_acceptance_params`, `build_sidecar_stage_acceptance_payload` (passing handed `&SidecarStageMemberDeclaration` ahead of `overrides`), `build_sidecar_stage_accepted_forms`, or `mock_accept_sidecar_stage_forms`.
//!   Decision: populates omitted `Option` override fields from deterministic valid defaults built through [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and `protocol-products` builders so default `(deps, params, payload)` passes `accept_sidecar_stage_forms`, applies caller-supplied `Some(...)` overrides verbatim, and returns `Ok(build_sidecar_stage_accepted_forms(Default::default()))` from `mock_accept_sidecar_stage_forms`.
//!   Dependency: `build_sidecar_wrap_plan_params`, `build_sidecar_wrap_input_form`, and `build_sidecar_wrap_output_form` from [`crate::declaration`].
//!   Outcome: returns valid owned acceptance types or `Ok(SidecarStageAcceptedForms)` matching `AcceptSidecarStageFormsFn`.

mod error_fmt;
mod geometry_and_custody;
mod interface;
mod member_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admitted_forms;
#[cfg(test)]
mod test_constraints_and_capabilities;
#[cfg(test)]
mod test_geometry_and_diagnostics;
#[cfg(test)]
mod test_inner_capabilities;
#[cfg(test)]
mod test_liveness_and_declaration;
#[cfg(test)]
mod test_refusal_diagnostics;
mod validation;

use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

pub use self::interface::{
    AcceptSidecarStageFormsFn, MIN_ALTERNATIVE_D_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES,
    MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES,
    MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES, MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES,
    SidecarAssetParameterSetSlot, SidecarGeometryPlanPolicy, SidecarMemoryOnlySecretSlotBinding,
    SidecarParameterSetLifecycleState, SidecarParameterSetLivenessPolicy,
    SidecarPlannedGeometryBounds, SidecarSingleUseInputBinding, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, SidecarStageAcceptanceReturn,
    SidecarStageAcceptedForms, SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint,
    SidecarUnmetInnerCapability,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SidecarAssetParameterSetSlotOverrides, SidecarMemoryOnlySecretSlotBindingOverrides,
    SidecarPlannedGeometryBoundsOverrides, SidecarSingleUseInputBindingOverrides,
    SidecarStageAcceptanceDepsOverrides, SidecarStageAcceptanceParamsOverrides,
    SidecarStageAcceptancePayloadOverrides, SidecarStageAcceptedFormsOverrides,
    build_sidecar_asset_parameter_set_slot, build_sidecar_memory_only_secret_slot_binding,
    build_sidecar_planned_geometry_bounds, build_sidecar_single_use_input_binding,
    build_sidecar_stage_acceptance_deps, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload, build_sidecar_stage_accepted_forms,
    mock_accept_sidecar_stage_forms,
};

use self::geometry_and_custody::{project_custody_bindings, validate_geometry_policy};
use self::member_checks::{validate_inner_capabilities, validate_member_declaration};
use self::validation::{extract_plan_context, validate_liveness_policy};

/// Evaluates `sidecar-stage-port` member declarations, stage plan parameters, parameter-set liveness coverage, input slot form descriptors, and optional planned geometry bounds ahead of DAG fold admission and pre-decode receipt validation without reading runtime payload values (`IC-05`, `CR-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-06, BRANCH-ACCEPT-SIDECAR-FORMS-ADMITTED, BRANCH-LIVENESS-COVERAGE-OR-TARGET-REFUSAL
/// // Contract: accept_sidecar_stage_forms admits a covered two-live-set AssetRosterCoverage plan and refuses an uncovered live parameter set before member capability checks.
/// // Arrange: two live parameter-set slots (ordinals 0 and 1), one covered roster and one roster omitting ordinal 1.
/// // Act: invoke accept_sidecar_stage_forms on both rosters.
/// // Assert: covered roster returns Ok(SidecarStageAcceptedForms) with admitted_live_set_count = Some(2); uncovered roster returns MissingLiveParameterSetSidecarCoverage { uncovered_live_slot_ordinal: 1 }.
/// use std::collections::BTreeSet;
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
///     SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryWireEncoding,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use sidecar_stage_port::acceptance::{
///     SidecarAssetParameterSetSlot, SidecarGeometryPlanPolicy,
///     SidecarParameterSetLifecycleState, SidecarParameterSetLivenessPolicy,
///     SidecarStageAcceptanceDeps, SidecarStageAcceptanceParams, SidecarStageAcceptancePayload,
///     SidecarStageCompositionRefusal, accept_sidecar_stage_forms,
/// };
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarCrossSlotRelation, SidecarInnerCapabilityExpectations,
///     SidecarKeySlotForm, SidecarPieceGroupKeySlotForm, SidecarRequiredInnerFamily,
///     SidecarStageIdentifier, SidecarStageInputForm, SidecarStageMemberDeclaration,
///     SidecarStageMemberDeclarationConstructorParams, SidecarStageOperationKind,
///     SidecarStagePlanParams, SidecarWrapInputForm, SidecarWrapPlanParams,
/// };
/// use sidecar_stage_port::derivation_context::{DerivationContextForm, DerivationRole};
///
/// // Arrange
/// let declaration = SidecarStageMemberDeclaration::try_new(
///     SidecarStageMemberDeclarationConstructorParams {
///         identifier: SidecarStageIdentifier::SidecarStage,
///         accepted_operations: BTreeSet::from(SidecarStageOperationKind::ALL),
///         accepted_credential_forms: BTreeSet::from(CredentialForm::ALL),
///         accepted_wrap_suites: BTreeSet::from(SidecarWrapSuiteIdentifier::ALL),
///         accepted_counter_layouts: BTreeSet::from(CounterLayout::ALL),
///         accepted_commitment_schemes: BTreeSet::from(CommitmentSchemeId::ALL),
///         accepted_plaintext_disclosure_modes: BTreeSet::from(PlaintextRootDisclosureMode::ALL),
///         accepted_authority_postures: BTreeSet::from(DeploymentAuthorityPosture::ALL),
///         accepted_hash_card_forms: BTreeSet::from(DeploymentHashCardFormDescriptor::ALL),
///         accepted_release_set_forms: BTreeSet::from(ReleaseCompatibilitySetFormDescriptor::ALL),
///         accepted_merkle_codecs: BTreeSet::from(MerkleCodecKind::ALL),
///         accepted_geometry_wire_encodings: BTreeSet::from(PieceGeometryWireEncoding::ALL),
///         accepted_extent_wire_widths: BTreeSet::from(ExtentWireWidth::ALL),
///         accepted_swarm_locator_kinds: BTreeSet::from(SwarmLocatorKind::ALL),
///         required_cross_slot_relations: BTreeSet::from(SidecarCrossSlotRelation::ALL),
///         inner_capabilities: SidecarInnerCapabilityExpectations {
///             required_inner_families: BTreeSet::from(SidecarRequiredInnerFamily::ALL),
///             supported_kem_constructions: BTreeSet::from(SuiteKemConstructionIdentifier::ALL),
///             supported_kdfs: BTreeSet::from(SuiteKdfIdentifier::ALL),
///             supported_payload_ciphers: BTreeSet::from(SuitePayloadCipherIdentifier::ALL),
///         },
///         max_groups_per_build: 16,
///     },
/// )?;
/// let slot_0 = SidecarAssetParameterSetSlot {
///     slot_ordinal: 0,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     lifecycle_state: SidecarParameterSetLifecycleState::Live,
///     has_live_entitlements: true,
/// };
/// let slot_1 = SidecarAssetParameterSetSlot {
///     slot_ordinal: 1,
///     credential_form: CredentialForm::C12MpCat3Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     lifecycle_state: SidecarParameterSetLifecycleState::Live,
///     has_live_entitlements: true,
/// };
/// let stage_plan_params = SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     encapsulated_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///     piece_group_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
/// });
/// let payload = SidecarStageAcceptancePayload {
///     declaration: &declaration,
///     input_form: SidecarStageInputForm::WrapPieceGroupKey(SidecarWrapInputForm {
///         wrap_context_form: DerivationContextForm::ParameterSetGroup {
///             role: DerivationRole::SidecarKeyWrap,
///             authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///             credential_form: CredentialForm::C12MpCat5Asset,
///             wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///             plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         },
///         encapsulated_key_slot: SidecarKeySlotForm {
///             credential_form: CredentialForm::C12MpCat5Asset,
///             custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///         },
///         piece_group_key_slot: SidecarPieceGroupKeySlotForm {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///         },
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::EvmAbi,
///         capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///     }),
/// };
/// let covered_params = SidecarStageAcceptanceParams {
///     stage_plan_params,
///     liveness_policy: SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
///         registered_sets: BTreeSet::from([slot_0, slot_1]),
///         covered_live_set_ordinals: BTreeSet::from([0, 1]),
///         target_slot_ordinal: 0,
///     },
///     geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
/// };
/// let uncovered_params = SidecarStageAcceptanceParams {
///     stage_plan_params,
///     liveness_policy: SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
///         registered_sets: BTreeSet::from([slot_0, slot_1]),
///         covered_live_set_ordinals: BTreeSet::from([0]),
///         target_slot_ordinal: 0,
///     },
///     geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
/// };
///
/// // Act
/// let admitted = accept_sidecar_stage_forms(&SidecarStageAcceptanceDeps, covered_params, payload)?;
/// let refused = accept_sidecar_stage_forms(&SidecarStageAcceptanceDeps, uncovered_params, payload);
///
/// // Assert
/// assert_eq!(admitted.admitted_live_set_count, Some(2));
/// assert_eq!(
///     refused,
///     Err(SidecarStageCompositionRefusal::MissingLiveParameterSetSidecarCoverage {
///         uncovered_live_slot_ordinal: 1,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_sidecar_stage_forms(
    _deps: &SidecarStageAcceptanceDeps,
    params: SidecarStageAcceptanceParams,
    payload: SidecarStageAcceptancePayload<'_>,
) -> SidecarStageAcceptanceReturn {
    let resolved_output = params
        .stage_plan_params
        .resolve_output_form(payload.input_form)
        .map_err(SidecarStageCompositionRefusal::Declaration)?;
    let output_form = resolved_output
        .validate()
        .map_err(SidecarStageCompositionRefusal::Declaration)?;

    let ctx = extract_plan_context(params.stage_plan_params, payload.input_form);
    let roster = validate_liveness_policy(&params.liveness_policy, &ctx)?;
    validate_member_declaration(payload.declaration, &ctx, &roster)?;
    let resolved_primitives = validate_inner_capabilities(payload.declaration, &ctx, &roster)?;
    let computed_group_count =
        validate_geometry_policy(params.geometry_policy, payload.declaration, &ctx)?;

    let plaintext_commitment_scheme = match ctx.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => Some(CommitmentSchemeId::CtMerkle512_4kV1),
        PlaintextRootDisclosureMode::Keyed => Some(ctx.deployment_commitment_scheme),
        PlaintextRootDisclosureMode::Absent => None,
    };
    let custody = project_custody_bindings(params.stage_plan_params, payload.input_form);

    Ok(SidecarStageAcceptedForms {
        admitted_member: payload.declaration.identifier(),
        operation_kind: ctx.operation_kind,
        output_form,
        deployment_commitment_scheme: ctx.deployment_commitment_scheme,
        plaintext_commitment_scheme,
        resolved_suite_kem: resolved_primitives.kem,
        resolved_suite_kdf: resolved_primitives.kdf,
        resolved_payload_cipher: resolved_primitives.payload_cipher,
        memory_only_secret_inputs: custody.memory_only_secret_inputs,
        emitted_memory_only_secret_form: custody.emitted_memory_only_secret_form,
        single_use_input_bindings: custody.single_use_input_bindings,
        emitted_single_use_output_form: custody.emitted_single_use_output_form,
        computed_group_count,
        admitted_live_set_count: roster.admitted_live_set_count,
    })
}
