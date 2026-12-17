//! Pre-fold and receipt swarm transport locator-form, piece-geometry, and commitment-scheme slot acceptance function over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder sits above [`crate::declaration`] with zero process-boundary dependencies, zero concrete or torrent-engine types, and zero dependency on runtime family error wrappers.
//! It owns the single `transport-port` family acceptance entrypoint `accept_transport_composition`, invoked both during pre-run DAG folding (over `TransportDeclaration`, optional `TransportHolderScope`, `TransportStagePlanParams`, `IdempotencyScopeKind`, per-slot form descriptors, and optional pre-fold DAG slot-lineage provenance with zero runtime payload bytes read and zero side effects) and on receipt ahead of product wrapper decoding (`IC-05`, `SW-01`), returning `TransportAcceptedComposition` or the distinct `TransportCompositionRefusal` directly with no per-function return wrapper.
//!
//! Requirements:
//! - `IC-05`
//! - `SW-01`
//!
//! Architectural surface and owned types:
//! - Bounds and closed identifiers:
//!   - `MIN_PROVENANCE_LINEAGE_ID` (`1_u64`, nonzero floor for pre-fold DAG slot-lineage provenance tokens so zero-initialized `0_u64` sentinels fail closed rather than aliasing a live upstream producer lineage).
//!   - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (reserving `0_u8` outside `ALL` so zero-initialized memory never aliases an admitted variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`):
//!     - `TransportAcceptanceDomain` (`Domain`, `PieceCoverageMode`; spellings `"domain"` and `"piece_coverage_mode"`, wire codes `1_u8` and `2_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as raw text.
//!     - `TransportPieceCoverageMode` (`CompleteObjectExtent`, `IncrementalPieceWindow`; spellings `"complete_object_extent"` and `"incremental_piece_window"`, wire codes `1_u8` and `2_u8`) distinguishing complete-object verified piece coverage (required on `TransportOperationKind::TranslateRootToLocator` so root-to-locator translation runs only over complete verified object extents `SW-01`, and admitted on `TransportOperationKind::StageVerifiedObjectForSeeding`) from resumable incremental piece windows (admitted on `StageVerifiedObjectForSeeding` and refused on `TranslateRootToLocator`).
//!     - Public named two-arm admission return aliases: `TransportAcceptanceDomainAdmissionReturn` (`Result<TransportAcceptanceDomain, TransportCompositionRefusal>`) and `TransportPieceCoverageModeAdmissionReturn` (`Result<TransportPieceCoverageMode, TransportCompositionRefusal>`).
//! - Pre-fold DAG provenance token and per-slot form-descriptor bundles (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from declarations and stage plan parameters with zero runtime payload values:
//!   - `TransportProvenanceToken` (`Copy`, private `lineage_id: u64 >= MIN_PROVENANCE_LINEAGE_ID`, constructed exclusively via `TransportProvenanceToken::try_new(params: TransportProvenanceTokenConstructorParams) -> TransportProvenanceTokenTryNewReturn` over `TransportProvenanceTokenConstructorParams { pub lineage_id: u64 }` where `TransportProvenanceTokenTryNewReturn = Result<TransportProvenanceToken, TransportCompositionRefusal>`, exposing `const fn lineage_id(self) -> u64`).
//!   - `TransportObjectTargetSlotForms { pub target_form: TransportObjectTargetForm, pub deployment_id_form: Option<DeploymentIdFormDescriptor>, pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>, pub object_root_form: MerkleRootForm, pub piece_geometry_form: PieceGeometryForm }` (`Copy`), pairing the `TransportInputSlot::ObjectTarget` descriptor from [`crate::declaration`] with its constituent `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`], `MerkleRootForm` from [`protocol_products::merkle_commitment`], and `PieceGeometryForm` from [`protocol_products::piece_geometry`].
//!   - `TransportVerifiedPiecesSlotForms { pub verified_slice_forms: BTreeSet<MerkleVerifiedSliceForm>, pub coverage_mode: TransportPieceCoverageMode }`, carrying the `BTreeSet` of `MerkleVerifiedSliceForm` descriptors from [`protocol_products::merkle_commitment`] (emitted by upstream declarations in the fold or collected across received slice wrappers before decoding) paired with `TransportPieceCoverageMode`.
//!   - `TransportTargetProvenance { pub deployment_id_lineage: Option<TransportProvenanceToken>, pub parameter_set_digest_lineage: Option<TransportProvenanceToken>, pub root_lineage: TransportProvenanceToken, pub extent_lineage: TransportProvenanceToken, pub geometry_lineage: TransportProvenanceToken }` (`Copy`), `TransportVerifiedPiecesProvenance { pub root_lineage: TransportProvenanceToken, pub extent_lineage: TransportProvenanceToken, pub geometry_lineage: TransportProvenanceToken }` (`Copy`), and `TransportLocatorSetProvenance { pub deployment_id_lineage: Option<TransportProvenanceToken>, pub parameter_set_digest_lineage: Option<TransportProvenanceToken>, pub root_lineage: TransportProvenanceToken }` (`Copy`).
//!   - `TransportDagSlotProvenance { pub target: TransportTargetProvenance, pub outboard_root_lineage: Option<TransportProvenanceToken>, pub verified_pieces: Option<TransportVerifiedPiecesProvenance>, pub swarm_locators: Option<TransportLocatorSetProvenance>, pub candidate_peers_root_lineage: Option<TransportProvenanceToken> }` (`Copy`), supplied as `Some` during pre-fold DAG folding to verify every `TransportSlotRelation` across upstream producer lineages before member construction (`IC-05`), and passed as `None` on pre-decode receipt checks where value-level cross-slot bindings are enforced after decode as runtime value refusals.
//! - Four-slot family acceptance signature and direct computed output record (zero per-function return wrapper):
//!   - `AcceptTransportCompositionDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), fieldless dependency struct supplied explicitly to preserve the standalone four-slot signature while holding zero unused handles because acceptance is pure and deterministic.
//!   - `AcceptTransportCompositionParams { pub declaration: TransportDeclaration, pub holder_scope: Option<TransportHolderScope>, pub stage_plan_params: TransportStagePlanParams, pub execution_scope: IdempotencyScopeKind }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), pairing `TransportDeclaration`, optional least-authority `TransportHolderScope`, and `TransportStagePlanParams` from [`crate::declaration`] with `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`].
//!   - `AcceptTransportCompositionPayload { pub envelope_form: TransportTransferEnvelopeForm, pub object_target: TransportObjectTargetSlotForms, pub outboard_form: Option<MerkleOutboardForm>, pub verified_pieces: Option<TransportVerifiedPiecesSlotForms>, pub swarm_locator_forms: Option<BTreeSet<SwarmLocatorForm>>, pub candidate_peer_forms: Option<BTreeSet<CandidatePeerForm>>, pub dag_provenance: Option<TransportDagSlotProvenance> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Carries the incoming `TransportTransferEnvelopeForm`, `TransportObjectTargetSlotForms`, optional `MerkleOutboardForm` ([`protocol_products::merkle_commitment`]), optional `TransportVerifiedPiecesSlotForms`, optional `BTreeSet<SwarmLocatorForm>` and `BTreeSet<CandidatePeerForm>` ([`protocol_products::swarm_locators`], where `None` canonically represents an unwired or empty optional `CandidatePeers` slot so `Some(BTreeSet::new())` is never silently healed into `None`), and optional `TransportDagSlotProvenance`.
//!   - `TransportAcceptedComposition { pub accepted_member: TransportIdentifier, pub operation_kind: TransportOperationKind, pub execution_scope: IdempotencyScopeKind, pub accepted_envelope_form: TransportTransferEnvelopeForm, pub computed_output_form: TransportVerifiedOutputForm, pub output_field_inheritance: TransportOutputFieldInheritance, pub verification_authority: TransportPieceVerificationAuthority, pub finality_profile: TransportFinalityProfile, pub crash_repetition_policy: TransportCrashRepetitionPolicy, pub post_admission_refusal_capability: TransportPostAdmissionRefusalCapability }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `AcceptTransportCompositionReturn` (`Result<TransportAcceptedComposition, TransportCompositionRefusal>`), `AcceptTransportCompositionFn` (`fn(&AcceptTransportCompositionDeps, AcceptTransportCompositionParams, AcceptTransportCompositionPayload) -> AcceptTransportCompositionReturn`), and `pub fn accept_transport_composition(deps: &AcceptTransportCompositionDeps, params: AcceptTransportCompositionParams, payload: AcceptTransportCompositionPayload) -> AcceptTransportCompositionReturn`.
//! - Uniquely owned thread-safe composition refusal `TransportCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero shared variant prefix or suffix; distinct from `TransportDeclarationError`, runtime `TransportError`, `ConfigurationRefusal`, and `ServiceDeclarationRefusal`):
//!   - Identifier and provenance-token variants: `ZeroProvenanceLineageId`, `UnknownIdentifierName { domain: TransportAcceptanceDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: TransportAcceptanceDomain, wire_code: u8 }`.
//!   - Execution-scope and holder-scope variants: `UnsupportedExecutionScope { member: TransportIdentifier, execution_scope: IdempotencyScopeKind, finality_profile: TransportFinalityProfile }`, `HolderScopeDisallowsOperation { member: TransportIdentifier, capability_field: TransportCapabilityField, operation_kind: TransportOperationKind }`, `HolderScopeDisallowsObjectKind { member: TransportIdentifier, capability_field: TransportCapabilityField, object_kind: TransportObjectKind }`, `HolderScopeDisallowsLocatorKind { member: TransportIdentifier, capability_field: TransportCapabilityField, locator_kind: SwarmLocatorKind }`, and `HolderScopeDisallowsPeerDialPolicy { member: TransportIdentifier, capability_field: TransportCapabilityField, peer_dial_policy: CandidatePeerPolicy }`.
//!   - Member-declaration capability variants:
//!     `ObjectKindNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, object_kind: TransportObjectKind }`, `CommitmentSchemeNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, commitment_scheme_id: CommitmentSchemeId }`, `MerkleCodecNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, merkle_codec_kind: MerkleCodecKind }`, `PieceGeometryFormNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, geometry_form: PieceGeometryForm }`,
//!     `LocatorKindNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, locator_kind: SwarmLocatorKind }`, `SwarmCodecNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, swarm_codec_kind: SwarmCodecKind }`, and `PeerDialPolicyNotAcceptedByMember { member: TransportIdentifier, capability_field: TransportCapabilityField, peer_dial_policy: CandidatePeerPolicy }`.
//!   - Envelope and `ObjectTarget` slot variants:
//!     `EnvelopeFormMismatch { member: TransportIdentifier, expected_form: TransportTransferEnvelopeForm, actual_form: TransportTransferEnvelopeForm }`, `ObjectTargetFormMismatch { member: TransportIdentifier, expected_form: TransportObjectTargetForm, actual_form: TransportObjectTargetForm }`, `TargetDeploymentIdFormMismatch { member: TransportIdentifier, object_kind: TransportObjectKind, expected_form: Option<DeploymentIdFormDescriptor>, actual_form: Option<DeploymentIdFormDescriptor> }`,
//!     `TargetParameterSetDigestFormMismatch { member: TransportIdentifier, object_kind: TransportObjectKind, expected_form: Option<ParameterSetDigestFormDescriptor>, actual_form: Option<ParameterSetDigestFormDescriptor> }`, `TargetMerkleRootFormMismatch { member: TransportIdentifier, expected_role: MerkleObjectRole, expected_form: MerkleRootForm, actual_form: MerkleRootForm }`, and `TargetPieceGeometryFormMismatch { member: TransportIdentifier, expected_form: PieceGeometryForm, actual_form: PieceGeometryForm }`.
//!   - Input-slot presence, form-descriptor, and coverage variants:
//!     `MissingRequiredInputSlot { member: TransportIdentifier, operation_kind: TransportOperationKind, slot: TransportInputSlot }`, `UnexpectedInputSlotForOperation { member: TransportIdentifier, operation_kind: TransportOperationKind, slot: TransportInputSlot }`, `EmptySlotFormDescriptorSet { member: TransportIdentifier, slot: TransportInputSlot }`, `OutboardFormMismatch { member: TransportIdentifier, relation: TransportSlotRelation, expected_form: MerkleOutboardForm, actual_form: MerkleOutboardForm }`,
//!     `VerifiedSliceFormMismatch { member: TransportIdentifier, relation: TransportSlotRelation, expected_form: MerkleVerifiedSliceForm, actual_form: MerkleVerifiedSliceForm }`, `IncompletePieceCoverageForTranslation { member: TransportIdentifier, relation: TransportSlotRelation, actual_coverage: TransportPieceCoverageMode }`, `SwarmLocatorFormMismatch { member: TransportIdentifier, relation: TransportSlotRelation, expected_scope: SwarmLocatorScope, expected_form: SwarmLocatorForm, actual_form: SwarmLocatorForm }`, `UnfilteredCandidatePeerFormForbidden { member: TransportIdentifier, actual_form: CandidatePeerForm }`, and `CandidatePeerFormMismatch { member: TransportIdentifier, relation: TransportSlotRelation, expected_form: CandidatePeerForm, actual_form: CandidatePeerForm }`.
//!   - Pre-fold DAG provenance variants: `TargetIdentityProvenanceShapeMismatch { member: TransportIdentifier, object_kind: TransportObjectKind }`, `MissingSlotProvenance { member: TransportIdentifier, slot: TransportInputSlot }`, `UnexpectedSlotProvenance { member: TransportIdentifier, operation_kind: TransportOperationKind, slot: TransportInputSlot }`, and `SlotProvenanceRelationViolation { member: TransportIdentifier, relation: TransportSlotRelation, slot: TransportInputSlot }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for `AcceptTransportCompositionDeps`, `TransportProvenanceTokenConstructorParams`, `TransportProvenanceToken`, `TransportObjectTargetSlotForms`, `TransportVerifiedPiecesSlotForms`, `TransportTargetProvenance`, `TransportVerifiedPiecesProvenance`, `TransportLocatorSetProvenance`, `TransportDagSlotProvenance`, `AcceptTransportCompositionParams`, `AcceptTransportCompositionPayload`, and `TransportAcceptedComposition`, defaulting to a mutually consistent `AcquireVerifiedPieces` `DeploymentCiphertext` `CtMerkle512_4kV1` `BitTorrentV1` `LocalNetworkAdmitted` `StageExecution` composition with aligned `Some(TransportDagSlotProvenance)`.
//!
//! Branches (closed identifier projections and boundary admissions on `TransportAcceptanceDomain` and `TransportPieceCoverageMode`):
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING`: Condition: any closed variant of `TransportAcceptanceDomain` (`Domain`, `PieceCoverageMode`) or `TransportPieceCoverageMode` (`CompleteObjectExtent`, `IncrementalPieceWindow`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"domain"`, `"piece_coverage_mode"`, `"complete_object_extent"`, `"incremental_piece_window"`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `TransportAcceptanceDomain` or `TransportPieceCoverageMode` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8` and `2_u8`, reserving `0_u8` outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals a spelling in `TransportAcceptanceDomain::ALL` or `TransportPieceCoverageMode::ALL` under `try_from_name` or `TryFrom<&str>`.
//!   Decision: total spelling comparison across `ALL` locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice under `try_from_name` or `TryFrom<&str>`.
//!   Decision: spelling scan exhausts `ALL` without match and refuses unrecognized text fail-closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(TransportCompositionRefusal::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` wire code of a variant in `TransportAcceptanceDomain::ALL` or `TransportPieceCoverageMode::ALL` under `try_from_wire_code` or `TryFrom<u8>`.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (`0_u8` or `> 2_u8`).
//!   Decision: wire-code check refuses zero-initialized and out-of-range codes fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(TransportCompositionRefusal::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`TransportProvenanceToken::try_new` and `TransportProvenanceToken::lineage_id`):
//! - `BRANCH-PROVENANCE-TOKEN-REFUSE-ZERO`: Condition: `params.lineage_id < MIN_PROVENANCE_LINEAGE_ID` (`0_u64`).
//!   Decision: refuses zero-initialized lineage identifier before constructing a DAG provenance token.
//!   Dependency: none.
//!   Outcome: returns `Err(TransportCompositionRefusal::ZeroProvenanceLineageId)`.
//! - `BRANCH-PROVENANCE-TOKEN-VALID`: Condition: `params.lineage_id >= MIN_PROVENANCE_LINEAGE_ID`.
//!   Decision: constructs `TransportProvenanceToken` storing private `lineage_id`, and `lineage_id(self)` reads the stored nonzero `u64`.
//!   Dependency: none.
//!   Outcome: `try_new` returns `Ok(TransportProvenanceToken)` and `lineage_id` returns `u64`.
//!
//! Branches (`TransportCompositionRefusal::fmt` for `std::fmt::Display` and `TransportCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `TransportCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`<Identifier>::name`) and closed form-descriptor metadata with zero raw secret bytes.
//!   Dependency: `<Identifier>::name` across `TransportAcceptanceDomain`, `TransportPieceCoverageMode`, [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: `std::error::Error::source` is queried on any `TransportCompositionRefusal` variant.
//!   Decision: exhaustive `match` confirms every composition refusal originates in `acceptance` with zero wrapped member or decoding error.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `TransportAcceptanceDomain`, `TransportPieceCoverageMode`, `TransportProvenanceToken`, per-slot form and provenance bundles, `AcceptTransportCompositionDeps`, `AcceptTransportCompositionParams`, `AcceptTransportCompositionPayload`, and `TransportAcceptedComposition`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers, provenance tokens, slot bundles, and acceptance structs are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed-set variant strictly in declaration and ascending `wire_code` order matching `ALL`, and orders parameter-bearing records lexicographically by declared field order.
//!   Dependency: `Ord::cmp` and `<Identifier>::wire_code`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`accept_transport_composition`):
//! - `BRANCH-ACCEPT-UNSUPPORTED-EXECUTION-SCOPE`: Condition: `params.execution_scope` is `IdempotencyScopeKind::SagaRun`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer`.
//!   Decision: exhaustive `match` over `IdempotencyScopeKind` refuses run-level and irreversible saga compensation/finalization scopes because `TransportFinalityProfile::NonIrreversible` (`TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow`) admits only `StageExecution` and `InnerFamilyCall`, while durable holding-reason custody and compensation live in `seed-host-port`.
//!   Dependency: `TransportDeclaration::identifier`, `TransportDeclaration::finality_profile` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::UnsupportedExecutionScope { member, execution_scope: params.execution_scope, finality_profile })`.
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-OPERATION-DISALLOWED`: Condition: `params.execution_scope` is `StageExecution` or `InnerFamilyCall`, `params.holder_scope` is `Some(scope)`, and `!scope.allowed_operations().contains(&params.stage_plan_params.operation_kind())`.
//!   Decision: enforces holder least-authority operation scoping before member capability or slot checks.
//!   Dependency: `TransportHolderScope::allowed_operations`, `TransportStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::HolderScopeDisallowsOperation { member, capability_field: TransportCapabilityField::AllowedOperations, operation_kind })`.
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-OBJECT-KIND-DISALLOWED`: Condition: `params.holder_scope` is `Some(scope)`, `scope` permits `operation_kind`, and `!scope.allowed_object_kinds().contains(&params.stage_plan_params.target_form().object_kind)`.
//!   Decision: enforces holder least-authority object-kind scoping (`DeploymentCiphertext`, `HeaderSidecar`, `RootScopedCiphertext`).
//!   Dependency: `TransportHolderScope::allowed_object_kinds`, `TransportStagePlanParams::target_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::HolderScopeDisallowsObjectKind { member, capability_field: TransportCapabilityField::AllowedObjectKinds, object_kind })`.
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-LOCATOR-KIND-DISALLOWED`: Condition: `params.holder_scope` is `Some(scope)`, `scope` permits `operation_kind` and `object_kind`, and `!scope.allowed_locator_kinds().contains(&params.stage_plan_params.locator_kind())`.
//!   Decision: enforces holder least-authority locator-kind scoping (`BitTorrentV1`, `MerkleStreamNative`).
//!   Dependency: `TransportHolderScope::allowed_locator_kinds`, `TransportStagePlanParams::locator_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::HolderScopeDisallowsLocatorKind { member, capability_field: TransportCapabilityField::AllowedLocatorKinds, locator_kind })`.
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-PEER-POLICY-DISALLOWED`: Condition: `params.holder_scope` is `Some(scope)`, `scope` permits `operation_kind`, `object_kind`, and `locator_kind`, `params.stage_plan_params.peer_dial_policy()` is `Some(policy)`, and `!scope.allowed_peer_dial_policies().contains(&policy)`.
//!   Decision: enforces holder least-authority peer-dial reachability scoping (`LocalNetworkAdmitted` versus `GlobalUnicastAdmitted`).
//!   Dependency: `TransportHolderScope::allowed_peer_dial_policies`, `TransportStagePlanParams::peer_dial_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::HolderScopeDisallowsPeerDialPolicy { member, capability_field: TransportCapabilityField::AllowedPeerDialPolicies, peer_dial_policy: policy })`.
//! - `BRANCH-ACCEPT-MEMBER-OBJECT-KIND-REFUSED`: Condition: execution scope and any `holder_scope` pass, and `!params.declaration.accepted_object_kinds().contains(&target_form.object_kind)`.
//!   Decision: refuses object kinds outside the selected member's `accepted_object_kinds` declaration (`IC-05`).
//!   Dependency: `TransportDeclaration::accepted_object_kinds` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::ObjectKindNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedObjectKinds, object_kind: target_form.object_kind })`.
//! - `BRANCH-ACCEPT-MEMBER-COMMITMENT-SCHEME-REFUSED`: Condition: `accepted_object_kinds` admits `target_form.object_kind`, and `!params.declaration.accepted_commitment_schemes().contains(&target_form.commitment_scheme_id)`.
//!   Decision: refuses Option C1 `CommitmentSchemeId` variants (`CtMerkle512_4kV1` or `Blake3Bao1k`) outside the selected member's `accepted_commitment_schemes` declaration (`IC-05`, `SW-01`).
//!   Dependency: `TransportDeclaration::accepted_commitment_schemes` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::CommitmentSchemeNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedCommitmentSchemes, commitment_scheme_id: target_form.commitment_scheme_id })`.
//! - `BRANCH-ACCEPT-MEMBER-MERKLE-CODEC-REFUSED`: Condition: `accepted_commitment_schemes` admits `target_form.commitment_scheme_id`, and `!params.declaration.accepted_merkle_codecs().contains(&target_form.merkle_codec_kind)`.
//!   Decision: refuses `MerkleCodecKind` (`FieldFrame` or `EvmAbi`) outside the selected member's `accepted_merkle_codecs` declaration (`IC-05`).
//!   Dependency: `TransportDeclaration::accepted_merkle_codecs` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::MerkleCodecNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedMerkleCodecs, merkle_codec_kind: target_form.merkle_codec_kind })`.
//! - `BRANCH-ACCEPT-MEMBER-GEOMETRY-FORM-REFUSED`: Condition: `accepted_merkle_codecs` admits `target_form.merkle_codec_kind`, and `!params.declaration.accepted_geometry_forms().contains(&target_form.geometry_form)`.
//!   Decision: refuses `PieceGeometryForm` counter-layout, extent-width, or wire-encoding forms outside the selected member's `accepted_geometry_forms` declaration (`IC-05`).
//!   Dependency: `TransportDeclaration::accepted_geometry_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::PieceGeometryFormNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedGeometryForms, geometry_form: target_form.geometry_form })`.
//! - `BRANCH-ACCEPT-MEMBER-LOCATOR-KIND-REFUSED`: Condition: `accepted_geometry_forms` admits `target_form.geometry_form`, and `!params.declaration.accepted_locator_kinds().contains(&params.stage_plan_params.locator_kind())`.
//!   Decision: refuses transport locator kinds (such as reserved `SwarmLocatorKind::MerkleStreamNative` against an adapter declaring solely `SwarmLocatorKind::BitTorrentV1`) before member construction or side effects (`IC-05`, `SW-01`).
//!   Dependency: `TransportDeclaration::accepted_locator_kinds`, `TransportStagePlanParams::locator_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::LocatorKindNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedLocatorKinds, locator_kind })`.
//! - `BRANCH-ACCEPT-MEMBER-SWARM-CODEC-REFUSED`: Condition: `accepted_locator_kinds` admits `locator_kind`, and `!params.declaration.accepted_swarm_codecs().contains(&params.stage_plan_params.swarm_codec_kind())`.
//!   Decision: refuses `SwarmCodecKind` (`FieldFrame` or `EvmAbi`) outside the selected member's `accepted_swarm_codecs` declaration (`IC-05`).
//!   Dependency: `TransportDeclaration::accepted_swarm_codecs`, `TransportStagePlanParams::swarm_codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::SwarmCodecNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedSwarmCodecs, swarm_codec_kind })`.
//! - `BRANCH-ACCEPT-MEMBER-PEER-POLICY-REFUSED`: Condition: `accepted_swarm_codecs` admits `swarm_codec_kind`, `params.stage_plan_params.peer_dial_policy()` is `Some(policy)`, and `!params.declaration.accepted_peer_dial_policies().contains(&policy)`.
//!   Decision: refuses `CandidatePeerPolicy` outside the selected member's `accepted_peer_dial_policies` declaration (`IC-05`).
//!   Dependency: `TransportDeclaration::accepted_peer_dial_policies`, `TransportStagePlanParams::peer_dial_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::PeerDialPolicyNotAcceptedByMember { member, capability_field: TransportCapabilityField::AcceptedPeerDialPolicies, peer_dial_policy: policy })`.
//! - `BRANCH-ACCEPT-ENVELOPE-FORM-MISMATCH`: Condition: member declaration admits all stage plan parameters, and `payload.envelope_form != params.stage_plan_params.expected_input_form()`.
//!   Decision: refuses incoming `TransportTransferEnvelopeForm` disagreeing with `stage_plan_params.expected_input_form()` before slot or receipt decoding (`IC-05`, `SW-01`).
//!   Dependency: `TransportStagePlanParams::expected_input_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::EnvelopeFormMismatch { member, expected_form, actual_form: payload.envelope_form })`.
//! - `BRANCH-ACCEPT-OBJECT-TARGET-FORM-MISMATCH`: Condition: `payload.envelope_form` matches `expected_input_form`, and `payload.object_target.target_form != target_form`.
//!   Decision: refuses `ObjectTarget` slot whose composite `TransportObjectTargetForm` disagrees with `stage_plan_params.target_form()`.
//!   Dependency: `TransportStagePlanParams::target_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::ObjectTargetFormMismatch { member, expected_form: target_form, actual_form: payload.object_target.target_form })`.
//! - `BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH`: Condition: `payload.object_target.target_form == target_form`, and `payload.object_target.deployment_id_form != target_form.deployment_id_form()` or `payload.object_target.parameter_set_digest_form != target_form.parameter_set_digest_form()`.
//!   Decision: enforces exact constituent `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` presence/absence per `TransportObjectKind` (`DeploymentCiphertext`, `HeaderSidecar`, `RootScopedCiphertext`).
//!   Dependency: `TransportObjectTargetForm::deployment_id_form`, `TransportObjectTargetForm::parameter_set_digest_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::TargetDeploymentIdFormMismatch { .. })` or `Err(TransportCompositionRefusal::TargetParameterSetDigestFormMismatch { .. })`.
//! - `BRANCH-ACCEPT-TARGET-ROOT-OR-GEOMETRY-FORM-MISMATCH`: Condition: `ObjectTarget` identity descriptors match, and `payload.object_target.object_root_form != target_form.merkle_root_form()` or `payload.object_target.piece_geometry_form != target_form.geometry_form`.
//!   Decision: enforces `MerkleObjectRole` (`Ciphertext` or `Sidecar`, excluding `Plaintext` and `ClaimSet` roots from swarm transport `SW-01`), `CommitmentSchemeId`, and `MerkleCodecKind` parity on `MerkleRootForm` alongside exact `PieceGeometryForm` parity.
//!   Dependency: `TransportObjectKind::merkle_object_role`, `TransportObjectTargetForm::merkle_root_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::TargetMerkleRootFormMismatch { .. })` or `Err(TransportCompositionRefusal::TargetPieceGeometryFormMismatch { .. })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-SLOT`: Condition: `ObjectTarget` passes, and a slot required by `operation_kind` is `None` (`outboard_form` or `verified_pieces` on `TranslateRootToLocator` or `StageVerifiedObjectForSeeding`; `swarm_locator_forms` on `AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`).
//!   Decision: exhaustive `match` over `TransportOperationKind` refuses missing required input slots before decoding (`IC-05`).
//!   Dependency: `TransportStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::MissingRequiredInputSlot { member, operation_kind, slot })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SLOT-FOR-OPERATION`: Condition: `ObjectTarget` passes, and a slot forbidden on `operation_kind` is `Some(_)` (`outboard_form` or `verified_pieces` on `AcquireVerifiedPieces`; `swarm_locator_forms` or `candidate_peer_forms` on `TranslateRootToLocator`).
//!   Decision: exhaustive `match` over `TransportOperationKind` refuses extraneous unwired slots for the selected operation (`IC-05`).
//!   Dependency: `TransportStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::UnexpectedInputSlotForOperation { member, operation_kind, slot })`.
//! - `BRANCH-ACCEPT-EMPTY-SLOT-DESCRIPTOR-SET`: Condition: `verified_pieces` is `Some(vp)` with `vp.verified_slice_forms.is_empty()`, `swarm_locator_forms` is `Some(set)` with `set.is_empty()`, or `candidate_peer_forms` is `Some(set)` with `set.is_empty()`.
//!   Decision: refuses empty `BTreeSet` form-descriptor sets so required slots carry at least one form and optional `CandidatePeers` uses `None` rather than silently equating `Some(BTreeSet::new())` with `None`.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(TransportCompositionRefusal::EmptySlotFormDescriptorSet { member, slot })`.
//! - `BRANCH-ACCEPT-OUTBOARD-FORM-MISMATCH`: Condition: on `TranslateRootToLocator` or `StageVerifiedObjectForSeeding`, `payload.outboard_form` is `Some(actual_form)` and `actual_form != target_form.merkle_outboard_form()`.
//!   Decision: enforces `TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot` across `MerkleObjectRole` (`Ciphertext` or `Sidecar`), Option C1 `CommitmentSchemeId`, and `MerkleCodecKind` (`IC-05`, `SW-01`).
//!   Dependency: `TransportObjectTargetForm::merkle_outboard_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::OutboardFormMismatch { member, relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot, expected_form: target_form.merkle_outboard_form(), actual_form })`.
//! - `BRANCH-ACCEPT-VERIFIED-SLICE-FORM-OR-COVERAGE-REFUSAL`: Condition: on `TranslateRootToLocator` or `StageVerifiedObjectForSeeding`, any `actual_form` in `vp.verified_slice_forms` (iterated in ascending `BTreeSet` `Ord` order) differs from `target_form.merkle_verified_slice_form()`, or on `TranslateRootToLocator` `vp.coverage_mode == TransportPieceCoverageMode::IncrementalPieceWindow`.
//!   Decision: enforces `TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent` on every `MerkleVerifiedSliceForm` and enforces `TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans` by requiring `CompleteObjectExtent` on `TranslateRootToLocator` while admitting both `CompleteObjectExtent` and `IncrementalPieceWindow` on `StageVerifiedObjectForSeeding` (`IC-05`, `SW-01`).
//!   Dependency: `TransportObjectTargetForm::merkle_verified_slice_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::VerifiedSliceFormMismatch { .. })` or `Err(TransportCompositionRefusal::IncompletePieceCoverageForTranslation { .. })`.
//! - `BRANCH-ACCEPT-SWARM-LOCATOR-FORM-MISMATCH`: Condition: on `AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`, any `actual_form` in `swarm_locator_forms` (iterated in ascending `BTreeSet` `Ord` order) differs from `expected_input_form.locator_form()`.
//!   Decision: enforces `TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot` across `SwarmLocatorScope` (`target_form.object_kind.locator_scope()`), `SwarmLocatorKind`, `CommitmentSchemeId`, and `SwarmCodecKind` (`IC-05`, `SW-01`).
//!   Dependency: `TransportTransferEnvelopeForm::locator_form`, `TransportObjectKind::locator_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::SwarmLocatorFormMismatch { member, relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot, expected_scope: target_form.object_kind.locator_scope(), expected_form: expected_input_form.locator_form(), actual_form })`.
//! - `BRANCH-ACCEPT-CANDIDATE-PEER-UNFILTERED-OR-FORM-MISMATCH`: Condition: on `AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding` with `payload.candidate_peer_forms == Some(peer_forms)`, any `actual_form` in `peer_forms` (iterated in ascending `BTreeSet` `Ord` order) has `actual_form.policy() == CandidatePeerPolicy::ObservedUnfiltered` or differs from `expected_peer_form` (`expected_input_form.candidate_peer_form()`).
//!   Decision: blocks bogon-permissive `ObservedUnfiltered` discovery forms at the transport dialing boundary and enforces `TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot` across `CandidatePeerPolicy`, `CommitmentSchemeId`, and `SwarmCodecKind` (`IC-05`, `SW-01`).
//!   Dependency: `CandidatePeerForm::policy` from [`protocol_products::swarm_locators`], `TransportTransferEnvelopeForm::candidate_peer_form` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportCompositionRefusal::UnfilteredCandidatePeerFormForbidden { member, actual_form })` or `Err(TransportCompositionRefusal::CandidatePeerFormMismatch { member, relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot, expected_form: expected_peer_form, actual_form })`.
//! - `BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL`: Condition: all slot form descriptors pass, `payload.dag_provenance` is `Some(provenance)`, and `provenance.target` violates the identity-lineage presence required by `target_form.object_kind`, omits provenance for a present input slot (`outboard_root_lineage`, `verified_pieces`, `swarm_locators`, or `candidate_peers_root_lineage`), or supplies provenance for an absent input slot.
//!   Decision: exhaustive `match` over `TransportObjectKind` and `TransportOperationKind` enforces exact pre-fold DAG provenance shape parity with the wired input slots (`IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch { .. })`, `Err(TransportCompositionRefusal::MissingSlotProvenance { .. })`, or `Err(TransportCompositionRefusal::UnexpectedSlotProvenance { .. })`.
//! - `BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION`: Condition: `payload.dag_provenance` is `Some(provenance)` with valid slot provenance presence, and `outboard_root_lineage` differs from `target.root_lineage`, `verified_pieces` disagrees with `(target.root_lineage, target.extent_lineage)` or `target.geometry_lineage`, `swarm_locators` disagrees with `(target.root_lineage, target.deployment_id_lineage, target.parameter_set_digest_lineage)`, or `candidate_peers_root_lineage` differs from `target.root_lineage`.
//!   Decision: refuses incompatible cross-slot DAG lineages before any member construction or side effect, naming the violated `TransportSlotRelation` and `TransportInputSlot` (`IC-05`, `SW-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(TransportCompositionRefusal::SlotProvenanceRelationViolation { member, relation, slot })`.
//! - `BRANCH-ACCEPT-COMPOSITION-ADMITTED`: Condition: `execution_scope` is `StageExecution` or `InnerFamilyCall`, any `holder_scope` permits the stage plan parameters, `declaration` accepts every stage plan parameter, all slot presence and form-descriptor checks succeed, and `dag_provenance` is either `None` (receipt check before decode) or `Some(provenance)` satisfying all cross-slot lineage relations.
//!   Decision: deterministically computes `computed_output_form = params.stage_plan_params.computed_output_form()` and `output_field_inheritance = computed_output_form.field_inheritance()` without reading runtime payload bytes and constructs `TransportAcceptedComposition` with `declaration`'s verification authority, finality profile, crash-repetition policy, and post-admission refusal capability (`IC-05`, `SW-01`).
//!   Dependency: `TransportStagePlanParams::expected_input_form`, `TransportStagePlanParams::computed_output_form`, `TransportVerifiedOutputForm::field_inheritance`, `TransportDeclaration::verification_authority`, `TransportDeclaration::finality_profile`, `TransportDeclaration::crash_repetition_policy`, `TransportDeclaration::post_admission_refusal_capability` from [`crate::declaration`].
//!   Outcome: returns `Ok(TransportAcceptedComposition)`.

mod identifiers;
mod interface;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
mod slot_and_provenance_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_provenance_and_admitted;
#[cfg(test)]
mod test_refusal_fmt;
#[cfg(test)]
mod test_scope_and_capabilities;
#[cfg(test)]
mod test_slots_and_provenance;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    TransportCapabilityField, TransportDeclaration, TransportHolderScope, TransportIdentifier,
    TransportObjectTargetForm, TransportStagePlanParams,
};

use self::interface::InternalAcceptanceCheckReturn;
use self::slot_and_provenance_checks::{check_dag_provenance, check_operation_slots};

pub use self::interface::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionFn, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, AcceptTransportCompositionReturn, MIN_PROVENANCE_LINEAGE_ID,
    TransportAcceptanceDomain, TransportAcceptanceDomainAdmissionReturn,
    TransportAcceptedComposition, TransportCompositionRefusal, TransportDagSlotProvenance,
    TransportLocatorSetProvenance, TransportObjectTargetSlotForms, TransportPieceCoverageMode,
    TransportPieceCoverageModeAdmissionReturn, TransportProvenanceToken,
    TransportProvenanceTokenConstructorParams, TransportProvenanceTokenTryNewReturn,
    TransportTargetProvenance, TransportVerifiedPiecesProvenance, TransportVerifiedPiecesSlotForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcceptTransportCompositionDepsOverrides, AcceptTransportCompositionParamsOverrides,
    AcceptTransportCompositionPayloadOverrides, TransportAcceptedCompositionOverrides,
    TransportDagSlotProvenanceOverrides, TransportLocatorSetProvenanceOverrides,
    TransportObjectTargetSlotFormsOverrides, TransportProvenanceTokenConstructorParamsOverrides,
    TransportProvenanceTokenOverrides, TransportTargetProvenanceOverrides,
    TransportVerifiedPiecesProvenanceOverrides, TransportVerifiedPiecesSlotFormsOverrides,
    build_accept_transport_composition_deps, build_accept_transport_composition_params,
    build_accept_transport_composition_payload, build_transport_accepted_composition,
    build_transport_dag_slot_provenance, build_transport_locator_set_provenance,
    build_transport_object_target_slot_forms, build_transport_provenance_token,
    build_transport_provenance_token_constructor_params, build_transport_target_provenance,
    build_transport_verified_pieces_provenance, build_transport_verified_pieces_slot_forms,
    mock_accept_transport_composition,
};

fn check_holder_scope(
    member: TransportIdentifier,
    holder_scope: &TransportHolderScope,
    stage_plan_params: TransportStagePlanParams,
) -> InternalAcceptanceCheckReturn {
    let operation_kind = stage_plan_params.operation_kind();
    if !holder_scope.allowed_operations().contains(&operation_kind) {
        return Err(TransportCompositionRefusal::HolderScopeDisallowsOperation {
            member,
            capability_field: TransportCapabilityField::AllowedOperations,
            operation_kind,
        });
    }
    let object_kind = stage_plan_params.target_form().object_kind;
    if !holder_scope.allowed_object_kinds().contains(&object_kind) {
        return Err(
            TransportCompositionRefusal::HolderScopeDisallowsObjectKind {
                member,
                capability_field: TransportCapabilityField::AllowedObjectKinds,
                object_kind,
            },
        );
    }
    let locator_kind = stage_plan_params.locator_kind();
    if !holder_scope.allowed_locator_kinds().contains(&locator_kind) {
        return Err(
            TransportCompositionRefusal::HolderScopeDisallowsLocatorKind {
                member,
                capability_field: TransportCapabilityField::AllowedLocatorKinds,
                locator_kind,
            },
        );
    }
    if let Some(policy) = stage_plan_params.peer_dial_policy()
        && !holder_scope.allowed_peer_dial_policies().contains(&policy)
    {
        return Err(
            TransportCompositionRefusal::HolderScopeDisallowsPeerDialPolicy {
                member,
                capability_field: TransportCapabilityField::AllowedPeerDialPolicies,
                peer_dial_policy: policy,
            },
        );
    }
    Ok(())
}

fn check_member_capabilities(
    declaration: &TransportDeclaration,
    stage_plan_params: TransportStagePlanParams,
) -> InternalAcceptanceCheckReturn {
    let member = declaration.identifier();
    let target_form = stage_plan_params.target_form();
    if !declaration
        .accepted_object_kinds()
        .contains(&target_form.object_kind)
    {
        return Err(TransportCompositionRefusal::ObjectKindNotAcceptedByMember {
            member,
            capability_field: TransportCapabilityField::AcceptedObjectKinds,
            object_kind: target_form.object_kind,
        });
    }
    if !declaration
        .accepted_commitment_schemes()
        .contains(&target_form.commitment_scheme_id)
    {
        return Err(
            TransportCompositionRefusal::CommitmentSchemeNotAcceptedByMember {
                member,
                capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
                commitment_scheme_id: target_form.commitment_scheme_id,
            },
        );
    }
    if !declaration
        .accepted_merkle_codecs()
        .contains(&target_form.merkle_codec_kind)
    {
        return Err(
            TransportCompositionRefusal::MerkleCodecNotAcceptedByMember {
                member,
                capability_field: TransportCapabilityField::AcceptedMerkleCodecs,
                merkle_codec_kind: target_form.merkle_codec_kind,
            },
        );
    }
    if !declaration
        .accepted_geometry_forms()
        .contains(&target_form.geometry_form)
    {
        return Err(
            TransportCompositionRefusal::PieceGeometryFormNotAcceptedByMember {
                member,
                capability_field: TransportCapabilityField::AcceptedGeometryForms,
                geometry_form: target_form.geometry_form,
            },
        );
    }
    let locator_kind = stage_plan_params.locator_kind();
    if !declaration.accepted_locator_kinds().contains(&locator_kind) {
        return Err(
            TransportCompositionRefusal::LocatorKindNotAcceptedByMember {
                member,
                capability_field: TransportCapabilityField::AcceptedLocatorKinds,
                locator_kind,
            },
        );
    }
    let swarm_codec_kind = stage_plan_params.swarm_codec_kind();
    if !declaration
        .accepted_swarm_codecs()
        .contains(&swarm_codec_kind)
    {
        return Err(TransportCompositionRefusal::SwarmCodecNotAcceptedByMember {
            member,
            capability_field: TransportCapabilityField::AcceptedSwarmCodecs,
            swarm_codec_kind,
        });
    }
    if let Some(policy) = stage_plan_params.peer_dial_policy()
        && !declaration.accepted_peer_dial_policies().contains(&policy)
    {
        return Err(
            TransportCompositionRefusal::PeerDialPolicyNotAcceptedByMember {
                member,
                capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
                peer_dial_policy: policy,
            },
        );
    }
    Ok(())
}

fn check_object_target_slot(
    member: TransportIdentifier,
    expected_target_form: TransportObjectTargetForm,
    object_target: TransportObjectTargetSlotForms,
) -> InternalAcceptanceCheckReturn {
    if object_target.target_form != expected_target_form {
        return Err(TransportCompositionRefusal::ObjectTargetFormMismatch {
            member,
            expected_form: expected_target_form,
            actual_form: object_target.target_form,
        });
    }
    let expected_deployment_id_form = expected_target_form.deployment_id_form();
    if object_target.deployment_id_form != expected_deployment_id_form {
        return Err(
            TransportCompositionRefusal::TargetDeploymentIdFormMismatch {
                member,
                object_kind: expected_target_form.object_kind,
                expected_form: expected_deployment_id_form,
                actual_form: object_target.deployment_id_form,
            },
        );
    }
    let expected_parameter_set_digest_form = expected_target_form.parameter_set_digest_form();
    if object_target.parameter_set_digest_form != expected_parameter_set_digest_form {
        return Err(
            TransportCompositionRefusal::TargetParameterSetDigestFormMismatch {
                member,
                object_kind: expected_target_form.object_kind,
                expected_form: expected_parameter_set_digest_form,
                actual_form: object_target.parameter_set_digest_form,
            },
        );
    }
    let expected_root_form = expected_target_form.merkle_root_form();
    if object_target.object_root_form != expected_root_form {
        return Err(TransportCompositionRefusal::TargetMerkleRootFormMismatch {
            member,
            expected_role: expected_target_form.object_kind.merkle_object_role(),
            expected_form: expected_root_form,
            actual_form: object_target.object_root_form,
        });
    }
    if object_target.piece_geometry_form != expected_target_form.geometry_form {
        return Err(
            TransportCompositionRefusal::TargetPieceGeometryFormMismatch {
                member,
                expected_form: expected_target_form.geometry_form,
                actual_form: object_target.piece_geometry_form,
            },
        );
    }
    Ok(())
}

/// Validates execution scope, optional holder least-authority scope, member-declaration capabilities, transfer-envelope and per-slot form descriptors, and optional pre-fold DAG slot-lineage provenance with zero runtime payload bytes read (`IC-05`, `SW-01`).
pub fn accept_transport_composition(
    deps: &AcceptTransportCompositionDeps,
    params: AcceptTransportCompositionParams,
    payload: AcceptTransportCompositionPayload,
) -> AcceptTransportCompositionReturn {
    let _ = deps;
    let member = params.declaration.identifier();
    let finality_profile = params.declaration.finality_profile();
    match params.execution_scope {
        IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => {}
        IdempotencyScopeKind::SagaRun
        | IdempotencyScopeKind::SagaCompensation
        | IdempotencyScopeKind::SagaFinalizer => {
            return Err(TransportCompositionRefusal::UnsupportedExecutionScope {
                member,
                execution_scope: params.execution_scope,
                finality_profile,
            });
        }
    }
    if let Some(ref holder_scope) = params.holder_scope {
        check_holder_scope(member, holder_scope, params.stage_plan_params)?;
    }
    check_member_capabilities(&params.declaration, params.stage_plan_params)?;

    let expected_input_form = params.stage_plan_params.expected_input_form();
    if payload.envelope_form != expected_input_form {
        return Err(TransportCompositionRefusal::EnvelopeFormMismatch {
            member,
            expected_form: expected_input_form,
            actual_form: payload.envelope_form,
        });
    }
    let target_form = params.stage_plan_params.target_form();
    check_object_target_slot(member, target_form, payload.object_target)?;
    check_operation_slots(member, params.stage_plan_params, &payload)?;
    if let Some(provenance) = payload.dag_provenance {
        check_dag_provenance(member, params.stage_plan_params, &payload, provenance)?;
    }

    let computed_output_form = params.stage_plan_params.computed_output_form();
    let output_field_inheritance = computed_output_form.field_inheritance();
    Ok(TransportAcceptedComposition {
        accepted_member: member,
        operation_kind: params.stage_plan_params.operation_kind(),
        execution_scope: params.execution_scope,
        accepted_envelope_form: expected_input_form,
        computed_output_form,
        output_field_inheritance,
        verification_authority: params.declaration.verification_authority(),
        finality_profile,
        crash_repetition_policy: params.declaration.crash_repetition_policy(),
        post_admission_refusal_capability: params.declaration.post_admission_refusal_capability(),
    })
}
