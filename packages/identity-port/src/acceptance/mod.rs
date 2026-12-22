//! Identity authority-mode, key-commitment, and DID-anchor form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port acceptance folder owns the sole pre-run and receipt-time form acceptance function `admit_identity_composition` for the non-irreversible in-process `identity-port` family, evaluating a static `IdentityMemberDeclaration` from [`crate::declaration`], the stage's `IdentityPlanParams`, and the closed `IdentityInputSlotForms` descriptors without reading runtime payload values, performing I/O, or branching on `IdentityIdentifier`.
//! Pre-fold DAG composition calls `admit_identity_composition` against declared slot forms and stage plan parameters to compute deterministic `IdentityOutputSlotForms` with explicit `IdentityOutputFormInheritance` provenance, and concretes call it again on receipt against `IdentityPortInput::input_slot_forms()` ahead of payload receipt decoding; any mismatch returns the distinct pre-run `IdentityCompositionRefusal` error directly with zero per-function return wrapper, zero side effects, and zero concrete or vendor leakage.
//! Cross-references to [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`] hold by structural contract because `IdentityMemberDeclaration` binds non-irreversible empty `SingleUseFormDescriptor` consumption and `IW-01` custody-protected capability-layer separation, while `IdentityCallPayload` binds `StageIdempotencyKey` without a `ResumeByKey` arm.
//!
//! Requirements:
//! - `IC-05`
//! - `IW-01`
//! - `IW-03`
//! - `PC-01`
//! - `PC-02`
//! - `S42`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across `IdentityCompositionRefusal` variants and zero concrete or vendor types):
//! - Four-slot acceptance signature types and primary function:
//!   - `IdentityAcceptanceDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because form acceptance is a pure deterministic check over declarations, plan parameters, and closed form descriptors with zero injected ports or side effects).
//!   - `IdentityAcceptanceParams<'a> { pub declaration: &'a IdentityMemberDeclaration, pub plan_params: IdentityPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, borrowing `IdentityMemberDeclaration` from [`crate::declaration`] so pre-fold DAG admission and receipt checks inspect static member declarations without cloning declaration sets).
//!   - `IdentityAcceptancePayload { pub input_slot_forms: IdentityInputSlotForms }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, carrying the closed per-operation slot-form bundle from [`crate::declaration`] with zero runtime payload bytes).
//!   - `pub type IdentityAcceptanceReturn = Result<IdentityOutputSlotForms, IdentityCompositionRefusal>;` (returning `IdentityOutputSlotForms` from [`crate::declaration`] or `IdentityCompositionRefusal` directly with no per-function return wrapper).
//!   - `pub type IdentityAcceptanceFn = for<'a> fn(&IdentityAcceptanceDeps, IdentityAcceptanceParams<'a>, IdentityAcceptancePayload) -> IdentityAcceptanceReturn;` and `pub fn admit_identity_composition(deps: &IdentityAcceptanceDeps, params: IdentityAcceptanceParams<'_>, payload: IdentityAcceptancePayload) -> IdentityAcceptanceReturn`:
//!     - Evaluates every check strictly against `declaration`, `plan_params`, and `input_slot_forms` without inspecting `declaration.identifier()`, so adding a further `identity-port` concrete member changes no acceptance logic.
//! - Distinct pre-run composition refusal error `IdentityCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, separate from `IdentityError` and `IdentityDeclarationError`, carrying exclusively closed typed identifiers and boolean plan flags with zero raw strings or secrets):
//!   - Stage-wide precondition variants: `OperationSlotMismatch { plan_operation: IdentityOperationKind, input_operation: IdentityOperationKind }`, `AuthorityPostureMismatch { declaration_posture: DeploymentAuthorityPosture, plan_posture: DeploymentAuthorityPosture }`, `UnsupportedOperation { operation: IdentityOperationKind }`, `UnacceptedChainForms { chain_forms: SuiteChainFormsIdentifier }`, and `LaunchStageHandshakeDisallowedOnChainPq`.
//!   - Required slot-relation and `IW-01` layer-separation variants: `MissingRequiredSlotRelation { relation: IdentitySlotRelation }` and `DistinctLayerKeysRequiredByDeclaration`.
//!   - Publisher-authority, principal, handshake, PQ-anchor, and DID-anchor refusal variants: `UnacceptedPublisherBindingForm { binding_form: PublisherAuthorityBindingFormDescriptor }`, `BindingFormChainMismatch { expected_chain: SuiteChainFormsIdentifier, binding_form: PublisherAuthorityBindingFormDescriptor }`, `UnacceptedPrincipalForm { principal_form: PrincipalIdFormDescriptor }`, `PrincipalFormChainMismatch { chain_forms: SuiteChainFormsIdentifier, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`, `UnacceptedHandshakeForm { handshake_form: HandshakeKeyCommitmentFormDescriptor }`, `LaunchStageHandshakeNotPermitted { chain_forms: SuiteChainFormsIdentifier, allow_launch_stage_ed25519_handshake: bool }`, `UnacceptedPqAnchorForm { pq_anchor_form: PqKeyCommitmentFormDescriptor }`, and `UnacceptedDidAnchorForm { did_anchor_form: DidDocumentAnchorFormDescriptor }`.
//!   - Recipient-envelope, PoP, and replay-keying refusal variants: `UnacceptedEnvelopePublicKeyForm { envelope_public_key_form: EnvelopePublicKeyFormDescriptor }`, `UnacceptedPopStatementForm { pop_statement_form: PopStatementFormDescriptor }`, `EnvelopeAndPopAlgebraMismatch { envelope_algebra: EnvelopeAlgebraIdentifier, pop_algebra: EnvelopeAlgebraIdentifier }`, and `UnacceptedReplayKeyingMode { replay_keying_mode: ReplayKeyingModeIdentifier }`.
//!   - Zero-maintainer escrow refusal variants: `UnacceptedEscrowForm { escrow_form: EscrowIdentityCommitmentFormDescriptor }` and `UnacceptedUpstreamAttestationPresence { upstream_attestation_presence: UpstreamAttestationPresence }`.
//!   - DID-anchor record refusal variants: `DidRecordFormChainMismatch { expected_chain: SuiteChainFormsIdentifier, did_record_form: DidAnchorRecordFormDescriptor }` and `DidRecordAnchorFormMismatch { did_record_form: DidAnchorRecordFormDescriptor, actual_did_anchor_form: DidDocumentAnchorFormDescriptor }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs (`#[derive(Default)]`) and builders: `IdentityAcceptanceDepsOverrides` and `build_identity_acceptance_deps`, `IdentityAcceptanceParamsOverrides` (`plan_params: Option<IdentityPlanParams>`) and `build_identity_acceptance_params<'a>(declaration: &'a IdentityMemberDeclaration, overrides: IdentityAcceptanceParamsOverrides) -> IdentityAcceptanceParams<'a>` (taking borrowed `declaration` as its leading handed parameter ahead of `overrides`), and `IdentityAcceptancePayloadOverrides` (`input_slot_forms: Option<IdentityInputSlotForms>`) and `build_identity_acceptance_payload`.
//!   - Standalone function mock `mock_admit_identity_composition(_deps: &IdentityAcceptanceDeps, _params: IdentityAcceptanceParams<'_>, _payload: IdentityAcceptancePayload) -> IdentityAcceptanceReturn` matching `IdentityAcceptanceFn` with zero extra parameters and returning a valid default `IdentityOutputSlotForms::PublisherBound`.
//!
//! Branches (`admit_identity_composition` — stage-wide declaration, plan-parameter, and operation preconditions):
//! - `BRANCH-OPERATION-SLOT-MISMATCH`: Condition: `payload.input_slot_forms.operation() != params.plan_params.operation`. Decision: checks that the supplied `IdentityInputSlotForms` variant matches the planned `IdentityOperationKind` ahead of posture or slot admission so mismatched operation envelopes fail closed immediately. Dependency: `IdentityInputSlotForms::operation` from [`crate::declaration`]. Outcome: returns `Err(IdentityCompositionRefusal::OperationSlotMismatch { plan_operation: params.plan_params.operation, input_operation: payload.input_slot_forms.operation() })`.
//! - `BRANCH-AUTHORITY-POSTURE-MISMATCH`: Condition: `params.declaration.authority_posture() != params.plan_params.authority_posture`. Decision: compares declared and planned `DeploymentAuthorityPosture` without branching on `IdentityIdentifier`, isolating `ExplicitPublisher` from zero-maintainer `FirstFinderEscrow` stages (`IC-05`, `PC-01`, `PC-02`). Dependency: `IdentityMemberDeclaration::authority_posture` from [`crate::declaration`]. Outcome: returns `Err(IdentityCompositionRefusal::AuthorityPostureMismatch { declaration_posture: params.declaration.authority_posture(), plan_posture: params.plan_params.authority_posture })`.
//! - `BRANCH-UNSUPPORTED-OPERATION`: Condition: `!params.declaration.supported_operations().contains(&params.plan_params.operation)`. Decision: verifies the member declaration admits the planned `IdentityOperationKind`. Dependency: `IdentityMemberDeclaration::supported_operations` from [`crate::declaration`]. Outcome: returns `Err(IdentityCompositionRefusal::UnsupportedOperation { operation: params.plan_params.operation })`.
//! - `BRANCH-UNACCEPTED-CHAIN-FORMS`: Condition: `!params.declaration.accepted_chain_forms().contains(&params.plan_params.chain_forms)`. Decision: verifies the member declaration admits the planned `SuiteChainFormsIdentifier` (`Evm` or `ChainPq`) from [`protocol_products::compatibility_suite`]. Dependency: `IdentityMemberDeclaration::accepted_chain_forms` from [`crate::declaration`]. Outcome: returns `Err(IdentityCompositionRefusal::UnacceptedChainForms { chain_forms: params.plan_params.chain_forms })`.
//! - `BRANCH-LAUNCH-STAGE-HANDSHAKE-DISALLOWED-ON-CHAIN-PQ`: Condition: `params.plan_params.chain_forms == SuiteChainFormsIdentifier::ChainPq && params.plan_params.allow_launch_stage_ed25519_handshake`. Decision: refuses incoherent `Chain_PQ` plan parameters enabling classical launch-stage `Ed25519` handshakes before any operation-specific check (`IW-03`, `S42`). Dependency: none. Outcome: returns `Err(IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq)`.
//!
//! Branches (`admit_identity_composition` — `IdentityOperationKind::BindPublisherAuthority` / `IdentityInputSlotForms::PublisherBinding`):
//! - `BRANCH-PUBLISHER-BINDING-RELATIONS-OR-LAYER-POLICY-REFUSAL`: Condition: `params.declaration.required_slot_relations()` omits `ChainFormsMatchesPrincipalWidth`, `EnvelopeKeyMatchesPopAlgebra`, or `DidProfileForbidsPrivateKeyAndMixedMethods`; or `params.plan_params.require_distinct_layer_keys` is `true` while `DistinctCapabilityLayersBound` is absent; or `params.plan_params.require_distinct_layer_keys` is `false` while `DistinctCapabilityLayersBound` is present.
//!   Decision: enforces mandatory publisher cross-slot relations (`IC-05`) and `IW-01` distinct capability-layer key-separation agreement between plan parameters and member declaration before checking individual slot forms.
//!   Dependency: `IdentityMemberDeclaration::required_slot_relations` from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::MissingRequiredSlotRelation { relation })` or `Err(IdentityCompositionRefusal::DistinctLayerKeysRequiredByDeclaration)`.
//! - `BRANCH-PUBLISHER-BINDING-FORM-OR-PRINCIPAL-REFUSAL`: Condition: `binding_form` is absent from `declaration.accepted_publisher_binding_forms()`, `binding_form.chain_forms() != plan_params.chain_forms`, `principal_form` is absent from `declaration.accepted_principal_forms()`, or `principal_form != plan_params.chain_forms.principal_form()`.
//!   Decision: enforces publisher binding-form admission and exact `Base` `20 B` (`EvmBytes20`) vs `Chain_PQ` `64 B` (`ProtocolBytes64`) principal-width matching (`IC-05`, `PC-01`, `S42`).
//!   Dependency: `IdentityMemberDeclaration::accepted_publisher_binding_forms`, `IdentityMemberDeclaration::accepted_principal_forms`, and `PublisherAuthorityBindingFormDescriptor::chain_forms` from [`crate::declaration`], plus `SuiteChainFormsIdentifier::principal_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::UnacceptedPublisherBindingForm { binding_form })`, `Err(IdentityCompositionRefusal::BindingFormChainMismatch { expected_chain: plan_params.chain_forms, binding_form })`, `Err(IdentityCompositionRefusal::UnacceptedPrincipalForm { principal_form })`, or `Err(IdentityCompositionRefusal::PrincipalFormChainMismatch { chain_forms: plan_params.chain_forms, expected_principal_form: plan_params.chain_forms.principal_form(), actual_principal_form: principal_form })`.
//! - `BRANCH-PUBLISHER-BINDING-KEY-COMMITMENT-OR-DID-REFUSAL`: Condition: `handshake_form` is absent from `declaration.accepted_handshake_forms()` (refusing `AnySchemeSigner` fail-closed), `handshake_form == HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake` while `binding_form.requires_post_quantum_or_hybrid_handshake()` or `!plan_params.allow_launch_stage_ed25519_handshake`, `pq_anchor_form` is absent from `declaration.accepted_pq_anchor_forms()`, or `did_anchor_form` is absent from `declaration.accepted_did_anchor_forms()`.
//!   Decision: enforces post-quantum/hybrid vs admitted launch-stage handshake bounds, Day-1 `ML-DSA-87` `pq_key_commitment` form admission, and `W3C CID v1.0` / `RFC 9964` `AKP` (`priv` forbidden) or `Multikey` DID-anchor form admission (`IW-03`, `PC-01`, `S42`).
//!   Dependency: `IdentityMemberDeclaration::accepted_handshake_forms`, `IdentityMemberDeclaration::accepted_pq_anchor_forms`, `IdentityMemberDeclaration::accepted_did_anchor_forms`, and `PublisherAuthorityBindingFormDescriptor::requires_post_quantum_or_hybrid_handshake` from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::UnacceptedHandshakeForm { handshake_form })`, `Err(IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted { chain_forms: plan_params.chain_forms, allow_launch_stage_ed25519_handshake: plan_params.allow_launch_stage_ed25519_handshake })`, `Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm { pq_anchor_form })`, or `Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm { did_anchor_form })`.
//! - `BRANCH-PUBLISHER-BINDING-ENVELOPE-POP-OR-REPLAY-REFUSAL`: Condition: `envelope_public_key_form` is absent from `declaration.accepted_envelope_public_key_forms()` (refusing `Q17g` pairwise forms fail-closed), `pop_statement_form` is absent from `declaration.accepted_pop_statement_forms()`, `envelope_public_key_form.envelope_algebra() != pop_statement_form.envelope_algebra()`, or `replay_keying_mode` is absent from `declaration.accepted_replay_keying_modes()`.
//!   Decision: enforces recipient-delivery-only envelope key and PoP admission, cross-slot `EnvelopeKeyMatchesPopAlgebra` equality, and explicit-nonce `ReplayKeyingModeIdentifier` admission (`IW-01`, `IW-03`, `IC-05`, `S42`).
//!   Dependency: `IdentityMemberDeclaration::accepted_envelope_public_key_forms`, `IdentityMemberDeclaration::accepted_pop_statement_forms`, and `IdentityMemberDeclaration::accepted_replay_keying_modes` from [`crate::declaration`], plus `EnvelopePublicKeyFormDescriptor::envelope_algebra` and `PopStatementFormDescriptor::envelope_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm { envelope_public_key_form })`, `Err(IdentityCompositionRefusal::UnacceptedPopStatementForm { pop_statement_form })`, `Err(IdentityCompositionRefusal::EnvelopeAndPopAlgebraMismatch { envelope_algebra: envelope_public_key_form.envelope_algebra(), pop_algebra: pop_statement_form.envelope_algebra() })`, or `Err(IdentityCompositionRefusal::UnacceptedReplayKeyingMode { replay_keying_mode })`.
//! - `BRANCH-PUBLISHER-BINDING-ADMITTED`: Condition: all stage-wide preconditions, required publisher relations, `IW-01` distinct-layer policy, binding/principal/handshake/PQ-anchor/DID-anchor/envelope/PoP/replay admissions, and cross-slot relations succeed for `IdentityInputSlotForms::PublisherBinding`.
//!   Decision: emits `IdentityOutputSlotForms::PublisherBound` carrying `binding_form` and the deterministic `BTreeSet<IdentityOutputFormInheritance>` mapping `(BoundPrincipal, Principal)`, `(HandshakeBinding, HandshakeCommitment)`, `(PostQuantumAnchor, PostQuantumAnchor)`, `(DidProfile, DidDocument)`, `(RecipientEnvelope, EnvelopePublicKey)`, and `(RecipientEnvelope, PopStatement)`.
//!   Dependency: none beyond the verified slot descriptors.
//!   Outcome: returns `Ok(IdentityOutputSlotForms::PublisherBound { binding_form, inherited_properties })`.
//!
//! Branches (`admit_identity_composition` — `IdentityOperationKind::CommitZeroMaintainerEscrow` / `IdentityInputSlotForms::EscrowCommitment`):
//! - `BRANCH-ESCROW-COMMITMENT-RELATION-OR-FORM-REFUSAL`: Condition: `params.declaration.required_slot_relations()` omits `EscrowForbidsMaintainerCommitmentAndFinderRights`, `escrow_form` is absent from `declaration.accepted_escrow_forms()`, or `upstream_attestation_presence` is absent from `declaration.accepted_upstream_attestation_presences()`.
//!   Decision: enforces `PC-02` zero-maintainer/zero-finder-rights declaration relation and admits only declared `EscrowIdentityCommitmentFormDescriptor` and `UpstreamAttestationPresence` (`RecordedAbsence` or `SignedSourceStatement`) forms (`IC-05`, `PC-02`, `S42`).
//!   Dependency: `IdentityMemberDeclaration::required_slot_relations`, `IdentityMemberDeclaration::accepted_escrow_forms`, and `IdentityMemberDeclaration::accepted_upstream_attestation_presences` from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::MissingRequiredSlotRelation { relation: IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights })`, `Err(IdentityCompositionRefusal::UnacceptedEscrowForm { escrow_form })`, or `Err(IdentityCompositionRefusal::UnacceptedUpstreamAttestationPresence { upstream_attestation_presence })`.
//! - `BRANCH-ESCROW-COMMITMENT-ADMITTED`: Condition: all stage-wide preconditions, `EscrowForbidsMaintainerCommitmentAndFinderRights`, escrow-form admission, upstream-attestation-presence admission, and exhaustive `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64` checks succeed for `IdentityInputSlotForms::EscrowCommitment`.
//!   Decision: emits `IdentityOutputSlotForms::EscrowCommitted` carrying `escrow_form` and the deterministic `BTreeSet<IdentityOutputFormInheritance>` mapping `(EscrowDeployment, Deployment)`, `(EscrowParameterSet, EscrowParameterSet)`, and `(UpstreamAttestation, UpstreamAttestation)` with zero principal, handshake, DID, or maintainer inheritance (`PC-02`, `S42`).
//!   Dependency: none beyond the verified slot descriptors.
//!   Outcome: returns `Ok(IdentityOutputSlotForms::EscrowCommitted { escrow_form, inherited_properties })`.
//!
//! Branches (`admit_identity_composition` — `IdentityOperationKind::ConstructDidAnchor` / `IdentityInputSlotForms::DidConstruction`):
//! - `BRANCH-DID-CONSTRUCTION-RELATION-OR-FORM-REFUSAL`: Condition: `params.declaration.required_slot_relations()` omits `ChainFormsMatchesPrincipalWidth` or `DidProfileForbidsPrivateKeyAndMixedMethods`; or `did_record_form.chain_forms() != plan_params.chain_forms`; or `did_record_form.did_document_anchor_form() != did_anchor_form`; or `principal_form` is absent from `declaration.accepted_principal_forms()` or differs from `plan_params.chain_forms.principal_form()`; or `did_anchor_form`, `pq_anchor_form`, or `envelope_public_key_form` is absent from its corresponding declaration acceptance set.
//!   Decision: enforces `W3C CID v1.0` / `RFC 9964` `AKP` (`priv` forbidden, non-mixed verification methods) and `ChainTorrentModuleLweEnvelopeKey2026` DID-record coherence across chain forms, `20 B`/`64 B` principal width, DID anchor profile, Day-1 `ML-DSA-87` PQ anchor, and recipient-delivery-only envelope key forms (`IC-05`, `IW-01`, `IW-03`, `S42`).
//!   Dependency: `IdentityMemberDeclaration` getters and `DidAnchorRecordFormDescriptor` projections from [`crate::declaration`], plus `SuiteChainFormsIdentifier::principal_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::MissingRequiredSlotRelation { relation })`, `Err(IdentityCompositionRefusal::DidRecordFormChainMismatch { expected_chain: plan_params.chain_forms, did_record_form })`, `Err(IdentityCompositionRefusal::DidRecordAnchorFormMismatch { did_record_form, actual_did_anchor_form: did_anchor_form })`, `Err(IdentityCompositionRefusal::UnacceptedPrincipalForm { principal_form })`, `Err(IdentityCompositionRefusal::PrincipalFormChainMismatch { chain_forms: plan_params.chain_forms, expected_principal_form: plan_params.chain_forms.principal_form(), actual_principal_form: principal_form })`, `Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm { did_anchor_form })`, `Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm { pq_anchor_form })`, or `Err(IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm { envelope_public_key_form })`.
//! - `BRANCH-DID-CONSTRUCTION-ADMITTED`: Condition: all stage-wide preconditions, required DID relations, record-to-chain/anchor coherence, principal width, DID anchor, PQ anchor, and recipient-delivery envelope form checks succeed for `IdentityInputSlotForms::DidConstruction`.
//!   Decision: emits `IdentityOutputSlotForms::DidConstructed` carrying `did_record_form` and the deterministic `BTreeSet<IdentityOutputFormInheritance>` mapping `(BoundPrincipal, Principal)`, `(DidProfile, DidDocument)`, `(PostQuantumAnchor, PostQuantumAnchor)`, and `(RecipientEnvelope, EnvelopePublicKey)`.
//!   Dependency: none beyond the verified slot descriptors.
//!   Outcome: returns `Ok(IdentityOutputSlotForms::DidConstructed { did_record_form, inherited_properties })`.
//!
//! Branches (`admit_identity_composition` — `IdentityOperationKind::VerifyDidAnchor` / `IdentityInputSlotForms::DidVerification`):
//! - `BRANCH-DID-VERIFICATION-RELATION-OR-FORM-REFUSAL`: Condition: `params.declaration.required_slot_relations()` omits `ChainFormsMatchesPrincipalWidth` or `DidProfileForbidsPrivateKeyAndMixedMethods`; or `did_record_form.chain_forms() != plan_params.chain_forms`; or `did_record_form.did_document_anchor_form()` is absent from `declaration.accepted_did_anchor_forms()`; or `expected_principal_form` is absent from `declaration.accepted_principal_forms()` or differs from `plan_params.chain_forms.principal_form()`.
//!   Decision: enforces DID-record chain and anchor profile admission together with expected principal-width coherence ahead of receipt decoding (`IC-05`, `IW-03`, `S42`).
//!   Dependency: `IdentityMemberDeclaration` getters and `DidAnchorRecordFormDescriptor` projections from [`crate::declaration`], plus `SuiteChainFormsIdentifier::principal_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(IdentityCompositionRefusal::MissingRequiredSlotRelation { relation })`, `Err(IdentityCompositionRefusal::DidRecordFormChainMismatch { expected_chain: plan_params.chain_forms, did_record_form })`, `Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm { did_anchor_form: did_record_form.did_document_anchor_form() })`, `Err(IdentityCompositionRefusal::UnacceptedPrincipalForm { principal_form: expected_principal_form })`, or `Err(IdentityCompositionRefusal::PrincipalFormChainMismatch { chain_forms: plan_params.chain_forms, expected_principal_form: plan_params.chain_forms.principal_form(), actual_principal_form: expected_principal_form })`.
//! - `BRANCH-DID-VERIFICATION-ADMITTED`: Condition: all stage-wide preconditions, required DID relations, DID-record chain and anchor admission, and expected principal-width checks succeed for `IdentityInputSlotForms::DidVerification`.
//!   Decision: emits `IdentityOutputSlotForms::DidVerified` carrying `did_record_form` and the deterministic `BTreeSet<IdentityOutputFormInheritance>` mapping `(BoundPrincipal, Principal)` and `(DidProfile, DidDocument)`.
//!   Dependency: none beyond the verified slot descriptors.
//!   Outcome: returns `Ok(IdentityOutputSlotForms::DidVerified { did_record_form, inherited_properties })`.
//!
//! Branches (`IdentityCompositionRefusal::fmt` for `std::fmt::Display` and `IdentityCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `IdentityCompositionRefusal` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message using only closed identifier `name()` spellings and boolean plan flags (never `Debug` output of identifiers), and `source()` returns `None` on every variant because pre-run composition refusals carry zero wrapped member errors.
//!   Dependency: closed identifier `name()` methods from [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic string or returns `None`.

mod evaluate;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_did_construction;
#[cfg(test)]
mod test_escrow_and_did;
#[cfg(test)]
mod test_publisher_binding;
#[cfg(test)]
mod test_publisher_keys_and_envelope;
#[cfg(test)]
mod test_refusal_display;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;

use crate::declaration::IdentityInputSlotForms;

use self::evaluate::{
    DidConstructionSlotForms, DidVerificationSlotForms, EscrowCommitmentSlotForms,
    PublisherBindingSlotForms, admit_did_construction, admit_did_verification,
    admit_escrow_commitment, admit_publisher_binding,
};
pub use self::interface::{
    IdentityAcceptanceDeps, IdentityAcceptanceFn, IdentityAcceptanceParams,
    IdentityAcceptancePayload, IdentityAcceptanceReturn, IdentityCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityAcceptanceDepsOverrides, IdentityAcceptanceParamsOverrides,
    IdentityAcceptancePayloadOverrides, build_identity_acceptance_deps,
    build_identity_acceptance_params, build_identity_acceptance_payload,
    mock_admit_identity_composition,
};

/// Evaluates `identity-port` stage preconditions, authority posture, cross-slot relations, and closed slot-form descriptors ahead of member construction or receipt decoding without inspecting `declaration.identifier()` or runtime payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-01, IW-03, PC-01, PC-02, S42, BRANCH-PUBLISHER-BINDING-ADMITTED, BRANCH-ESCROW-COMMITMENT-ADMITTED, BRANCH-DID-CONSTRUCTION-ADMITTED, BRANCH-DID-VERIFICATION-ADMITTED
/// // Contract: admit_identity_composition admits valid ExplicitPublisher, FirstFinderEscrow, ConstructDidAnchor, and VerifyDidAnchor compositions strictly from static declarations, plan parameters, and closed form descriptors, emitting deterministic IdentityOutputSlotForms provenance.
/// // Arrange: validated ExplicitPublisher and FirstFinderEscrow declarations plus matching ChainPq plan parameters and input slot-form bundles for all four operations.
/// // Act: invoke admit_identity_composition across PublisherBinding, EscrowCommitment, DidConstruction, and DidVerification.
/// // Assert: each call returns the corresponding Ok(IdentityOutputSlotForms) variant carrying exact inherited_properties provenance.
/// use std::collections::BTreeSet;
///
/// use identity_port::acceptance::{
///     IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
///     admit_identity_composition,
/// };
/// use identity_port::declaration::{
///     DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
///     IdentityDeclarationError, IdentityFinalityMode, IdentityIdentifier, IdentityInputSlotForms,
///     IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
///     IdentityOperationKind, IdentityOutputFormInheritance, IdentityOutputProperty,
///     IdentityOutputSlotForms, IdentityPlanParams, IdentitySlotIdentifier, IdentitySlotRelation,
///     PublisherAuthorityBindingFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
/// };
///
/// // Arrange
/// let publisher_decl = IdentityMemberDeclaration::try_new(IdentityMemberDeclarationConstructorParams {
///     identifier: IdentityIdentifier::PublisherAuthority,
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     supported_operations: BTreeSet::from([
///         IdentityOperationKind::BindPublisherAuthority,
///         IdentityOperationKind::ConstructDidAnchor,
///         IdentityOperationKind::VerifyDidAnchor,
///     ]),
///     accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
///     accepted_principal_forms: BTreeSet::from([PrincipalIdFormDescriptor::ProtocolBytes64]),
///     accepted_publisher_binding_forms: BTreeSet::from([
///         PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///     ]),
///     accepted_handshake_forms: BTreeSet::from([
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     ]),
///     accepted_pq_anchor_forms: BTreeSet::from([PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor]),
///     accepted_did_anchor_forms: BTreeSet::from([
///         DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///     ]),
///     accepted_envelope_public_key_forms: BTreeSet::from([
///         EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///     ]),
///     accepted_pop_statement_forms: BTreeSet::from([
///         PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///     ]),
///     accepted_escrow_forms: BTreeSet::new(),
///     accepted_upstream_attestation_presences: BTreeSet::new(),
///     accepted_replay_keying_modes: BTreeSet::from([ReplayKeyingModeIdentifier::IntentCounter]),
///     required_slot_relations: BTreeSet::from([
///         IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
///         IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
///         IdentitySlotRelation::DistinctCapabilityLayersBound,
///         IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
///     ]),
///     consumed_single_use_forms: BTreeSet::new(),
///     finality_mode: IdentityFinalityMode::NonIrreversible,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let escrow_decl = IdentityMemberDeclaration::try_new(IdentityMemberDeclarationConstructorParams {
///     identifier: IdentityIdentifier::Escrow,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     supported_operations: BTreeSet::from([IdentityOperationKind::CommitZeroMaintainerEscrow]),
///     accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
///     accepted_principal_forms: BTreeSet::from([PrincipalIdFormDescriptor::ProtocolBytes64]),
///     accepted_publisher_binding_forms: BTreeSet::new(),
///     accepted_handshake_forms: BTreeSet::new(),
///     accepted_pq_anchor_forms: BTreeSet::new(),
///     accepted_did_anchor_forms: BTreeSet::new(),
///     accepted_envelope_public_key_forms: BTreeSet::new(),
///     accepted_pop_statement_forms: BTreeSet::new(),
///     accepted_escrow_forms: BTreeSet::from([
///         EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///     ]),
///     accepted_upstream_attestation_presences: BTreeSet::from([
///         UpstreamAttestationPresence::RecordedAbsence,
///     ]),
///     accepted_replay_keying_modes: BTreeSet::new(),
///     required_slot_relations: BTreeSet::from([
///         IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights,
///     ]),
///     consumed_single_use_forms: BTreeSet::new(),
///     finality_mode: IdentityFinalityMode::NonIrreversible,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let deps = IdentityAcceptanceDeps {};
///
/// // Act
/// let pub_out = admit_identity_composition(
///     &deps,
///     IdentityAcceptanceParams {
///         declaration: &publisher_decl,
///         plan_params: IdentityPlanParams {
///             operation: IdentityOperationKind::BindPublisherAuthority,
///             authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             require_distinct_layer_keys: true,
///             allow_launch_stage_ed25519_handshake: false,
///         },
///     },
///     IdentityAcceptancePayload {
///         input_slot_forms: IdentityInputSlotForms::PublisherBinding {
///             binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///             principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///             handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///             envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///             pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///             replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         },
///     },
/// );
/// let escrow_out = admit_identity_composition(
///     &deps,
///     IdentityAcceptanceParams {
///         declaration: &escrow_decl,
///         plan_params: IdentityPlanParams {
///             operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///             authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             require_distinct_layer_keys: true,
///             allow_launch_stage_ed25519_handshake: false,
///         },
///     },
///     IdentityAcceptancePayload {
///         input_slot_forms: IdentityInputSlotForms::EscrowCommitment {
///             escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///             upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
///         },
///     },
/// );
/// let did_construct_out = admit_identity_composition(
///     &deps,
///     IdentityAcceptanceParams {
///         declaration: &publisher_decl,
///         plan_params: IdentityPlanParams {
///             operation: IdentityOperationKind::ConstructDidAnchor,
///             authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             require_distinct_layer_keys: true,
///             allow_launch_stage_ed25519_handshake: false,
///         },
///     },
///     IdentityAcceptancePayload {
///         input_slot_forms: IdentityInputSlotForms::DidConstruction {
///             did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
///             principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///             pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         },
///     },
/// );
/// let did_verify_out = admit_identity_composition(
///     &deps,
///     IdentityAcceptanceParams {
///         declaration: &publisher_decl,
///         plan_params: IdentityPlanParams {
///             operation: IdentityOperationKind::VerifyDidAnchor,
///             authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             require_distinct_layer_keys: true,
///             allow_launch_stage_ed25519_handshake: false,
///         },
///     },
///     IdentityAcceptancePayload {
///         input_slot_forms: IdentityInputSlotForms::DidVerification {
///             did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
///             expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         },
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     pub_out,
///     Ok(IdentityOutputSlotForms::PublisherBound {
///         binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///         inherited_properties: BTreeSet::from([
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::BoundPrincipal,
///                 inherited_from_slot: IdentitySlotIdentifier::Principal,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::HandshakeBinding,
///                 inherited_from_slot: IdentitySlotIdentifier::HandshakeCommitment,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::PostQuantumAnchor,
///                 inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::DidProfile,
///                 inherited_from_slot: IdentitySlotIdentifier::DidDocument,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::RecipientEnvelope,
///                 inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::RecipientEnvelope,
///                 inherited_from_slot: IdentitySlotIdentifier::PopStatement,
///             },
///         ]),
///     })
/// );
/// assert_eq!(
///     escrow_out,
///     Ok(IdentityOutputSlotForms::EscrowCommitted {
///         escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         inherited_properties: BTreeSet::from([
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::EscrowDeployment,
///                 inherited_from_slot: IdentitySlotIdentifier::Deployment,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::EscrowParameterSet,
///                 inherited_from_slot: IdentitySlotIdentifier::EscrowParameterSet,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::UpstreamAttestation,
///                 inherited_from_slot: IdentitySlotIdentifier::UpstreamAttestation,
///             },
///         ]),
///     })
/// );
/// assert_eq!(
///     did_construct_out,
///     Ok(IdentityOutputSlotForms::DidConstructed {
///         did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
///         inherited_properties: BTreeSet::from([
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::BoundPrincipal,
///                 inherited_from_slot: IdentitySlotIdentifier::Principal,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::DidProfile,
///                 inherited_from_slot: IdentitySlotIdentifier::DidDocument,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::PostQuantumAnchor,
///                 inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::RecipientEnvelope,
///                 inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
///             },
///         ]),
///     })
/// );
/// assert_eq!(
///     did_verify_out,
///     Ok(IdentityOutputSlotForms::DidVerified {
///         did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
///         inherited_properties: BTreeSet::from([
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::BoundPrincipal,
///                 inherited_from_slot: IdentitySlotIdentifier::Principal,
///             },
///             IdentityOutputFormInheritance {
///                 output_property: IdentityOutputProperty::DidProfile,
///                 inherited_from_slot: IdentitySlotIdentifier::DidDocument,
///             },
///         ]),
///     })
/// );
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
pub fn admit_identity_composition(
    deps: &IdentityAcceptanceDeps,
    params: IdentityAcceptanceParams<'_>,
    payload: IdentityAcceptancePayload,
) -> IdentityAcceptanceReturn {
    let IdentityAcceptanceDeps {} = *deps;
    let plan_params = params.plan_params;
    let input_operation = payload.input_slot_forms.operation();
    if input_operation != plan_params.operation {
        return Err(IdentityCompositionRefusal::OperationSlotMismatch {
            plan_operation: plan_params.operation,
            input_operation,
        });
    }
    let declaration = params.declaration;
    let declaration_posture = declaration.authority_posture();
    if declaration_posture != plan_params.authority_posture {
        return Err(IdentityCompositionRefusal::AuthorityPostureMismatch {
            declaration_posture,
            plan_posture: plan_params.authority_posture,
        });
    }
    if !declaration
        .supported_operations()
        .contains(&plan_params.operation)
    {
        return Err(IdentityCompositionRefusal::UnsupportedOperation {
            operation: plan_params.operation,
        });
    }
    if !declaration
        .accepted_chain_forms()
        .contains(&plan_params.chain_forms)
    {
        return Err(IdentityCompositionRefusal::UnacceptedChainForms {
            chain_forms: plan_params.chain_forms,
        });
    }
    match plan_params.chain_forms {
        SuiteChainFormsIdentifier::ChainPq if plan_params.allow_launch_stage_ed25519_handshake => {
            return Err(IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq);
        }
        SuiteChainFormsIdentifier::ChainPq | SuiteChainFormsIdentifier::Evm => {}
    }

    match payload.input_slot_forms {
        IdentityInputSlotForms::PublisherBinding {
            binding_form,
            principal_form,
            handshake_form,
            pq_anchor_form,
            did_anchor_form,
            envelope_public_key_form,
            pop_statement_form,
            replay_keying_mode,
        } => admit_publisher_binding(
            declaration,
            plan_params,
            PublisherBindingSlotForms {
                binding_form,
                principal_form,
                handshake_form,
                pq_anchor_form,
                did_anchor_form,
                envelope_public_key_form,
                pop_statement_form,
                replay_keying_mode,
            },
        ),
        IdentityInputSlotForms::EscrowCommitment {
            escrow_form,
            deployment_id_form,
            escrow_parameter_set_form,
            upstream_attestation_presence,
        } => admit_escrow_commitment(
            declaration,
            EscrowCommitmentSlotForms {
                escrow_form,
                deployment_id_form,
                escrow_parameter_set_form,
                upstream_attestation_presence,
            },
        ),
        IdentityInputSlotForms::DidConstruction {
            did_record_form,
            principal_form,
            did_anchor_form,
            pq_anchor_form,
            envelope_public_key_form,
        } => admit_did_construction(
            declaration,
            plan_params,
            DidConstructionSlotForms {
                did_record_form,
                principal_form,
                did_anchor_form,
                pq_anchor_form,
                envelope_public_key_form,
            },
        ),
        IdentityInputSlotForms::DidVerification {
            did_record_form,
            expected_principal_form,
        } => admit_did_verification(
            declaration,
            plan_params,
            DidVerificationSlotForms {
                did_record_form,
                expected_principal_form,
            },
        ),
    }
}

const _: IdentityAcceptanceFn = admit_identity_composition;
