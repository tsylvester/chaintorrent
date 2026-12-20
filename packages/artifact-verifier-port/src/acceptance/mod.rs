//! Artifact-verifier trust-policy, signer-policy, and signature-bundle form acceptance function for pre-run DAG fold admission and pre-decode receipt checking over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`].
//!
//! This pure deterministic folder of `artifact-verifier-port` carries zero process-boundary, clock, entropy, or vendor runtime dependencies and owns the single family acceptance entrypoint (`admit_artifact_verifier_composition`) invoked both during the pre-run DAG fold before non-service-reading member construction and by `artifact-verifier-port/call` and verifier adapters on receipt ahead of product receipt decoding.
//! It validates stage execution scope, host OS/CPU/role/channel compatibility (`IC-02`), mandatory cross-slot binding coverage, signed-bundle and provenance-bundle descriptor pairing (`SI-04`, `S30`), non-revoked trusted-signer scheme satisfiability and optional `ML-DSA-87` rotation-anchor governance (`XA-08`), optional unscoped single-use authorization ticket policy and descriptor bounds, optional pre-fold DAG producer-lineage digests, and deterministic output attestation form emission (`IC-05`) from declarations, plan parameters, and form descriptors alone without reading runtime payload bytes.
//!
//! Requirements:
//! - `IC-05`
//! - `SI-04`
//! - `IC-02`
//! - `XA-08`
//! - `S30`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero per-function return wrapper):
//! - Four-slot acceptance signature, DAG producer-lineage records, and direct two-arm return alias (`IC-05`):
//!   - `ArtifactVerifierAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub struct ArtifactVerifierAcceptanceDeps {}`), fieldless dependency slot preserving the repository's four-slot standalone signature while holding zero unused handles because form acceptance calls zero process-boundary collaborators.
//!   - `ArtifactVerifierAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub declaration: ArtifactVerifierDeclaration` and `pub plan_params: ArtifactVerifierPlanParams` from [`crate::declaration`].
//!   - `ArtifactCrossSlotLineage` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `pub primary_slot_producer_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]` and `pub peer_expected_producer_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]` (reusing `STAGE_IDENTITY_DIGEST_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`]) to compare upstream DAG stage-identity provenance across linked input slots without reading runtime payload values.
//!   - `ArtifactVerifierDagProvenance` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying optional pre-fold cross-slot producer-lineage bindings for the three inter-product relations of `ArtifactVerifierCrossSlotRelation` from [`crate::declaration`] (excluding `BundleTargetMatchesPlanMatrixAndFloor`, which binds `SignedBundle` against `ArtifactVerifierPlanParams` rather than a second product producer so an invalid relation key is unrepresentable):
//!     - `pub bundle_and_provenance_lineage: Option<ArtifactCrossSlotLineage>` (`ProvenanceMatchesBundleDigestAndForm`: `SignedBundle` producer digest vs `ProvenanceBundle` target-bundle producer digest).
//!     - `pub signer_and_bundle_lineage: Option<ArtifactCrossSlotLineage>` (`BundleSignerMatchesHandshakeCommitment`: `SignerKeyCommitment` producer digest vs `SignedBundle` expected-signer producer digest).
//!     - `pub suite_and_provenance_lineage: Option<ArtifactCrossSlotLineage>` (`ProvenanceSuiteMatchesCompatibilitySuite`: `CompatibilitySuite` producer digest vs `ProvenanceBundle` expected-suite producer digest).
//!   - `ArtifactVerifierAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `pub input_forms: ArtifactVerifierInputForms` from [`crate::declaration`], `pub execution_scope: IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], and `pub declared_provenance: Option<ArtifactVerifierDagProvenance>` (`Some` when the pre-run DAG fold supplies upstream producer lineages; `None` on unconstrained external-intake fold stages and on pre-decode receipt checks over `ArtifactVerifierInput::input_forms`).
//!   - `ArtifactVerifierAcceptanceReturn` (`Result<ArtifactVerifierOutputForms, ArtifactVerifierCompositionRefusal>`) and `AdmitArtifactVerifierCompositionFn` (`fn(&ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams, ArtifactVerifierAcceptancePayload) -> ArtifactVerifierAcceptanceReturn`), implemented by `pub fn admit_artifact_verifier_composition(deps: &ArtifactVerifierAcceptanceDeps, params: ArtifactVerifierAcceptanceParams, payload: ArtifactVerifierAcceptancePayload) -> ArtifactVerifierAcceptanceReturn`.
//! - Distinct pre-run and receipt composition refusal types (`IC-05`, `SI-04`, `IC-02`, `XA-08`, `S30`), separate from `ConfigurationRefusal`, `ServiceDeclarationRefusal`, and runtime `ArtifactVerifierError`:
//!   - `ArtifactVerifierCompositionRefusalReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, carrying compact closed-set identifiers, form descriptors, and byte bounds without `64`-byte digest arrays, `Arc`/`Rc` handles, text names, or secret bytes so `Result<ArtifactVerifierOutputForms, ArtifactVerifierCompositionRefusal>` stays compact and `Copy`):
//!     - Stage-scope, platform-matrix, and declaration-relation variants: `DisallowedExecutionScope { execution_scope: IdempotencyScopeKind }`, `UnsupportedTargetOs { target_os: ArtifactTargetOs }`, `UnsupportedTargetArchitecture { target_arch: ArtifactTargetArchitecture }`, `UnsupportedArtifactRole { artifact_role: NativeArtifactRole }`, `UnsupportedUpdateChannel { update_channel: ArtifactUpdateChannel }`, and `MissingRequiredCrossSlotRelation { missing_relation: ArtifactVerifierCrossSlotRelation }`.
//!     - Required slot-form and trusted-signer satisfiability variants: `UnacceptedBundleForm { bundle_form: SignedArtifactBundleFormDescriptor, target_os: ArtifactTargetOs }`, `UnacceptedOrIncompatibleProvenanceForm { bundle_form: SignedArtifactBundleFormDescriptor, provenance_form: ArtifactProvenanceFormDescriptor }`, `UnacceptedSignerCommitmentForm { signer_commitment_form: HandshakeKeyCommitmentFormDescriptor }` (over `HandshakeKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]), and `NoAdmittedTrustedSignerForCommitmentForm { signer_commitment_form: HandshakeKeyCommitmentFormDescriptor }`.
//!     - Optional `RotationAnchor` and `SingleUseTicket` variants: `RotationAnchorPolicyMismatch { policy: RotationAnchorRequirement, actual_form: Option<PqKeyCommitmentFormDescriptor> }`, `UnacceptedRotationAnchorForm { anchor_form: PqKeyCommitmentFormDescriptor }`, `SingleUseTicketPolicyMismatch { policy: SingleUseTicketRequirement, actual_form: Option<SingleUseFormDescriptor> }`, `OutOfBoundsSingleUseTicketForm { ticket_form: SingleUseFormDescriptor, min_bytes: usize, max_bytes: usize }` (over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] and `SecretFormDescriptor` bounds from [`boundary_wrappers::secret_wrapper`]), and `UnacceptedSingleUsePayloadKind { payload_kind: SingleUsePayloadKind }`.
//!     - Pre-fold DAG provenance and output-emission variants: `ZeroDagProvenanceDigest { relation: ArtifactVerifierCrossSlotRelation }`, `DagProvenanceLineageMismatch { relation: ArtifactVerifierCrossSlotRelation }`, and `UnemittedOutputAttestationForm { expected_attestation_form: VerifiedArtifactAttestationFormDescriptor, artifact_role: NativeArtifactRole }`.
//!     - Exposes deterministic projections `pub const fn failed_slot(&self) -> Option<ArtifactVerifierInputSlot>` and `pub const fn violated_relation(&self) -> Option<ArtifactVerifierCrossSlotRelation>` via exhaustive `match` (zero wildcard arms) so callers and receipt-refusal mappers obtain the exact offending slot and relation without storing redundant fields that could disagree with `self`.
//!   - `ArtifactVerifierCompositionRefusalConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub verifier: ArtifactVerifierIdentifier`, `pub reason: ArtifactVerifierCompositionRefusalReason`) and owned refusal struct `ArtifactVerifierCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!     - Holds private `verifier: ArtifactVerifierIdentifier` and private `reason: ArtifactVerifierCompositionRefusalReason`, constructed exclusively via infallible `pub const fn new(params: ArtifactVerifierCompositionRefusalConstructorParams) -> Self` because every `(verifier, reason)` pair is coherent by construction.
//!     - Exposes `pub const fn verifier(&self) -> ArtifactVerifierIdentifier`, `pub const fn reason(&self) -> &ArtifactVerifierCompositionRefusalReason`, `pub const fn failed_slot(&self) -> Option<ArtifactVerifierInputSlot>`, and `pub const fn violated_relation(&self) -> Option<ArtifactVerifierCrossSlotRelation>`, formats secret-free diagnostics via canonical `.name()` spellings and descriptor-only `Display` representations (never `Debug` `{:?}` or raw secret bytes), and returns `None` from `std::error::Error::source`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct (`ArtifactVerifierAcceptanceDepsOverrides`, `build_artifact_verifier_acceptance_deps`, `ArtifactVerifierAcceptanceParamsOverrides`, `build_artifact_verifier_acceptance_params` composing `build_artifact_verifier_declaration` and `build_artifact_verifier_plan_params` from [`crate::declaration`], `ArtifactCrossSlotLineageOverrides`, `build_artifact_cross_slot_lineage`, `ArtifactVerifierDagProvenanceOverrides`, `build_artifact_verifier_dag_provenance`, `ArtifactVerifierAcceptancePayloadOverrides`, `build_artifact_verifier_acceptance_payload`, `ArtifactVerifierCompositionRefusalConstructorParamsOverrides`, `build_artifact_verifier_composition_refusal_constructor_params`, and `build_artifact_verifier_composition_refusal`).
//!   - Standalone function mock `mock_admit_artifact_verifier_composition` implementing `AdmitArtifactVerifierCompositionFn` and returning `Ok(ArtifactVerifierOutputForms { attestation_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation, inheritance: VerifiedAttestationSlotInheritance::canonical() })`.
//!
//! Branches (canonical `Ord` and `BTreeSet` ordering across `ArtifactVerifierAcceptanceDeps`, `ArtifactCrossSlotLineage`, `ArtifactVerifierDagProvenance`, `ArtifactVerifierAcceptancePayload`, `ArtifactVerifierCompositionRefusalReason`, `ArtifactVerifierCompositionRefusalConstructorParams`, and `ArtifactVerifierCompositionRefusal`):
//! - `BRANCH-CLOSED-SET-AND-VALUE-ORDER`: Condition: representative instances of every `ArtifactVerifierCompositionRefusalReason` variant in declared order, two values of one parameterized variant differing in a single field, and distinct instances of `ArtifactVerifierAcceptanceDeps`, `ArtifactCrossSlotLineage`, `ArtifactVerifierDagProvenance`, `ArtifactVerifierAcceptancePayload`, `ArtifactVerifierCompositionRefusalConstructorParams`, and `ArtifactVerifierCompositionRefusal` are compared and inserted into a `BTreeSet`.
//!   Decision: derived `Ord` orders `ArtifactVerifierCompositionRefusalReason` strictly by declared variant order then declared fields and orders composite structs lexicographically by declared fields with zero hand-written `Ord` implementations. Dependency: `Ord::cmp`. Outcome: `BTreeSet` iteration reproduces exact declared variant and field ordering across all ordered types owned by this folder.
//!
//! Branches (`ArtifactVerifierCompositionRefusal::new`, `verifier`, `reason`, `failed_slot`, and `violated_relation`, plus `ArtifactVerifierCompositionRefusalReason::failed_slot` and `ArtifactVerifierCompositionRefusalReason::violated_relation`):
//! - `BRANCH-REFUSAL-SLOT-PROJECTION-INPUT-SLOT`: Condition: `ArtifactVerifierCompositionRefusal::new` wraps a slot-attributable `ArtifactVerifierCompositionRefusalReason` (`UnacceptedBundleForm`, `UnacceptedOrIncompatibleProvenanceForm`, `UnacceptedSignerCommitmentForm`, `NoAdmittedTrustedSignerForCommitmentForm`, `RotationAnchorPolicyMismatch`, `UnacceptedRotationAnchorForm`, `SingleUseTicketPolicyMismatch`, `OutOfBoundsSingleUseTicketForm`, `UnacceptedSingleUsePayloadKind`, `ZeroDagProvenanceDigest`, or `DagProvenanceLineageMismatch` across all four `ArtifactVerifierCrossSlotRelation` variants).
//!   Decision: exhaustive `match` maps `UnacceptedBundleForm` and `BundleTargetMatchesPlanMatrixAndFloor` to `SignedBundle`, `UnacceptedOrIncompatibleProvenanceForm` and `ProvenanceMatchesBundleDigestAndForm` to `ProvenanceBundle`, `ProvenanceSuiteMatchesCompatibilitySuite` to `CompatibilitySuite`, `UnacceptedSignerCommitmentForm`, `NoAdmittedTrustedSignerForCommitmentForm`, and `BundleSignerMatchesHandshakeCommitment` to `SignerKeyCommitment`, rotation-anchor variants to `RotationAnchor`, and single-use ticket variants to `SingleUseTicket`.
//!   Dependency: `ArtifactVerifierCompositionRefusalReason::failed_slot`. Outcome: `verifier()` and `reason()` return the exact constructor inputs and `failed_slot()` returns `Some(ArtifactVerifierInputSlot)` naming the offending slot.
//! - `BRANCH-REFUSAL-SLOT-PROJECTION-STAGE-LEVEL`: Condition: `ArtifactVerifierCompositionRefusal::new` wraps a stage-level `ArtifactVerifierCompositionRefusalReason` (`DisallowedExecutionScope`, `UnsupportedTargetOs`, `UnsupportedTargetArchitecture`, `UnsupportedArtifactRole`, `UnsupportedUpdateChannel`, `MissingRequiredCrossSlotRelation`, or `UnemittedOutputAttestationForm`).
//!   Decision: exhaustive `match` classifies stage-scope, host platform/role/channel matrix, missing required relation, and unemitted output attestation refusals as non-slot-specific. Dependency: `ArtifactVerifierCompositionRefusalReason::failed_slot`. Outcome: `verifier()` and `reason()` return the exact constructor inputs and `failed_slot()` returns `None`.
//! - `BRANCH-REFUSAL-RELATION-PROJECTION-SOME`: Condition: `violated_relation()` is queried on `UnsupportedTargetOs`, `UnsupportedTargetArchitecture`, `UnsupportedArtifactRole`, `UnsupportedUpdateChannel`, `MissingRequiredCrossSlotRelation`, `UnacceptedOrIncompatibleProvenanceForm`, `NoAdmittedTrustedSignerForCommitmentForm`, `ZeroDagProvenanceDigest`, or `DagProvenanceLineageMismatch`.
//!   Decision: exhaustive `match` maps target-matrix variants to `BundleTargetMatchesPlanMatrixAndFloor`, `UnacceptedOrIncompatibleProvenanceForm` to `ProvenanceMatchesBundleDigestAndForm`, `NoAdmittedTrustedSignerForCommitmentForm` to `BundleSignerMatchesHandshakeCommitment`, and relation-carrying variants to their carried `ArtifactVerifierCrossSlotRelation`.
//!   Dependency: `ArtifactVerifierCompositionRefusalReason::violated_relation`. Outcome: returns `Some(ArtifactVerifierCrossSlotRelation)` naming the violated cross-slot relation.
//! - `BRANCH-REFUSAL-RELATION-PROJECTION-NONE`: Condition: `violated_relation()` is queried on `DisallowedExecutionScope`, `UnacceptedBundleForm`, `UnacceptedSignerCommitmentForm`, `RotationAnchorPolicyMismatch`, `UnacceptedRotationAnchorForm`, `SingleUseTicketPolicyMismatch`, `OutOfBoundsSingleUseTicketForm`, `UnacceptedSingleUsePayloadKind`, or `UnemittedOutputAttestationForm`.
//!   Decision: exhaustive `match` identifies single-slot, execution-scope, and output-emission refusals that do not fail a cross-slot relation. Dependency: `ArtifactVerifierCompositionRefusalReason::violated_relation`. Outcome: returns `None`.
//!
//! Branches (`ArtifactVerifierCompositionRefusal::fmt` for `std::fmt::Display` and `ArtifactVerifierCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE-SECRET-FREE`: Condition: any `ArtifactVerifierCompositionRefusal` across all eighteen `ArtifactVerifierCompositionRefusalReason` variants is formatted via `std::fmt::Display` and inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders `self.verifier.name()` alongside the violated identifier or form-descriptor canonical `.name()` spellings (and descriptor-only `Display` on `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], which delegates secret-backed forms to `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]) without `Debug` `{:?}` formatting or raw secret bytes, and reports zero underlying runtime error source.
//!   Dependency: `ArtifactVerifierIdentifier::name`, `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `<ClosedSet>::name` from [`crate::declaration`] and [`protocol_products::key_commitment`], `SingleUsePayloadKind::name` and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free diagnostic message and returns `None` from `std::error::Error::source`.
//!
//! Branches (`admit_artifact_verifier_composition`):
//! - `BRANCH-EXECUTION-SCOPE-REFUSED`: Condition: `payload.execution_scope` is `IdempotencyScopeKind::SagaRun`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer` under `params.declaration.side_effect_declaration()` (`ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck`, `!performs_irreversible_effect()`) and `params.declaration.inner_selection_policy()` (`ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies`).
//!   Decision: exhaustive `match` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] alongside `ArtifactVerifierSideEffectDeclaration` and `ArtifactVerifierInnerSelectionPolicy` refuses run-level, saga-compensation, and saga-finalizer scopes because `artifact-verifier-port` performs no irreversible effect and exposes zero reconciliation or compensation role (`IC-05`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::side_effect_declaration`, `ArtifactVerifierSideEffectDeclaration::performs_irreversible_effect`, `ArtifactVerifierDeclaration::inner_selection_policy`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope { execution_scope: payload.execution_scope }`.
//! - `BRANCH-TARGET-OS-REFUSED`: Condition: `payload.execution_scope` is `IdempotencyScopeKind::StageExecution` or `IdempotencyScopeKind::InnerFamilyCall` (matching `ExecutionIdempotencyScopeKind::StageExecution` or `ExecutionIdempotencyScopeKind::InnerFamilyCall` from [`boundary_wrappers::idempotency_primitives`]), and `!params.declaration.identifier().admits_target_os(params.plan_params.target_os())` or `!params.declaration.accepted_target_oses().contains(&params.plan_params.target_os())`.
//!   Decision: refuses host operating system unsupported by the selected verifier member (`Authenticode` outside `Windows`, `AppleNotarization` outside `Macos`) or excluded from `params.declaration.accepted_target_oses()` (`IC-02`, `IC-05`, `S30`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierIdentifier::admits_target_os`, `ArtifactVerifierDeclaration::accepted_target_oses`, `ArtifactVerifierPlanParams::target_os`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs { target_os: params.plan_params.target_os() }`.
//! - `BRANCH-TARGET-ARCHITECTURE-REFUSED`: Condition: execution scope and target OS are admitted, and `!params.declaration.accepted_target_architectures().contains(&params.plan_params.target_arch())`.
//!   Decision: refuses target CPU binary architecture excluded from `params.declaration.accepted_target_architectures()` (`IC-02`, `IC-05`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_target_architectures`, `ArtifactVerifierPlanParams::target_arch`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture { target_arch: params.plan_params.target_arch() }`.
//! - `BRANCH-ARTIFACT-ROLE-REFUSED`: Condition: execution scope, target OS, and target architecture are admitted, and `!params.declaration.accepted_artifact_roles().contains(&params.plan_params.expected_artifact_role())`.
//!   Decision: refuses expected native artifact role excluded from `params.declaration.accepted_artifact_roles()` (`IC-02`, `IC-05`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_artifact_roles`, `ArtifactVerifierPlanParams::expected_artifact_role`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole { artifact_role: params.plan_params.expected_artifact_role() }`.
//! - `BRANCH-UPDATE-CHANNEL-REFUSED`: Condition: execution scope, target OS, target architecture, and artifact role are admitted, and `!params.declaration.accepted_update_channels().contains(&params.plan_params.required_update_channel())`.
//!   Decision: refuses update or `XA-08` key-rotation rehearsal channel excluded from `params.declaration.accepted_update_channels()` (`IC-02`, `IC-05`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_update_channels`, `ArtifactVerifierPlanParams::required_update_channel`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel { update_channel: params.plan_params.required_update_channel() }`.
//! - `BRANCH-MISSING-REQUIRED-CROSS-SLOT-RELATION`: Condition: execution scope and host platform/role/channel matrix are admitted, and at least one relation in `ArtifactVerifierCrossSlotRelation::ALL` is absent from `params.declaration.required_cross_slot_relations()`.
//!   Decision: scans `ArtifactVerifierCrossSlotRelation::ALL` in canonical ascending order and refuses any member declaration omitting one of the four mandatory pre-execution cross-slot bindings (`IC-05`, `SI-04`, `IC-02`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::required_cross_slot_relations`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation { missing_relation }` naming the first omitted relation in `ArtifactVerifierCrossSlotRelation::ALL`.
//! - `BRANCH-UNACCEPTED-BUNDLE-FORM`: Condition: execution scope, platform/role/channel matrix, and mandatory relations are admitted, and `!params.declaration.accepted_bundle_forms().contains(&payload.input_forms.bundle_form)`, `payload.input_forms.bundle_form.required_verifier() != params.declaration.identifier()`, or `!payload.input_forms.bundle_form.admits_target_os(params.plan_params.target_os())`.
//!   Decision: refuses `SignedBundle` form descriptor ahead of receipt decoding when it belongs to another verifier, is absent from `accepted_bundle_forms()`, or disagrees with `params.plan_params.target_os()` (`IC-05`, `SI-04`, `IC-02`, `S30`).
//!   Dependency: `ArtifactVerifierDeclaration::accepted_bundle_forms`, `ArtifactVerifierDeclaration::identifier`, `SignedArtifactBundleFormDescriptor::required_verifier`, `SignedArtifactBundleFormDescriptor::admits_target_os`, `ArtifactVerifierPlanParams::target_os`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm { bundle_form: payload.input_forms.bundle_form, target_os: params.plan_params.target_os() }`.
//! - `BRANCH-UNACCEPTED-OR-INCOMPATIBLE-PROVENANCE-FORM`: Condition: `payload.input_forms.bundle_form` is accepted, and `!params.declaration.accepted_provenance_forms().contains(&payload.input_forms.provenance_form)` or `payload.input_forms.provenance_form.compatible_bundle_form() != payload.input_forms.bundle_form`.
//!   Decision: refuses `ProvenanceBundle` form descriptor ahead of receipt decoding when absent from `accepted_provenance_forms()` or incompatible with `payload.input_forms.bundle_form` under `ProvenanceMatchesBundleDigestAndForm` (`IC-05`, `SI-04`, `S30`; evaluated in one branch because `ArtifactVerifierDeclaration` restricts every verifier to its unique bundle-and-provenance descriptor pair, making membership failure and `compatible_bundle_form()` mismatch equivalent once `bundle_form` is accepted).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_provenance_forms`, `ArtifactProvenanceFormDescriptor::compatible_bundle_form`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm { bundle_form: payload.input_forms.bundle_form, provenance_form: payload.input_forms.provenance_form }`.
//! - `BRANCH-UNACCEPTED-SIGNER-COMMITMENT-FORM`: Condition: bundle and provenance forms hold, `payload.input_forms.compatibility_suite_form` matches `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] (exhaustively matched without a wildcard arm and guaranteed present in non-empty `params.declaration.accepted_compatibility_suite_forms()` while `CompatibilitySuiteIdFormDescriptor` is a single-variant closed set), and `!params.declaration.accepted_signer_commitment_forms().contains(&payload.input_forms.signer_commitment_form)`.
//!   Decision: refuses `SignerKeyCommitment` form descriptor excluded from `params.declaration.accepted_signer_commitment_forms()` (`IC-05`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_compatibility_suite_forms`, `ArtifactVerifierDeclaration::accepted_signer_commitment_forms`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm { signer_commitment_form: payload.input_forms.signer_commitment_form }`.
//! - `BRANCH-NO-ADMITTED-TRUSTED-SIGNER-FOR-COMMITMENT-FORM`: Condition: `payload.input_forms.signer_commitment_form` is accepted by `params.declaration`, and zero entries `(key_id, rule)` in `params.plan_params.trusted_signers()` simultaneously satisfy `rule.lifecycle_state().is_admitted_in_verified_attestation()` (`Active` or `RetiredHistorical`) and `payload.input_forms.signer_commitment_form.admits_scheme(key_id.scheme_id())`.
//!   Decision: iterates `params.plan_params.trusted_signers()` in deterministic `BTreeMap` order and refuses compositions whose non-revoked trusted signers all use `SignatureSchemeId` variants rejected by `payload.input_forms.signer_commitment_form` (`IC-05`, `XA-08`, `BundleSignerMatchesHandshakeCommitment`; `ArtifactVerifierPlanParams` checks only that at least one non-revoked key exists across all schemes without knowing the upstream `HandshakeKeyCommitmentFormDescriptor`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierPlanParams::trusted_signers`, `SignerKeyTrustRule::lifecycle_state`, `SigningKeyLifecycleState::is_admitted_in_verified_attestation`, `TrustedSignerKeyId::scheme_id`, `HandshakeKeyCommitmentFormDescriptor::admits_scheme` from [`protocol_products::key_commitment`], and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm { signer_commitment_form: payload.input_forms.signer_commitment_form }`.
//! - `BRANCH-ROTATION-ANCHOR-POLICY-REFUSED`: Condition: required slot forms and trusted-signer scheme satisfiability pass, and `!params.plan_params.rotation_anchor_policy().admits_form(payload.input_forms.rotation_anchor_form)`.
//!   Decision: refuses missing or weaker post-quantum `ML-DSA-87` `RotationAnchor` form descriptor (`PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]) violating `params.plan_params.rotation_anchor_policy()` (`IC-05`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierPlanParams::rotation_anchor_policy`, `RotationAnchorRequirement::admits_form`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch { policy: params.plan_params.rotation_anchor_policy(), actual_form: payload.input_forms.rotation_anchor_form }`.
//! - `BRANCH-UNACCEPTED-ROTATION-ANCHOR-FORM`: Condition: `params.plan_params.rotation_anchor_policy().admits_form(payload.input_forms.rotation_anchor_form)` holds with `payload.input_forms.rotation_anchor_form == Some(anchor_form)`, and `!params.declaration.accepted_rotation_anchor_forms().contains(&anchor_form)`.
//!   Decision: refuses present `PqKeyCommitmentFormDescriptor` excluded from `params.declaration.accepted_rotation_anchor_forms()` (`IC-05`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierDeclaration::accepted_rotation_anchor_forms`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm { anchor_form }`.
//! - `BRANCH-SINGLE-USE-TICKET-POLICY-REFUSED`: Condition: `RotationAnchor` checks pass, and `!params.plan_params.single_use_ticket_policy().admits_form(payload.input_forms.single_use_ticket_form)`.
//!   Decision: refuses missing, non-`Unscoped`, or wrong-material `SingleUseTicket` form descriptor violating `params.plan_params.single_use_ticket_policy()` (`IC-05`, `SI-04`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierPlanParams::single_use_ticket_policy`, `SingleUseTicketRequirement::admits_form`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch { policy: params.plan_params.single_use_ticket_policy(), actual_form: payload.input_forms.single_use_ticket_form }`.
//! - `BRANCH-SINGLE-USE-TICKET-BOUNDS-REFUSED`: Condition: `params.plan_params.single_use_ticket_policy().admits_form(payload.input_forms.single_use_ticket_form)` holds with `payload.input_forms.single_use_ticket_form == Some(ticket_form)`, and `ticket_form.declared_byte_length() < MIN_SINGLE_USE_BYTE_LENGTH` or `ticket_form.declared_byte_length() > MAX_SINGLE_USE_BYTE_LENGTH` (matching `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] on `SecretCustodyClass::MemoryOnly` `VerificationSecret` tickets).
//!   Decision: refuses zero-length or ceiling-exceeding `SingleUseFormDescriptor` in pre-fold descriptor space prior to `SingleUseWrapper` construction or receipt decoding (`IC-05`, `SI-04`; `SingleUseFormDescriptor` enum variants carry unvalidated `declared_byte_length` when synthesized as declared forms before wrapper instantiation).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `SingleUseFormDescriptor::declared_byte_length` from [`boundary_wrappers::single_use_wrapper`], and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm { ticket_form, min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH }`.
//! - `BRANCH-UNACCEPTED-SINGLE-USE-PAYLOAD-KIND`: Condition: `payload.input_forms.single_use_ticket_form == Some(ticket_form)` satisfies policy and byte-length bounds, and `!params.declaration.accepted_single_use_payload_kinds().contains(&ticket_form.payload_kind())`.
//!   Decision: refuses `SingleUsePayloadKind` (`Secret` or `Public`) excluded from `params.declaration.accepted_single_use_payload_kinds()` (`IC-05`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `SingleUseFormDescriptor::payload_kind` from [`boundary_wrappers::single_use_wrapper`], `ArtifactVerifierDeclaration::accepted_single_use_payload_kinds`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind { payload_kind: ticket_form.payload_kind() }`.
//! - `BRANCH-DAG-PROVENANCE-ZERO-DIGEST-REFUSED`: Condition: all slot form checks pass, `payload.declared_provenance` is `Some(provenance)`, and any present `ArtifactCrossSlotLineage` (evaluated in canonical `ArtifactVerifierCrossSlotRelation` order: `bundle_and_provenance_lineage` for `ProvenanceMatchesBundleDigestAndForm`, `signer_and_bundle_lineage` for `BundleSignerMatchesHandshakeCommitment`, then `suite_and_provenance_lineage` for `ProvenanceSuiteMatchesCompatibilitySuite`) has `primary_slot_producer_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]` or `peer_expected_producer_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`.
//!   Decision: refuses all-zero `64`-byte DAG stage-identity provenance digests fail-closed so uninitialized producer digests never alias each other (`IC-05`, `SI-04`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier` and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest { relation }`.
//! - `BRANCH-DAG-PROVENANCE-LINEAGE-MISMATCH-REFUSED`: Condition: all slot form checks pass, `payload.declared_provenance` is `Some(provenance)` with non-zero digests across every present `ArtifactCrossSlotLineage`, and at least one present lineage (evaluated in canonical `ArtifactVerifierCrossSlotRelation` order) has `primary_slot_producer_digest != peer_expected_producer_digest`.
//!   Decision: refuses pre-fold DAG wiring in which two slots linked by `ProvenanceMatchesBundleDigestAndForm`, `BundleSignerMatchesHandshakeCommitment`, or `ProvenanceSuiteMatchesCompatibilitySuite` originate from disagreeing upstream producers (`IC-05`, `SI-04`, `XA-08`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier` and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch { relation }`.
//! - `BRANCH-UNEMITTED-OUTPUT-ATTESTATION-FORM`: Condition: all execution-scope, platform/role/channel matrix, mandatory relation, slot form, trusted-signer scheme, and declared DAG provenance checks pass, and `!params.declaration.emitted_attestation_forms().contains(&params.plan_params.expected_output_attestation_form())`.
//!   Decision: computes deterministic output attestation form via `params.plan_params.expected_output_attestation_form()` (`FreshInstallActivation` for `StandaloneExecutable` and `SystemInstaller`, `AtomicUpgradeCutover` for `AtomicUpdatePackage`) and refuses composition when the selected member does not emit that attestation form (`IC-05`, `IC-02`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier`, `ArtifactVerifierPlanParams::expected_output_attestation_form`, `ArtifactVerifierPlanParams::expected_artifact_role`, `ArtifactVerifierDeclaration::emitted_attestation_forms`, and `ArtifactVerifierCompositionRefusal::new`.
//!   Outcome: returns `Err(ArtifactVerifierCompositionRefusal)` with `ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm { expected_attestation_form: params.plan_params.expected_output_attestation_form(), artifact_role: params.plan_params.expected_artifact_role() }`.
//! - `BRANCH-COMPOSITION-ADMITTED`: Condition: `payload.execution_scope` is `StageExecution` or `InnerFamilyCall`, host platform/role/channel matrix and all four `ArtifactVerifierCrossSlotRelation` bindings hold, every required and optional input slot form descriptor and non-revoked trusted-signer scheme check passes, `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] is confirmed in `params.declaration.accepted_compatibility_suite_forms()`, any present `ArtifactVerifierDagProvenance` lineages carry matching non-zero `64`-byte stage-identity digests, and `params.plan_params.expected_output_attestation_form()` is present in `params.declaration.emitted_attestation_forms()` and admits `params.plan_params.expected_artifact_role()`.
//!   Decision: computes deterministic `ArtifactVerifierOutputForms` pairing `params.plan_params.expected_output_attestation_form()` with `params.declaration.output_inheritance()` (`VerifiedAttestationSlotInheritance::canonical()`) without reading or decoding runtime payload bytes (`IC-05`, `SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `ArtifactVerifierPlanParams::expected_output_attestation_form`, `ArtifactVerifierPlanParams::expected_artifact_role`, `VerifiedArtifactAttestationFormDescriptor::admits_artifact_role`, `ArtifactVerifierDeclaration::accepted_compatibility_suite_forms`, `ArtifactVerifierDeclaration::emitted_attestation_forms`, and `ArtifactVerifierDeclaration::output_inheritance`.
//!   Outcome: returns `Ok(ArtifactVerifierOutputForms { attestation_form: params.plan_params.expected_output_attestation_form(), inheritance: params.declaration.output_inheritance() })`.

mod checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_optional_and_admit;
#[cfg(test)]
mod test_provenance_and_admit;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_refusal_projections;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_slot_refusals;

use crate::declaration::ArtifactVerifierOutputForms;

use self::checks::{
    admit_declared_provenance, admit_execution_scope, admit_optional_slot_forms,
    admit_platform_matrix_and_relations, admit_required_slot_forms, make_refusal,
};

pub use self::interface::{
    AdmitArtifactVerifierCompositionFn, ArtifactCrossSlotLineage, ArtifactVerifierAcceptanceDeps,
    ArtifactVerifierAcceptanceParams, ArtifactVerifierAcceptancePayload,
    ArtifactVerifierAcceptanceReturn, ArtifactVerifierCompositionRefusal,
    ArtifactVerifierCompositionRefusalConstructorParams, ArtifactVerifierCompositionRefusalReason,
    ArtifactVerifierDagProvenance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArtifactCrossSlotLineageOverrides, ArtifactVerifierAcceptanceDepsOverrides,
    ArtifactVerifierAcceptanceParamsOverrides, ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierDagProvenanceOverrides, build_artifact_cross_slot_lineage,
    build_artifact_verifier_acceptance_deps, build_artifact_verifier_acceptance_params,
    build_artifact_verifier_acceptance_payload, build_artifact_verifier_composition_refusal,
    build_artifact_verifier_composition_refusal_constructor_params,
    build_artifact_verifier_dag_provenance, mock_admit_artifact_verifier_composition,
};

/// Validates stage execution scope, host platform/role/channel compatibility, mandatory cross-slot relations, slot form descriptors, trusted-signer scheme satisfiability, optional rotation-anchor and single-use ticket policies, and optional pre-fold DAG producer-lineage digests before computing deterministic output attestation forms (`IC-05`, `SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-04, IC-02, XA-08, S30, BRANCH-COMPOSITION-ADMITTED, BRANCH-TARGET-OS-REFUSED
/// // Contract: admit_artifact_verifier_composition admits coherent Sigstore/Linux compositions into FreshInstallActivation and refuses Authenticode on Linux fail-closed.
/// // Arrange: canonical Sigstore and Authenticode member declarations, a Linux/X86_64 StandaloneExecutable plan with an active ML-DSA-87 trusted signer, and matching Sigstore input forms.
/// // Act: invoke admit_artifact_verifier_composition once for Sigstore and once for Authenticode.
/// // Assert: Sigstore returns Ok(FreshInstallActivation) with canonical slot inheritance while Authenticode returns Err(UnsupportedTargetOs { target_os: Linux }).
/// use std::collections::BTreeMap;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
/// use artifact_verifier_port::acceptance::{
///     ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
///     ArtifactVerifierAcceptancePayload, ArtifactVerifierCompositionRefusal,
///     ArtifactVerifierCompositionRefusalConstructorParams,
///     ArtifactVerifierCompositionRefusalReason, admit_artifact_verifier_composition,
/// };
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
///     ArtifactUpdateChannel, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
///     ArtifactVerifierInputForms, ArtifactVerifierOutputForms, ArtifactVerifierPlanParams,
///     ArtifactVerifierPlanParamsConstructorParams, CanonicalMemberDeclarationParams,
///     DowngradeComparisonPolicy, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
///     MAX_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole, RotationAnchorRequirement,
///     SignedArtifactBundleFormDescriptor, SignerKeyTrustRule,
///     SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
///     TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
///     VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
/// };
///
/// // Arrange
/// let signer_key = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: [0x22_u8; 64],
/// })?;
/// let signer_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///     spec: SignerKeyTrustRuleSpec::Active {
///         valid_from_unix_millis: 1_700_000_000_000,
///     },
/// })?;
/// let plan_params = ArtifactVerifierPlanParams::try_new(
///     ArtifactVerifierPlanParamsConstructorParams {
///         target_os: ArtifactTargetOs::Linux,
///         target_arch: ArtifactTargetArchitecture::X86_64,
///         expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
///         required_update_channel: ArtifactUpdateChannel::Stable,
///         installed_version_floor: None,
///         downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
///         rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
///         single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
///         trusted_signers: BTreeMap::from([(signer_key, signer_rule)]),
///         max_artifact_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
///         max_signature_bundle_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
///         max_provenance_payload_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
///     },
/// )?;
/// let payload = ArtifactVerifierAcceptancePayload {
///     input_forms: ArtifactVerifierInputForms {
///         bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///         provenance_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///         compatibility_suite_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         rotation_anchor_form: None,
///         single_use_ticket_form: None,
///     },
///     execution_scope: IdempotencyScopeKind::StageExecution,
///     declared_provenance: None,
/// };
/// let deps = ArtifactVerifierAcceptanceDeps {};
/// let sigstore_decl = ArtifactVerifierDeclaration::from_profile(
///     CanonicalMemberDeclarationParams {
///         identifier: ArtifactVerifierIdentifier::Sigstore,
///     },
/// );
/// let authenticode_decl = ArtifactVerifierDeclaration::from_profile(
///     CanonicalMemberDeclarationParams {
///         identifier: ArtifactVerifierIdentifier::Authenticode,
///     },
/// );
///
/// // Act
/// let admitted = admit_artifact_verifier_composition(
///     &deps,
///     ArtifactVerifierAcceptanceParams {
///         declaration: sigstore_decl,
///         plan_params: plan_params.clone(),
///     },
///     payload,
/// )?;
/// let refused = admit_artifact_verifier_composition(
///     &deps,
///     ArtifactVerifierAcceptanceParams {
///         declaration: authenticode_decl,
///         plan_params,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     admitted,
///     ArtifactVerifierOutputForms {
///         attestation_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
///         inheritance: VerifiedAttestationSlotInheritance::canonical(),
///     }
/// );
/// assert_eq!(
///     refused,
///     Err(ArtifactVerifierCompositionRefusal::new(
///         ArtifactVerifierCompositionRefusalConstructorParams {
///             verifier: ArtifactVerifierIdentifier::Authenticode,
///             reason: ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs {
///                 target_os: ArtifactTargetOs::Linux,
///             },
///         },
///     ))
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_artifact_verifier_composition(
    deps: &ArtifactVerifierAcceptanceDeps,
    params: ArtifactVerifierAcceptanceParams,
    payload: ArtifactVerifierAcceptancePayload,
) -> ArtifactVerifierAcceptanceReturn {
    let ArtifactVerifierAcceptanceDeps {} = *deps;
    let verifier = params.declaration.identifier();

    admit_execution_scope(verifier, &params.declaration, payload.execution_scope)?;
    admit_platform_matrix_and_relations(verifier, &params.declaration, &params.plan_params)?;
    admit_required_slot_forms(
        verifier,
        &params.declaration,
        &params.plan_params,
        &payload.input_forms,
    )?;
    admit_optional_slot_forms(
        verifier,
        &params.declaration,
        &params.plan_params,
        &payload.input_forms,
    )?;
    admit_declared_provenance(verifier, payload.declared_provenance)?;

    let expected_attestation_form = params.plan_params.expected_output_attestation_form();
    let artifact_role = params.plan_params.expected_artifact_role();
    if !params
        .declaration
        .emitted_attestation_forms()
        .contains(&expected_attestation_form)
        || !expected_attestation_form.admits_artifact_role(artifact_role)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                expected_attestation_form,
                artifact_role,
            },
        ));
    }

    Ok(ArtifactVerifierOutputForms {
        attestation_form: expected_attestation_form,
        inheritance: params.declaration.output_inheritance(),
    })
}
