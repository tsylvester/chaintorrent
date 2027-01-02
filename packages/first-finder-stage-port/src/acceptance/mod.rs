//! First-finder-stage compatibility-suite, `FF-04` `deployment_id`, escrow, and finality acceptance function (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder owns the sole composition-admission and pre-decode receipt-acceptance function of `first-finder-stage-port` (with zero concrete, adapter, or vendor dependencies, zero `crate::error` dependency, and zero `port_substitute`), consumed by `call`, `reconcile`, `concrete-first-finder-stage`, and `plan-orchestrator`.
//! Acceptance evaluates exclusively static member declarations from [`crate::declaration`], stage plan parameters, declared or received slot form descriptors, collaborator selections, and saga finality wiring without reading runtime payload bytes, constructing non-service-reading members, or executing network, chain, authorization, or secret side effects (`IC-05`).
//! On admission, it computes and returns the emitted output form descriptors directly; on violation, it returns its own distinct, secret-free, uniquely owned composition refusal `FirstFinderStageCompositionRefusal` separate from family runtime errors and declaration validation errors, carrying zero raw secret bytes and zero production `Default` implementations.
//!
//! Requirements:
//! - `IC-05`
//! - `FF-01`
//! - `FF-02`
//! - `FF-03`
//! - `FF-04`
//! - `FF-05`
//! - `FF-06`
//! - `FF-07`
//! - `FF-08`
//! - `FF-09`
//! - `CR-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Acceptance input, collaborator-set, and finality-wiring parameter types over [`crate::declaration`]:
//!   - `FirstFinderStageInputFormBundle` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding the four validated stage input slot descriptors `pub foreground_ingest: ForegroundIngestInputForm`, `pub deployment_bootstrap: DeploymentBootstrapInputForm`, `pub escrow_kem_and_delivery: EscrowKemAndDeliveryInputForm`, and `pub registration_and_seeding: RegistrationAndSeedingInputForm`.
//!     Bundling all four named slots together lets pre-run DAG fold admission and pre-decode receipt verification evaluate every `FirstFinderCrossSlotRelation` and compute every `FirstFinderOutputInheritanceRule` atomically over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   - `FirstFinderStageCollaboratorSetParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding `pub selections: BTreeSet<FirstFinderInnerFamilySelection>`) and `FirstFinderStageCollaboratorSet` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private `selections: BTreeSet<FirstFinderInnerFamilySelection>` bounded inherently by the closed `FirstFinderInnerFamilySelection::ALL` set):
//!     constructed via `FirstFinderStageCollaboratorSet::from_selections(params: FirstFinderStageCollaboratorSetParams) -> Self` or `FirstFinderStageCollaboratorSet::canonical_bootstrap() -> Self` (populating all variants of `FirstFinderInnerFamilySelection::ALL` for `IC-05`), exposing `selections(&self) -> &BTreeSet<FirstFinderInnerFamilySelection>`, `contains(&self, selection: FirstFinderInnerFamilySelection) -> bool`, `len(&self) -> usize`, and `is_empty(&self) -> bool`.
//!   - `FirstFinderStageFinalityWiring` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying the orchestrator's pre-fold finality and recovery wiring assertions `pub compensable_finalizer_wired: bool`, `pub compensable_compensation_wired: bool`, `pub lease_fenced_reconciliation_wired: bool`, `pub upstream_non_compensable_irreversible_stage_present: bool`, and `pub downstream_refusal_capable_stage_after_terminal: bool` so `Compensable`, `Terminal`, and `Resumable` finality ordering (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `IC-05`) is verified before construction or side effects.
//!   - `FirstFinderStageAcceptanceParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`) pairing `pub declaration: &'a FirstFinderStageMemberDeclaration`, `pub plan_parameters: FirstFinderStagePlanParameters`, `pub input_forms: FirstFinderStageInputFormBundle`, `pub collaborators: FirstFinderStageCollaboratorSet`, and `pub finality_wiring: FirstFinderStageFinalityWiring`.
//! - Computed accepted output forms value object `FirstFinderStageAcceptedOutputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields constructed exclusively by `admit_first_finder_stage_composition` so unvalidated accepted-output records are unrepresentable in production):
//!   - Holds the admitted `member: FirstFinderStageIdentifier`, `origin: FirstFinderBootstrapOrigin`, `compatibility_statement_form: CompatibilityStatementFormDescriptor`, `commitment_scheme_id: CommitmentSchemeId`, `counter_layout: CounterLayout`, `wrap_suite: SidecarWrapSuiteIdentifier`, `chain_forms: SuiteChainFormsIdentifier`, and the three computed output slot forms `foreground_cas_served: FirstFinderStageOutputForm` (`ForegroundCasServed`), `bootstrap_completed: FirstFinderStageOutputForm` (`BootstrapCompleted`), and `bootstrap_checkpoint_recorded: FirstFinderStageOutputForm` (`BootstrapCheckpointRecorded`) derived strictly via all seven `FirstFinderOutputInheritanceRule` variants.
//!   - Exposes `const fn member(&self) -> FirstFinderStageIdentifier`, `const fn origin(&self) -> FirstFinderBootstrapOrigin`, `const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor`, `const fn commitment_scheme_id(&self) -> CommitmentSchemeId`, `const fn counter_layout(&self) -> CounterLayout`, `const fn wrap_suite(&self) -> SidecarWrapSuiteIdentifier`, `const fn chain_forms(&self) -> SuiteChainFormsIdentifier`, `const fn foreground_cas_served(&self) -> FirstFinderStageOutputForm`, `const fn bootstrap_completed(&self) -> FirstFinderStageOutputForm`, `const fn bootstrap_checkpoint_recorded(&self) -> FirstFinderStageOutputForm`, and `fn output_forms(&self) -> BTreeSet<FirstFinderStageOutputForm>`.
//! - Sole family acceptance entrypoint and return alias (direct output object or distinct composition refusal with zero per-function return wrapper):
//!   - `FirstFinderStageAcceptanceReturn = Result<FirstFinderStageAcceptedOutputForms, FirstFinderStageCompositionRefusal>`.
//!   - `AdmitFirstFinderStageCompositionFn = for<'a> fn(FirstFinderStageAcceptanceParams<'a>) -> FirstFinderStageAcceptanceReturn`.
//!   - `pub fn admit_first_finder_stage_composition(params: FirstFinderStageAcceptanceParams<'_>) -> FirstFinderStageAcceptanceReturn`.
//! - Distinct uniquely owned secret-free composition refusal error `FirstFinderStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source(&self)` returning `None`, `Send + Sync + 'static`, separate from `FirstFinderStageError` and `FirstFinderStageDeclarationError`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, with zero shared variant prefix or suffix and boxing multi-field slot-form payloads to keep stack size bounded):
//!   - Collaborator, origin, slot-membership, and content/streaming-limit variants: `MissingCollaboratorSelections { missing: BTreeSet<FirstFinderInnerFamilySelection> }`, `OriginNotAdmitted { origin: FirstFinderBootstrapOrigin }`, `BootstrapOriginConflict { plan_origin: FirstFinderBootstrapOrigin, slot_origin: FirstFinderBootstrapOrigin }`, `SlotFormNotAccepted { slot_kind: FirstFinderDeclaredSlotKind, actual_form: Box<FirstFinderStageInputForm> }`, `ContentByteLimitPolicyExceeded { effective_policy: ContentByteLimitPolicy, actual_policy: ContentByteLimitPolicy }`, and `StreamingFrameLimitOutOfRange { declared_max_slice_bytes: usize, declared_max_frame_bytes: usize, actual_slice_bytes: usize, actual_frame_bytes: usize }`.
//!   - Compatibility-suite, capability-choice, and chain-forms variants: `CompatibilityStatementConflict { plan_statement_form: CompatibilityStatementFormDescriptor, bootstrap_statement_form: CompatibilityStatementFormDescriptor }`, `CredentialStatementIncompatibility { plan_statement_form: CompatibilityStatementFormDescriptor, credential_form: CredentialForm, derived_statement_form: CompatibilityStatementFormDescriptor }`, and `ChainFormsCapabilityRefusal { chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`.
//!   - Option C1 commitment-scheme, counter-layout, sidecar-wrap, intent, entitlement, and settlement-tier variants: `BootstrapCommitmentSchemeConflict { plan_scheme_id: CommitmentSchemeId, slot_scheme_id: CommitmentSchemeId }`, `LocatorCommitmentSchemeConflict { plan_scheme_id: CommitmentSchemeId, locator_scheme_id: CommitmentSchemeId }`, `CounterLayoutConflict { slot_kind: FirstFinderDeclaredSlotKind, plan_layout: CounterLayout, slot_layout: CounterLayout }`, `SidecarWrapSuiteConflict { plan_wrap_suite: SidecarWrapSuiteIdentifier, slot_wrap_suite: SidecarWrapSuiteIdentifier }`, `SignedIntentFormConflict { plan_intent_form: SignedIntentFormDescriptor, slot_intent_form: SignedIntentFormDescriptor }`, `EntitlementFormConflict { expected_entitlement_form: EntitlementIdFormDescriptor, actual_entitlement_form: EntitlementIdFormDescriptor }`, and `SettlementTierBelowMinimum { plan_minimum_tier: SettlementTierIdentifier, slot_tier: SettlementTierIdentifier }`.
//!   - Crash-repetition, finality-wiring, and output-emission variants: `UnsupportedCrashRepetitionPolicy { actual_policy: FirstFinderStageCrashRepetitionPolicy }`, `IncompleteCompensableWiring { finalizer_wired: bool, compensation_wired: bool }`, `MissingLeaseFencedReconciliation`, `UpstreamNonCompensableStage`, `DownstreamRefusalAfterTerminal`, and `ComputedOutputNotDeclared { computed_form: Box<FirstFinderStageOutputForm> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   owned-object `<Type>Overrides` and `build_<type>` builders for `FirstFinderStageInputFormBundle`, `FirstFinderStageCollaboratorSetParams`, `FirstFinderStageCollaboratorSet`, `FirstFinderStageFinalityWiring`, `FirstFinderStageAcceptanceParams` (taking handed `&'a FirstFinderStageMemberDeclaration` ahead of `overrides`), and `FirstFinderStageAcceptedOutputForms`, plus standalone function mock `mock_admit_first_finder_stage_composition`, with zero enum builders on `FirstFinderStageCompositionRefusal` and zero `port_substitute`.
//!
//! Branches (`FirstFinderStageCollaboratorSet::from_selections`, `canonical_bootstrap`, `selections`, `contains`, `len`, and `is_empty`):
//! - `BRANCH-COLLABORATOR-SET-FROM-SELECTIONS`: Condition: caller constructs a `FirstFinderStageCollaboratorSet` from any `BTreeSet<FirstFinderInnerFamilySelection>` (empty, partial, or complete) via `from_selections` and inspects it with `selections`, `contains`, `len`, and `is_empty`.
//!   Decision: stores the closed-set `BTreeSet` in canonical `Ord` order without mutation or raw text names, exposing exact membership and cardinality.
//!   Dependency: `BTreeSet::contains`, `BTreeSet::len`, and `BTreeSet::is_empty`.
//!   Outcome: returns `FirstFinderStageCollaboratorSet` holding the exact caller-supplied `FirstFinderInnerFamilySelection` set.
//! - `BRANCH-COLLABORATOR-SET-CANONICAL-BOOTSTRAP`: Condition: caller constructs the canonical bootstrap collaborator set via `FirstFinderStageCollaboratorSet::canonical_bootstrap()`.
//!   Decision: populates a `BTreeSet` containing every variant of `FirstFinderInnerFamilySelection::ALL` matching `FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration().inner_family_selections()` (`IC-05`).
//!   Dependency: `FirstFinderInnerFamilySelection::ALL` from [`crate::declaration`].
//!   Outcome: returns `FirstFinderStageCollaboratorSet` holding all `19` inner family selections in canonical ascending `Ord` order.
//!
//! Branches (`admit_first_finder_stage_composition`):
//! - `BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH`: Condition: `params.declaration.inner_family_selections()` contains any `FirstFinderInnerFamilySelection` absent from `params.collaborators.selections()`.
//!   Decision: computes the non-empty `BTreeSet` difference `declaration.inner_family_selections().difference(collaborators.selections())` and fails closed prior to construction or side effects so incomplete inner-family wiring is rejected (`IC-05`).
//!   Dependency: `FirstFinderStageMemberDeclaration::inner_family_selections` from [`crate::declaration`] and `FirstFinderStageCollaboratorSet::selections`.
//!   Outcome: returns `Err(FirstFinderStageCompositionRefusal::MissingCollaboratorSelections { missing })`.
//! - `BRANCH-ACCEPT-ORIGIN-NOT-ADMITTED`: Condition: `!params.declaration.admitted_origins().contains(&params.plan_parameters.origin())`, or `params.input_forms.deployment_bootstrap.origin() != params.plan_parameters.origin()`.
//!   Decision: enforces member origin admission across `DirectOnMiss` (`FF-01`, `FF-02`) and `ExplicitPublisherDependencyClosure` (`FF-09`) and verifies exact plan-to-bootstrap-slot origin agreement.
//!   Dependency: `FirstFinderStageMemberDeclaration::admitted_origins`, `FirstFinderStagePlanParameters::origin`, and `DeploymentBootstrapInputForm::origin` from [`crate::declaration`].
//!   Outcome: returns `Err(OriginNotAdmitted { origin } | BootstrapOriginConflict { plan_origin, slot_origin })`.
//! - `BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED`: Condition: any of `foreground_ingest`, `deployment_bootstrap`, `escrow_kem_and_delivery`, or `registration_and_seeding` in `params.input_forms` is absent from its corresponding `accepted_*_forms()` set on `params.declaration`.
//!   Decision: verifies each named input slot form descriptor against the member declaration's bounded static acceptance sets before any cross-slot projection or payload decode (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
//!   Dependency: `FirstFinderStageMemberDeclaration::accepted_foreground_ingest_forms`, `accepted_deployment_bootstrap_forms`, `accepted_escrow_kem_and_delivery_forms`, and `accepted_registration_and_seeding_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted { slot_kind, actual_form })`.
//! - `BRANCH-ACCEPT-CONTENT-OR-STREAMING-LIMIT-VIOLATION`: Condition: `params.plan_parameters.content_byte_limit_policy()` widens beyond `declaration.content_byte_limit_policy()`, `params.input_forms.foreground_ingest.content_byte_limit_policy()` widens beyond `plan_parameters.content_byte_limit_policy()`, `plan_parameters`'s `max_verified_slice_bytes`/`max_frame_bytes` exceed `declaration`'s ceilings, or `foreground_ingest`'s `max_verified_slice_bytes`/`max_frame_bytes` exceed `plan_parameters`'s ceilings.
//!   Decision: enforces monotonic adapter `ContentByteLimitPolicy` narrowing and monotonic `<= 1 MiB` verified-slice / `<= 2 MiB` frame ceilings from static member declaration to plan ceiling to foreground ingest slot ahead of upstream fetch and streaming CAS commit while imposing zero core logical-object cap beyond `u64` Merkle framing (`FF-01`, `FF-02`).
//!   Dependency: `ContentByteLimitPolicy::is_within_policy`, `FirstFinderStageMemberDeclaration::{content_byte_limit_policy, max_verified_slice_bytes, max_frame_bytes}`, `FirstFinderStagePlanParameters::{content_byte_limit_policy, max_verified_slice_bytes, max_frame_bytes}`, and `ForegroundIngestInputForm::{content_byte_limit_policy, max_verified_slice_bytes, max_frame_bytes}` from [`crate::declaration`].
//!   Outcome: returns `Err(ContentByteLimitPolicyExceeded { effective_policy, actual_policy } | StreamingFrameLimitOutOfRange { declared_max_slice_bytes, declared_max_frame_bytes, actual_slice_bytes, actual_frame_bytes })`.
//! - `BRANCH-ACCEPT-COMPATIBILITY-SUITE-MISMATCH`: Condition: `deployment_bootstrap.compatibility_statement_form() != plan_parameters.compatibility_statement_form()`, `CompatibilityStatementFormDescriptor::from_capability_choice(escrow_kem_and_delivery.parameter_set_form().capability_choice()) != plan_parameters.compatibility_statement_form()`, or `!plan_parameters.chain_forms().admits_capability_choice(escrow_kem_and_delivery.parameter_set_form().capability_choice())`.
//!   Decision: enforces immutable compatibility-statement alignment across plan parameters, deployment bootstrap (`CR-05` lattice trapdoor hygiene), asset-scoped escrow KEM (`FF-04`, `FF-06`, automatically refusing `HybridDualCombiner` where no `IdentityScope::Asset` credential form exists), and `Base` vs `Chain_PQ` chain-forms capability rules (`IC-05`).
//!   Dependency: `CompatibilityStatementFormDescriptor::from_capability_choice` and `SuiteChainFormsIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`], plus `ParameterSetFormDescriptor::{capability_choice, credential_form}` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(CompatibilityStatementConflict | CredentialStatementIncompatibility | ChainFormsCapabilityRefusal)`.
//! - `BRANCH-ACCEPT-COMMITMENT-SCHEME-MISMATCH`: Condition: `deployment_bootstrap.ciphertext_root_form().scheme_id() != Some(plan_parameters.commitment_scheme_id())` (equivalently `sidecar_root_form`), or `registration_and_seeding.ciphertext_locator_form().scheme_id() != plan_parameters.commitment_scheme_id()` (equivalently `sidecar_locator_form`).
//!   Decision: enforces Option C1 per-deployment ciphertext/sidecar Merkle root and swarm-locator commitment-scheme agreement with `plan_parameters.commitment_scheme_id()` while keeping `foreground_ingest.plaintext_root_form()` universally `CT-MERKLE-512-4K-V1` decoupled (`FF-04`, `FF-07`, `FF-08`).
//!   Dependency: `MerkleRootForm::scheme_id` from [`protocol_products::merkle_commitment`] and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(BootstrapCommitmentSchemeConflict { plan_scheme_id, slot_scheme_id } | LocatorCommitmentSchemeConflict { plan_scheme_id, locator_scheme_id })`.
//! - `BRANCH-ACCEPT-LAYOUT-OR-WRAP-MISMATCH`: Condition: `deployment_bootstrap.piece_geometry_form().counter_layout() != plan_parameters.counter_layout()` (equivalently `piece_group_key_form`), `escrow_kem_and_delivery.wrapped_piece_group_key_form().counter_layout() != plan_parameters.counter_layout()`, or `escrow_kem_and_delivery.sidecar_entry_form().wrap_suite() != plan_parameters.wrap_suite()` (equivalently `wrapped_piece_group_key_form`).
//!   Decision: enforces cross-slot `AES-256-CTR` counter-layout parity across piece geometry, piece-group keys `k_j`, and wrapped keys, and verifies `O(1)` sidecar wrap-suite alignment (`Kmac256OptionH1` vs `Blake3KeyedClassical`) with the admitted plan (`FF-04`, `CR-05`).
//!   Dependency: `PieceGeometryForm::counter_layout` from [`protocol_products::piece_geometry`] and `WrappedPieceGroupKeyFormDescriptor::counter_layout` plus `SidecarEntryFormDescriptor::wrap_suite` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(CounterLayoutConflict { slot_kind, plan_layout, slot_layout } | SidecarWrapSuiteConflict { plan_wrap_suite, slot_wrap_suite })`.
//! - `BRANCH-ACCEPT-CHAIN-INTENT-OR-TIER-MISMATCH`: Condition: `registration_and_seeding.signed_intent_form() != plan_parameters.signed_intent_form()`, `registration_and_seeding.entitlement_form() != plan_parameters.chain_forms().entitlement_form()`, or `!registration_and_seeding.min_settlement_tier().satisfies_minimum(plan_parameters.min_settlement_tier())`.
//!   Decision: enforces chain-forms principal/entitlement/signed-intent/CAIP-2 parity (with principal and CAIP-2 alignment transitively guaranteed once `signed_intent_form` matches) and ensures the slot settlement tier satisfies the plan's minimum finality depth (`FF-04`, `FF-05`, `FF-07`).
//!   Dependency: `SuiteChainFormsIdentifier::entitlement_form` from [`protocol_products::compatibility_suite`], `SignedIntentFormDescriptor` from [`protocol_products::intent_and_voucher_forms`], and `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(SignedIntentFormConflict | EntitlementFormConflict | SettlementTierBelowMinimum)`.
//! - `BRANCH-ACCEPT-CRASH-REPETITION-UNSUPPORTED`: Condition: `params.declaration.crash_repetition_policy() == FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit`.
//!   Decision: refuses single-commit crash semantics because multi-phase First Finder bootstrap across foreground CAS serve, `FF-04` `deployment_id` allocation, KEM/encryption, race registration, persistent seeding, self-grant, and handover requires `LeaseFencedReconcileByKey` or `IdempotentCheckpointResume` recovery (`FF-03`, `FF-07`).
//!   Dependency: `FirstFinderStageMemberDeclaration::crash_repetition_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(FirstFinderStageCompositionRefusal::UnsupportedCrashRepetitionPolicy { actual_policy: FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit })`.
//! - `BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION`: Condition: `!params.finality_wiring.compensable_finalizer_wired`, `!params.finality_wiring.compensable_compensation_wired`, `!params.finality_wiring.lease_fenced_reconciliation_wired`, `params.declaration.can_raise_post_admission_refusal() && params.finality_wiring.upstream_non_compensable_irreversible_stage_present`, or `params.finality_wiring.downstream_refusal_capable_stage_after_terminal`.
//!   Decision: enforces saga finality ordering across `Compensable` pre-registration phases (`ForegroundCasServe`, `RegistryDeploymentAllocation`, `KemSetupAndEncryption` requiring both idempotent finalizer and idempotent compensation), `Terminal` `EscrowRaceRegistration` (forbidding downstream refusal-capable stages past the canonical commit point), `Resumable` post-registration phases (`PersistentSeedAndSelfGrant`, `EscrowCustodyHandover` requiring lease-fenced durable reconciliation), and upstream compensability ahead of any refusal-capable stage (`IC-05`, `FF-03`, `FF-05`, `FF-06`, `FF-07`).
//!   Dependency: `FirstFinderStageMemberDeclaration::can_raise_post_admission_refusal` from [`crate::declaration`].
//!   Outcome: returns `Err(IncompleteCompensableWiring | MissingLeaseFencedReconciliation | UpstreamNonCompensableStage | DownstreamRefusalAfterTerminal)`.
//! - `BRANCH-ACCEPT-COMPUTED-OUTPUT-UNDECLARED`: Condition: all collaborator, origin, input-slot, content-policy/streaming-limit, compatibility-suite, commitment-scheme, counter-layout, wrap-suite, chain-intent, settlement-tier, crash-repetition, and finality checks pass, yet at least one of the three computed output forms (`ForegroundCasServed`, `BootstrapCompleted`, or `BootstrapCheckpointRecorded`, derived via all seven `FirstFinderOutputInheritanceRule` rules) is absent from `params.declaration.emitted_output_forms()`.
//!   Decision: fails closed whenever computed output inheritance diverges from the member declaration's declared emitted output set (`IC-05`, `FF-01` to `FF-09`).
//!   Dependency: `FirstFinderStageMemberDeclaration::emitted_output_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared { computed_form })`.
//! - `BRANCH-ACCEPT-COMPOSITION-ADMITTED`: Condition: collaborator set matches `declaration.inner_family_selections()`, origin and all four input slot forms are admitted, adapter `ContentByteLimitPolicy` and streaming slice/frame ceilings, compatibility suite, `FF-04` single-use `deployment_id`, Option C1 commitment schemes, `CR-05` `CsprngOnly` transient secret hygiene, counter layout, wrap suite, chain/intent/entitlement/settlement-tier alignment, durable crash-repetition policy, and `Compensable`/`Terminal`/`Resumable` finality wiring all hold, and all three computed output forms are present in `declaration.emitted_output_forms()`.
//!   Decision: admits the First Finder stage composition and returns the computed output forms directly without performing network, chain, authorization, or secret side effects (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
//!   Dependency: input slot accessors across [`crate::declaration`].
//!   Outcome: returns `Ok(FirstFinderStageAcceptedOutputForms)` carrying the admitted stage metadata and computed `ForegroundCasServed`, `BootstrapCompleted`, and `BootstrapCheckpointRecorded` output forms.
//!
//! Branches (`FirstFinderStageAcceptedOutputForms::output_forms` and accessors):
//! - `BRANCH-ACCEPTED-OUTPUT-FORMS-PROJECTION`: Condition: caller inspects an admitted `FirstFinderStageAcceptedOutputForms` via its read-only accessors or `output_forms()`.
//!   Decision: projects the admitted stage parameters and collects `[foreground_cas_served, bootstrap_completed, bootstrap_checkpoint_recorded]` into a deterministic three-element `BTreeSet<FirstFinderStageOutputForm>` in canonical `Ord` order.
//!   Dependency: `BTreeSet::from` and `FirstFinderStageOutputForm`'s derived `Ord`.
//!   Outcome: returns the exact admitted fields and three-element `BTreeSet<FirstFinderStageOutputForm>`.
//!
//! Branches (`FirstFinderStageCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `FirstFinderStageCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders deterministic secret-free diagnostic text strictly from closed identifier canonical spellings (`name()`), form descriptors, and integer bounds with zero raw secret bytes.
//!   Dependency: each closed identifier's `name()` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free composition-refusal diagnostic message and returns `std::fmt::Result`.

mod checks;
mod evaluate;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_finality_and_display;
#[cfg(test)]
mod test_layout_and_chain;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_slot_and_bounds;
mod value_objects;

pub use self::evaluate::admit_first_finder_stage_composition;
pub use self::interface::{
    AdmitFirstFinderStageCompositionFn, FirstFinderStageAcceptanceParams,
    FirstFinderStageAcceptanceReturn, FirstFinderStageAcceptedOutputForms,
    FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetParams,
    FirstFinderStageCompositionRefusal, FirstFinderStageFinalityWiring,
    FirstFinderStageInputFormBundle,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageAcceptedOutputFormsOverrides,
    FirstFinderStageCollaboratorSetOverrides, FirstFinderStageCollaboratorSetParamsOverrides,
    FirstFinderStageFinalityWiringOverrides, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_acceptance_params, build_first_finder_stage_accepted_output_forms,
    build_first_finder_stage_collaborator_set, build_first_finder_stage_collaborator_set_params,
    build_first_finder_stage_finality_wiring, build_first_finder_stage_input_form_bundle,
    mock_admit_first_finder_stage_composition,
};
