//! Upstream ingest namespace, `ECDSA P-256` attestation-scheme, and deadline-bound acceptance function over [`crate::declaration`], [`package_host_port::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!
//! This pure deterministic family-acceptance folder owns the single `ingest-port` composition and pre-decode receipt check (`admit_ingest_composition`), sitting strictly above [`crate::declaration`] with zero process-boundary I/O, zero concrete or adapter dependencies, and zero inspection of private boundary-product payload bytes.
//! Pre-run DAG folding invokes `admit_ingest_composition` across declared slot form bundles to admit or refuse upstream ingest stages ahead of collaborator construction (`IC-05`), and runtime port/call receipt gates invoke the same function against a received wrapper's form descriptor and stage idempotency key before calling `decode_receipt` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Requirements:
//! - `IC-05`
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types:
//! - Closed slot-form intake descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total `Ord` with zero hand-written `Ord`):
//!   - `IngestReceivedSlotForm`: `TarballFetch(UpstreamTarballFormDescriptor)`, `AttestationQuery(ReleaseAttestationFormDescriptor)`, and `EscrowBinding(EscrowProvenanceFormDescriptor)` over [`crate::declaration`], exposing `const fn slot(self) -> IngestInputSlot`, `const fn source_id(self) -> IngestIdentifier`, `const fn namespace(self) -> PackageNamespaceIdentifier` (over [`package_host_port::declaration`]), and `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` (returning `None` over [`boundary_wrappers::single_use_wrapper`]).
//!   - `IngestAcceptanceInputForms`: `FullBundle(IngestInputFormBundle)` and `ActiveSlot(IngestReceivedSlotForm)`, split into two arms so pre-run DAG folding validates cross-slot descriptor alignment across all three slots simultaneously while runtime receipt gates validate the single received boundary wrapper's form descriptor against `plan_params.operation_kind` ahead of `decode_receipt` without synthesizing uninvoked companion wrappers.
//! - Four-slot standalone acceptance signature (`admit_ingest_composition(deps: &IngestAcceptanceDeps, params: IngestAcceptanceParams, payload: IngestAcceptancePayload) -> IngestAcceptanceReturn`, paired with `pub type AdmitIngestCompositionFn = fn(&IngestAcceptanceDeps, IngestAcceptanceParams, IngestAcceptancePayload) -> IngestAcceptanceReturn` and `pub type IngestAcceptanceReturn = Result<IngestAcceptedComposition, IngestCompositionRefusal>` returning the accepted composition or composition refusal directly with zero per-function return wrapper):
//!   - `IngestAcceptanceDeps {}` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`): fieldless collaborator struct because family acceptance is pure deterministic core invoking zero injected ports.
//!   - `IngestAcceptanceParams { pub declaration: IngestMemberDeclaration, pub plan_params: IngestStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`].
//!   - `IngestAcceptancePayload { pub input_forms: IngestAcceptanceInputForms, pub plaintext_disclosure_mode: PlaintextRootDisclosureMode, pub presented_single_use_slots: BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>, pub presented_secret_slots: BTreeMap<IngestInputSlot, Option<SecretFormDescriptor>>, pub execution_key: Option<StageIdempotencyKey>, pub required_attestation_schemes: BTreeSet<SignatureSchemeId> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `plaintext_disclosure_mode` (from [`protocol_products::merkle_commitment`]) enforces Option C1 `PlaintextRootDisclosureMode::Public` on public upstream tarball intake.
//!     - `presented_single_use_slots` (over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]) and `presented_secret_slots` (over `SecretFormDescriptor` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`]) are checked explicitly even though `IngestInputSlot::single_use_form_descriptor` returns `None`, so upstream DAG wiring or receipt envelopes attempting to route single-use custody or `CustodyProtected` / `MemoryOnly` secret material into public upstream ingest fail closed with zero secret exposure (`IC-05`).
//!     - `execution_key` (over `StageIdempotencyKey`, `StageIdempotencyKeyNarrowing`, `ExecutionStageIdempotencyKey`, and `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`]) is `None` during static pre-run folding ahead of run-key issuance and `Some(key)` on runtime receipt ahead of `decode_receipt`, rejecting `SagaRun`, `SagaCompensation`, and `SagaFinalizer` scopes on a `ReadOnlyNonIrreversible` family.
//!     - `required_attestation_schemes` (over `SignatureSchemeId` from [`protocol_products::key_commitment`]) verifies chain-counterpart or caller `SourceKey` curve expectations against `plan_params.scheme_policy.admits_signature_scheme` (`LC08`, `S30`).
//!   - `IngestAcceptedComposition` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Holds `pub source_id: IngestIdentifier`, `pub namespace: PackageNamespaceIdentifier`, `pub operation_kind: IngestOperationKind`, `pub active_input_slot: IngestInputSlot`, `pub active_output_slot: IngestOutputSlot`, `pub scheme_policy: IngestAttestationSchemePolicy`, `pub admitted_signature_schemes: BTreeSet<SignatureSchemeId>`, `pub tarball_ceiling: UpstreamTarballSizeCeiling`, `pub call_budget: IngestCallBudget`, `pub mutability_posture: TarballMutabilityPosture`, `pub tls_profile_form: TlsProfileDescriptorFormDescriptor`, and `pub commitment_scheme: CommitmentSchemeId`.
//!     - Also holds `pub plaintext_disclosure_mode: PlaintextRootDisclosureMode`, `pub deployment_id_form: DeploymentIdFormDescriptor` and `pub parameter_set_form: ParameterSetDigestFormDescriptor` (from [`protocol_products::deployment_identity`]), `pub authority_posture: EscrowAuthorityPosture`, `pub accepted_input_forms: IngestInputFormBundle`, `pub output_forms: IngestOutputFormBundle`, `pub output_inheritances: BTreeSet<IngestOutputInheritance>`, `pub cross_slot_relations: BTreeSet<IngestCrossSlotRelation>`, `pub fixed_inner_selections: BTreeSet<IngestInnerSelection>`, `pub effect_posture: IngestEffectPosture`, `pub crash_repetition: IngestCrashRepetition`, and `pub admitted_execution_key: Option<ExecutionStageIdempotencyKey>`.
//! - Distinct pre-run and pre-decode composition refusal error `IngestCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero shared enum prefix or suffix), separated from runtime `IngestError` and constructor `IngestDeclarationError` so pre-run DAG fold refusals halt ahead of collaborator construction without fabricating runtime failure dispositions:
//!   - Least-authority, execution-scope, and policy refusals: `MemberAndNamespaceAlignment { declared_source: IngestIdentifier, requested_source: IngestIdentifier, declared_namespace: PackageNamespaceIdentifier, requested_namespace: PackageNamespaceIdentifier }`, `MissingDeclaredSingleUseSlot { slot: IngestInputSlot }`, `SingleUseCustodyForbidden { slot: IngestInputSlot, forbidden_form: SingleUseFormDescriptor }`, `SecretMaterialForbidden { slot: IngestInputSlot, secret_form: SecretFormDescriptor, custody_class: SecretCustodyClass }`, `DisallowedIdempotencyScope { scope_kind: IdempotencyScopeKind }`, `UnsupportedAttestationSchemePolicy { requested_policy: IngestAttestationSchemePolicy }`, and `DisallowedAttestationSignatureScheme { scheme_policy: IngestAttestationSchemePolicy, disallowed_scheme: SignatureSchemeId }`.
//!   - Ceiling, budget, transport, and Option C1 refusals: `TarballCeilingOutsideDeclaration { requested_ceiling: UpstreamTarballSizeCeiling, min_declared: UpstreamTarballSizeCeiling, max_declared: UpstreamTarballSizeCeiling }`, `DeadlineOutsideDeclaration { requested_deadline_millis: u64, min_declared_millis: u64, max_declared_millis: u64 }`, `RetryBudgetOutsideDeclaration { requested_attempts: u8, max_declared_attempts: u8, base_backoff_millis: u64, deadline_millis: u64 }`, `InvalidUpstreamTlsProfileForm { actual_form: TlsProfileDescriptorFormDescriptor }`, `NonPublicPlaintextDisclosureMode { actual_mode: PlaintextRootDisclosureMode }`, and `NonCtMerkle512PlaintextScheme { slot: Option<IngestInputSlot>, actual_scheme: CommitmentSchemeId }`.
//!   - Declaration completeness and slot-descriptor relation refusals: `MissingRequiredCrossSlotRelation { operation_kind: IngestOperationKind, missing_relation: IngestCrossSlotRelation }`, `MissingRequiredInnerSelection { operation_kind: IngestOperationKind, missing_selection: IngestInnerSelection }`, `InvalidOutputInheritance { inheritance: IngestOutputInheritance }`, `OperationSlotMismatch { operation_kind: IngestOperationKind, expected_slot: IngestInputSlot, received_slot: IngestInputSlot }`, `UnexpectedOutputFormOnInputSlot { slot: IngestInputSlot }`, `InputSlotTarballCeilingMismatch { plan_ceiling: UpstreamTarballSizeCeiling, slot_ceiling: UpstreamTarballSizeCeiling }`, `InputSlotCallBudgetMismatch { plan_budget: IngestCallBudget, slot_budget: IngestCallBudget }`, `CrossSlotSchemePolicyMismatch { slot: IngestInputSlot, plan_policy: IngestAttestationSchemePolicy, slot_policy: IngestAttestationSchemePolicy }`, and `CrossSlotDescriptorFieldMismatch { slot: IngestInputSlot }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`IngestAcceptanceDepsOverrides` + `build_ingest_acceptance_deps`, `IngestAcceptanceParamsOverrides` + `build_ingest_acceptance_params`, `IngestAcceptancePayloadOverrides` + `build_ingest_acceptance_payload`, and `IngestAcceptedCompositionOverrides` + `build_ingest_accepted_composition`, with zero enum builders on `IngestReceivedSlotForm` or `IngestAcceptanceInputForms` whose inner descriptors and bundles have builders in [`crate::declaration`]).
//!   - Standalone function mock `mock_admit_ingest_composition(_deps: &IngestAcceptanceDeps, _params: IngestAcceptanceParams, _payload: IngestAcceptancePayload) -> IngestAcceptanceReturn` implementing `AdmitIngestCompositionFn` with zero extra parameters and returning `Ok(build_ingest_accepted_composition(Default::default()))`.
//!
//! Branches (canonical closed-set and record ordering across `IngestReceivedSlotForm`, `IngestAcceptanceInputForms`, `IngestAcceptancePayload`, and `IngestAcceptedComposition`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: distinct variants and single-field variations of `IngestReceivedSlotForm` (`TarballFetch`, `AttestationQuery`, `EscrowBinding`), `IngestAcceptanceInputForms` (`FullBundle`, `ActiveSlot`), `IngestAcceptancePayload`, and `IngestAcceptedComposition` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks variants strictly in declared arm order and orders same-arm or struct instances lexicographically by their fields in declared order with zero hand-written `Ord` implementation.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `Ord::cmp` yields deterministic total `std::cmp::Ordering`, declared variants ascend strictly, single-field differences sort by that field's canonical order, and `BTreeSet` iterates in deterministic ascending order independent of insertion order.
//!
//! Branches (`IngestReceivedSlotForm::slot`, `source_id`, `namespace`, and `single_use_form_descriptor`):
//! - `BRANCH-RECEIVED-SLOT-PROJECTION`: Condition: any closed `IngestReceivedSlotForm` variant (`TarballFetch`, `AttestationQuery`, or `EscrowBinding`) is queried via `slot(self)`, `source_id(self)`, `namespace(self)`, or `single_use_form_descriptor(self)`.
//!   Decision: exhaustive `match` maps `TarballFetch` to `IngestInputSlot::TarballFetchRequest`, `AttestationQuery` to `IngestInputSlot::AttestationVerificationQuery`, and `EscrowBinding` to `IngestInputSlot::EscrowProvenanceBindingInput`, delegating `source_id`, `namespace`, and `single_use_form_descriptor` (`None`) to the carried descriptor.
//!   Dependency: `UpstreamTarballFormDescriptor`, `ReleaseAttestationFormDescriptor`, and `EscrowProvenanceFormDescriptor` projections (`source_id`, `namespace`, `single_use_form_descriptor`) from [`crate::declaration`].
//!   Outcome: returns the matching `IngestInputSlot`, `IngestIdentifier`, `PackageNamespaceIdentifier`, or `None`.
//!
//! Branches (`admit_ingest_composition`):
//! - `BRANCH-LEAST-AUTHORITY-CUSTODY-OR-SECRET-REFUSAL`: Condition: `params.declaration.declared_single_use_slot_forms()` omits any `IngestInputSlot::ALL` variant or maps any slot to `Some(forbidden_form)`, any supplied input form descriptor's `single_use_form_descriptor()` or `payload.presented_single_use_slots` entry carries `Some(forbidden_form)`, or any `payload.presented_secret_slots` entry carries `Some(secret_form)`.
//!   Decision: enforces least-authority read-only public-ingest isolation ahead of form projection so neither single-use custody (`SingleUseFormDescriptor`) nor `CustodyProtected` / `MemoryOnly` secret material (`SecretFormDescriptor`, `SecretCustodyClass`) enters `ingest-port` (`IC-05`, `FF-01`, `PC-02`).
//!   Dependency: `IngestMemberDeclaration::declared_single_use_slot_forms`, `*FormDescriptor::single_use_form_descriptor`, `IngestReceivedSlotForm::single_use_form_descriptor`, `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(IngestCompositionRefusal::MissingDeclaredSingleUseSlot { slot })`, `Err(IngestCompositionRefusal::SingleUseCustodyForbidden { slot, forbidden_form })`, or `Err(IngestCompositionRefusal::SecretMaterialForbidden { slot, secret_form, custody_class })`.
//! - `BRANCH-DISALLOWED-EXECUTION-IDEMPOTENCY-SCOPE`: Condition: least-authority slot checks pass and `payload.execution_key` is `Some(stage_key)` whose `stage_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(_)` or yields `StageIdempotencyKeyNarrowing::Execution(exec_key)` with `!params.declaration.admits_execution_key(&exec_key)` (`SagaCompensation` or `SagaFinalizer`).
//!   Decision: narrows `stage_key` via one exhaustive `match` on `StageIdempotencyKey::into_narrowing` and refuses run-level, compensation, and finalizer scopes on a `ReadOnlyNonIrreversible` upstream ingest port ahead of payload decoding (`IC-05`).
//!   Dependency: `StageIdempotencyKey::into_narrowing`, `StageIdempotencyKey::scope_kind`, `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `IngestMemberDeclaration::admits_execution_key` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal::DisallowedIdempotencyScope { scope_kind })`.
//! - `BRANCH-UNSUPPORTED-ATTESTATION-POLICY-OR-SIGNATURE-SCHEME`:
//!   Condition: least-authority and execution-key checks pass, and either `!params.declaration.admitted_scheme_policies().contains(&params.plan_params.scheme_policy)` or `payload.required_attestation_schemes` contains any `disallowed_scheme` where `!params.plan_params.scheme_policy.admits_signature_scheme(disallowed_scheme)`.
//!   Includes refusing `SignatureSchemeId::EcdsaP384` under `EcdsaP256Only` on classical `Base` `RIP-7212` and refusing protocol-owned handshake/anchor schemes (`MlDsa87`, `MlDsa65`, `CompositeMlDsa87EcdsaP384Sha512`, `CompositeMlDsa65EcdsaP384Sha512`, `Ed25519`, `Secp256k1`) on this external `S30` signing-residual surface.
//!   Decision: refuses unconfigured `IngestAttestationSchemePolicy` selections and disallowed `SignatureSchemeId` expectations before activation or decode (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IngestMemberDeclaration::admitted_scheme_policies`, `IngestAttestationSchemePolicy::admits_signature_scheme` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal::UnsupportedAttestationSchemePolicy { requested_policy })` or `Err(IngestCompositionRefusal::DisallowedAttestationSignatureScheme { scheme_policy, disallowed_scheme })`.
//! - `BRANCH-TARBALL-CEILING-OR-DEADLINE-BUDGET-OUTSIDE-DECLARATION`: Condition: attestation-policy checks pass, and `params.plan_params.tarball_ceiling` lies outside `params.declaration.min_tarball_ceiling()..=params.declaration.max_tarball_ceiling()`, `params.plan_params.call_budget.deadline_millis()` lies outside `params.declaration.min_deadline_millis()..=params.declaration.max_deadline_millis()`, `params.plan_params.call_budget.max_attempts()` is `0` or exceeds `params.declaration.max_retry_attempts()`, or `params.plan_params.call_budget.max_attempts() > 1` with `params.declaration.transient_retry_failures().is_empty()` or `params.plan_params.call_budget.base_backoff_millis() > params.plan_params.call_budget.deadline_millis()`.
//!   Decision: enforces member-declared upstream tarball byte-ceiling bounds and process-boundary deadline and transient-retry budgets before network I/O or receipt decode (`IC-05`, `FF-01`).
//!   Dependency: `UpstreamTarballSizeCeiling::max_bytes`, `IngestCallBudget::deadline_millis`, `IngestCallBudget::max_attempts`, `IngestCallBudget::base_backoff_millis`, `IngestMemberDeclaration` bound accessors from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal::TarballCeilingOutsideDeclaration { requested_ceiling, min_declared, max_declared })`, `Err(IngestCompositionRefusal::DeadlineOutsideDeclaration { requested_deadline_millis, min_declared_millis, max_declared_millis })`, or `Err(IngestCompositionRefusal::RetryBudgetOutsideDeclaration { requested_attempts, max_declared_attempts, base_backoff_millis, deadline_millis })`.
//! - `BRANCH-TLS-PROFILE-OR-OPTION-C1-COMMITMENT-REFUSAL`: Condition: byte-ceiling and call-budget checks pass, and `params.plan_params.tls_profile_form != TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` or `!params.declaration.accepted_tls_profile_forms().contains(&params.plan_params.tls_profile_form)`, `payload.plaintext_disclosure_mode != PlaintextRootDisclosureMode::Public`, or `params.plan_params.commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1` or `!params.declaration.accepted_commitment_schemes().contains(&params.plan_params.commitment_scheme)`.
//!   Decision: enforces `0-RTT`-rejecting `WebPkiBrowserEndpoint` TLS 1.3 transport on upstream HTTP tarball intake and universal Option C1 `CtMerkle512_4kV1` commitment under `PlaintextRootDisclosureMode::Public` (`IC-05`, `FF-01`, `PC-02`).
//!   Dependency: `IngestMemberDeclaration::accepted_tls_profile_forms`, `IngestMemberDeclaration::accepted_commitment_schemes` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm { actual_form })`, `Err(IngestCompositionRefusal::NonPublicPlaintextDisclosureMode { actual_mode })`, or `Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme { slot: None, actual_scheme })`.
//! - `BRANCH-DECLARATION-RELATIONS-INHERITANCES-OR-INNER-SELECTIONS-REFUSAL`:
//!   Condition: plan-parameter transport and Option C1 checks pass, and `(params.declaration.identifier(), params.declaration.namespace())` disagrees with `(params.plan_params.source_id, params.plan_params.namespace)` or `params.plan_params.source_id.namespace() != params.plan_params.namespace`, `!params.declaration.accepted_deployment_id_forms().contains(&params.plan_params.deployment_id_form)`, `!params.declaration.accepted_parameter_set_forms().contains(&params.plan_params.parameter_set_form)`, `params.declaration.mutability_posture() != params.plan_params.mutability_posture`, `params.declaration.authority_posture() != params.plan_params.authority_posture`, `params.declaration.effect_posture().performs_irreversible_effect()`, or `params.declaration.refusal_can_follow_irreversible_effect()`.
//!   Also triggers when `params.declaration.cross_slot_relations()` omits any relation required by `params.plan_params.operation_kind` (`{SourceAndNamespaceAlignment, PlaintextCtMerkle512CommitmentAlignment, WebPkiZeroRttRejectingTlsBinding}` on `FetchUpstreamTarball`; `{SourceAndNamespaceAlignment, AttestationSchemePolicyAlignment, PlaintextCtMerkle512CommitmentAlignment, TarballDigestToAttestationBinding}` on `VerifyReleaseAttestation`; `{SourceAndNamespaceAlignment, AttestationSchemePolicyAlignment, PlaintextCtMerkle512CommitmentAlignment, TarballDigestToAttestationBinding, CanonicalDeploymentAndParameterSetForms, ZeroMaintainerCommitmentEscrowPosture}` on `BindEscrowProvenance`).
//!   Also triggers when `params.declaration.fixed_inner_selections()` omits the inner capability required by `params.plan_params.operation_kind` (`IngestInnerSelection::Hashing` on `FetchUpstreamTarball` to hash fetched tarball bytes; `IngestInnerSelection::Signature` on `VerifyReleaseAttestation` to verify `ECDSA P-256`/`P-384` signatures; zero inner family required on `BindEscrowProvenance`, which combines already-validated wrappers in memory).
//!   Also triggers when `params.declaration.output_inheritances()` lacks an entry for the operation's active `IngestOutputSlot` or contains an `IngestOutputInheritance` whose `property` is not carried between `(source_input_slot, output_slot)` (`SourceIdentifier` and `Namespace` valid across all `(source_input_slot, output_slot)` pairs; `TarballCeiling`, `DeadlineBudget`, `MutabilityPosture`, and `TlsTransportProfile` valid solely from `TarballFetchRequest` to `VerifiedUpstreamTarball`; `AttestationSchemePolicy` valid from `{AttestationVerificationQuery, EscrowProvenanceBindingInput}` to `{ValidatedReleaseAttestation, EscrowProvenanceRecord}`; `CommitmentScheme` valid from `{AttestationVerificationQuery, EscrowProvenanceBindingInput}` to all three output slots; `DeploymentIdForm`, `ParameterSetForm`, and `AuthorityPosture` valid solely from `EscrowProvenanceBindingInput` to `EscrowProvenanceRecord`).
//!   Decision: validates member-to-plan namespace/posture alignment, operation-required `IngestCrossSlotRelation` coverage, acyclic `IngestInnerSelection` (`hashing-port` / `signature-port`) sufficiency, and `IngestOutputInheritance` slot-property compatibility (`IC-05`, `FF-01`, `PC-02`).
//!   Dependency: `IngestIdentifier::namespace` (into `PackageNamespaceIdentifier` from [`package_host_port::declaration`]), `IngestEffectPosture::performs_irreversible_effect`, `IngestMemberDeclaration` accessors from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal)` (`MemberAndNamespaceAlignment`, `CrossSlotDescriptorFieldMismatch`, `MissingRequiredCrossSlotRelation`, `MissingRequiredInnerSelection`, or `InvalidOutputInheritance`).
//! - `BRANCH-OPERATION-SLOT-OR-INPUT-FORM-ARM-REFUSAL`: Condition: declaration and plan-parameter checks pass, and either `payload.input_forms` is `IngestAcceptanceInputForms::ActiveSlot(received)` whose `received.slot()` differs from the expected `IngestInputSlot` for `params.plan_params.operation_kind` (`TarballFetchRequest` on `FetchUpstreamTarball`, `AttestationVerificationQuery` on `VerifyReleaseAttestation`, `EscrowProvenanceBindingInput` on `BindEscrowProvenance`), or any inspected slot descriptor in `FullBundle` or `ActiveSlot` carries an output-side form variant (`UpstreamTarballFormDescriptor::VerifiedTarball`, `ReleaseAttestationFormDescriptor::ValidatedAttestation`, or `EscrowProvenanceFormDescriptor::EscrowRecord`).
//!   Decision: refuses operation-to-slot routing mismatches on runtime receipt and rejects output-arm form descriptors presented on input slots ahead of payload decoding (`IC-05`, `FF-01`, `PC-02`).
//!   Dependency: `IngestReceivedSlotForm::slot`.
//!   Outcome: returns `Err(IngestCompositionRefusal::OperationSlotMismatch { operation_kind, expected_slot, received_slot })` or `Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot { slot })`.
//! - `BRANCH-INPUT-SLOT-DESCRIPTOR-RELATION-MISMATCH`: Condition: inspected input slot descriptor(s) carry valid input-side arms (`FetchRequest`, `VerificationQuery`, `BindingInput`), and any inspected slot disagrees with `params.plan_params` on `(source_id, namespace)`, `tarball_ceiling`, `call_budget`, `mutability_posture`, `tls_profile_form`, `scheme_policy`, `commitment_scheme`, `deployment_id_form`, `parameter_set_form`, or `authority_posture`.
//!   Decision: enforces exact slot-descriptor and cross-slot parameter agreement (`SourceAndNamespaceAlignment`, `AttestationSchemePolicyAlignment`, `PlaintextCtMerkle512CommitmentAlignment`, `WebPkiZeroRttRejectingTlsBinding`, `CanonicalDeploymentAndParameterSetForms`, `ZeroMaintainerCommitmentEscrowPosture`) from declarations and descriptors alone without inspecting private payload bytes (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `UpstreamTarballFormDescriptor`, `ReleaseAttestationFormDescriptor`, and `EscrowProvenanceFormDescriptor` projections (`source_id`, `namespace`) from [`crate::declaration`].
//!   Outcome: returns `Err(IngestCompositionRefusal)` (`MemberAndNamespaceAlignment`, `InputSlotTarballCeilingMismatch`, `InputSlotCallBudgetMismatch`, `InvalidUpstreamTlsProfileForm`, `CrossSlotSchemePolicyMismatch`, `NonCtMerkle512PlaintextScheme`, or `CrossSlotDescriptorFieldMismatch`).
//! - `BRANCH-ACCEPT-COMPOSITION-AND-COMPUTE-OUTPUT-FORMS`: Condition: all least-authority custody/secret checks, optional `StageIdempotencyKey` execution-scope narrowing, `LC08`/`S30` `IngestAttestationSchemePolicy` and `SignatureSchemeId` checks, tarball byte-ceiling and call-budget bounds, `WebPkiBrowserEndpoint` TLS 1.3 and Option C1 `CtMerkle512_4kV1` `Public` commitment rules, declaration relation/inheritance/inner-selection checks, and `FullBundle` or `ActiveSlot` input descriptor checks succeed.
//!   Decision: projects `(active_input_slot, active_output_slot)` from `params.plan_params.operation_kind`, filters `SignatureSchemeId::ALL` via `params.plan_params.scheme_policy.admits_signature_scheme` into `admitted_signature_schemes`, resolves `accepted_input_forms: IngestInputFormBundle` (preserving `FullBundle` or completing companion input slots from `params.plan_params` on `ActiveSlot`) and `output_forms: IngestOutputFormBundle` (`VerifiedTarball`, `ValidatedAttestation`, `EscrowRecord`) from declarations and plan parameters alone, and seals `IngestAcceptedComposition` (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme` from [`crate::declaration`] over `SignatureSchemeId::ALL` from [`protocol_products::key_commitment`], `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(IngestAcceptedComposition)` carrying `output_forms` and admitted compatibility, inheritance, inner-selection, posture, and narrowed execution-key metadata directly.
//!
//! Branches (`IngestCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `IngestCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical `.name()` spellings, numeric byte/millisecond/attempt bounds, `SecretFormDescriptor::fmt`, and `SingleUseFormDescriptor::fmt` with zero raw secret bytes.
//!   Dependency: `<Identifier>::name` from [`crate::declaration`], [`package_host_port::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`]; `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-NONE`: Condition: any `IngestCompositionRefusal` variant is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero underlying callee error source because `IngestCompositionRefusal` originates directly in `ingest_port::acceptance`.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod slot_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_descriptors_and_admit;
#[cfg(test)]
mod test_policy_and_bounds;
#[cfg(test)]
mod test_relations_and_slots;

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{IngestIdentifier, IngestInputSlot};

use self::checks::{
    admit_attestation_policy_and_schemes, admit_declaration_relations_inheritances_and_inners,
    admit_execution_key, admit_least_authority_slots, admit_tarball_ceiling_and_call_budget,
    admit_tls_and_option_c1, operation_slots,
};
use self::slot_checks::{admit_input_forms, compute_output_forms};

pub use self::interface::{
    AdmitIngestCompositionFn, IngestAcceptanceDeps, IngestAcceptanceInputForms,
    IngestAcceptanceParams, IngestAcceptancePayload, IngestAcceptanceReturn,
    IngestAcceptedComposition, IngestCompositionRefusal, IngestReceivedSlotForm,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IngestAcceptanceDepsOverrides, IngestAcceptanceParamsOverrides,
    IngestAcceptancePayloadOverrides, IngestAcceptedCompositionOverrides,
    build_ingest_acceptance_deps, build_ingest_acceptance_params, build_ingest_acceptance_payload,
    build_ingest_accepted_composition, mock_admit_ingest_composition,
};

impl IngestReceivedSlotForm {
    /// Projects this received slot form onto its owning [`IngestInputSlot`].
    #[must_use]
    pub const fn slot(self) -> IngestInputSlot {
        match self {
            Self::TarballFetch(_) => IngestInputSlot::TarballFetchRequest,
            Self::AttestationQuery(_) => IngestInputSlot::AttestationVerificationQuery,
            Self::EscrowBinding(_) => IngestInputSlot::EscrowProvenanceBindingInput,
        }
    }

    /// Projects this received slot form onto its carried [`IngestIdentifier`].
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::TarballFetch(descriptor) => descriptor.source_id(),
            Self::AttestationQuery(descriptor) => descriptor.source_id(),
            Self::EscrowBinding(descriptor) => descriptor.source_id(),
        }
    }

    /// Projects this received slot form onto its carried [`PackageNamespaceIdentifier`].
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::TarballFetch(descriptor) => descriptor.namespace(),
            Self::AttestationQuery(descriptor) => descriptor.namespace(),
            Self::EscrowBinding(descriptor) => descriptor.namespace(),
        }
    }

    /// Always returns `None` because read-only public upstream ingest carries zero single-use custody slots.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::TarballFetch(descriptor) => descriptor.single_use_form_descriptor(),
            Self::AttestationQuery(descriptor) => descriptor.single_use_form_descriptor(),
            Self::EscrowBinding(descriptor) => descriptor.single_use_form_descriptor(),
        }
    }
}

/// Pure deterministic family-acceptance and pre-decode receipt check for `ingest-port` (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
///
/// Enforces least-authority zero single-use and zero secret-material isolation, narrows optional
/// execution idempotency keys, checks attestation scheme policies (`EcdsaP256Only` / `EcdsaP256OrP384`),
/// tarball ceiling and call-budget bounds, `0-RTT`-rejecting WebPKI TLS 1.3 and Option C1
/// `CtMerkle512_4kV1` `Public` commitment rules, declaration relations/inheritances/inner selections,
/// and `FullBundle` or `ActiveSlot` input descriptors before projecting output forms from declarations
/// and plan parameters alone.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, FF-01, PC-02, LC08, S30, BRANCH-ACCEPT-COMPOSITION-AND-COMPUTE-OUTPUT-FORMS, BRANCH-UNSUPPORTED-ATTESTATION-POLICY-OR-SIGNATURE-SCHEME
/// // Contract: admit_ingest_composition admits a coherent EcdsaP256Only FetchUpstreamTarball bundle and refuses EcdsaP384 under EcdsaP256Only fail-closed.
/// // Arrange: a valid npm IngestMemberDeclaration, FetchUpstreamTarball plan params, matching FullBundle, and one payload requesting EcdsaP256 vs another requesting EcdsaP384.
/// // Act: call admit_ingest_composition twice with those payloads.
/// // Assert: the EcdsaP256 call returns Ok with VerifiedUpstreamTarball active output slot and {EcdsaP256} admitted schemes, while the EcdsaP384 call returns Err(DisallowedAttestationSignatureScheme).
/// use std::collections::{BTreeMap, BTreeSet};
/// use ingest_port::acceptance::{
///     IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
///     IngestAcceptancePayload, IngestCompositionRefusal, admit_ingest_composition,
/// };
/// use ingest_port::declaration::{
///     EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
///     IngestCallBudget, IngestCallBudgetConstructorParams, IngestCrashRepetition,
///     IngestCrossSlotRelation, IngestDeclarationError, IngestEffectPosture, IngestIdentifier,
///     IngestInheritedProperty, IngestInnerSelection, IngestInputFormBundle, IngestInputSlot,
///     IngestMemberDeclaration, IngestMemberDeclarationConstructorParams, IngestOperationKind,
///     IngestOutputInheritance, IngestOutputSlot, IngestStagePlanParams,
///     IngestTransientFailureKind, MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS,
///     MAX_UPSTREAM_TARBALL_CEILING_BYTES, MIN_INGEST_DEADLINE_MILLIS,
///     MIN_UPSTREAM_TARBALL_CEILING_BYTES, ReleaseAttestationFormDescriptor,
///     TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
///     UpstreamTarballSizeCeilingConstructorParams,
/// };
/// use package_host_port::declaration::PackageNamespaceIdentifier;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
///
/// // Arrange
/// let min_ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams {
///         max_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
///     },
/// )?;
/// let max_ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams {
///         max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
///     },
/// )?;
/// let plan_ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams { max_bytes: 8_192 },
/// )?;
/// let call_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
///     deadline_millis: 5_000,
///     max_attempts: 2,
///     base_backoff_millis: 100,
/// })?;
/// let declaration = IngestMemberDeclaration::try_new(IngestMemberDeclarationConstructorParams {
///     identifier: IngestIdentifier::Npm,
///     namespace: PackageNamespaceIdentifier::Npm,
///     admitted_scheme_policies: BTreeSet::from([IngestAttestationSchemePolicy::EcdsaP256Only]),
///     min_tarball_ceiling: min_ceiling,
///     max_tarball_ceiling: max_ceiling,
///     min_deadline_millis: MIN_INGEST_DEADLINE_MILLIS,
///     max_deadline_millis: MAX_INGEST_DEADLINE_MILLIS,
///     max_retry_attempts: MAX_INGEST_RETRY_ATTEMPTS,
///     transient_retry_failures: IngestTransientFailureKind::ALL.into_iter().collect(),
///     mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///     accepted_tls_profile_forms: BTreeSet::from([
///         TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     ]),
///     accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///     accepted_deployment_id_forms: BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]),
///     accepted_parameter_set_forms: BTreeSet::from([
///         ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     ]),
///     authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
///     declared_single_use_slot_forms: IngestInputSlot::ALL
///         .into_iter()
///         .map(|slot| (slot, None))
///         .collect(),
///     output_inheritances: BTreeSet::from([IngestOutputInheritance {
///         output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
///         property: IngestInheritedProperty::TarballCeiling,
///         source_input_slot: IngestInputSlot::TarballFetchRequest,
///     }]),
///     cross_slot_relations: IngestCrossSlotRelation::ALL.into_iter().collect(),
///     fixed_inner_selections: IngestInnerSelection::ALL.into_iter().collect(),
///     effect_posture: IngestEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: IngestCrashRepetition::SafeReadOnlyRepeatable,
///     can_raise_post_admission_refusal: true,
/// })?;
/// let plan_params = IngestStagePlanParams {
///     operation_kind: IngestOperationKind::FetchUpstreamTarball,
///     source_id: IngestIdentifier::Npm,
///     namespace: PackageNamespaceIdentifier::Npm,
///     scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     tarball_ceiling: plan_ceiling,
///     call_budget,
///     mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
/// };
/// let input_bundle = IngestInputFormBundle {
///     tarball_fetch: UpstreamTarballFormDescriptor::FetchRequest {
///         source_id: IngestIdentifier::Npm,
///         namespace: PackageNamespaceIdentifier::Npm,
///         tarball_ceiling: plan_ceiling,
///         call_budget,
///         mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     },
///     attestation_query: ReleaseAttestationFormDescriptor::VerificationQuery {
///         source_id: IngestIdentifier::Npm,
///         namespace: PackageNamespaceIdentifier::Npm,
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     },
///     escrow_binding: EscrowProvenanceFormDescriptor::BindingInput {
///         source_id: IngestIdentifier::Npm,
///         namespace: PackageNamespaceIdentifier::Npm,
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
///     },
/// };
/// let deps = IngestAcceptanceDeps {};
/// let params = IngestAcceptanceParams {
///     declaration,
///     plan_params,
/// };
/// let valid_payload = IngestAcceptancePayload {
///     input_forms: IngestAcceptanceInputForms::FullBundle(input_bundle),
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     presented_single_use_slots: BTreeMap::new(),
///     presented_secret_slots: BTreeMap::new(),
///     execution_key: None,
///     required_attestation_schemes: BTreeSet::from([SignatureSchemeId::EcdsaP256]),
/// };
/// let disallowed_payload = IngestAcceptancePayload {
///     required_attestation_schemes: BTreeSet::from([SignatureSchemeId::EcdsaP384]),
///     ..valid_payload.clone()
/// };
///
/// // Act
/// let accepted = admit_ingest_composition(&deps, params.clone(), valid_payload);
/// let refused = admit_ingest_composition(&deps, params, disallowed_payload);
///
/// // Assert
/// assert_eq!(
///     accepted.as_ref().map(|c| c.active_output_slot),
///     Ok(IngestOutputSlot::VerifiedUpstreamTarball)
/// );
/// assert_eq!(
///     accepted.as_ref().map(|c| &c.admitted_signature_schemes),
///     Ok(&BTreeSet::from([SignatureSchemeId::EcdsaP256]))
/// );
/// assert_eq!(
///     refused,
///     Err(IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         disallowed_scheme: SignatureSchemeId::EcdsaP384,
///     })
/// );
/// # Ok::<(), IngestDeclarationError>(())
/// ```
pub fn admit_ingest_composition(
    deps: &IngestAcceptanceDeps,
    params: IngestAcceptanceParams,
    payload: IngestAcceptancePayload,
) -> IngestAcceptanceReturn {
    let IngestAcceptanceDeps {} = *deps;
    let declaration = &params.declaration;
    let plan = params.plan_params;

    admit_least_authority_slots(declaration, &payload)?;
    let admitted_execution_key = admit_execution_key(declaration, payload.execution_key)?;
    admit_attestation_policy_and_schemes(declaration, plan, &payload.required_attestation_schemes)?;
    admit_tarball_ceiling_and_call_budget(declaration, plan)?;
    admit_tls_and_option_c1(declaration, plan, payload.plaintext_disclosure_mode)?;

    let (active_input_slot, active_output_slot) = operation_slots(plan.operation_kind);
    admit_declaration_relations_inheritances_and_inners(
        declaration,
        plan,
        active_input_slot,
        active_output_slot,
    )?;

    let accepted_input_forms = admit_input_forms(plan, active_input_slot, payload.input_forms)?;
    let output_forms = compute_output_forms(plan);
    let admitted_signature_schemes: BTreeSet<SignatureSchemeId> = SignatureSchemeId::ALL
        .into_iter()
        .filter(|scheme| plan.scheme_policy.admits_signature_scheme(*scheme))
        .collect();

    Ok(IngestAcceptedComposition {
        source_id: plan.source_id,
        namespace: plan.namespace,
        operation_kind: plan.operation_kind,
        active_input_slot,
        active_output_slot,
        scheme_policy: plan.scheme_policy,
        admitted_signature_schemes,
        tarball_ceiling: plan.tarball_ceiling,
        call_budget: plan.call_budget,
        mutability_posture: plan.mutability_posture,
        tls_profile_form: plan.tls_profile_form,
        commitment_scheme: plan.commitment_scheme,
        plaintext_disclosure_mode: payload.plaintext_disclosure_mode,
        deployment_id_form: plan.deployment_id_form,
        parameter_set_form: plan.parameter_set_form,
        authority_posture: plan.authority_posture,
        accepted_input_forms,
        output_forms,
        output_inheritances: declaration.output_inheritances().clone(),
        cross_slot_relations: declaration.cross_slot_relations().clone(),
        fixed_inner_selections: declaration.fixed_inner_selections().clone(),
        effect_posture: declaration.effect_posture(),
        crash_repetition: declaration.crash_repetition(),
        admitted_execution_key,
    })
}
