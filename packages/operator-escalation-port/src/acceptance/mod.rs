//! Pre-run DAG fold and receipt slot-form acceptance function for `operator-escalation-port`, checking member declarations, `resumable` finality mode, and secret-free unresolvable-lease and compensation-alert form descriptors while returning computed output forms or a composition refusal directly.
//!
//! Cross-references [`crate::declaration`], upstream custody wrappers and idempotency primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and deployment-identity, Merkle-commitment, key-commitment, credential-form, and explicit-nonce intent and voucher product forms in [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//! Sharing one pure, deterministic acceptance function across `plan-orchestrator` pre-run DAG folding and `operator-escalation-port` receipt checking guarantees that every member-declaration, `Resumable` finality-ordering, crash-repetition, secret-free custody-summary, and protocol-profile form constraint is decided from closed descriptors and plan parameters alone before any adapter construction, byte-frame parsing, or process-boundary escalation side effect occurs.
//! Because escalated alerts are secret-free, multi-use diagnostic boundary products carrying zero `SecretWrapper` or `SingleUseWrapper` values, pre-run and receipt composition refusals own no single-use inputs and surface as a distinct `OperatorEscalationCompositionRefusal` error separate from runtime `OperatorEscalationError` dispositions.
//!
//! Requirements:
//! - `XA-04@v2`
//! - `RO-05`
//!
//! Coupled: `operator_escalation_port::declaration`, `operator_escalation_port::call`
//!
//! Architectural surface and owned types (with zero production `Default` derives and zero shared prefix or suffix across every closed enum's variants):
//! - Closed fold-policy and topological-ordering identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL: [Self; 2]` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` without wildcard arms:
//!   - `EscalationStageRepetitionPolicy` (`KeyDeduplicatedOnly`, `CrashRepetitionAdmitted`, spellings `"key_deduplicated_only"` and `"crash_repetition_admitted"`) stating whether the stage's plan admission permits a member whose effect may repeat after a crash (`EscalationCrashRepetition::MayRepeatAfterCrash` from [`crate::declaration`]) instead of requiring key-deduplicated service execution.
//!   - `EscalationFinalityOrderContext` (`StrictlyDownstream`, `ConcurrentOrLaterRefusalPresent`, spellings `"strictly_downstream"` and `"concurrent_or_later_refusal_present"`) stating whether every other stage capable of raising a post-admission refusal stands strictly upstream of this `Resumable` escalation stage in the DAG (because a `Resumable` stage retries idempotently to completion without a compensation hook and therefore cannot precede or run alongside another refusal-capable stage).
//! - Four-slot standalone acceptance input, output, refusal, and signature types:
//!   - `OperatorEscalationAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless unit struct `pub struct OperatorEscalationAcceptanceDeps;`, carrying zero collaborator handles because slot-form and finality acceptance is pure deterministic computation over declarations, plan parameters, and form descriptors with zero process-boundary I/O).
//!   - `OperatorEscalationAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: OperatorEscalationMemberDeclaration, pub plan_params: OperatorEscalationPlanParams, pub stage_expected_finality: OperatorEscalationFinalityMode, pub finality_order_context: EscalationFinalityOrderContext, pub repetition_policy: EscalationStageRepetitionPolicy }` over [`crate::declaration`], admitting any `declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` sealed on `declaration` via `OperatorEscalationTypedDeclarationParams` or `OperatorEscalationMemberDeclarationParams`).
//!   - `EscalationUpstreamDescriptorBindings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) grouping optional upstream DAG descriptor attachments across diagnostic, custody, and protocol-anchor slots:
//!     - Diagnostic and secret-free custody fields: `pub key_scope_kind: Option<IdempotencyScopeKind>`, `pub durable_job_state: Option<EscalatedDurableJobState>`, `pub custodied_secret_form: Option<SecretFormDescriptor>`, `pub custodied_single_use_form: Option<SingleUseFormDescriptor>`, and `pub content_commitment_root_form: Option<MerkleRootForm>` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::merkle_commitment`].
//!     - Protocol-anchor fields (admitted exclusively on `BaseEvm` and `ChainPq` profiles): `pub caip2_namespace: Option<Caip2ChainNamespace>`, `pub principal_form: Option<PrincipalIdFormDescriptor>`, `pub entitlement_form: Option<EntitlementIdFormDescriptor>`, `pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>`, `pub credential_form: Option<CredentialForm>`, `pub signed_intent_form: Option<SignedIntentFormDescriptor>`, and `pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>` over [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - `OperatorEscalationAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub incident_alert_form: OperatorEscalationAlertFormDescriptor, pub upstream_descriptors: Option<EscalationUpstreamDescriptorBindings> }`, declaring `upstream_descriptors` as `Option` so pre-decode receipt checks pass `None` when only `OperatorEscalationAlertProduct::form_descriptor` is available before `decode_receipt`, while pre-run DAG fold checks pass `Some(...)` to verify upstream stage descriptor compatibility ahead of member construction).
//!   - `OperatorEscalationAcceptedForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub accepted_alert_form: OperatorEscalationAlertFormDescriptor, pub emitted_receipt_form: OperatorEscalationReceiptFormDescriptor, pub finality_mode: OperatorEscalationFinalityMode, pub crash_repetition: EscalationCrashRepetition, pub inherited_output_fields: &'static [EscalationOutputFieldInheritance] }` over [`crate::declaration`]).
//!   - `OperatorEscalationCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, implementing `std::fmt::Display` and `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero secret bytes, and zero `Debug`-formatted identifier strings):
//!     - Finality, ordering, repetition, and slot-form variants: `FinalityModeMismatch { expected_mode: OperatorEscalationFinalityMode, declared_mode: OperatorEscalationFinalityMode }`, `ResumableOrderingViolation`, `UnadmittedCrashRepetition { identifier: OperatorEscalationIdentifier }`, `PlanFormUnsupportedByMember { identifier: OperatorEscalationIdentifier, expected_form: OperatorEscalationAlertFormDescriptor }`, `SlotFormUnsupportedByMember { slot: OperatorEscalationInputSlot, identifier: OperatorEscalationIdentifier, received_form: OperatorEscalationAlertFormDescriptor }`, and `SlotFormDisagreesWithPlan { slot: OperatorEscalationInputSlot, expected_form: OperatorEscalationAlertFormDescriptor, received_form: OperatorEscalationAlertFormDescriptor }`.
//!     - Diagnostic, custody-safety, and Merkle-root variants: `IncompatibleIdempotencyScope { incident_kind: OperatorEscalationIncidentKind, scope_kind: IdempotencyScopeKind }`, `IncompatibleDurableJobState { incident_kind: OperatorEscalationIncidentKind, durable_job_state: EscalatedDurableJobState }`, `MemoryOnlyCustodySecretForbidden { material_kind: SecretMaterialKind }`, `CustodiedSecretLengthOutOfBounds { declared_byte_length: usize, min_bytes: usize, max_bytes: usize }`, `MemoryOnlySingleUseCustodyForbidden { single_use_form: SingleUseFormDescriptor }`, `CustodiedSingleUseLengthOutOfBounds { declared_byte_length: usize, min_bytes: usize, max_bytes: usize }`, and `AbsentPlaintextMerkleRootUnsupported { root_form: MerkleRootForm }`.
//!     - Protocol-profile anchor variants: `ProtocolAnchorForbiddenOnHostProfile { alert_form: OperatorEscalationAlertFormDescriptor }`, `ChainNamespaceProfileMismatch { profile: EscalationProtocolProfile, expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace }`, `PrincipalFormProfileMismatch { profile: EscalationProtocolProfile, expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, and `EntitlementFormProfileMismatch { profile: EscalationProtocolProfile, expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`.
//!     - Replay-witness variants: `ConflictingReplayWitnessForms { intent_form: SignedIntentFormDescriptor, voucher_form: ClaimVoucherFormDescriptor }`, `SignedIntentFormProfileMismatch { profile: EscalationProtocolProfile, expected_namespace: Caip2ChainNamespace, intent_form: SignedIntentFormDescriptor }`, and `ClaimVoucherFormProfileMismatch { profile: EscalationProtocolProfile, expected_principal_form: PrincipalIdFormDescriptor, voucher_form: ClaimVoucherFormDescriptor }`.
//!   - Direct return and function aliases `OperatorEscalationAcceptanceReturn = Result<OperatorEscalationAcceptedForms, OperatorEscalationCompositionRefusal>` (with zero per-function return wrapper struct) and `OperatorEscalationAcceptanceFn = fn(&OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams, OperatorEscalationAcceptancePayload) -> OperatorEscalationAcceptanceReturn`, implemented by `pub fn accept_operator_escalation(deps: &OperatorEscalationAcceptanceDeps, params: OperatorEscalationAcceptanceParams, payload: OperatorEscalationAcceptancePayload) -> OperatorEscalationAcceptanceReturn`.
//! - `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders (`*Overrides` deriving `Default` + `build_*` returning valid production values):
//!   `OperatorEscalationAcceptanceDepsOverrides` and `build_operator_escalation_acceptance_deps`, `OperatorEscalationAcceptanceParamsOverrides` and `build_operator_escalation_acceptance_params` (defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()` carrying `BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)`), `EscalationUpstreamDescriptorBindingsOverrides` and `build_escalation_upstream_descriptor_bindings`, `OperatorEscalationAcceptancePayloadOverrides` and `build_operator_escalation_acceptance_payload`, and `OperatorEscalationAcceptedFormsOverrides` and `build_operator_escalation_accepted_forms`.
//!
//! Branches (`EscalationStageRepetitionPolicy::name` and `EscalationFinalityOrderContext::name`):
//! - `BRANCH-POLICY-ENUM-SPELLING`: Condition: `self` is any closed variant of `EscalationStageRepetitionPolicy` (`KeyDeduplicatedOnly` or `CrashRepetitionAdmitted`) or `EscalationFinalityOrderContext` (`StrictlyDownstream` or `ConcurrentOrLaterRefusalPresent`).
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns `"key_deduplicated_only"` or `"crash_repetition_admitted"` on `EscalationStageRepetitionPolicy`, and `"strictly_downstream"` or `"concurrent_or_later_refusal_present"` on `EscalationFinalityOrderContext`.
//!
//! Branches (`OperatorEscalationCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `OperatorEscalationCompositionRefusal` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms renders a deterministic secret-free message using closed identifier `.name()` accessors, `SingleUseFormDescriptor` `Display`, `MerkleRootForm` role/codec accessors, and decimal byte bounds without `Debug` formatting, while `Error::source` returns `None` because every composition refusal originates in `operator-escalation-port/acceptance`.
//!   Dependency: closed identifier `.name()` and `Display` methods across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: writes the formatted composition-refusal message returning `std::fmt::Result` from `Display::fmt` and returns `None` from `Error::source`.
//!
//! Branches (`accept_operator_escalation`):
//! - `BRANCH-ACCEPT-FINALITY-MODE-MISMATCH`: Condition: `params.stage_expected_finality` (`Compensable` or `Terminal`) differs from `params.declaration.finality_mode()` (`OperatorEscalationFinalityMode::Resumable`).
//!   Decision: exhaustive comparison over `OperatorEscalationFinalityMode` refuses any stage wiring that expects `Compensable` or `Terminal` semantics from a `Resumable` operator-escalation member. Dependency: `OperatorEscalationMemberDeclaration::finality_mode`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::FinalityModeMismatch { expected_mode: params.stage_expected_finality, declared_mode: params.declaration.finality_mode() })`.
//! - `BRANCH-ACCEPT-RESUMABLE-ORDERING-VIOLATION`: Condition: `params.stage_expected_finality == params.declaration.finality_mode()` and `params.finality_order_context` is `EscalationFinalityOrderContext::ConcurrentOrLaterRefusalPresent`.
//!   Decision: exhaustive `match` over `EscalationFinalityOrderContext` refuses the DAG stage because a `Resumable` escalation stage declares no compensation and must stand strictly downstream of every other refusal-capable stage. Dependency: none.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::ResumableOrderingViolation)`.
//! - `BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION`: Condition: finality checks pass, `params.declaration.crash_repetition()` is `EscalationCrashRepetition::MayRepeatAfterCrash`, and `params.repetition_policy` is `EscalationStageRepetitionPolicy::KeyDeduplicatedOnly`.
//!   Decision: exhaustive `match` over `(params.declaration.crash_repetition(), params.repetition_policy)` refuses a crash-repeating escalation member when the stage plan has not explicitly admitted crash repetition. Dependency: `OperatorEscalationMemberDeclaration::crash_repetition` and `OperatorEscalationMemberDeclaration::identifier`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition { identifier: params.declaration.identifier() })`.
//! - `BRANCH-ACCEPT-PLAN-FORM-UNSUPPORTED-BY-MEMBER`: Condition: finality and crash-repetition checks pass and `!params.declaration.admits_plan_params(params.plan_params)`.
//!   Decision: rejects stage plan parameters whose computed `expected_alert_form()` is absent from `params.declaration.accepted_incident_alert_forms()`. Dependency: `OperatorEscalationMemberDeclaration::admits_plan_params`, `OperatorEscalationMemberDeclaration::identifier`, and `OperatorEscalationPlanParams::expected_alert_form`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::PlanFormUnsupportedByMember { identifier: params.declaration.identifier(), expected_form: params.plan_params.expected_alert_form() })`.
//! - `BRANCH-ACCEPT-SLOT-FORM-UNSUPPORTED-BY-MEMBER`: Condition: `params.declaration.admits_plan_params(params.plan_params)` holds and `!params.declaration.accepts_alert_form(payload.incident_alert_form)`.
//!   Decision: refuses `OperatorEscalationInputSlot::IncidentAlert` descriptor not accepted by the member declaration before any payload decode. Dependency: `OperatorEscalationMemberDeclaration::accepts_alert_form` and `OperatorEscalationMemberDeclaration::identifier`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::SlotFormUnsupportedByMember { slot: OperatorEscalationInputSlot::IncidentAlert, identifier: params.declaration.identifier(), received_form: payload.incident_alert_form })`.
//! - `BRANCH-ACCEPT-SLOT-FORM-DISAGREES-WITH-PLAN`: Condition: both `params.plan_params.expected_alert_form()` and `payload.incident_alert_form` are accepted by `params.declaration`, and `payload.incident_alert_form != params.plan_params.expected_alert_form()`.
//!   Decision: refuses `OperatorEscalationInputSlot::IncidentAlert` descriptor whose incident kind or protocol profile disagrees with the stage's admitted `plan_params`. Dependency: `OperatorEscalationPlanParams::expected_alert_form`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::SlotFormDisagreesWithPlan { slot: OperatorEscalationInputSlot::IncidentAlert, expected_form: params.plan_params.expected_alert_form(), received_form: payload.incident_alert_form })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-IDEMPOTENCY-SCOPE`: Condition: slot-form checks pass, `payload.upstream_descriptors` is `Some(bindings)` carrying `key_scope_kind == Some(scope_kind)`, and `!payload.incident_alert_form.incident_kind().admits_idempotency_scope(scope_kind)`.
//!   Decision: rejects upstream idempotency-key scope incompatible with the alert form's `OperatorEscalationIncidentKind` (`SagaCompensation` on `UnresolvableLease`, or `StageExecution`, `InnerFamilyCall`, or `SagaFinalizer` on `CompensationFailure`). Dependency: `OperatorEscalationAlertFormDescriptor::incident_kind` and `OperatorEscalationIncidentKind::admits_idempotency_scope`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope { incident_kind: payload.incident_alert_form.incident_kind(), scope_kind })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-DURABLE-JOB-STATE`: Condition: prior checks pass, `payload.upstream_descriptors` carries `durable_job_state == Some(durable_job_state)`, and `!durable_job_state.is_admitted_for_incident(payload.incident_alert_form.incident_kind())`.
//!   Decision: rejects upstream durable-job-state identifier incompatible with the alert form's `OperatorEscalationIncidentKind`. Dependency: `OperatorEscalationAlertFormDescriptor::incident_kind` and `EscalatedDurableJobState::is_admitted_for_incident`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::IncompatibleDurableJobState { incident_kind: payload.incident_alert_form.incident_kind(), durable_job_state })`.
//! - `BRANCH-ACCEPT-MEMORY-ONLY-CUSTODY-SECRET-REFUSED`: Condition: prior checks pass and `payload.upstream_descriptors` carries `custodied_secret_form == Some(secret_form)` with `secret_form.custody_class() == SecretCustodyClass::MemoryOnly`.
//!   Decision: exhaustive `match` over `SecretCustodyClass` refuses memory-only secret descriptors so transient in-memory secrets (`DecryptedCredential`, `PieceGroupKey`, `VerificationSecret`, and sibling `MemoryOnly` kinds) are never referenced as persisted custody diagnostics (`XA-04`). Dependency: `SecretFormDescriptor::custody_class` and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden { material_kind: secret_form.material_kind() })`.
//! - `BRANCH-ACCEPT-CUSTODIED-SECRET-LENGTH-OUT-OF-BOUNDS`: Condition: prior checks pass and `payload.upstream_descriptors` carries `custodied_secret_form == Some(secret_form)` (`SecretCustodyClass::CustodyProtected`) with `secret_form.declared_byte_length() < MIN_SECRET_BYTE_LENGTH` or `secret_form.declared_byte_length() > MAX_SECRET_BYTE_LENGTH`.
//!   Decision: rejects zero-width or oversized `SecretFormDescriptor` outside `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH` (`1..=8_388_608`). Dependency: `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::CustodiedSecretLengthOutOfBounds { declared_byte_length: secret_form.declared_byte_length(), min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: MAX_SECRET_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-MEMORY-ONLY-SINGLE-USE-CUSTODY-REFUSED`: Condition: prior checks pass and `payload.upstream_descriptors` carries `custodied_single_use_form == Some(single_use_form)` with `single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)`.
//!   Decision: exhaustive `match` over `Option<SecretCustodyClass>` refuses single-use descriptors backed by memory-only secret material while admitting `Some(SecretCustodyClass::CustodyProtected)` and `None` (`PublicUnscoped`). Dependency: `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::MemoryOnlySingleUseCustodyForbidden { single_use_form })`.
//! - `BRANCH-ACCEPT-CUSTODIED-SINGLE-USE-LENGTH-OUT-OF-BOUNDS`: Condition: prior checks pass and `payload.upstream_descriptors` carries `custodied_single_use_form == Some(single_use_form)` with `single_use_form.declared_byte_length() < MIN_SINGLE_USE_BYTE_LENGTH` or `single_use_form.declared_byte_length() > MAX_SINGLE_USE_BYTE_LENGTH`.
//!   Decision: rejects zero-width or oversized `SingleUseFormDescriptor` outside `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH` (`1..=8_388_608`). Dependency: `SingleUseFormDescriptor::declared_byte_length` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::CustodiedSingleUseLengthOutOfBounds { declared_byte_length: single_use_form.declared_byte_length(), min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-ABSENT-PLAINTEXT-MERKLE-ROOT-REFUSED`: Condition: prior checks pass and `payload.upstream_descriptors` carries `content_commitment_root_form == Some(root_form)` where `root_form` is `MerkleRootForm::PlaintextAbsent { .. }` (`root_form.disclosure_mode() == Some(PlaintextRootDisclosureMode::Absent)`).
//!   Decision: exhaustive `match` over `MerkleRootForm` refuses `PlaintextAbsent` because `ContentCommitmentAnchor` pairs `(MerkleObjectRole, MerkleRoot)` requiring a concrete non-zero `MerkleRoot` whereas `PlaintextAbsent` encodes the `[0_u8; 64]` absence sentinel. Dependency: `MerkleRootForm::disclosure_mode` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported { root_form })`.
//! - `BRANCH-ACCEPT-HOST-PROFILE-FORBIDS-PROTOCOL-ANCHOR`: Condition: prior checks pass, `payload.incident_alert_form.protocol_profile() == EscalationProtocolProfile::HostOnly`, and `payload.upstream_descriptors` carries `Some(_)` in any protocol-anchor field (`caip2_namespace`, `principal_form`, `entitlement_form`, `handshake_key_commitment_form`, `credential_form`, `signed_intent_form`, or `claim_voucher_form`).
//!   Decision: refuses protocol-anchor descriptors on `HostOnly` alert forms (`HostProcessUnresolvableLease` and `HostProcessCompensationAlert`) because host-only alert views omit `ProtocolEscalationAnchor`. Dependency: `OperatorEscalationAlertFormDescriptor::protocol_profile`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile { alert_form: payload.incident_alert_form })`.
//! - `BRANCH-ACCEPT-CHAIN-NAMESPACE-PROFILE-MISMATCH`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` carries `caip2_namespace == Some(actual_namespace)` differing from `expected_namespace` (`protocol_profile.expected_caip2_namespace()`, projecting `BaseEvm` to `Caip2ChainNamespace::Eip155` and `ChainPq` to `Caip2ChainNamespace::ChainPq`).
//!   Decision: rejects cross-chain `CAIP-2` namespace wiring between `Base` EVM and `Chain_PQ` escalation profiles. Dependency: `OperatorEscalationAlertFormDescriptor::protocol_profile` and `EscalationProtocolProfile::expected_caip2_namespace`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::ChainNamespaceProfileMismatch { profile, expected_namespace, actual_namespace })`.
//! - `BRANCH-ACCEPT-PRINCIPAL-FORM-PROFILE-MISMATCH`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` carries `principal_form == Some(actual_form)` differing from `expected_form` (`protocol_profile.expected_principal_form()`, projecting `BaseEvm` to `PrincipalIdFormDescriptor::EvmBytes20` and `ChainPq` to `PrincipalIdFormDescriptor::ProtocolBytes64`).
//!   Decision: rejects `20`-byte EVM versus `64`-byte `Chain_PQ` principal form mismatch against the alert's protocol profile. Dependency: `EscalationProtocolProfile::expected_principal_form`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::PrincipalFormProfileMismatch { profile, expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-ENTITLEMENT-FORM-PROFILE-MISMATCH`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` carries `entitlement_form == Some(actual_form)` differing from `expected_form` (`protocol_profile.expected_entitlement_form()`, projecting `BaseEvm` to `EntitlementIdFormDescriptor::EvmUint256` and `ChainPq` to `EntitlementIdFormDescriptor::ProtocolBytes64`).
//!   Decision: rejects EVM `uint256` versus `Chain_PQ` `bytes64` entitlement form mismatch against the alert's protocol profile. Dependency: `EscalationProtocolProfile::expected_entitlement_form`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::EntitlementFormProfileMismatch { profile, expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-CONFLICTING-REPLAY-WITNESS-FORMS`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` simultaneously carries `signed_intent_form == Some(intent_form)` and `claim_voucher_form == Some(voucher_form)`.
//!   Decision: refuses simultaneous intent and claim-voucher witness descriptors because `ProtocolEscalationAnchor::replay_witness` holds at most one `EscalationReplayWitness` variant. Dependency: none.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms { intent_form, voucher_form })`.
//! - `BRANCH-ACCEPT-SIGNED-INTENT-FORM-PROFILE-MISMATCH`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` carries `signed_intent_form == Some(intent_form)` (with `claim_voucher_form == None`) where `intent_form.caip2_namespace() != expected_namespace`.
//!   Decision: refuses `SignedIntentFormDescriptor` (`EvmEip712` versus `PqNativeMlDsa87`) whose `CAIP-2` namespace disagrees with the alert's protocol profile. Dependency: `SignedIntentFormDescriptor::caip2_namespace` from [`protocol_products::intent_and_voucher_forms`] and `EscalationProtocolProfile::expected_caip2_namespace`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::SignedIntentFormProfileMismatch { profile, expected_namespace, intent_form })`.
//! - `BRANCH-ACCEPT-CLAIM-VOUCHER-FORM-PROFILE-MISMATCH`: Condition: prior checks pass on a `BaseEvm` or `ChainPq` alert form and `payload.upstream_descriptors` carries `claim_voucher_form == Some(voucher_form)` (with `signed_intent_form == None`) where `voucher_form.principal_form() != expected_principal_form`.
//!   Decision: refuses `ClaimVoucherFormDescriptor` (`BaseDualSigned` versus `PqPureMlDsa87`) whose principal form disagrees with the alert's protocol profile. Dependency: `ClaimVoucherFormDescriptor::principal_form` from [`protocol_products::intent_and_voucher_forms`] and `EscalationProtocolProfile::expected_principal_form`.
//!   Outcome: returns `Err(OperatorEscalationCompositionRefusal::ClaimVoucherFormProfileMismatch { profile, expected_principal_form, voucher_form })`.
//! - `BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS-SUCCESS`: Condition: finality mode (`Resumable`), DAG topological ordering (`StrictlyDownstream`), crash-repetition policy, plan-parameter admission, `OperatorEscalationInputSlot::IncidentAlert` form matching, and (when `payload.upstream_descriptors` is `Some(_)`) all diagnostic scope, durable-job-state, secret-free custody, Merkle-root, and protocol-anchor descriptor checks pass (including optional `HandshakeKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`] and `CredentialForm` from [`protocol_products::credential_forms`] validated via exhaustive closed-variant checks on `BaseEvm` and `ChainPq` profiles).
//!   Decision: computes `emitted_receipt_form = OperatorEscalationReceiptFormDescriptor::from_alert_form(payload.incident_alert_form)` and binds `inherited_output_fields = emitted_receipt_form.inherited_field_bindings()` without reading runtime payload bytes.
//!   Dependency: `OperatorEscalationReceiptFormDescriptor::from_alert_form`, `OperatorEscalationReceiptFormDescriptor::inherited_field_bindings`, `OperatorEscalationMemberDeclaration::finality_mode`, and `OperatorEscalationMemberDeclaration::crash_repetition` from [`crate::declaration`].
//!   Outcome: returns `Ok(OperatorEscalationAcceptedForms { accepted_alert_form: payload.incident_alert_form, emitted_receipt_form, finality_mode: params.declaration.finality_mode(), crash_repetition: params.declaration.crash_repetition(), inherited_output_fields })`.
//!
//! Branches (canonical closed-set ordering across `EscalationStageRepetitionPolicy`, `EscalationFinalityOrderContext`, `OperatorEscalationAcceptanceDeps`, `OperatorEscalationAcceptanceParams`, `EscalationUpstreamDescriptorBindings`, `OperatorEscalationAcceptancePayload`, and `OperatorEscalationAcceptedForms`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `acceptance` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration order matching its `ALL` slice. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_and_policy;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_protocol_profiles;
#[cfg(test)]
mod test_stage_and_output;
#[cfg(test)]
mod test_upstream_bindings;
mod upstream_checks;

use crate::declaration::{
    EscalationCrashRepetition, OperatorEscalationFinalityMode, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor,
};

pub use self::interface::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceFn, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, OperatorEscalationAcceptanceReturn,
    OperatorEscalationAcceptedForms, OperatorEscalationCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationAcceptanceDepsOverrides,
    OperatorEscalationAcceptanceParamsOverrides, OperatorEscalationAcceptancePayloadOverrides,
    OperatorEscalationAcceptedFormsOverrides, build_escalation_upstream_descriptor_bindings,
    build_operator_escalation_acceptance_deps, build_operator_escalation_acceptance_params,
    build_operator_escalation_acceptance_payload, build_operator_escalation_accepted_forms,
    mock_accept_operator_escalation,
};

/// Validates member declaration properties, `Resumable` finality and topological ordering, crash-repetition admission, stage plan parameters, [`OperatorEscalationInputSlot::IncidentAlert`] form descriptors, and optional upstream DAG descriptor bindings, returning computed [`OperatorEscalationAcceptedForms`] or an [`OperatorEscalationCompositionRefusal`] directly.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS-SUCCESS, BRANCH-ACCEPT-FINALITY-MODE-MISMATCH
/// // Contract: accept_operator_escalation admits a StrictlyDownstream Resumable stage matching plan parameters to compute output receipt forms, and refuses Compensable stage wirings with FinalityModeMismatch.
/// // Arrange: canonical Ipc Resumable declaration, BaseEvm UnresolvableLease plan parameters, and matching EvmProtocolUnresolvableLease receipt payload, alongside a Compensable expected-finality override.
/// // Act: invoke accept_operator_escalation on the valid Resumable configuration and the mismatched Compensable configuration.
/// // Assert: valid configuration returns Ok(OperatorEscalationAcceptedForms) with EvmUnresolvableLeaseRecorded, while Compensable returns Err(FinalityModeMismatch).
/// use operator_escalation_port::acceptance::{
///     EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
///     OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
///     OperatorEscalationAcceptancePayload, OperatorEscalationAcceptedForms,
///     OperatorEscalationCompositionRefusal, accept_operator_escalation,
/// };
/// use operator_escalation_port::declaration::{
///     EscalationCrashRepetition, EscalationProtocolProfile,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
///     OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
///     OperatorEscalationIncidentKind, OperatorEscalationMemberDeclaration,
///     OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
/// };
///
/// // Arrange
/// let deps = OperatorEscalationAcceptanceDeps;
/// let declaration = OperatorEscalationMemberDeclaration::try_new(
///     OperatorEscalationIdentifier::Ipc.canonical_declaration_params(),
/// )?;
/// let plan_params = OperatorEscalationPlanParams {
///     expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///     expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
/// };
/// let payload = OperatorEscalationAcceptancePayload {
///     incident_alert_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
///     upstream_descriptors: None,
/// };
/// let valid_params = OperatorEscalationAcceptanceParams {
///     declaration: declaration.clone(),
///     plan_params,
///     stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
///     finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
///     repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
/// };
/// let mismatched_params = OperatorEscalationAcceptanceParams {
///     declaration,
///     plan_params,
///     stage_expected_finality: OperatorEscalationFinalityMode::Compensable,
///     finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
///     repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
/// };
///
/// // Act
/// let accepted = accept_operator_escalation(&deps, valid_params, payload);
/// let refused = accept_operator_escalation(&deps, mismatched_params, payload);
///
/// // Assert
/// assert_eq!(
///     accepted,
///     Ok(OperatorEscalationAcceptedForms {
///         accepted_alert_form:
///             OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
///         emitted_receipt_form:
///             OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
///         finality_mode: OperatorEscalationFinalityMode::Resumable,
///         crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
///         inherited_output_fields:
///             OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
///                 .inherited_field_bindings(),
///     })
/// );
/// assert_eq!(
///     refused,
///     Err(OperatorEscalationCompositionRefusal::FinalityModeMismatch {
///         expected_mode: OperatorEscalationFinalityMode::Compensable,
///         declared_mode: OperatorEscalationFinalityMode::Resumable,
///     })
/// );
/// # Ok::<(), OperatorEscalationDeclarationError>(())
/// ```
pub fn accept_operator_escalation(
    deps: &OperatorEscalationAcceptanceDeps,
    params: OperatorEscalationAcceptanceParams,
    payload: OperatorEscalationAcceptancePayload,
) -> OperatorEscalationAcceptanceReturn {
    let OperatorEscalationAcceptanceDeps = *deps;
    let declared_mode = params.declaration.finality_mode();
    match (params.stage_expected_finality, declared_mode) {
        (
            OperatorEscalationFinalityMode::Compensable,
            OperatorEscalationFinalityMode::Compensable,
        )
        | (OperatorEscalationFinalityMode::Resumable, OperatorEscalationFinalityMode::Resumable)
        | (OperatorEscalationFinalityMode::Terminal, OperatorEscalationFinalityMode::Terminal) => {}
        (
            OperatorEscalationFinalityMode::Compensable,
            OperatorEscalationFinalityMode::Resumable | OperatorEscalationFinalityMode::Terminal,
        )
        | (
            OperatorEscalationFinalityMode::Resumable,
            OperatorEscalationFinalityMode::Compensable | OperatorEscalationFinalityMode::Terminal,
        )
        | (
            OperatorEscalationFinalityMode::Terminal,
            OperatorEscalationFinalityMode::Compensable | OperatorEscalationFinalityMode::Resumable,
        ) => {
            return Err(OperatorEscalationCompositionRefusal::FinalityModeMismatch {
                expected_mode: params.stage_expected_finality,
                declared_mode,
            });
        }
    }

    match params.finality_order_context {
        EscalationFinalityOrderContext::StrictlyDownstream => {}
        EscalationFinalityOrderContext::ConcurrentOrLaterRefusalPresent => {
            return Err(OperatorEscalationCompositionRefusal::ResumableOrderingViolation);
        }
    }

    match (
        params.declaration.crash_repetition(),
        params.repetition_policy,
    ) {
        (
            EscalationCrashRepetition::KeyDeduplicated,
            EscalationStageRepetitionPolicy::KeyDeduplicatedOnly
            | EscalationStageRepetitionPolicy::CrashRepetitionAdmitted,
        )
        | (
            EscalationCrashRepetition::MayRepeatAfterCrash,
            EscalationStageRepetitionPolicy::CrashRepetitionAdmitted,
        ) => {}
        (
            EscalationCrashRepetition::MayRepeatAfterCrash,
            EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
        ) => {
            return Err(
                OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition {
                    identifier: params.declaration.identifier(),
                },
            );
        }
    }

    if !params.declaration.admits_plan_params(params.plan_params) {
        return Err(
            OperatorEscalationCompositionRefusal::PlanFormUnsupportedByMember {
                identifier: params.declaration.identifier(),
                expected_form: params.plan_params.expected_alert_form(),
            },
        );
    }

    if !params
        .declaration
        .accepts_alert_form(payload.incident_alert_form)
    {
        return Err(
            OperatorEscalationCompositionRefusal::SlotFormUnsupportedByMember {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                identifier: params.declaration.identifier(),
                received_form: payload.incident_alert_form,
            },
        );
    }

    let expected_form = params.plan_params.expected_alert_form();
    if payload.incident_alert_form != expected_form {
        return Err(
            OperatorEscalationCompositionRefusal::SlotFormDisagreesWithPlan {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                expected_form,
                received_form: payload.incident_alert_form,
            },
        );
    }

    if let Some(bindings) = payload.upstream_descriptors {
        upstream_checks::validate_upstream_descriptors(payload.incident_alert_form, bindings)?;
    }

    let emitted_receipt_form =
        OperatorEscalationReceiptFormDescriptor::from_alert_form(payload.incident_alert_form);
    let inherited_output_fields = emitted_receipt_form.inherited_field_bindings();
    Ok(OperatorEscalationAcceptedForms {
        accepted_alert_form: payload.incident_alert_form,
        emitted_receipt_form,
        finality_mode: declared_mode,
        crash_repetition: params.declaration.crash_repetition(),
        inherited_output_fields,
    })
}
