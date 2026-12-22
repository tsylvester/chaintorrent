//! Secret-free uniquely owned thread-safe error surface [`ClaimStageDeclarationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, IntervalIndexFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageDeclarationDomain,
    ClaimStageFinalityMode, ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot,
    IssuanceHandoverPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
};

/// Uniquely owned thread-safe (`Send + Sync + 'static`) secret-free error surface for `claim-stage-port::declaration`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageDeclarationError {
    /// Boundary text matched no declared spelling in `domain`.
    UnknownIdentifierName {
        /// Closed-set domain whose spelling scan failed.
        domain: ClaimStageDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or matched no declared code in `domain`.
    UnknownWireCode {
        /// Closed-set domain whose wire-code scan failed.
        domain: ClaimStageDeclarationDomain,
        /// Reserved zero or unrecognized wire code.
        wire_code: u8,
    },
    /// `max_claim_set_records` fell outside `[min_count, max_count]`.
    ClaimSetRecordCountOutOfBounds {
        /// Supplied claim-set batch record ceiling.
        actual_count: u32,
        /// Inclusive minimum admitted record count.
        min_count: u32,
        /// Inclusive maximum admitted record count.
        max_count: u32,
    },
    /// `live_parameter_set_count` fell outside `[min_count, max_count]` for `operation`.
    LiveParameterSetCountOutOfBounds {
        /// Claim-stage operation governing the live parameter-set floor.
        operation: ClaimStageOperation,
        /// Supplied live parameter-set count.
        actual_count: u16,
        /// Inclusive minimum admitted live parameter-set count for `operation`.
        min_count: u16,
        /// Inclusive maximum admitted live parameter-set count per asset.
        max_count: u16,
    },
    /// `max_voucher_validity_window_seconds` fell outside `[min_seconds, max_seconds]`.
    VoucherValidityWindowOutOfBounds {
        /// Supplied voucher validity window in seconds.
        actual_seconds: u64,
        /// Inclusive minimum admitted window in seconds.
        min_seconds: u64,
        /// Inclusive maximum admitted window in seconds.
        max_seconds: u64,
    },
    /// Encrypted escrow issuance-secret handover was requested on an operation other than `ClaimEscrow`.
    HandoverNotAdmittedForOperation {
        /// Claim-stage operation that refuses optional issuance handover.
        operation: ClaimStageOperation,
        /// Disallowed handover policy.
        handover_policy: IssuanceHandoverPolicy,
    },
    /// `sidecar_mutation_policy` disagreed with `operation`.
    SidecarMutationPolicyMismatch {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Conflicting sidecar mutation policy.
        actual_policy: SidecarMutationPolicy,
    },
    /// `parameter_set_lifecycle_action` disagreed with `operation`.
    ParameterSetLifecycleActionMismatch {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Conflicting parameter-set lifecycle action.
        actual_action: ParameterSetLifecycleAction,
    },
    /// `IdempotentFinalizerRetry` was paired with a non-`Compensable` finality mode.
    FinalizerRetryRequiresCompensableFinality {
        /// Non-compensable finality mode that declares no finalizer or compensation.
        finality_mode: ClaimStageFinalityMode,
    },
    /// `execution_scope` disagreed with `crash_policy`.
    ExecutionScopeMismatchForCrashPolicy {
        /// Declared crash-repetition policy.
        crash_policy: ClaimStageCrashRepetitionPolicy,
        /// Conflicting execution idempotency scope.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
    /// Member declaration claimed `performs_irreversible_effect == false`.
    NonIrreversibleWriteStageRefused,
    /// Member declaration set `refusal_can_follow_own_effect == true` while `can_raise_post_admission_refusal == false`.
    PostEffectRefusalWithoutRefusalCapability,
    /// Member declaration with `refusal_can_follow_own_effect == true` admitted a non-`Compensable` finality mode.
    PostEffectRefusalRequiresCompensableFinality {
        /// Non-compensable finality mode refused under post-effect refusal capability.
        non_compensable_mode: ClaimStageFinalityMode,
    },
    /// Member declaration admitted `IdempotentFinalizerRetry` without admitting `ClaimStageFinalityMode::Compensable`.
    FinalizerRetryWithoutCompensableFinality,
    /// Member declaration provided an empty `admitted_finality_modes` set.
    EmptyAdmittedFinalityModes,
    /// Member declaration provided an empty `admitted_crash_repetition_policies` set.
    EmptyAdmittedCrashRepetitionPolicies,
    /// Member declaration omitted `ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay`.
    MissingKeyFencedCustodyReplayPolicy,
    /// Member declaration omitted `ClaimStageInnerCapability::IdempotencyStore`.
    MissingIdempotencyStoreInnerCapability,
    /// Member declaration provided an empty `accepted_input_forms` map.
    EmptyAcceptedInputForms,
    /// Member declaration mapped an input slot to an empty form set.
    EmptyInputSlotFormSet {
        /// Input slot carrying zero form descriptors.
        slot: ClaimStageInputSlot,
    },
    /// Input slot map key disagreed with a contained `ClaimStageInputFormDescriptor::input_slot()`.
    InputFormSlotMismatch {
        /// Map key input slot.
        expected_slot: ClaimStageInputSlot,
        /// Actual input slot projected by the contained form descriptor.
        actual_slot: ClaimStageInputSlot,
    },
    /// Member declaration omitted a mandatory input slot required by `operation`.
    MissingRequiredInputSlot {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Missing mandatory input slot.
        slot: ClaimStageInputSlot,
    },
    /// Member declaration provided an empty `emitted_output_forms` map.
    EmptyEmittedOutputForms,
    /// Member declaration mapped an output slot to an empty form set.
    EmptyOutputSlotFormSet {
        /// Output slot carrying zero form descriptors.
        slot: ClaimStageOutputSlot,
    },
    /// Output slot map key disagreed with a contained `ClaimStageOutputFormDescriptor::output_slot()`.
    OutputFormSlotMismatch {
        /// Map key output slot.
        expected_slot: ClaimStageOutputSlot,
        /// Actual output slot projected by the contained form descriptor.
        actual_slot: ClaimStageOutputSlot,
    },
    /// Member declaration omitted the mandatory output slot required by `operation`.
    MissingRequiredOutputSlot {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Missing mandatory output slot.
        slot: ClaimStageOutputSlot,
    },
    /// Optional `CD-06` handover slots were declared on an operation other than `ClaimEscrow`.
    HandoverSlotsNotAdmittedForOperation {
        /// Non-`ClaimEscrow` operation rejecting handover slots.
        operation: ClaimStageOperation,
    },
    /// Fewer than all three `CD-06` handover slots (`HandoverSecret`, `HandoverProof`, `HandoverAcceptance`) were declared together.
    IncompleteHandoverSlotPairing,
    /// Member declaration provided an empty `output_inheritances` set.
    EmptyOutputInheritances,
    /// An output-inheritance record referenced an undeclared output or source input slot.
    UndeclaredInheritanceSlot {
        /// Output slot named by the inheritance record.
        output_slot: ClaimStageOutputSlot,
        /// Source input slot named by the inheritance record.
        source_input_slot: ClaimStageInputSlot,
    },
    /// Member declaration omitted a mandatory cross-slot relation required for `operation`.
    MissingMandatoryCrossSlotRelation {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Missing mandatory cross-slot relation.
        relation: ClaimStageCrossSlotRelation,
    },
    /// `ClaimantPqAnchor` form declared a signature scheme other than `SignatureSchemeId::MlDsa87`.
    NonMlDsa87ClaimantAnchor {
        /// Non-`ML-DSA-87` signature scheme refused on claimant anchor.
        actual_scheme: SignatureSchemeId,
    },
    /// `Voucher` or `Intent` form declared an invalid `ReplayKeyingModeIdentifier`.
    InvalidReplayKeyingMode {
        /// Input slot (`Voucher` or `Intent`) carrying the invalid replay mode.
        slot: ClaimStageInputSlot,
        /// Conflicting replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// `Voucher` or `Intent` form declared an invalid `PublicSingleUseMaterialKind`.
    InvalidSingleUseMaterialKind {
        /// Input slot (`Voucher` or `Intent`) carrying the invalid single-use material kind.
        slot: ClaimStageInputSlot,
        /// Conflicting single-use material kind.
        actual_kind: PublicSingleUseMaterialKind,
    },
    /// `Voucher` form declared a non-`MerkleRootForm::ClaimSet` claim-set root form.
    InvalidClaimSetRootForm {
        /// Conflicting Merkle root form.
        actual_form: MerkleRootForm,
    },
    /// `Intent` form declared a `caip2_namespace` disagreeing with `intent_form.caip2_namespace()`.
    IntentNamespaceMismatch {
        /// Declared signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
        /// Conflicting `CAIP-2` chain namespace.
        caip2_namespace: Caip2ChainNamespace,
    },
    /// `Intent` form declared an `action_kind` disagreeing with `operation.primary_intent_action()`.
    IntentActionMismatch {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Conflicting intent action kind.
        actual_action: IntentActionKind,
    },
    /// `HandoverSecret` form declared a secret material kind other than `SecretMaterialKind::IssuanceSecret`.
    InvalidHandoverSecretMaterialKind {
        /// Conflicting secret material kind.
        actual_kind: SecretMaterialKind,
    },
    /// `HandoverSecret` form declared a custody class other than `SecretCustodyClass::CustodyProtected`.
    InvalidHandoverSecretCustodyClass {
        /// Conflicting secret custody class.
        actual_class: SecretCustodyClass,
    },
    /// `HandoverSecret` form declared a single-use scope other than `SingleUseScope::AssetScope`.
    InvalidHandoverSingleUseScope {
        /// Conflicting single-use scope.
        actual_scope: SingleUseScope,
    },
    /// `SuccessorDeployment` form declared a `deployment_id_single_use` disagreeing with `deployment_id_form.single_use_form_descriptor()`.
    DeploymentIdSingleUseFormMismatch {
        /// Declared deployment-ID form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Conflicting single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// `ReplacementDelivery` form declared a delivery purpose other than `DeliveryPurpose::Replacement`.
    InvalidReplacementDeliveryPurpose {
        /// Conflicting delivery purpose.
        actual_purpose: DeliveryPurpose,
    },
    /// `ReplacementDelivery` form declared an interval form other than `IntervalIndexFormDescriptor::PostGenesisPositive`.
    InvalidReplacementIntervalForm {
        /// Conflicting interval index form descriptor.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// `HandoverAcceptance` output form declared a handover policy other than `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`.
    InvalidHandoverAcceptancePolicy {
        /// Conflicting handover policy.
        actual_policy: IssuanceHandoverPolicy,
    },
    /// `HandoverAcceptance` output form declared a custody mode other than `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`.
    InvalidHandoverAcceptanceCustodyMode {
        /// Conflicting output-slot custody mode.
        actual_mode: OutputSlotCustodyMode,
    },
}
