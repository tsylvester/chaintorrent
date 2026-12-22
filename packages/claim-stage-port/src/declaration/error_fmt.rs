//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::ClaimStageDeclarationError`].

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface_error::ClaimStageDeclarationError;

impl Display for ClaimStageDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized identifier spelling '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::ClaimSetRecordCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                formatter,
                "claim-set record count {actual_count} is outside [{min_count}, {max_count}]"
            ),
            Self::LiveParameterSetCountOutOfBounds {
                operation,
                actual_count,
                min_count,
                max_count,
            } => write!(
                formatter,
                "live parameter-set count {actual_count} for operation '{}' is outside [{min_count}, {max_count}]",
                operation.name()
            ),
            Self::VoucherValidityWindowOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                formatter,
                "voucher validity window {actual_seconds}s is outside [{min_seconds}s, {max_seconds}s]"
            ),
            Self::HandoverNotAdmittedForOperation {
                operation,
                handover_policy,
            } => write!(
                formatter,
                "issuance handover policy '{}' is not admitted for operation '{}'",
                handover_policy.name(),
                operation.name()
            ),
            Self::SidecarMutationPolicyMismatch {
                operation,
                actual_policy,
            } => write!(
                formatter,
                "sidecar mutation policy '{}' disagrees with operation '{}'",
                actual_policy.name(),
                operation.name()
            ),
            Self::ParameterSetLifecycleActionMismatch {
                operation,
                actual_action,
            } => write!(
                formatter,
                "parameter-set lifecycle action '{}' disagrees with operation '{}'",
                actual_action.name(),
                operation.name()
            ),
            Self::FinalizerRetryRequiresCompensableFinality { finality_mode } => write!(
                formatter,
                "idempotent finalizer retry requires compensable finality, got '{}'",
                finality_mode.name()
            ),
            Self::ExecutionScopeMismatchForCrashPolicy {
                crash_policy,
                execution_scope,
            } => write!(
                formatter,
                "execution scope '{}' disagrees with crash-repetition policy '{}'",
                execution_scope.name(),
                crash_policy.name()
            ),
            Self::NonIrreversibleWriteStageRefused => write!(
                formatter,
                "claim-stage member declaration must declare performs_irreversible_effect=true"
            ),
            Self::PostEffectRefusalWithoutRefusalCapability => write!(
                formatter,
                "refusal_can_follow_own_effect requires can_raise_post_admission_refusal=true"
            ),
            Self::PostEffectRefusalRequiresCompensableFinality {
                non_compensable_mode,
            } => write!(
                formatter,
                "post-effect refusal requires compensable finality, refusing '{}'",
                non_compensable_mode.name()
            ),
            Self::FinalizerRetryWithoutCompensableFinality => write!(
                formatter,
                "admitting idempotent_finalizer_retry requires compensable finality mode"
            ),
            Self::EmptyAdmittedFinalityModes => {
                write!(formatter, "admitted_finality_modes must not be empty")
            }
            Self::EmptyAdmittedCrashRepetitionPolicies => write!(
                formatter,
                "admitted_crash_repetition_policies must not be empty"
            ),
            Self::MissingKeyFencedCustodyReplayPolicy => write!(
                formatter,
                "admitted_crash_repetition_policies must include key_fenced_custody_replay"
            ),
            Self::MissingIdempotencyStoreInnerCapability => write!(
                formatter,
                "inner_capabilities must include idempotency_store"
            ),
            Self::EmptyAcceptedInputForms => {
                write!(formatter, "accepted_input_forms must not be empty")
            }
            Self::EmptyInputSlotFormSet { slot } => write!(
                formatter,
                "accepted input slot '{}' form set must not be empty",
                slot.name()
            ),
            Self::InputFormSlotMismatch {
                expected_slot,
                actual_slot,
            } => write!(
                formatter,
                "input form slot mismatch: map key '{}', descriptor slot '{}'",
                expected_slot.name(),
                actual_slot.name()
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                formatter,
                "operation '{}' omits required input slot '{}'",
                operation.name(),
                slot.name()
            ),
            Self::EmptyEmittedOutputForms => {
                write!(formatter, "emitted_output_forms must not be empty")
            }
            Self::EmptyOutputSlotFormSet { slot } => write!(
                formatter,
                "emitted output slot '{}' form set must not be empty",
                slot.name()
            ),
            Self::OutputFormSlotMismatch {
                expected_slot,
                actual_slot,
            } => write!(
                formatter,
                "output form slot mismatch: map key '{}', descriptor slot '{}'",
                expected_slot.name(),
                actual_slot.name()
            ),
            Self::MissingRequiredOutputSlot { operation, slot } => write!(
                formatter,
                "operation '{}' omits required output slot '{}'",
                operation.name(),
                slot.name()
            ),
            Self::HandoverSlotsNotAdmittedForOperation { operation } => write!(
                formatter,
                "CD-06 handover slots are not admitted for operation '{}'",
                operation.name()
            ),
            Self::IncompleteHandoverSlotPairing => write!(
                formatter,
                "CD-06 handover requires handover_secret, handover_proof, and handover_acceptance together"
            ),
            Self::EmptyOutputInheritances => {
                write!(formatter, "output_inheritances must not be empty")
            }
            Self::UndeclaredInheritanceSlot {
                output_slot,
                source_input_slot,
            } => write!(
                formatter,
                "output inheritance ('{}' <- '{}') references an undeclared slot",
                output_slot.name(),
                source_input_slot.name()
            ),
            Self::MissingMandatoryCrossSlotRelation {
                operation,
                relation,
            } => write!(
                formatter,
                "operation '{}' omits mandatory cross-slot relation '{}'",
                operation.name(),
                relation.name()
            ),
            Self::NonMlDsa87ClaimantAnchor { actual_scheme } => write!(
                formatter,
                "claimant PQ anchor requires ml_dsa_87, got '{}'",
                actual_scheme.name()
            ),
            Self::InvalidReplayKeyingMode { slot, actual_mode } => write!(
                formatter,
                "input slot '{}' rejects replay-keying mode '{}'",
                slot.name(),
                actual_mode.name()
            ),
            Self::InvalidSingleUseMaterialKind { slot, actual_kind } => write!(
                formatter,
                "input slot '{}' rejects single-use material kind '{}'",
                slot.name(),
                actual_kind.name()
            ),
            Self::InvalidClaimSetRootForm { actual_form } => write!(
                formatter,
                "voucher claim_set_root_form requires MerkleRootForm::ClaimSet, got {actual_form:?}"
            ),
            Self::IntentNamespaceMismatch {
                intent_form,
                caip2_namespace,
            } => write!(
                formatter,
                "signed intent form '{}' disagrees with CAIP-2 namespace '{}'",
                intent_form.name(),
                caip2_namespace.name()
            ),
            Self::IntentActionMismatch {
                operation,
                actual_action,
            } => write!(
                formatter,
                "operation '{}' rejects signed-intent action '{}'",
                operation.name(),
                actual_action.name()
            ),
            Self::InvalidHandoverSecretMaterialKind { actual_kind } => write!(
                formatter,
                "handover secret requires issuance_secret material kind, got '{}'",
                actual_kind.name()
            ),
            Self::InvalidHandoverSecretCustodyClass { actual_class } => write!(
                formatter,
                "handover secret requires custody_protected class, got '{}'",
                actual_class.name()
            ),
            Self::InvalidHandoverSingleUseScope { actual_scope } => write!(
                formatter,
                "handover secret requires asset_scope, got '{}'",
                actual_scope.name()
            ),
            Self::DeploymentIdSingleUseFormMismatch {
                deployment_id_form,
                actual_form,
            } => write!(
                formatter,
                "deployment_id single-use form for '{}' disagrees with {actual_form}",
                deployment_id_form.name()
            ),
            Self::InvalidReplacementDeliveryPurpose { actual_purpose } => write!(
                formatter,
                "replacement delivery requires replacement purpose, got '{}'",
                actual_purpose.name()
            ),
            Self::InvalidReplacementIntervalForm { actual_form } => write!(
                formatter,
                "replacement delivery requires post_genesis_positive interval form, got '{}'",
                actual_form.name()
            ),
            Self::InvalidHandoverAcceptancePolicy { actual_policy } => write!(
                formatter,
                "handover acceptance requires encrypted_with_compatibility_proof policy, got '{}'",
                actual_policy.name()
            ),
            Self::InvalidHandoverAcceptanceCustodyMode { actual_mode } => write!(
                formatter,
                "handover acceptance requires encrypted_single_use_claim_once custody mode, got '{}'",
                actual_mode.name()
            ),
        }
    }
}

impl std::error::Error for ClaimStageDeclarationError {}
