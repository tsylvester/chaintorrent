//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::ClaimStageCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use super::error_fmt_summary::{
    write_capability_set, write_input_form_summary, write_merkle_root_form,
    write_output_form_summary, write_swarm_locator_form,
};
use super::interface_error::ClaimStageCompositionRefusal;

impl Display for ClaimStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::OperationMismatch {
                declaration_operation,
                plan_operation,
            } => write!(
                f,
                "declaration operation '{}' disagrees with plan operation '{}'",
                declaration_operation.name(),
                plan_operation.name()
            ),
            Self::FinalityModeNotAdmitted {
                operation,
                finality_mode,
            } => write!(
                f,
                "operation '{}' does not admit finality mode '{}'",
                operation.name(),
                finality_mode.name()
            ),
            Self::CrashRepetitionPolicyNotAdmitted {
                operation,
                crash_repetition_policy,
            } => write!(
                f,
                "operation '{}' does not admit crash-repetition policy '{}'",
                operation.name(),
                crash_repetition_policy.name()
            ),
            Self::NonCompensableStageBeforeRefusalCapableStage {
                operation,
                finality_mode,
            } => write!(
                f,
                "non-compensable operation '{}' ({}) cannot precede or run concurrently with a refusal-capable stage",
                operation.name(),
                finality_mode.name()
            ),
            Self::RefusalCapableStageAfterNonCompensableStage { operation } => write!(
                f,
                "refusal-capable operation '{}' cannot follow or run concurrently with a non-compensable irreversible stage",
                operation.name()
            ),
            Self::CompensableWiringMissingInPlan {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                f,
                "compensable operation '{}' requires saga wiring (finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired})",
                operation.name()
            ),
            Self::UnexpectedSagaWiringForNonCompensableStage {
                operation,
                finality_mode,
            } => write!(
                f,
                "non-compensable operation '{}' ({}) refuses finalizer or compensation wiring",
                operation.name(),
                finality_mode.name()
            ),
            Self::CollaboratorSetMismatch {
                missing_capabilities,
                unexpected_capabilities,
            } => {
                f.write_str("collaborator set mismatch: missing=")?;
                write_capability_set(f, missing_capabilities)?;
                f.write_str(", unexpected=")?;
                write_capability_set(f, unexpected_capabilities)
            }
            Self::RequiredInnerCapabilityMissing {
                operation,
                capability,
            } => write!(
                f,
                "operation '{}' omits required inner capability '{}'",
                operation.name(),
                capability.name()
            ),
            Self::HandoverNotDeclaredOnMember { member_id } => write!(
                f,
                "member '{}' omits declared CD-06 handover slots",
                member_id.name()
            ),
            Self::ReleaseFormDisallowsChainNamespace {
                release_form,
                caip2_namespace,
            } => write!(
                f,
                "release form '{}' disallows CAIP-2 namespace '{}'",
                release_form.name(),
                caip2_namespace.name()
            ),
            Self::MissingSuccessorSidecarCount {
                expected_live_set_count,
            } => write!(
                f,
                "publish_successor requires declared_sidecar_count={expected_live_set_count}"
            ),
            Self::SuccessorSidecarCountMismatch {
                expected_live_set_count,
                actual_sidecar_count,
            } => write!(
                f,
                "publish_successor sidecar count {actual_sidecar_count} disagrees with live_parameter_set_count {expected_live_set_count}"
            ),
            Self::UnexpectedSuccessorSidecarCount {
                operation,
                actual_sidecar_count,
            } => write!(
                f,
                "operation '{}' rejects extraneous declared_sidecar_count={actual_sidecar_count}",
                operation.name()
            ),
            Self::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            } => write!(
                f,
                "input slot key '{}' disagrees with descriptor slot '{}'",
                map_slot.name(),
                descriptor_slot.name()
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                f,
                "operation '{}' omits required input slot '{}'",
                operation.name(),
                slot.name()
            ),
            Self::UnexpectedInputSlot { operation, slot } => write!(
                f,
                "operation '{}' rejects unexpected input slot '{}'",
                operation.name(),
                slot.name()
            ),
            Self::InvalidReplayKeyingMode {
                slot,
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "input slot '{}' requires replay mode '{}', got '{}'",
                slot.name(),
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::InvalidSingleUseMaterialKind {
                slot,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "input slot '{}' requires single-use material kind '{}', got '{}'",
                slot.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::IntentChainNamespaceMismatch {
                expected_namespace,
                intent_form,
                actual_namespace,
            } => write!(
                f,
                "intent form '{}' namespace '{}' disagrees with plan namespace '{}'",
                intent_form.name(),
                actual_namespace.name(),
                expected_namespace.name()
            ),
            Self::IntentActionMismatch {
                operation,
                expected_action,
                actual_action,
            } => write!(
                f,
                "operation '{}' requires intent action '{}', got '{}'",
                operation.name(),
                expected_action.name(),
                actual_action.name()
            ),
            Self::EscrowHashCardPostureMismatch {
                hash_card_form,
                actual_posture,
            } => write!(
                f,
                "hash card form '{}' disagrees with authority posture '{}'",
                hash_card_form.name(),
                actual_posture.name()
            ),
            Self::EscrowHashCardDisclosureDisallowed {
                hash_card_form,
                disclosure_mode,
            } => write!(
                f,
                "hash card form '{}' disallows plaintext disclosure mode '{}'",
                hash_card_form.name(),
                disclosure_mode.name()
            ),
            Self::ClaimEscrowRequiresFirstFinderEscrowCard { actual_posture } => write!(
                f,
                "claim_escrow requires first_finder_escrow hash card, got '{}'",
                actual_posture.name()
            ),
            Self::EscrowHashCardChainMismatch {
                plan_namespace,
                expected_chain_forms,
                actual_chain_forms,
            } => write!(
                f,
                "plan namespace '{}' requires chain forms '{}', got '{}'",
                plan_namespace.name(),
                expected_chain_forms.name(),
                actual_chain_forms.name()
            ),
            Self::ReleaseFormDisallowsCompatibilityStatement {
                release_form,
                statement_form,
            } => write!(
                f,
                "release form '{}' disallows compatibility statement '{}'",
                release_form.name(),
                statement_form.name()
            ),
            Self::ChainFormsDisallowsStatementForm {
                chain_forms,
                statement_form,
            } => write!(
                f,
                "chain forms '{}' disallows compatibility statement '{}'",
                chain_forms.name(),
                statement_form.name()
            ),
            Self::VoucherChainFormMismatch {
                plan_namespace,
                expected_voucher_form,
                actual_voucher_form,
            } => write!(
                f,
                "plan namespace '{}' requires voucher form '{}', got '{}'",
                plan_namespace.name(),
                expected_voucher_form.name(),
                actual_voucher_form.name()
            ),
            Self::InvalidClaimSetRootForm { actual_form } => {
                f.write_str("voucher claim_set_root_form requires claim_set, got ")?;
                write_merkle_root_form(f, *actual_form)
            }
            Self::ParameterSetLifecycleMismatch {
                slot,
                expected_action,
                actual_action,
            } => write!(
                f,
                "input slot '{}' requires lifecycle action '{}', got '{}'",
                slot.name(),
                expected_action.name(),
                actual_action.name()
            ),
            Self::ChainFormsDisallowsCapabilityChoice {
                slot,
                chain_forms,
                capability_choice,
            } => write!(
                f,
                "input slot '{}' capability choice '{}' is disallowed by chain forms '{}'",
                slot.name(),
                capability_choice.name(),
                chain_forms.name()
            ),
            Self::NonMlDsa87ClaimantAnchor { actual_scheme } => write!(
                f,
                "claimant PQ anchor requires ml_dsa_87, got '{}'",
                actual_scheme.name()
            ),
            Self::VerifierKeyFormDisallowsScheme {
                handshake_form,
                verifier_scheme,
            } => write!(
                f,
                "verifier handshake form '{}' disallows scheme '{}'",
                handshake_form.name(),
                verifier_scheme.name()
            ),
            Self::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form,
                verifier_scheme,
            } => write!(
                f,
                "verifier scheme '{}' is incompatible with voucher form '{}'",
                verifier_scheme.name(),
                voucher_form.name()
            ),
            Self::InvalidHandoverSecretCustody {
                actual_material_kind,
                actual_custody_class,
            } => write!(
                f,
                "handover secret requires issuance_secret/custody_protected, got '{}'/'{}'",
                actual_material_kind.name(),
                actual_custody_class.name()
            ),
            Self::InvalidHandoverSingleUseScope { actual_scope } => write!(
                f,
                "handover secret requires asset_scope, got '{}'",
                actual_scope.name()
            ),
            Self::HandoverIssuanceSecretRequiresAssetScope {
                issuance_secret_form,
            } => write!(
                f,
                "handover issuance secret '{}' requires asset_scope",
                issuance_secret_form.name()
            ),
            Self::HandoverEnvelopeAlgebraMustBeRecipientDelivery { envelope_algebra } => write!(
                f,
                "handover envelope algebra '{}' must be a recipient delivery algebra",
                envelope_algebra.name()
            ),
            Self::HandoverProofFormMismatch {
                statement_form,
                expected_proof_form,
                actual_proof_form,
            } => write!(
                f,
                "handover statement '{}' requires proof '{}', got '{}'",
                statement_form.name(),
                expected_proof_form.name(),
                actual_proof_form.name()
            ),
            Self::HandoverVerifierFormMismatch {
                statement_form,
                expected_verifier_form,
                actual_verifier_form,
            } => write!(
                f,
                "handover statement '{}' requires verifier '{}', got '{}'",
                statement_form.name(),
                expected_verifier_form.name(),
                actual_verifier_form.name()
            ),
            Self::HandoverSecretProofCredentialMismatch {
                issuance_secret_credential_form,
                proof_credential_form,
            } => write!(
                f,
                "handover secret credential '{}' disagrees with proof credential '{}'",
                issuance_secret_credential_form.name(),
                proof_credential_form.name()
            ),
            Self::HandoverEnvelopeAlgebraMismatch {
                handover_envelope_algebra,
                proof_envelope_algebra,
            } => write!(
                f,
                "handover envelope algebra '{}' disagrees with proof envelope algebra '{}'",
                handover_envelope_algebra.name(),
                proof_envelope_algebra.name()
            ),
            Self::SidecarMutationPolicyMismatch {
                expected_policy,
                actual_policy,
            } => write!(
                f,
                "sidecar mutation policy '{}' disagrees with expected '{}'",
                actual_policy.name(),
                expected_policy.name()
            ),
            Self::SidecarCapsuleFormMismatch {
                sidecar_entry_form,
                expected_capsule_form,
                actual_capsule_form,
            } => write!(
                f,
                "sidecar entry '{}' requires capsule '{}', got '{}'",
                sidecar_entry_form.name(),
                expected_capsule_form.name(),
                actual_capsule_form.name()
            ),
            Self::SidecarWrapSuiteMismatch {
                sidecar_entry_form,
                expected_wrap_suite,
                actual_wrap_suite,
            } => write!(
                f,
                "sidecar entry '{}' requires wrap suite '{}', got '{}'",
                sidecar_entry_form.name(),
                expected_wrap_suite.name(),
                actual_wrap_suite.name()
            ),
            Self::InvalidSidecarRootForm { actual_form } => {
                f.write_str("sidecar_root_form requires sidecar, got ")?;
                write_merkle_root_form(f, *actual_form)
            }
            Self::CtMerkle512RequiredForSidecar {
                chain_forms,
                capability_choice,
                actual_scheme,
            } => write!(
                f,
                "sidecar on '{}' with '{}' requires ct_merkle_512_4k_v1, got '{}'",
                chain_forms.name(),
                capability_choice.name(),
                actual_scheme.name()
            ),
            Self::InvalidSidecarLocatorScope { actual_form } => {
                f.write_str("sidecar locator requires deployment_sidecar scope, got ")?;
                write_swarm_locator_form(f, *actual_form)
            }
            Self::SidecarLocatorSchemeMismatch {
                sidecar_root_scheme,
                locator_scheme,
            } => write!(
                f,
                "sidecar locator scheme '{}' disagrees with sidecar root scheme '{}'",
                locator_scheme.name(),
                sidecar_root_scheme.name()
            ),
            Self::SuccessorDeploymentIdSingleUseMismatch {
                deployment_id_form,
                actual_form,
            } => write!(
                f,
                "successor deployment_id '{}' single-use form disagrees with {}",
                deployment_id_form.name(),
                actual_form
            ),
            Self::SuccessorCounterLayoutMismatch {
                geometry_layout,
                piece_group_key_layout,
            } => write!(
                f,
                "successor geometry layout '{}' disagrees with piece_group_key layout '{}'",
                geometry_layout.name(),
                piece_group_key_layout.name()
            ),
            Self::InvalidSuccessorCiphertextLocatorScope { actual_form } => {
                f.write_str(
                    "successor ciphertext locator requires deployment_ciphertext scope, got ",
                )?;
                write_swarm_locator_form(f, *actual_form)
            }
            Self::SuccessorCiphertextSidecarSchemeMismatch {
                ciphertext_scheme,
                sidecar_scheme,
            } => write!(
                f,
                "successor ciphertext scheme '{}' disagrees with sidecar scheme '{}'",
                ciphertext_scheme.name(),
                sidecar_scheme.name()
            ),
            Self::InputFormNotAcceptedByDeclaration { slot, actual_form } => {
                write!(f, "input slot '{}' form not accepted: ", slot.name())?;
                write_input_form_summary(f, *actual_form)
            }
            Self::OutputFormNotEmittedByDeclaration {
                slot,
                computed_form,
            } => {
                write!(f, "output slot '{}' form not emitted: ", slot.name())?;
                write_output_form_summary(f, *computed_form)
            }
            Self::InvalidReplacementDeliveryPurpose { actual_purpose } => write!(
                f,
                "replacement delivery requires replacement purpose, got '{}'",
                actual_purpose.name()
            ),
            Self::InvalidReplacementIntervalForm { actual_form } => write!(
                f,
                "replacement delivery requires post_genesis_positive interval, got '{}'",
                actual_form.name()
            ),
            Self::ReplacementEntitlementFormMismatch {
                chain_forms,
                expected_entitlement_form,
                actual_entitlement_form,
            } => write!(
                f,
                "chain forms '{}' requires replacement entitlement '{}', got '{}'",
                chain_forms.name(),
                expected_entitlement_form.name(),
                actual_entitlement_form.name()
            ),
            Self::ReplacementCredentialFormMismatch {
                expected_credential_form,
                actual_credential_form,
            } => write!(
                f,
                "replacement credential '{}' disagrees with claimant parameter set '{}'",
                actual_credential_form.name(),
                expected_credential_form.name()
            ),
            Self::ReplacementStatementFormMismatch {
                expected_credential_form,
                actual_statement_form,
            } => write!(
                f,
                "replacement statement '{}' is incompatible with claimant credential '{}'",
                actual_statement_form.name(),
                expected_credential_form.name()
            ),
            Self::ReplacementProofFormMismatch {
                statement_form,
                expected_proof_form,
                actual_proof_form,
            } => write!(
                f,
                "replacement statement '{}' requires proof '{}', got '{}'",
                statement_form.name(),
                expected_proof_form.name(),
                actual_proof_form.name()
            ),
            Self::ReplacementEnvelopeFormMismatch {
                statement_form,
                expected_envelope_form,
                actual_envelope_form,
            } => write!(
                f,
                "replacement statement '{}' requires envelope '{}', got '{}'",
                statement_form.name(),
                expected_envelope_form.name(),
                actual_envelope_form.name()
            ),
            Self::ReplacementWrapCoinsFormMismatch {
                envelope_form,
                expected_wrap_coins_form,
                actual_wrap_coins_form,
            } => write!(
                f,
                "replacement envelope '{}' requires wrap coins '{}', got '{}'",
                envelope_form.name(),
                expected_wrap_coins_form.name(),
                actual_wrap_coins_form.name()
            ),
            Self::ReplacementWitnessFormMismatch {
                expected_witness_form,
                actual_witness_form,
            } => write!(
                f,
                "replacement delivery requires witness '{}', got '{}'",
                expected_witness_form.name(),
                actual_witness_form.name()
            ),
        }
    }
}

impl Error for ClaimStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
