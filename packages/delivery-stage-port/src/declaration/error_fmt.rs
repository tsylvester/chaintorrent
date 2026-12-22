//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`DeliveryStageDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::DeliveryStageDeclarationError;

impl Display for DeliveryStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeploymentIdentity(error) => {
                write!(f, "deployment-identity validation failed: {error}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::PurposeDisallowedForStatementForm {
                operation_kind,
                expected_purpose,
                statement_form,
            } => write!(
                f,
                "statement form '{}' does not admit purpose '{}' for operation '{}'",
                statement_form.name(),
                expected_purpose.name(),
                operation_kind.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlementScope {
                statement_form,
                credential_form,
                identity_scope,
            } => write!(
                f,
                "holder-assisted grant refused for statement '{}' (credential '{}', scope '{}')",
                statement_form.name(),
                credential_form.name(),
                identity_scope.name()
            ),
            Self::IncompatibleChainFormsForCapability {
                chain_forms,
                capability_choice,
            } => write!(
                f,
                "chain-forms profile '{}' does not admit algebraic capability '{}'",
                chain_forms.name(),
                capability_choice.name()
            ),
            Self::SignedIntentFormMismatch {
                chain_forms,
                expected_principal_form,
                signed_intent_form,
            } => write!(
                f,
                "signed-intent form '{}' disagrees with expected principal form '{}' on chain-forms '{}'",
                signed_intent_form.name(),
                expected_principal_form.name(),
                chain_forms.name()
            ),
            Self::IncompatibleHashCardForm {
                hash_card_form,
                identity_scope,
                chain_forms,
                is_priced,
            } => write!(
                f,
                "hash-card form '{}' is incompatible with scope '{}', chain-forms '{}', priced={is_priced}",
                hash_card_form.name(),
                identity_scope.name(),
                chain_forms.name()
            ),
            Self::PricedSettlementRequiresCaip19PaymentAsset { payment_asset_form } => write!(
                f,
                "priced settlement requires a CAIP-19 payment-asset form, got '{}'",
                payment_asset_form.name()
            ),
            Self::PairwiseEnvelopeFormDisallowedForArchive { envelope_form } => write!(
                f,
                "pairwise device-sync envelope form '{}' is disallowed for chain archive pickup",
                envelope_form.name()
            ),
            Self::ClaimVoucherFormMismatch {
                chain_forms,
                expected_principal_form,
                claim_voucher_form,
            } => write!(
                f,
                "claim-voucher form '{}' disagrees with expected principal form '{}' on chain-forms '{}'",
                claim_voucher_form.name(),
                expected_principal_form.name(),
                chain_forms.name()
            ),
            Self::DisallowedCommitmentSchemeForChainForms {
                chain_forms,
                commitment_scheme,
            } => write!(
                f,
                "commitment scheme '{}' is disallowed under chain-forms '{}'",
                commitment_scheme.name(),
                chain_forms.name()
            ),
            Self::ReplacementStatementFormMissing => write!(
                f,
                "voluntary_replacement claim-lineage form requires a replacement delivery-statement form"
            ),
            Self::ReplacementStatementFormUnexpected {
                lineage_mode,
                statement_form,
            } => write!(
                f,
                "claim-lineage mode '{}' forbids replacement delivery-statement form '{}'",
                lineage_mode.name(),
                statement_form.name()
            ),
            Self::ReplacementStatementCredentialMismatch {
                claimant_parameter_set_form,
                statement_credential_form,
            } => write!(
                f,
                "replacement statement credential form '{}' disagrees with claimant parameter-set form '{}'",
                statement_credential_form.name(),
                claimant_parameter_set_form.name()
            ),
            Self::EscrowHandoverRequiresAssetScope {
                source_parameter_set_form,
                actual_scope,
            } => write!(
                f,
                "issuance_secret_handover requires asset_scope source parameter set, got '{}' with scope '{}'",
                source_parameter_set_form.name(),
                actual_scope.name()
            ),
            Self::CompensableFinalityRequiresFinalizerAndCompensation => write!(
                f,
                "compensable finality requires both an idempotent finalizer and idempotent compensation"
            ),
            Self::NonCompensableFinalityForbidsCompensationOrFinalizer { finality_mode } => write!(
                f,
                "non-compensable finality mode '{}' forbids finalizer and compensation hooks",
                finality_mode.name()
            ),
            Self::PostEffectRefusalRequiresCompensableFinality { finality_mode } => write!(
                f,
                "post-effect refusal is disallowed under non-compensable finality mode '{}'",
                finality_mode.name()
            ),
            Self::IncompatibleCrashRepetitionForFinality {
                finality_mode,
                crash_repetition,
            } => write!(
                f,
                "crash-repetition behavior '{}' is incompatible with finality mode '{}'",
                crash_repetition.name(),
                finality_mode.name()
            ),
            Self::InvalidPrimaryExecutionScope { scope_kind } => write!(
                f,
                "primary stage finality declaration refuses child execution scope '{}'",
                scope_kind.name()
            ),
            Self::AcceptedFormsCountOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "declared delivery form count {actual_count} is outside 1..={max_count}"
            ),
            Self::OperationKindMapMismatch { operation_kind } => write!(
                f,
                "per-operation declaration maps disagree with accepted_forms on operation '{}'",
                operation_kind.name()
            ),
            Self::MissingRequiredInputSlot {
                operation_kind,
                slot,
            } => write!(
                f,
                "operation '{}' is missing mandatory input slot '{}'",
                operation_kind.name(),
                slot.name()
            ),
            Self::ForbiddenIssuanceSecretInputSlot { operation_kind } => write!(
                f,
                "reissue operation '{}' forbids issuance_secret input slot",
                operation_kind.name()
            ),
            Self::MissingRequiredOutputSlot {
                operation_kind,
                slot,
            } => write!(
                f,
                "operation '{}' is missing mandatory output slot '{}'",
                operation_kind.name(),
                slot.name()
            ),
            Self::MissingRequiredSlotRelation { relation } => write!(
                f,
                "member declaration is missing mandatory slot relation '{}'",
                relation.name()
            ),
            Self::EmptyOutputInheritances => {
                write!(
                    f,
                    "member declaration requires non-empty output_inheritances"
                )
            }
            Self::DanglingOutputInheritance { inheritance } => write!(
                f,
                "dangling output inheritance ({} <- {} via {}) is not grounded in declared slots and relations",
                inheritance.output_slot.name(),
                inheritance.source_input_slot.name(),
                inheritance.relation.name()
            ),
            Self::DisallowedFinalityModeForOperation {
                operation_kind,
                finality_mode,
            } => write!(
                f,
                "finality mode '{}' is disallowed for operation '{}'",
                finality_mode.name(),
                operation_kind.name()
            ),
            Self::MissingRequiredInnerFamilyRole { role } => write!(
                f,
                "member declaration is missing required inner family role '{}'",
                role.name()
            ),
            Self::EmptyAdmittedReleaseForms => {
                write!(
                    f,
                    "member declaration requires non-empty admitted_release_forms"
                )
            }
            Self::ClassicalFormRequiresDualStageRelease { form } => write!(
                f,
                "classical EVM delivery form (operation '{}') requires release_compatibility_set_dual_stage admission",
                form.operation_kind().name()
            ),
        }
    }
}

impl Error for DeliveryStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeploymentIdentity(error) => Some(error),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::PurposeDisallowedForStatementForm { .. }
            | Self::HolderAssistedGrantRefusedForEntitlementScope { .. }
            | Self::IncompatibleChainFormsForCapability { .. }
            | Self::SignedIntentFormMismatch { .. }
            | Self::IncompatibleHashCardForm { .. }
            | Self::PricedSettlementRequiresCaip19PaymentAsset { .. }
            | Self::PairwiseEnvelopeFormDisallowedForArchive { .. }
            | Self::ClaimVoucherFormMismatch { .. }
            | Self::DisallowedCommitmentSchemeForChainForms { .. }
            | Self::ReplacementStatementFormMissing
            | Self::ReplacementStatementFormUnexpected { .. }
            | Self::ReplacementStatementCredentialMismatch { .. }
            | Self::EscrowHandoverRequiresAssetScope { .. }
            | Self::CompensableFinalityRequiresFinalizerAndCompensation
            | Self::NonCompensableFinalityForbidsCompensationOrFinalizer { .. }
            | Self::PostEffectRefusalRequiresCompensableFinality { .. }
            | Self::IncompatibleCrashRepetitionForFinality { .. }
            | Self::InvalidPrimaryExecutionScope { .. }
            | Self::AcceptedFormsCountOutOfBounds { .. }
            | Self::OperationKindMapMismatch { .. }
            | Self::MissingRequiredInputSlot { .. }
            | Self::ForbiddenIssuanceSecretInputSlot { .. }
            | Self::MissingRequiredOutputSlot { .. }
            | Self::MissingRequiredSlotRelation { .. }
            | Self::EmptyOutputInheritances
            | Self::DanglingOutputInheritance { .. }
            | Self::DisallowedFinalityModeForOperation { .. }
            | Self::MissingRequiredInnerFamilyRole { .. }
            | Self::EmptyAdmittedReleaseForms
            | Self::ClassicalFormRequiresDualStageRelease { .. } => None,
        }
    }
}
