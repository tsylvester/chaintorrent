//! Exhaustive [`ChainFormsCompositionRefusal`], [`ChainFormsAcceptanceSlot`], and computed output-form attribution onto [`ChainFormsInputSlot`] for [`super::dispatch`].

use crate::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainStatementInputForms,
};
use crate::error::ChainFormsInputSlot;
use crate::port::ChainFormsOperationParams;

const fn map_acceptance_slot_to_input_slot(
    slot: ChainFormsAcceptanceSlot,
    identifier: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
) -> ChainFormsInputSlot {
    match slot {
        ChainFormsAcceptanceSlot::MemberDeclaration
        | ChainFormsAcceptanceSlot::StagePlanParams
        | ChainFormsAcceptanceSlot::CompatibilitySuite
        | ChainFormsAcceptanceSlot::ReleaseCompatibilitySet => {
            ChainFormsInputSlot::CompatibilitySuite
        }
        ChainFormsAcceptanceSlot::IdentityDerivation => match identifier {
            ChainFormsIdentifier::Evm => ChainFormsInputSlot::HandshakeKeyCommitment,
            ChainFormsIdentifier::Pq => ChainFormsInputSlot::PqKeyCommitment,
        },
        ChainFormsAcceptanceSlot::HandshakeCommitment => {
            ChainFormsInputSlot::HandshakeKeyCommitment
        }
        ChainFormsAcceptanceSlot::PostQuantumAnchor => ChainFormsInputSlot::PqKeyCommitment,
        ChainFormsAcceptanceSlot::DidDocumentAnchor => ChainFormsInputSlot::DidDocumentAnchor,
        ChainFormsAcceptanceSlot::DeliveryStatement
        | ChainFormsAcceptanceSlot::EntitlementToken
        | ChainFormsAcceptanceSlot::IntervalTransition
        | ChainFormsAcceptanceSlot::AssetRootCommitment
        | ChainFormsAcceptanceSlot::ParameterSetDigest
        | ChainFormsAcceptanceSlot::SettlementTier => ChainFormsInputSlot::DeliveryStatement,
        ChainFormsAcceptanceSlot::RecipientPop => ChainFormsInputSlot::PopStatement,
        ChainFormsAcceptanceSlot::PrincipalAddress => match operation {
            ChainFormsOperationKind::DerivePrincipal => match identifier {
                ChainFormsIdentifier::Evm => ChainFormsInputSlot::HandshakeKeyCommitment,
                ChainFormsIdentifier::Pq => ChainFormsInputSlot::PqKeyCommitment,
            },
            ChainFormsOperationKind::EncodeStatementTranscript => {
                ChainFormsInputSlot::DeliveryStatement
            }
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript
            | ChainFormsOperationKind::AssembleSignedIntent
            | ChainFormsOperationKind::ExtractSignedIntentTranscript => {
                ChainFormsInputSlot::TargetContract
            }
        },
        ChainFormsAcceptanceSlot::DeploymentHashCard => ChainFormsInputSlot::DeploymentHashCard,
        ChainFormsAcceptanceSlot::ContentTerms => ChainFormsInputSlot::ContentTerms,
        ChainFormsAcceptanceSlot::PaymentAsset => ChainFormsInputSlot::PaymentAssetId,
        ChainFormsAcceptanceSlot::Caip2Namespace => ChainFormsInputSlot::Caip2ChainId,
        ChainFormsAcceptanceSlot::WordLayout => match operation {
            ChainFormsOperationKind::DerivePrincipal => match identifier {
                ChainFormsIdentifier::Evm => ChainFormsInputSlot::HandshakeKeyCommitment,
                ChainFormsIdentifier::Pq => ChainFormsInputSlot::PqKeyCommitment,
            },
            ChainFormsOperationKind::EncodeStatementTranscript => {
                ChainFormsInputSlot::StatementTranscript
            }
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript
            | ChainFormsOperationKind::AssembleSignedIntent => {
                ChainFormsInputSlot::UnsignedIntentTranscript
            }
            ChainFormsOperationKind::ExtractSignedIntentTranscript => {
                ChainFormsInputSlot::SignedIntent
            }
        },
        ChainFormsAcceptanceSlot::ReplayKeying => ChainFormsInputSlot::IntentNonce,
        ChainFormsAcceptanceSlot::DeploymentAllocation => ChainFormsInputSlot::DeploymentAllocation,
        ChainFormsAcceptanceSlot::ClaimVoucher => ChainFormsInputSlot::ClaimVoucher,
        ChainFormsAcceptanceSlot::UnsignedIntentTranscript => {
            ChainFormsInputSlot::UnsignedIntentTranscript
        }
        ChainFormsAcceptanceSlot::SignerScheme => ChainFormsInputSlot::IntentSignature,
        ChainFormsAcceptanceSlot::SignerKeyCommitment => ChainFormsInputSlot::SignerKeyCommitment,
        ChainFormsAcceptanceSlot::SignedIntent => ChainFormsInputSlot::SignedIntent,
        ChainFormsAcceptanceSlot::SingleUseCustody => match operation {
            ChainFormsOperationKind::DerivePrincipal
            | ChainFormsOperationKind::EncodeStatementTranscript
            | ChainFormsOperationKind::EncodeUnsignedIntentTranscript => {
                ChainFormsInputSlot::DeploymentAllocation
            }
            ChainFormsOperationKind::AssembleSignedIntent
            | ChainFormsOperationKind::ExtractSignedIntentTranscript => {
                ChainFormsInputSlot::SignedIntent
            }
        },
    }
}

pub(super) const fn map_composition_refusal_to_input_slot(
    refusal: &ChainFormsCompositionRefusal,
    identifier: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
) -> ChainFormsInputSlot {
    match refusal {
        ChainFormsCompositionRefusal::UnknownIdentifierName { .. }
        | ChainFormsCompositionRefusal::UnknownWireCode { .. }
        | ChainFormsCompositionRefusal::SelectedMemberDisagreement { .. }
        | ChainFormsCompositionRefusal::IncompatibleSuiteStatement { .. } => {
            ChainFormsInputSlot::CompatibilitySuite
        }
        ChainFormsCompositionRefusal::InvalidDeclaration { slot, .. }
        | ChainFormsCompositionRefusal::InvalidPlanParams { slot, .. }
        | ChainFormsCompositionRefusal::WordLayoutConflict { slot, .. }
        | ChainFormsCompositionRefusal::PrincipalWidthConflict { slot, .. }
        | ChainFormsCompositionRefusal::EntitlementWidthConflict { slot, .. }
        | ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm { slot, .. }
        | ChainFormsCompositionRefusal::InadmissiblePqAnchorForm { slot, .. }
        | ChainFormsCompositionRefusal::PlanExpectationViolated { slot }
        | ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper { slot, .. }
        | ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot { slot, .. }
        | ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm { slot, .. } => {
            map_acceptance_slot_to_input_slot(*slot, identifier, operation)
        }
        ChainFormsCompositionRefusal::UnsupportedDidAnchorForm { .. } => {
            ChainFormsInputSlot::DidDocumentAnchor
        }
        ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators { .. }
        | ChainFormsCompositionRefusal::DisallowedDeliveryPurpose { .. }
        | ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed { .. }
        | ChainFormsCompositionRefusal::InvalidIntervalTransition { .. }
        | ChainFormsCompositionRefusal::InadmissibleAssetRootForm { .. }
        | ChainFormsCompositionRefusal::InsufficientSettlementTier { .. } => {
            ChainFormsInputSlot::DeliveryStatement
        }
        ChainFormsCompositionRefusal::PopTranscriptResolutionFailed { .. } => {
            ChainFormsInputSlot::PopStatement
        }
        ChainFormsCompositionRefusal::Caip2NamespaceConflict { .. } => {
            ChainFormsInputSlot::Caip2ChainId
        }
        ChainFormsCompositionRefusal::InadmissibleReplayKeyingMode { .. } => {
            ChainFormsInputSlot::IntentNonce
        }
        ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot { .. } => {
            ChainFormsInputSlot::DeploymentAllocation
        }
        ChainFormsCompositionRefusal::IntentTranscriptFormDisagreement { .. } => {
            ChainFormsInputSlot::UnsignedIntentTranscript
        }
        ChainFormsCompositionRefusal::SignedIntentFormDisagreement { .. } => {
            ChainFormsInputSlot::SignedIntent
        }
        ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme { .. } => {
            ChainFormsInputSlot::IntentSignature
        }
        ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm { .. } => {
            ChainFormsInputSlot::SignerKeyCommitment
        }
    }
}

pub(super) fn verify_computed_output_forms(
    identifier: ChainFormsIdentifier,
    operation_params: &ChainFormsOperationParams,
    computed: ChainFormsOperationOutputForms,
) -> Option<ChainFormsInputSlot> {
    match (operation_params, computed) {
        (
            ChainFormsOperationParams::DerivePrincipal(op),
            ChainFormsOperationOutputForms::DerivedPrincipal {
                principal_form,
                word_layout,
            },
        ) => {
            if !identifier.admits_compatibility_statement_form(op.expected_compatibility_form)
                || !op
                    .plan_params
                    .release_compatibility_form
                    .admits_statement_form(op.expected_compatibility_form)
            {
                return Some(ChainFormsInputSlot::CompatibilitySuite);
            }
            if op.expected_identity_form.output_principal_form() != principal_form
                || op.expected_identity_form.word_layout() != word_layout
            {
                return Some(match identifier {
                    ChainFormsIdentifier::Evm => ChainFormsInputSlot::HandshakeKeyCommitment,
                    ChainFormsIdentifier::Pq => ChainFormsInputSlot::PqKeyCommitment,
                });
            }
            None
        }
        (
            ChainFormsOperationParams::EncodeStatementTranscript(op),
            ChainFormsOperationOutputForms::StatementTranscript(transcript_form),
        ) => {
            if op.expected_transcript_form != transcript_form {
                return Some(match op.input_forms {
                    ChainStatementInputForms::DeliveryStatement(_) => {
                        ChainFormsInputSlot::DeliveryStatement
                    }
                    ChainStatementInputForms::RecipientPopRegistration(_) => {
                        ChainFormsInputSlot::PopStatement
                    }
                });
            }
            None
        }
        (
            ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op),
            ChainFormsOperationOutputForms::UnsignedIntentTranscript(intent_form),
        ) => {
            if op.expected_intent_transcript_form != intent_form {
                return Some(ChainFormsInputSlot::UnsignedIntentTranscript);
            }
            None
        }
        (
            ChainFormsOperationParams::AssembleSignedIntent(op),
            ChainFormsOperationOutputForms::AssembledSignedIntent(signed_form),
        ) => {
            if op.expected_signed_intent_form != signed_form {
                return Some(ChainFormsInputSlot::SignedIntent);
            }
            None
        }
        (
            ChainFormsOperationParams::ExtractSignedIntentTranscript(op),
            ChainFormsOperationOutputForms::ExtractedIntentTranscript(intent_form),
        ) => {
            if op.expected_intent_transcript_form != intent_form {
                return Some(ChainFormsInputSlot::UnsignedIntentTranscript);
            }
            None
        }
        (
            ChainFormsOperationParams::DerivePrincipal(_)
            | ChainFormsOperationParams::EncodeStatementTranscript(_)
            | ChainFormsOperationParams::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOperationParams::AssembleSignedIntent(_)
            | ChainFormsOperationParams::ExtractSignedIntentTranscript(_),
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_),
        ) => Some(ChainFormsInputSlot::CompatibilitySuite),
    }
}
