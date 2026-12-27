//! Exhaustive error classification and family-error lifting helpers for [`super`].

use pairing_protocol_capability::schnorr_prover::SchnorrProverError;
use pairing_protocol_capability::schnorr_verifier::{
    SchnorrVerifierError, SchnorrVerifierError as VE,
};
use proof_port::acceptance::DeliveryProofCompositionRefusal;
use proof_port::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};
use proof_port::error::{
    DeliveryProofError, DeliveryProofErrorContext, DeliveryProofUnconsumedInputs,
};
use protocol_products::credential_forms::ReissueWitnessProduct;
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;

use crate::error::{
    LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorParams,
    LiftSchnorrBls12_381ArkworksErrorPayload, SchnorrBls12_381ArkworksArithmeticStage,
    SchnorrBls12_381ArkworksError, SchnorrBls12_381ArkworksFailure,
    SchnorrBls12_381ArkworksFailureParams, SchnorrBls12_381ArkworksSlotRefusalKind,
    SchnorrBls12_381ArkworksVerificationStage, lift_schnorr_bls12_381_arkworks_error,
};

pub(super) const fn unconsumed_prove_inputs(
    witness: Option<ReissueWitnessProduct>,
    wrap_coins: Option<WrapCoinsProduct>,
) -> DeliveryProofUnconsumedInputs {
    DeliveryProofUnconsumedInputs {
        witness,
        credential: None,
        wrap_coins,
        single_use_wrapper: None,
    }
}

pub(super) fn lift_failure(
    operation: DeliveryProofOperationKind,
    purpose: DeliveryPurpose,
    verifier_form: VerifierForm,
    error: SchnorrBls12_381ArkworksError,
    unconsumed_inputs: DeliveryProofUnconsumedInputs,
) -> DeliveryProofError {
    let failure = SchnorrBls12_381ArkworksFailure::new(SchnorrBls12_381ArkworksFailureParams {
        error,
        unconsumed_inputs,
    });
    let context = DeliveryProofErrorContext {
        member_identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
        operation: Some(operation),
        purpose: Some(purpose),
        verifier_form: Some(verifier_form),
    };
    lift_schnorr_bls12_381_arkworks_error(
        &LiftSchnorrBls12_381ArkworksErrorDeps {},
        LiftSchnorrBls12_381ArkworksErrorParams { context },
        LiftSchnorrBls12_381ArkworksErrorPayload { failure },
    )
}

pub(super) fn classify_composition_refusal(
    operation: DeliveryProofOperationKind,
    refusal: DeliveryProofCompositionRefusal,
) -> SchnorrBls12_381ArkworksError {
    match refusal {
        DeliveryProofCompositionRefusal::StageDeclaration(decl_err) => {
            SchnorrBls12_381ArkworksError::ProofDeclaration(Box::new(decl_err))
        }
        DeliveryProofCompositionRefusal::ParameterSetFormMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionKemMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::ParameterSet,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch { .. }
        | DeliveryProofCompositionRefusal::PrincipalFormMismatch { .. }
        | DeliveryProofCompositionRefusal::EntitlementFormMismatch { .. }
        | DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::DeliveryStatement,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::UnexpectedInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra { slot, .. }
        | DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds { slot, .. }
        | DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch { slot, .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::WitnessFormMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::SingleUseWitness,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::WrapCoinsFormMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch { .. }
        | DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
        DeliveryProofCompositionRefusal::DeliveryProofFormMismatch { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::DeliveryProof,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            }
        }
    }
}

pub(super) const fn classify_prover_error(
    operation: DeliveryProofOperationKind,
    default_slot: DeliveryProofInputSlot,
    error: &SchnorrProverError,
) -> SchnorrBls12_381ArkworksError {
    match error {
        SchnorrProverError::ParameterSetDigestDisagreement => {
            SchnorrBls12_381ArkworksError::CrossSlotInvariant {
                operation,
                relation: DeliveryProofCrossSlotRelation::ParameterSetDigestEquality,
            }
        }
        SchnorrProverError::SuiteIdDisagreement => {
            SchnorrBls12_381ArkworksError::CrossSlotInvariant {
                operation,
                relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
            }
        }
        SchnorrProverError::UnchangedChainedEnvelope => match operation {
            DeliveryProofOperationKind::Verify => {
                SchnorrBls12_381ArkworksError::VerificationFailed {
                    stage: SchnorrBls12_381ArkworksVerificationStage::PreviousEnvelopeChainCheck,
                }
            }
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer => {
                SchnorrBls12_381ArkworksError::CrossSlotInvariant {
                    operation,
                    relation:
                        DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
                }
            }
        },
        SchnorrProverError::CredentialFormDisagreement { .. }
        | SchnorrProverError::IdentityScopeDisagreement { .. }
        | SchnorrProverError::VerifierFormDisagreement { .. }
        | SchnorrProverError::StatementContextDisagreesWithProduct => {
            SchnorrBls12_381ArkworksError::CrossSlotInvariant {
                operation,
                relation: DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
            }
        }
        SchnorrProverError::CredentialForms(_) => SchnorrBls12_381ArkworksError::SlotEncoding {
            operation,
            slot: default_slot,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
        },
        SchnorrProverError::EnvelopeForms(_) => SchnorrBls12_381ArkworksError::SlotEncoding {
            operation,
            slot: DeliveryProofInputSlot::SingleUseWrapCoins,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
        },
        SchnorrProverError::DeliveryStatements(_)
        | SchnorrProverError::DeploymentIdentity(_)
        | SchnorrProverError::KeyCommitment(_)
        | SchnorrProverError::SingleUseWrapper(_)
        | SchnorrProverError::ElGamalEnvelope(_)
        | SchnorrProverError::InconsistentMaterialEncoding => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: default_slot,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
            }
        }
        SchnorrProverError::PairingCapability(_)
        | SchnorrProverError::ParameterSetGeneratorMismatch { .. }
        | SchnorrProverError::IdentityAnchorElement { .. }
        | SchnorrProverError::IdentityTargetPointIsIdentity
        | SchnorrProverError::IdentityPublicKeyElement { .. }
        | SchnorrProverError::IdentityEnvelopeElement { .. }
        | SchnorrProverError::DegenerateCredentialPoint { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: default_slot,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::NonCanonicalGroupElement,
            }
        }
        SchnorrProverError::ZeroWitnessScalar { .. }
        | SchnorrProverError::DuplicateAuthorSecretScalars
        | SchnorrProverError::DuplicateWrapCoinScalars => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: default_slot,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::ScalarOutOfRange,
            }
        }
        SchnorrProverError::DuplicateBlindingNonceScalars { .. }
        | SchnorrProverError::PublicSingleUseSeedRejected { .. }
        | SchnorrProverError::SecretSeedFormMismatch { .. } => {
            SchnorrBls12_381ArkworksError::ProvingArithmetic {
                operation,
                stage: SchnorrBls12_381ArkworksArithmeticStage::MaskingScalarSampling,
            }
        }
        SchnorrProverError::ScalarHash(_) | SchnorrProverError::TranscriptLengthOverflow { .. } => {
            SchnorrBls12_381ArkworksError::ProvingArithmetic {
                operation,
                stage: SchnorrBls12_381ArkworksArithmeticStage::TranscriptChallengeHash,
            }
        }
        SchnorrProverError::IdentityFirstMessageCommitment { .. }
        | SchnorrProverError::MintWitnessEquationViolation { .. }
        | SchnorrProverError::TransferWitnessEquationViolation { .. }
        | SchnorrProverError::InvalidCredentialPairingEquation => {
            SchnorrBls12_381ArkworksError::ProvingArithmetic {
                operation,
                stage: SchnorrBls12_381ArkworksArithmeticStage::GroupCommitmentEvaluation,
            }
        }
        SchnorrProverError::ZeroSchnorrResponseScalar { .. } => {
            SchnorrBls12_381ArkworksError::ProvingArithmetic {
                operation,
                stage: SchnorrBls12_381ArkworksArithmeticStage::ResponseScalarDerivation,
            }
        }
        SchnorrProverError::UnknownIdentifierName { .. }
        | SchnorrProverError::NonPairingVerifierForm { .. }
        | SchnorrProverError::VerifierFormIncompatibleWithCurve { .. }
        | SchnorrProverError::AlternativeDRequiresEntitlementScope { .. }
        | SchnorrProverError::NonMlDsa87PqAnchorScheme { .. }
        | SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm { .. }
        | SchnorrProverError::HolderAssistedGrantRefusedForScope { .. }
        | SchnorrProverError::RelationModeDisagreesWithPurpose { .. }
        | SchnorrProverError::ZeroChainId
        | SchnorrProverError::ZeroSettlementExpiry
        | SchnorrProverError::ZeroContextComponent { .. }
        | SchnorrProverError::PrincipalWidthDisagreement
        | SchnorrProverError::EntitlementWidthDisagreement
        | SchnorrProverError::IncompatiblePrincipalAndEntitlementWidths
        | SchnorrProverError::EntitlementTransitionViolation { .. }
        | SchnorrProverError::IntervalTransitionViolation { .. }
        | SchnorrProverError::SelfTransferPrincipalDisallowed { .. }
        | SchnorrProverError::SharedT3ContextDigestPresenceMismatch { .. }
        | SchnorrProverError::PreviousEnvelopeDigestPresenceMismatch { .. }
        | SchnorrProverError::CurveDisagreement { .. }
        | SchnorrProverError::IdentityComponentLengthOutOfBounds { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::DeliveryStatement,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
            }
        }
    }
}

pub(super) const fn classify_verifier_error(
    error: &SchnorrVerifierError,
) -> SchnorrBls12_381ArkworksError {
    match error {
        VE::ChallengeScalarMismatch | VE::ScalarHash(_) => {
            SchnorrBls12_381ArkworksError::VerificationFailed {
                stage: SchnorrBls12_381ArkworksVerificationStage::ChallengeRecomputation,
            }
        }
        VE::ReconstructedFirstMessageIsIdentity { .. } | VE::Bn254WeightedPairingEquationFailed => {
            SchnorrBls12_381ArkworksError::VerificationFailed {
                stage: SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation,
            }
        }
        VE::UnexpectedChainedContractStateOnMint { .. } => {
            SchnorrBls12_381ArkworksError::VerificationFailed {
                stage: SchnorrBls12_381ArkworksVerificationStage::PreviousEnvelopeChainCheck,
            }
        }
        VE::DeliveryStatements(_)
        | VE::PairingCapability(_)
        | VE::IdentityProofFirstMessage { .. }
        | VE::InconsistentProofMaterialEncoding => {
            SchnorrBls12_381ArkworksError::VerificationFailed {
                stage: SchnorrBls12_381ArkworksVerificationStage::ProofPointDecode,
            }
        }
        VE::ProofFormDisagreesWithExpected { .. }
        | VE::VerifierFormDisagreement { .. }
        | VE::PurposeDisagreement { .. }
        | VE::SharedT3ContextDigestDisagreement
        | VE::ContractStateMismatch { .. } => SchnorrBls12_381ArkworksError::CrossSlotInvariant {
            operation: DeliveryProofOperationKind::Verify,
            relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
        },
        VE::SchnorrProver(prover_err) => classify_prover_error(
            DeliveryProofOperationKind::Verify,
            DeliveryProofInputSlot::DeliveryStatement,
            prover_err,
        ),
        VE::EnvelopeForms(_)
        | VE::UnknownIdentifierName { .. }
        | VE::NonPairingVerifierForm { .. }
        | VE::VerifierFormIncompatibleWithCurve { .. }
        | VE::StatementFormDisagreesWithRelation { .. }
        | VE::RelationModeDisagreesWithPurpose { .. }
        | VE::HolderAssistedGrantRefusedForScope { .. }
        | VE::CurveDisagreement { .. }
        | VE::Bn254G2FirstMessagesPresenceMismatch { .. }
        | VE::WeightTranscriptLengthOverflow { .. } => {
            SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::Verify,
                slot: DeliveryProofInputSlot::DeliveryProof,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
            }
        }
    }
}
