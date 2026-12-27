//! Closed error-mapping and single-use-recovery helpers translating `kem-port` composition refusals and `bb1_kem` capability errors into [`Bb1Bls12_381ArkworksError`] and [`KemError`].

use kem_port::acceptance::KemCompositionRefusal;
use kem_port::declaration::{KemInputSlot, KemOperation, KemOutputSlot};
use kem_port::error::{KemError, KemUnconsumedInput};
use pairing_capability::pairing_trait::PairingCapabilityError;
use pairing_protocol_capability::bb1_kem::Bb1KemError;

use crate::declaration::Bb1Bls12_381ArkworksVerificationPosture;
use crate::error::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorParams,
    Bb1Bls12_381ArkworksPairingCheckFailure, Bb1Bls12_381ArkworksRecoveryParams,
    Bb1Bls12_381ArkworksScalarFailure,
};

pub(super) const fn extract_refusal_slot(refusal: &KemCompositionRefusal) -> Option<KemInputSlot> {
    match refusal {
        KemCompositionRefusal::ParameterSetSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::IssuanceSecretSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CredentialSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CapsuleSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::SourceSingleUseScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingCapabilityMismatch { slot, .. }
        | KemCompositionRefusal::EntitlementIdChainFormsMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputPayloadKindMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputScopeMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { slot, .. } => Some(*slot),
        KemCompositionRefusal::InvalidOperationDeliveryPurpose { .. }
        | KemCompositionRefusal::OperationInputSlotsDisagreement { .. }
        | KemCompositionRefusal::Declaration(_)
        | KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { .. }
        | KemCompositionRefusal::SuiteKemConstructionMismatch { .. }
        | KemCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | KemCompositionRefusal::CollaboratorSetMismatch { .. }
        | KemCompositionRefusal::CollaboratorProfileMismatch { .. }
        | KemCompositionRefusal::UnsupportedSuiteKdf { .. }
        | KemCompositionRefusal::UnsupportedSidecarWrapSuite { .. }
        | KemCompositionRefusal::UnsupportedChainForms { .. }
        | KemCompositionRefusal::UnsupportedVerifierForm { .. }
        | KemCompositionRefusal::UnexpectedSingleUseInputForOperation { .. } => None,
    }
}

pub(super) fn lift_error(
    error: Bb1Bls12_381ArkworksError,
    unconsumed_single_use: Option<KemUnconsumedInput>,
) -> KemError {
    error.into_kem_error(Bb1Bls12_381ArkworksRecoveryParams {
        unconsumed_single_use,
    })
}

pub(super) fn map_pairing_capability_error(
    posture: Bb1Bls12_381ArkworksVerificationPosture,
    error: &PairingCapabilityError,
) -> Bb1Bls12_381ArkworksErrorCause {
    match error {
        PairingCapabilityError::ZeroScalarDisallowed { .. }
        | PairingCapabilityError::NonCanonicalScalar { .. }
        | PairingCapabilityError::InvalidScalarByteLength { .. } => {
            Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
                reason: Bb1Bls12_381ArkworksScalarFailure::ZeroBlindingScalar,
            }
        }
        PairingCapabilityError::IdentityPointDisallowed { .. } => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::IdentityElement,
            }
        }
        PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
        | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
        | PairingCapabilityError::SecretWrapper { .. } => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::TargetGroupEncoding,
            }
        }
        PairingCapabilityError::UnrecognizedIdentifier { .. }
        | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
        | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
        | PairingCapabilityError::CollaboratorCurveMismatch { .. }
        | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
        | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
        | PairingCapabilityError::InvalidPointByteLength { .. }
        | PairingCapabilityError::MalformedPointEncodingFlags { .. }
        | PairingCapabilityError::CoordinateOutOfField { .. }
        | PairingCapabilityError::PointNotOnCurve { .. }
        | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
        | PairingCapabilityError::EmptyMsmTerms { .. }
        | PairingCapabilityError::MsmTermsExceedMaximum { .. }
        | PairingCapabilityError::EmptyPairingTerms
        | PairingCapabilityError::PairingTermsExceedMaximum { .. } => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::MalformedGroupPoint,
            }
        }
    }
}

pub(super) fn map_bb1_kem_error(
    operation: KemOperation,
    input_slot: KemInputSlot,
    output_slot: Option<KemOutputSlot>,
    posture: Bb1Bls12_381ArkworksVerificationPosture,
    error: &Bb1KemError,
) -> Bb1Bls12_381ArkworksError {
    let cause = match error {
        Bb1KemError::HolderAssistedGrantRefusedForScope { .. } => {
            Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden
        }
        Bb1KemError::ParameterSetDigestMismatch => {
            Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
                input_slot,
                mismatch: Bb1Bls12_381ArkworksBindingMismatch::ParameterSetDigest,
            }
        }
        Bb1KemError::IdentityTargetScopeMismatch { .. } => {
            Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
                input_slot,
                mismatch: Bb1Bls12_381ArkworksBindingMismatch::ScopeBoundary,
            }
        }
        Bb1KemError::BoundIdentityTargetPointMismatch => {
            Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
                input_slot: KemInputSlot::IdentityBinding,
                mismatch: Bb1Bls12_381ArkworksBindingMismatch::DeploymentIdentity,
            }
        }
        Bb1KemError::InvalidCredentialPairingEquation => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::CredentialEquation,
            }
        }
        Bb1KemError::InvalidCapsulePairingEquation => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::CapsuleWellFormedness,
            }
        }
        Bb1KemError::IdentityTargetPointIsIdentity
        | Bb1KemError::DegenerateCredentialPoint { .. } => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::IdentityElement,
            }
        }
        Bb1KemError::ParameterSetGeneratorMismatch { .. }
        | Bb1KemError::IssuanceSecretPublicKeyMismatch => {
            Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::MalformedGroupPoint,
            }
        }
        Bb1KemError::PairingCapability(inner) => map_pairing_capability_error(posture, inner),
        Bb1KemError::ScalarHash(_) => Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
            reason: Bb1Bls12_381ArkworksScalarFailure::HashToScalarReduction,
        },
        Bb1KemError::CredentialForms(_)
        | Bb1KemError::CapsuleAndKeyForms(_)
        | Bb1KemError::SecretWrapper(_)
        | Bb1KemError::SingleUseWrapper(_)
        | Bb1KemError::SecretFormMismatch { .. }
        | Bb1KemError::InvalidSecretCoinByteLength { .. }
        | Bb1KemError::IdentityComponentLengthOutOfBounds { .. }
        | Bb1KemError::InvalidCompressedCapsuleByteLength { .. }
        | Bb1KemError::UnsupportedCredentialForm { .. }
        | Bb1KemError::CredentialFormCurveMismatch { .. }
        | Bb1KemError::CredentialFormDisagreement { .. }
        | Bb1KemError::CollaboratorHashAlgorithmMismatch { .. }
        | Bb1KemError::UnknownIdentifierName { .. } => match output_slot {
            Some(slot) => Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                slot,
                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
            },
            None => Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                slot: input_slot,
                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
            },
        },
    };
    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams { operation, cause })
}
