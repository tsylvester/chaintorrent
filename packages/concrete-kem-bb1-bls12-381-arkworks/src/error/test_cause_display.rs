//! Unit tests for `Bb1Bls12_381ArkworksErrorCause` secret-free `Display` and `Debug` formatting.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    EntropyRefusalDetail, build_entropy_error,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfDisposition, KdfErrorConstructorParamsOverrides, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_error, build_kdf_unconsumed_inputs,
};
use kem_port::declaration::{KemInputSlot, KemOutputSlot};

use crate::declaration::Bb1Bls12_381ArkworksVerificationPosture;

use super::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksPairingCheckFailure,
    Bb1Bls12_381ArkworksScalarFailure,
};

/// Covers: CR-08, CD-08, BRANCH-CAUSE-DISPLAY-SECRET-FREE
/// Contract: Bb1Bls12_381ArkworksErrorCause::fmt renders closed identifier metadata and secret-free inner error text across variants without exposing raw secret bytes.
/// Arrange: secret-canary Hashing and Kdf causes built from owning builders plus Entropy, InputEncoding, PairingVerification, ScalarArithmetic, CrossSlotBinding, and OutputEncoding causes.
/// Act:     format Display and Debug text on the secret-bearing causes and Display text on the remaining causes.
/// Assert:  neither Display nor Debug leaks the secret canary and every formatted Display string contains its expected closed identifier spellings.
#[test]
fn cause_display_formats_secret_free_metadata_for_all_variants() {
    // Arrange
    const SECRET_SENTINEL: &str = "SECRET_CANARY_MUST_NOT_LEAK_99!!";
    let hashing_with_secret = Bb1Bls12_381ArkworksErrorCause::Hashing {
        member: HashingIdentifier::CtMerkle,
        hashing_operation: HashingOperationKind::DigestBytes64,
        source: build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        operation: Some(HashingOperationKind::DigestBytes64),
                        detail_code: Some(77),
                    },
                )),
                unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                    declared_byte_length: SECRET_SENTINEL.len(),
                                }),
                                secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                            },
                        ))),
                    },
                )],
            }),
        }),
    };
    let kdf_with_secret = Bb1Bls12_381ArkworksErrorCause::Kdf {
        member: KdfIdentifier::Kmac256,
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::ParameterSetIssuanceSeed,
        source: build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::ValueRefusal),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                    declared_byte_length: SECRET_SENTINEL.len(),
                                }),
                                secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(None),
            })),
            ..Default::default()
        }),
    };
    let entropy_cause = Bb1Bls12_381ArkworksErrorCause::Entropy {
        member: EntropyIdentifier::Os,
        requested_bytes: 32,
        source: build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::RefusalDetail(
                EntropyRefusalDetail::LiveLeaseConflict,
            )),
        }),
    };
    let input_cause = Bb1Bls12_381ArkworksErrorCause::InputEncoding {
        slot: KemInputSlot::Capsule,
        reason: Bb1Bls12_381ArkworksCodecFailure::TruncatedPayload,
    };
    let pairing_cause = Bb1Bls12_381ArkworksErrorCause::PairingVerification {
        posture: Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck,
        reason: Bb1Bls12_381ArkworksPairingCheckFailure::IdentityElement,
    };
    let scalar_cause = Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
        reason: Bb1Bls12_381ArkworksScalarFailure::ZeroBlindingScalar,
    };
    let binding_cause = Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
        input_slot: KemInputSlot::ParameterSet,
        mismatch: Bb1Bls12_381ArkworksBindingMismatch::ParameterSetDigest,
    };
    let output_cause = Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
        slot: KemOutputSlot::Capsule,
        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
    };

    // Act
    let hashing_display = hashing_with_secret.to_string();
    let hashing_debug = format!("{hashing_with_secret:?}");
    let kdf_display = kdf_with_secret.to_string();
    let kdf_debug = format!("{kdf_with_secret:?}");
    let entropy_text = entropy_cause.to_string();
    let input_text = input_cause.to_string();
    let pairing_text = pairing_cause.to_string();
    let scalar_text = scalar_cause.to_string();
    let binding_text = binding_cause.to_string();
    let output_text = output_cause.to_string();

    // Assert
    assert!(!hashing_display.contains(SECRET_SENTINEL));
    assert!(!hashing_debug.contains(SECRET_SENTINEL));
    assert!(!kdf_display.contains(SECRET_SENTINEL));
    assert!(!kdf_debug.contains(SECRET_SENTINEL));
    assert!(hashing_display.contains(HashingIdentifier::CtMerkle.name()));
    assert!(hashing_display.contains(HashingOperationKind::DigestBytes64.name()));
    assert!(kdf_display.contains(KdfIdentifier::Kmac256.name()));
    assert!(kdf_display.contains(KdfOperationMode::DomainSeparatedDerivation.name()));
    assert!(kdf_display.contains(KdfDomainProfile::ParameterSetIssuanceSeed.name()));
    assert!(entropy_text.contains(EntropyIdentifier::Os.name()));
    assert!(entropy_text.contains("32"));
    assert!(input_text.contains(KemInputSlot::Capsule.name()));
    assert!(input_text.contains(Bb1Bls12_381ArkworksCodecFailure::TruncatedPayload.name()));
    assert!(pairing_text.contains(
        Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck.name()
    ));
    assert!(pairing_text.contains(Bb1Bls12_381ArkworksPairingCheckFailure::IdentityElement.name()));
    assert!(scalar_text.contains(Bb1Bls12_381ArkworksScalarFailure::ZeroBlindingScalar.name()));
    assert!(binding_text.contains(KemInputSlot::ParameterSet.name()));
    assert!(binding_text.contains(Bb1Bls12_381ArkworksBindingMismatch::ParameterSetDigest.name()));
    assert!(output_text.contains(KemOutputSlot::Capsule.name()));
    assert!(output_text.contains(Bb1Bls12_381ArkworksCodecFailure::MalformedHeader.name()));
} // cause_display_formats_secret_free_metadata_for_all_variants
