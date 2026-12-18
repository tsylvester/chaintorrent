//! Reusable `test-support` builders and `Overrides` structs for [`super`] secret `C12-MP` credential, witness,
//! encapsulated-key, and pre-effect single-use recovery error types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::C12_MP_ENCAPSULATED_KEY_BYTES;

use crate::mp12_trapdoor::Mp12TrapdoorSecret;
use crate::ntt_ring::{RingPolynomial, SignedPolynomial};

use super::interface::{
    C12MpCapsule, C12MpCapsuleConstructorParams, C12MpCredential, C12MpCredentialConstructorParams,
    C12MpEncapsulatedKey, C12MpEncapsulatedKeyConstructorParams, C12MpEvaluatedInvariants,
    C12MpIssuanceSecret, C12MpIssuanceSecretConstructorParams, C12MpKemError, C12MpMintWitness,
    C12MpMintWitnessConstructorParams, C12MpMintWitnessFromCredentialParams,
    C12MpParameterDescriptor, C12MpReconstructedCredential,
    C12MpReconstructedCredentialConstructorParams, C12MpReissueRecoveryError,
    C12MpReissueRecoveryErrorConstructorParams, C12MpSingleUseCoinError,
    C12MpSingleUseCoinErrorConstructorParams, C12MpTransferWitness,
    C12MpTransferWitnessConstructorParams, PackedC12MpCapsule, RecoveredReissueInputs,
};
use super::interface_ops::{
    IC12MpKemCapability, PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
};
use super::mock::{
    build_artifacts_for_descriptor, build_default_secret_coin, cached_default_artifacts,
    default_concrete_kem_engine,
};

/// Optional field overrides for [`build_c12_mp_issuance_secret_constructor_params`] and [`build_c12_mp_issuance_secret`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpIssuanceSecretConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `trapdoor` (`T_0`).
    pub trapdoor: Option<Mp12TrapdoorSecret>,
}

/// Builds valid [`C12MpIssuanceSecretConstructorParams`].
pub fn build_c12_mp_issuance_secret_constructor_params(
    overrides: C12MpIssuanceSecretConstructorParamsOverrides,
) -> C12MpIssuanceSecretConstructorParams {
    match overrides.descriptor {
        Some(descriptor) => {
            let trapdoor = overrides.trapdoor.unwrap_or_else(|| {
                super::mock::build_setup_only_for_descriptor(descriptor.clone())
                    .issuance_secret
                    .trapdoor()
                    .clone()
            });
            C12MpIssuanceSecretConstructorParams {
                descriptor,
                trapdoor,
            }
        }
        None => {
            let cached = cached_default_artifacts();
            C12MpIssuanceSecretConstructorParams {
                descriptor: cached.descriptor.clone(),
                trapdoor: overrides
                    .trapdoor
                    .unwrap_or_else(|| cached.issuance_secret.trapdoor().clone()),
            }
        }
    }
}

/// Builds a real validated [`C12MpIssuanceSecret`] via [`C12MpIssuanceSecret::try_new`].
pub fn build_c12_mp_issuance_secret(
    overrides: C12MpIssuanceSecretConstructorParamsOverrides,
) -> C12MpIssuanceSecret {
    C12MpIssuanceSecret::try_new(build_c12_mp_issuance_secret_constructor_params(overrides))
        .expect("built C12MpIssuanceSecretConstructorParams align descriptor and trapdoor")
}

/// Optional field overrides for [`build_c12_mp_credential_constructor_params`] and [`build_c12_mp_credential`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpCredentialConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `e_rest`.
    pub e_rest: Option<Vec<SignedPolynomial>>,
}

/// Builds valid [`C12MpCredentialConstructorParams`].
pub fn build_c12_mp_credential_constructor_params(
    overrides: C12MpCredentialConstructorParamsOverrides,
) -> C12MpCredentialConstructorParams {
    match overrides.descriptor {
        Some(descriptor) => {
            let e_rest = overrides.e_rest.unwrap_or_else(|| {
                build_artifacts_for_descriptor(descriptor.clone())
                    .issued_credential
                    .e_rest()
                    .to_vec()
            });
            C12MpCredentialConstructorParams { descriptor, e_rest }
        }
        None => {
            let cached = cached_default_artifacts();
            C12MpCredentialConstructorParams {
                descriptor: cached.descriptor.clone(),
                e_rest: overrides
                    .e_rest
                    .unwrap_or_else(|| cached.issued_credential.e_rest().to_vec()),
            }
        }
    }
}

/// Builds a real validated [`C12MpCredential`] via [`C12MpCredential::try_new`].
pub fn build_c12_mp_credential(
    overrides: C12MpCredentialConstructorParamsOverrides,
) -> C12MpCredential {
    C12MpCredential::try_new(build_c12_mp_credential_constructor_params(overrides)).expect(
        "built C12MpCredentialConstructorParams satisfy Primary256 non-zero e_rest invariants",
    )
}

/// Optional field overrides for [`build_c12_mp_reconstructed_credential_constructor_params`] and
/// [`build_c12_mp_reconstructed_credential`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpReconstructedCredentialConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `full_e`.
    pub full_e: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `evaluated_invariants`.
    pub evaluated_invariants: Option<C12MpEvaluatedInvariants>,
    /// Optional replacement `a_head_linf`.
    pub a_head_linf: Option<u64>,
    /// Optional replacement `credential_linf`.
    pub credential_linf: Option<u64>,
    /// Optional replacement `credential_l2_squared`.
    pub credential_l2_squared: Option<u128>,
}

/// Builds valid [`C12MpReconstructedCredentialConstructorParams`].
pub fn build_c12_mp_reconstructed_credential_constructor_params(
    overrides: C12MpReconstructedCredentialConstructorParamsOverrides,
) -> C12MpReconstructedCredentialConstructorParams {
    if let (
        Some(descriptor),
        Some(full_e),
        Some(evaluated_invariants),
        Some(a_head_linf),
        Some(credential_linf),
        Some(credential_l2_squared),
    ) = (
        overrides.descriptor.clone(),
        overrides.full_e.clone(),
        overrides.evaluated_invariants.clone(),
        overrides.a_head_linf,
        overrides.credential_linf,
        overrides.credential_l2_squared,
    ) {
        return C12MpReconstructedCredentialConstructorParams {
            descriptor,
            full_e,
            evaluated_invariants,
            a_head_linf,
            credential_linf,
            credential_l2_squared,
        };
    }
    let base_rec = match overrides.descriptor.as_ref() {
        Some(desc) => build_artifacts_for_descriptor(desc.clone()).reconstructed,
        None => cached_default_artifacts().reconstructed.clone(),
    };
    let descriptor = overrides
        .descriptor
        .unwrap_or_else(|| base_rec.descriptor().clone());
    C12MpReconstructedCredentialConstructorParams {
        descriptor,
        full_e: overrides
            .full_e
            .unwrap_or_else(|| base_rec.full_e().to_vec()),
        evaluated_invariants: overrides
            .evaluated_invariants
            .unwrap_or_else(|| base_rec.evaluated_invariants().clone()),
        a_head_linf: overrides
            .a_head_linf
            .unwrap_or_else(|| base_rec.a_head_linf()),
        credential_linf: overrides
            .credential_linf
            .unwrap_or_else(|| base_rec.credential_linf()),
        credential_l2_squared: overrides
            .credential_l2_squared
            .unwrap_or_else(|| base_rec.credential_l2_squared()),
    }
}

/// Builds a real validated [`C12MpReconstructedCredential`] via [`C12MpReconstructedCredential::try_new`].
pub fn build_c12_mp_reconstructed_credential(
    overrides: C12MpReconstructedCredentialConstructorParamsOverrides,
) -> C12MpReconstructedCredential {
    C12MpReconstructedCredential::try_new(build_c12_mp_reconstructed_credential_constructor_params(
        overrides,
    ))
    .expect(
        "built C12MpReconstructedCredentialConstructorParams satisfy full_e and invariant counts",
    )
}

/// Optional field overrides for [`build_c12_mp_mint_witness_constructor_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpMintWitnessConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
}

/// Builds valid [`C12MpMintWitnessConstructorParams`].
pub fn build_c12_mp_mint_witness_constructor_params(
    overrides: C12MpMintWitnessConstructorParamsOverrides,
) -> C12MpMintWitnessConstructorParams {
    match (overrides.descriptor, overrides.credential) {
        (Some(descriptor), Some(credential)) => C12MpMintWitnessConstructorParams {
            descriptor,
            credential,
        },
        (Some(descriptor), None) => {
            let credential = build_artifacts_for_descriptor(descriptor.clone()).issued_credential;
            C12MpMintWitnessConstructorParams {
                descriptor,
                credential,
            }
        }
        (None, Some(credential)) => C12MpMintWitnessConstructorParams {
            descriptor: credential.descriptor().clone(),
            credential,
        },
        (None, None) => {
            let cached = cached_default_artifacts();
            C12MpMintWitnessConstructorParams {
                descriptor: cached.descriptor.clone(),
                credential: cached.issued_credential.clone(),
            }
        }
    }
}

/// Optional field overrides for [`build_c12_mp_mint_witness_from_credential_params`] and [`build_c12_mp_mint_witness`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpMintWitnessFromCredentialParamsOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
}

/// Builds valid [`C12MpMintWitnessFromCredentialParams`].
pub fn build_c12_mp_mint_witness_from_credential_params(
    overrides: C12MpMintWitnessFromCredentialParamsOverrides,
) -> C12MpMintWitnessFromCredentialParams {
    C12MpMintWitnessFromCredentialParams {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached_default_artifacts().issued_credential.clone()),
    }
}

/// Builds a real validated [`C12MpMintWitness`] via [`C12MpMintWitness::from_credential`].
pub fn build_c12_mp_mint_witness(
    overrides: C12MpMintWitnessFromCredentialParamsOverrides,
) -> C12MpMintWitness {
    C12MpMintWitness::from_credential(build_c12_mp_mint_witness_from_credential_params(overrides))
}

/// Optional field overrides for [`build_c12_mp_transfer_witness_constructor_params`] and
/// [`build_c12_mp_transfer_witness`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpTransferWitnessConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
    /// Optional replacement `coset_perturbation_r`.
    pub coset_perturbation_r: Option<SignedPolynomial>,
}

/// Builds valid [`C12MpTransferWitnessConstructorParams`].
pub fn build_c12_mp_transfer_witness_constructor_params(
    overrides: C12MpTransferWitnessConstructorParamsOverrides,
) -> C12MpTransferWitnessConstructorParams {
    let base_tw = match overrides.descriptor.as_ref() {
        Some(desc) => build_artifacts_for_descriptor(desc.clone()).transfer_witness,
        None => cached_default_artifacts().transfer_witness.clone(),
    };
    C12MpTransferWitnessConstructorParams {
        descriptor: overrides
            .descriptor
            .unwrap_or_else(|| base_tw.descriptor().clone()),
        credential: overrides
            .credential
            .unwrap_or_else(|| base_tw.credential().clone()),
        coset_perturbation_r: overrides
            .coset_perturbation_r
            .unwrap_or_else(|| base_tw.coset_perturbation_r().clone()),
    }
}

/// Builds a real validated [`C12MpTransferWitness`] via [`C12MpTransferWitness::try_new`].
pub fn build_c12_mp_transfer_witness(
    overrides: C12MpTransferWitnessConstructorParamsOverrides,
) -> C12MpTransferWitness {
    C12MpTransferWitness::try_new(build_c12_mp_transfer_witness_constructor_params(overrides))
        .expect(
            "built C12MpTransferWitnessConstructorParams satisfy r bounds and non-zero invariant",
        )
}

/// Optional field overrides for [`build_c12_mp_encapsulated_key_constructor_params`] and
/// [`build_c12_mp_encapsulated_key`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct C12MpEncapsulatedKeyConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `key_material`.
    pub key_material: Option<SecretWrapper>,
}

/// Builds valid [`C12MpEncapsulatedKeyConstructorParams`].
pub fn build_c12_mp_encapsulated_key_constructor_params(
    overrides: C12MpEncapsulatedKeyConstructorParamsOverrides,
) -> C12MpEncapsulatedKeyConstructorParams {
    let descriptor = overrides
        .descriptor
        .unwrap_or_else(|| cached_default_artifacts().descriptor.clone());
    let key_material = overrides.key_material.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0xA7_u8; C12_MP_ENCAPSULATED_KEY_BYTES]),
        })
    });
    C12MpEncapsulatedKeyConstructorParams {
        descriptor,
        key_material,
    }
}

/// Builds a real validated [`C12MpEncapsulatedKey`] via [`C12MpEncapsulatedKey::try_new`].
pub fn build_c12_mp_encapsulated_key(
    overrides: C12MpEncapsulatedKeyConstructorParamsOverrides,
) -> C12MpEncapsulatedKey {
    C12MpEncapsulatedKey::try_new(build_c12_mp_encapsulated_key_constructor_params(overrides))
        .expect(
            "built C12MpEncapsulatedKeyConstructorParams carry non-zero 64-byte DerivedKeyMaterial",
        )
}

/// Optional field overrides for [`build_c12_mp_single_use_coin_error_constructor_params`] and
/// [`build_c12_mp_single_use_coin_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct C12MpSingleUseCoinErrorConstructorParamsOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<C12MpKemError>,
    /// Optional replacement `unconsumed_coin`.
    pub unconsumed_coin: Option<SingleUseWrapper>,
}

/// Builds valid [`C12MpSingleUseCoinErrorConstructorParams`].
pub fn build_c12_mp_single_use_coin_error_constructor_params(
    overrides: C12MpSingleUseCoinErrorConstructorParamsOverrides,
) -> C12MpSingleUseCoinErrorConstructorParams {
    C12MpSingleUseCoinErrorConstructorParams {
        reason: overrides.reason.unwrap_or(C12MpKemError::EmptyDomainTag),
        unconsumed_coin: overrides
            .unconsumed_coin
            .unwrap_or_else(|| build_default_secret_coin(0x71)),
    }
}

/// Builds a real move-only [`C12MpSingleUseCoinError`] via [`C12MpSingleUseCoinError::new`].
pub fn build_c12_mp_single_use_coin_error(
    overrides: C12MpSingleUseCoinErrorConstructorParamsOverrides,
) -> C12MpSingleUseCoinError {
    C12MpSingleUseCoinError::new(build_c12_mp_single_use_coin_error_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_recovered_reissue_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredReissueInputsOverrides {
    /// Optional replacement `single_use_credential`.
    pub single_use_credential: Option<SingleUseWrapper>,
    /// Optional replacement `reissue_coin`.
    pub reissue_coin: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`RecoveredReissueInputs`].
pub fn build_recovered_reissue_inputs(
    overrides: RecoveredReissueInputsOverrides,
) -> RecoveredReissueInputs {
    let single_use_credential = overrides.single_use_credential.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_single_use_credential_e_rest(
                PackSingleUseCredentialERestParams,
                PackSingleUseCredentialERestPayload {
                    credential: &cached_default_artifacts().issued_credential,
                },
            )
            .expect("default single-use credential packs cleanly")
            .single_use_wrapper
    });
    let reissue_coin = overrides
        .reissue_coin
        .unwrap_or_else(|| build_default_secret_coin(0x72));
    RecoveredReissueInputs {
        single_use_credential,
        reissue_coin,
    }
}

/// Optional field overrides for [`build_c12_mp_reissue_recovery_error_constructor_params`] and
/// [`build_c12_mp_reissue_recovery_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct C12MpReissueRecoveryErrorConstructorParamsOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<C12MpKemError>,
    /// Optional replacement `unconsumed`.
    pub unconsumed: Option<RecoveredReissueInputs>,
}

/// Builds valid [`C12MpReissueRecoveryErrorConstructorParams`].
pub fn build_c12_mp_reissue_recovery_error_constructor_params(
    overrides: C12MpReissueRecoveryErrorConstructorParamsOverrides,
) -> C12MpReissueRecoveryErrorConstructorParams {
    C12MpReissueRecoveryErrorConstructorParams {
        reason: overrides.reason.unwrap_or(C12MpKemError::EmptyDomainTag),
        unconsumed: overrides.unconsumed.unwrap_or_else(|| {
            build_recovered_reissue_inputs(RecoveredReissueInputsOverrides::default())
        }),
    }
}

/// Builds a real move-only [`C12MpReissueRecoveryError`] via [`C12MpReissueRecoveryError::new`].
pub fn build_c12_mp_reissue_recovery_error(
    overrides: C12MpReissueRecoveryErrorConstructorParamsOverrides,
) -> C12MpReissueRecoveryError {
    C12MpReissueRecoveryError::new(build_c12_mp_reissue_recovery_error_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_packed_c12_mp_capsule`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackedC12MpCapsuleOverrides {
    /// Optional replacement `c_a_bytes`.
    pub c_a_bytes: Option<Vec<u8>>,
    /// Optional replacement `c_u_bytes`.
    pub c_u_bytes: Option<Vec<u8>>,
}

/// Builds valid [`PackedC12MpCapsule`].
pub fn build_packed_c12_mp_capsule(overrides: PackedC12MpCapsuleOverrides) -> PackedC12MpCapsule {
    let base = cached_default_artifacts().capsule.packed_components();
    PackedC12MpCapsule {
        c_a_bytes: overrides
            .c_a_bytes
            .unwrap_or_else(|| base.c_a_bytes.clone()),
        c_u_bytes: overrides
            .c_u_bytes
            .unwrap_or_else(|| base.c_u_bytes.clone()),
    }
}

/// Optional field overrides for [`build_c12_mp_capsule_constructor_params`] and [`build_c12_mp_capsule`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCapsuleConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `c_a`.
    pub c_a: Option<Vec<RingPolynomial>>,
    /// Optional replacement `c_u`.
    pub c_u: Option<RingPolynomial>,
    /// Optional replacement `packed_components`.
    pub packed_components: Option<PackedC12MpCapsule>,
}

/// Builds valid [`C12MpCapsuleConstructorParams`].
pub fn build_c12_mp_capsule_constructor_params(
    overrides: C12MpCapsuleConstructorParamsOverrides,
) -> C12MpCapsuleConstructorParams {
    if let (Some(descriptor), Some(c_a), Some(c_u), Some(packed_components)) = (
        overrides.descriptor.clone(),
        overrides.c_a.clone(),
        overrides.c_u.clone(),
        overrides.packed_components.clone(),
    ) {
        return C12MpCapsuleConstructorParams {
            descriptor,
            c_a,
            c_u,
            packed_components,
        };
    }
    let base_cap = match overrides.descriptor.as_ref() {
        Some(desc) => {
            let setup_out = super::mock::build_setup_only_for_descriptor(desc.clone());
            super::mock::default_concrete_kem_engine()
                .encapsulate(
                    super::interface_ops::EncapsulateC12MpParams,
                    super::interface_ops::EncapsulateC12MpPayload {
                        public_parameters: &setup_out.public_parameters,
                        encapsulation_coin: super::mock::build_default_secret_coin(0x64),
                        domain_tag: super::mock::DEFAULT_C12_MP_DOMAIN_TAG,
                        capsule_context: super::mock::DEFAULT_C12_MP_CAPSULE_CONTEXT,
                    },
                )
                .expect("valid FO encapsulation succeeds")
                .capsule
        }
        None => cached_default_artifacts().capsule.clone(),
    };
    C12MpCapsuleConstructorParams {
        descriptor: overrides
            .descriptor
            .unwrap_or_else(|| base_cap.descriptor().clone()),
        c_a: overrides.c_a.unwrap_or_else(|| base_cap.c_a().to_vec()),
        c_u: overrides.c_u.unwrap_or_else(|| base_cap.c_u().clone()),
        packed_components: overrides
            .packed_components
            .unwrap_or_else(|| base_cap.packed_components().clone()),
    }
}

/// Builds a real validated [`C12MpCapsule`] via [`C12MpCapsule::try_new`].
pub fn build_c12_mp_capsule(overrides: C12MpCapsuleConstructorParamsOverrides) -> C12MpCapsule {
    C12MpCapsule::try_new(build_c12_mp_capsule_constructor_params(overrides))
        .expect("built C12MpCapsuleConstructorParams satisfy capsule ring and byte invariants")
}
