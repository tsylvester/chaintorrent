//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`] credential, capsule, and single-use recovery-error outputs.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES, BN254_TARGET_GROUP_BYTES, SCALAR_CANONICAL_BYTES,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParamsOverrides, build_capsule_product,
    build_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides, build_issuance_secret_product,
    build_reissue_witness_product, build_single_use_credential_product,
};

use super::interface::{
    BN254_COMPRESSED_BB1_CAPSULE_BYTES, Bb1IssueError, Bb1KemError, Bb1ReissueError,
};
use super::interface_types::{
    Bb1CheckCapsuleSuccessReturn, Bb1CheckCredentialSuccessReturn, Bb1DecapsulateSuccessReturn,
    Bb1DecapsulatedMaterial, Bb1EncapsulateSuccessReturn, Bb1EncapsulatedMaterial,
    Bb1IssueSuccessReturn, Bb1IssuedMaterial, Bb1ReissueSuccessReturn, Bb1ReissuedMaterial,
};

fn default_decrypted_credential_wrapper(byte_length: usize, fill: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: byte_length,
        }),
        secret_bytes: Some(vec![fill; byte_length]),
    })
}

fn default_protocol_witness_wrapper(fill: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![fill; SCALAR_CANONICAL_BYTES]),
    })
}

fn default_derived_gt_wrapper(fill: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BN254_TARGET_GROUP_BYTES,
        }),
        secret_bytes: Some(vec![fill; BN254_TARGET_GROUP_BYTES]),
    })
}

/// Optional field overrides for [`build_bb1_issued_material`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1IssuedMaterialOverrides {
    /// Optional replacement `point_a_g1`.
    pub point_a_g1: Option<SecretWrapper>,
    /// Optional replacement `point_b_g2`.
    pub point_b_g2: Option<SecretWrapper>,
    /// Optional replacement `master_scalar_alpha_witness`.
    pub master_scalar_alpha_witness: Option<SecretWrapper>,
    /// Optional replacement `issuance_scalar_r_witness`.
    pub issuance_scalar_r_witness: Option<SecretWrapper>,
}

/// Builds a valid [`Bb1IssuedMaterial`].
#[must_use]
pub fn build_bb1_issued_material(overrides: Bb1IssuedMaterialOverrides) -> Bb1IssuedMaterial {
    Bb1IssuedMaterial {
        point_a_g1: overrides
            .point_a_g1
            .unwrap_or_else(|| default_decrypted_credential_wrapper(BN254_G1_EVM_BYTES, 0x31)),
        point_b_g2: overrides
            .point_b_g2
            .unwrap_or_else(|| default_decrypted_credential_wrapper(BN254_G2_EVM_BYTES, 0x32)),
        master_scalar_alpha_witness: overrides
            .master_scalar_alpha_witness
            .unwrap_or_else(|| default_protocol_witness_wrapper(0x33)),
        issuance_scalar_r_witness: overrides
            .issuance_scalar_r_witness
            .unwrap_or_else(|| default_protocol_witness_wrapper(0x34)),
    }
}

/// Optional field overrides for [`build_bb1_issue_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1IssueSuccessReturnOverrides {
    /// Optional replacement [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement mint [`ReissueWitnessProduct`].
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid move-only [`Bb1IssueSuccessReturn`].
#[must_use]
pub fn build_bb1_issue_success_return(
    overrides: Bb1IssueSuccessReturnOverrides,
) -> Bb1IssueSuccessReturn {
    Bb1IssueSuccessReturn {
        credential: overrides.credential.unwrap_or_else(|| {
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
                    view: None,
                },
            )
        }),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint),
                view: None,
            })
        }),
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: 161,
                    },
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_bb1_reissued_material`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1ReissuedMaterialOverrides {
    /// Optional replacement `point_a_g1`.
    pub point_a_g1: Option<SecretWrapper>,
    /// Optional replacement `point_b_g2`.
    pub point_b_g2: Option<SecretWrapper>,
    /// Optional replacement `rerandomization_scalar_s_witness`.
    pub rerandomization_scalar_s_witness: Option<SecretWrapper>,
}

/// Builds a valid [`Bb1ReissuedMaterial`].
#[must_use]
pub fn build_bb1_reissued_material(overrides: Bb1ReissuedMaterialOverrides) -> Bb1ReissuedMaterial {
    Bb1ReissuedMaterial {
        point_a_g1: overrides
            .point_a_g1
            .unwrap_or_else(|| default_decrypted_credential_wrapper(BN254_G1_EVM_BYTES, 0x41)),
        point_b_g2: overrides
            .point_b_g2
            .unwrap_or_else(|| default_decrypted_credential_wrapper(BN254_G2_EVM_BYTES, 0x42)),
        rerandomization_scalar_s_witness: overrides
            .rerandomization_scalar_s_witness
            .unwrap_or_else(|| default_protocol_witness_wrapper(0x43)),
    }
}

/// Optional field overrides for [`build_bb1_reissue_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1ReissueSuccessReturnOverrides {
    /// Optional replacement [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement transfer [`ReissueWitnessProduct`].
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid move-only [`Bb1ReissueSuccessReturn`].
#[must_use]
pub fn build_bb1_reissue_success_return(
    overrides: Bb1ReissueSuccessReturnOverrides,
) -> Bb1ReissueSuccessReturn {
    Bb1ReissueSuccessReturn {
        credential: overrides.credential.unwrap_or_else(|| {
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
                    view: None,
                },
            )
        }),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
                view: None,
            })
        }),
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 449,
                    },
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_bb1_check_credential_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCredentialSuccessReturnOverrides {
    /// Optional replacement `is_valid` verdict.
    pub is_valid: Option<bool>,
}

/// Builds [`Bb1CheckCredentialSuccessReturn`] (`is_valid: true` by default).
#[must_use]
pub fn build_bb1_check_credential_success_return(
    overrides: Bb1CheckCredentialSuccessReturnOverrides,
) -> Bb1CheckCredentialSuccessReturn {
    Bb1CheckCredentialSuccessReturn {
        is_valid: overrides.is_valid.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_bb1_encapsulated_material`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1EncapsulatedMaterialOverrides {
    /// Optional replacement `point_u_g2_evm_bytes`.
    pub point_u_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `point_v_g1_evm_bytes`.
    pub point_v_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `point_w_g1_evm_bytes`.
    pub point_w_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `compressed_capsule_bytes`.
    pub compressed_capsule_bytes: Option<Vec<u8>>,
    /// Optional replacement `gt_key_material`.
    pub gt_key_material: Option<SecretWrapper>,
}

/// Builds a valid [`Bb1EncapsulatedMaterial`].
#[must_use]
pub fn build_bb1_encapsulated_material(
    overrides: Bb1EncapsulatedMaterialOverrides,
) -> Bb1EncapsulatedMaterial {
    Bb1EncapsulatedMaterial {
        point_u_g2_evm_bytes: overrides
            .point_u_g2_evm_bytes
            .unwrap_or_else(|| vec![0x51; BN254_G2_EVM_BYTES]),
        point_v_g1_evm_bytes: overrides
            .point_v_g1_evm_bytes
            .unwrap_or_else(|| vec![0x52; BN254_G1_EVM_BYTES]),
        point_w_g1_evm_bytes: overrides
            .point_w_g1_evm_bytes
            .unwrap_or_else(|| vec![0x53; BN254_G1_EVM_BYTES]),
        compressed_capsule_bytes: overrides
            .compressed_capsule_bytes
            .unwrap_or_else(|| vec![0x54; BN254_COMPRESSED_BB1_CAPSULE_BYTES]),
        gt_key_material: overrides
            .gt_key_material
            .unwrap_or_else(|| default_derived_gt_wrapper(0x55)),
    }
}

/// Optional field overrides for [`build_bb1_encapsulate_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1EncapsulateSuccessReturnOverrides {
    /// Optional replacement [`CapsuleProduct`].
    pub capsule: Option<CapsuleProduct>,
    /// Optional replacement [`EncapsulatedKeyProduct`].
    pub encapsulated_key: Option<EncapsulatedKeyProduct>,
    /// Optional replacement `compressed_capsule_bytes`.
    pub compressed_capsule_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`Bb1EncapsulateSuccessReturn`].
#[must_use]
pub fn build_bb1_encapsulate_success_return(
    overrides: Bb1EncapsulateSuccessReturnOverrides,
) -> Bb1EncapsulateSuccessReturn {
    Bb1EncapsulateSuccessReturn {
        capsule: overrides.capsule.unwrap_or_else(|| {
            build_capsule_product(CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBn254Asset),
                view: None,
            })
        }),
        encapsulated_key: overrides.encapsulated_key.unwrap_or_else(|| {
            build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                view: None,
            })
        }),
        compressed_capsule_bytes: overrides
            .compressed_capsule_bytes
            .unwrap_or_else(|| vec![0x54; BN254_COMPRESSED_BB1_CAPSULE_BYTES]),
    }
}

/// Optional field overrides for [`build_bb1_check_capsule_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsuleSuccessReturnOverrides {
    /// Optional replacement `is_valid` verdict.
    pub is_valid: Option<bool>,
}

/// Builds [`Bb1CheckCapsuleSuccessReturn`] (`is_valid: true` by default).
#[must_use]
pub fn build_bb1_check_capsule_success_return(
    overrides: Bb1CheckCapsuleSuccessReturnOverrides,
) -> Bb1CheckCapsuleSuccessReturn {
    Bb1CheckCapsuleSuccessReturn {
        is_valid: overrides.is_valid.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_bb1_decapsulated_material`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1DecapsulatedMaterialOverrides {
    /// Optional replacement `gt_key_material`.
    pub gt_key_material: Option<SecretWrapper>,
}

/// Builds a valid [`Bb1DecapsulatedMaterial`].
#[must_use]
pub fn build_bb1_decapsulated_material(
    overrides: Bb1DecapsulatedMaterialOverrides,
) -> Bb1DecapsulatedMaterial {
    Bb1DecapsulatedMaterial {
        gt_key_material: overrides
            .gt_key_material
            .unwrap_or_else(|| default_derived_gt_wrapper(0x61)),
    }
}

/// Optional field overrides for [`build_bb1_decapsulate_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1DecapsulateSuccessReturnOverrides {
    /// Optional replacement [`EncapsulatedKeyProduct`].
    pub encapsulated_key: Option<EncapsulatedKeyProduct>,
}

/// Builds a valid [`Bb1DecapsulateSuccessReturn`].
#[must_use]
pub fn build_bb1_decapsulate_success_return(
    overrides: Bb1DecapsulateSuccessReturnOverrides,
) -> Bb1DecapsulateSuccessReturn {
    Bb1DecapsulateSuccessReturn {
        encapsulated_key: overrides.encapsulated_key.unwrap_or_else(|| {
            build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_bb1_issue_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1IssueErrorOverrides {
    /// Optional replacement [`Bb1KemError`] reason.
    pub reason: Option<Bb1KemError>,
    /// Optional replacement unconsumed [`IssuanceSecretProduct`].
    pub unconsumed_issuance_secret: Option<IssuanceSecretProduct>,
}

/// Builds a move-only [`Bb1IssueError`].
#[must_use]
pub fn build_bb1_issue_error(overrides: Bb1IssueErrorOverrides) -> Bb1IssueError {
    Bb1IssueError {
        reason: overrides
            .reason
            .unwrap_or(Bb1KemError::ParameterSetDigestMismatch),
        unconsumed_issuance_secret: Box::new(overrides.unconsumed_issuance_secret.unwrap_or_else(
            || {
                build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
                    view: None,
                })
            },
        )),
    }
}

/// Optional field overrides for [`build_bb1_reissue_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1ReissueErrorOverrides {
    /// Optional replacement [`Bb1KemError`] reason.
    pub reason: Option<Bb1KemError>,
    /// Optional replacement unconsumed [`SingleUseCredentialProduct`].
    pub unconsumed_credential: Option<SingleUseCredentialProduct>,
}

/// Builds a move-only [`Bb1ReissueError`].
#[must_use]
pub fn build_bb1_reissue_error(overrides: Bb1ReissueErrorOverrides) -> Bb1ReissueError {
    Bb1ReissueError {
        reason: overrides
            .reason
            .unwrap_or(Bb1KemError::HolderAssistedGrantRefusedForScope {
                scope: IdentityScope::Entitlement,
            }),
        unconsumed_credential: Box::new(overrides.unconsumed_credential.unwrap_or_else(|| {
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: None,
                },
            )
        })),
    }
}
