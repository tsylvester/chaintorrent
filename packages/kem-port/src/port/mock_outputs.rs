//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for per-operation output structs in [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProduct, IssuanceSecretProduct, ParameterSetProduct,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, WitnessOrigin, build_reissue_witness_product,
};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::interface::{
    KemDecapsulateOutput, KemEncapsulateOutput, KemIssueOutput, KemReissueOutput, KemSetupOutput,
};
use super::mock::{
    default_c12_mp_cat5_capsule, default_c12_mp_cat5_credential,
    default_c12_mp_cat5_issuance_secret, default_c12_mp_cat5_parameter_set,
};

const DEFAULT_C12_MP_CAT5_ISSUANCE_SECRET_ENCODED_BYTES: usize = 1_217;
const DEFAULT_C12_MP_CAT5_CREDENTIAL_ENCODED_BYTES: usize = 4_289;

fn default_c12_mp_cat5_single_use_encapsulated_key() -> SingleUseEncapsulatedKeyProduct {
    build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
        },
    )
}

/// Optional field overrides for [`build_kem_setup_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemSetupOutputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only [`IssuanceSecretProduct`].
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
}

/// Builds a valid move-only asset-scoped `C12MpCat5Asset` [`KemSetupOutput`].
#[must_use]
pub fn build_kem_setup_output(overrides: KemSetupOutputOverrides) -> KemSetupOutput {
    KemSetupOutput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_c12_mp_cat5_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_c12_mp_cat5_issuance_secret),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kem_issue_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemIssueOutputOverrides {
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub issuance_secret_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement move-only retained successor [`IssuanceSecretProduct`].
    pub retained_issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement [`CredentialProduct`].
    pub issued_credential: Option<CredentialProduct>,
    /// Optional replacement move-only mint [`ReissueWitnessProduct`].
    pub reissue_witness: Option<ReissueWitnessProduct>,
}

/// Builds a valid move-only asset-scoped `C12MpCat5Asset` [`KemIssueOutput`] (`SingleUseCommitMode::OutputEmission`, `WitnessOrigin::MintIssuance`).
#[must_use]
pub fn build_kem_issue_output(overrides: KemIssueOutputOverrides) -> KemIssueOutput {
    KemIssueOutput {
        issuance_secret_commit_receipt: overrides.issuance_secret_commit_receipt.unwrap_or_else(
            || {
                build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: DEFAULT_C12_MP_CAT5_ISSUANCE_SECRET_ENCODED_BYTES,
                        },
                    }),
                    commit_mode: Some(SingleUseCommitMode::OutputEmission),
                })
            },
        ),
        retained_issuance_secret: overrides
            .retained_issuance_secret
            .unwrap_or_else(default_c12_mp_cat5_issuance_secret),
        issued_credential: overrides
            .issued_credential
            .unwrap_or_else(default_c12_mp_cat5_credential),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::resolve(
                    CredentialForm::C12MpCat5Asset,
                    WitnessOrigin::MintIssuance,
                )),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_reissue_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemReissueOutputOverrides {
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub source_credential_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement [`CredentialProduct`].
    pub reissued_credential: Option<CredentialProduct>,
    /// Optional replacement move-only transfer [`ReissueWitnessProduct`].
    pub reissue_witness: Option<ReissueWitnessProduct>,
}

/// Builds a valid move-only asset-scoped `C12MpCat5Asset` [`KemReissueOutput`] (`SingleUseCommitMode::OutputEmission`, `WitnessOrigin::TransferReissue`).
#[must_use]
pub fn build_kem_reissue_output(overrides: KemReissueOutputOverrides) -> KemReissueOutput {
    KemReissueOutput {
        source_credential_commit_receipt: overrides
            .source_credential_commit_receipt
            .unwrap_or_else(|| {
                build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::DecryptedCredential {
                            declared_byte_length: DEFAULT_C12_MP_CAT5_CREDENTIAL_ENCODED_BYTES,
                        },
                    }),
                    commit_mode: Some(SingleUseCommitMode::OutputEmission),
                })
            }),
        reissued_credential: overrides
            .reissued_credential
            .unwrap_or_else(default_c12_mp_cat5_credential),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::resolve(
                    CredentialForm::C12MpCat5Asset,
                    WitnessOrigin::TransferReissue,
                )),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_encapsulate_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemEncapsulateOutputOverrides {
    /// Optional replacement [`CapsuleProduct`].
    pub capsule: Option<CapsuleProduct>,
    /// Optional replacement move-only [`SingleUseEncapsulatedKeyProduct`].
    pub encapsulated_key: Option<SingleUseEncapsulatedKeyProduct>,
}

/// Builds a valid move-only asset-scoped `C12MpCat5Asset` [`KemEncapsulateOutput`].
#[must_use]
pub fn build_kem_encapsulate_output(
    overrides: KemEncapsulateOutputOverrides,
) -> KemEncapsulateOutput {
    KemEncapsulateOutput {
        capsule: overrides
            .capsule
            .unwrap_or_else(default_c12_mp_cat5_capsule),
        encapsulated_key: overrides
            .encapsulated_key
            .unwrap_or_else(default_c12_mp_cat5_single_use_encapsulated_key),
    }
}

/// Optional field overrides for [`build_kem_decapsulate_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemDecapsulateOutputOverrides {
    /// Optional replacement move-only [`SingleUseEncapsulatedKeyProduct`].
    pub encapsulated_key: Option<SingleUseEncapsulatedKeyProduct>,
}

/// Builds a valid move-only asset-scoped `C12MpCat5Asset` [`KemDecapsulateOutput`].
#[must_use]
pub fn build_kem_decapsulate_output(
    overrides: KemDecapsulateOutputOverrides,
) -> KemDecapsulateOutput {
    KemDecapsulateOutput {
        encapsulated_key: overrides
            .encapsulated_key
            .unwrap_or_else(default_c12_mp_cat5_single_use_encapsulated_key),
    }
}
