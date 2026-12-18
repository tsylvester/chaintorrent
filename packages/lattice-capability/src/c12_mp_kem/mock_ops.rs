//! Reusable `test-support` builders and `Overrides` structs for [`super::IC12MpKemCapability`] core protocol
//! method `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseWrapper, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::IdentityScope;

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;

use super::interface::{
    C12MpCredential, C12MpIssuanceSecret, C12MpMintWitness, C12MpParameterDescriptor,
    C12MpPublicParameters, C12MpReconstructedCredential, C12MpReissuePurpose, C12MpTransferWitness,
};
use super::interface_ops::{
    CheckCredentialParams, CheckCredentialPayload, CheckCredentialSuccessReturn,
    IC12MpKemCapability, IssueCredentialParams, IssueCredentialPayload,
    IssueCredentialSuccessReturn, PackSingleUseCredentialERestParams,
    PackSingleUseCredentialERestPayload, ReconstructAHeadParams, ReconstructAHeadPayload,
    ReconstructAHeadSuccessReturn, ReissueCredentialParams, ReissueCredentialPayload,
    ReissueCredentialSuccessReturn, ReissueSingleUseCredentialParams,
    ReissueSingleUseCredentialPayload, ReissueSingleUseCredentialSuccessReturn, SetupC12MpParams,
    SetupC12MpPayload, SetupC12MpSuccessReturn,
};
use super::mock::{
    DEFAULT_C12_MP_DOMAIN_TAG, DEFAULT_C12_MP_TRANSCRIPT_CONTEXT, build_default_secret_coin,
    cached_default_artifacts, default_concrete_kem_engine,
};
pub use super::mock_kem_ops::{
    CheckCapsuleParamsOverrides, CheckCapsulePayloadOverrides, CheckCapsuleSuccessReturnOverrides,
    DecapsulateC12MpParamsOverrides, DecapsulateC12MpPayloadOverrides,
    DecapsulateC12MpSuccessReturnOverrides, EncapsulateC12MpParamsOverrides,
    EncapsulateC12MpPayloadOverrides, EncapsulateC12MpSuccessReturnOverrides,
    build_check_capsule_params, build_check_capsule_payload, build_check_capsule_success_return,
    build_decapsulate_c12_mp_params, build_decapsulate_c12_mp_payload,
    build_decapsulate_c12_mp_success_return, build_encapsulate_c12_mp_params,
    build_encapsulate_c12_mp_payload, build_encapsulate_c12_mp_success_return,
};

pub(super) fn default_coin_commit_receipt() -> SingleUseCommitReceipt {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    })
}

/// Optional field overrides for [`build_setup_c12_mp_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetupC12MpParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`SetupC12MpParams`].
pub fn build_setup_c12_mp_params(overrides: SetupC12MpParamsOverrides) -> SetupC12MpParams {
    SetupC12MpParams {
        descriptor: overrides
            .descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Optional field overrides for [`build_setup_c12_mp_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SetupC12MpPayloadOverrides<'a> {
    /// Optional replacement `setup_coin`.
    pub setup_coin: Option<SingleUseWrapper>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<&'a [u8]>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds valid [`SetupC12MpPayload`].
pub fn build_setup_c12_mp_payload<'a>(
    overrides: SetupC12MpPayloadOverrides<'a>,
) -> SetupC12MpPayload<'a> {
    SetupC12MpPayload {
        setup_coin: overrides
            .setup_coin
            .unwrap_or_else(|| build_default_secret_coin(0x31)),
        domain_tag: overrides.domain_tag.unwrap_or(DEFAULT_C12_MP_DOMAIN_TAG),
        transcript_context: overrides
            .transcript_context
            .unwrap_or(DEFAULT_C12_MP_TRANSCRIPT_CONTEXT),
    }
}

/// Optional field overrides for [`build_setup_c12_mp_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetupC12MpSuccessReturnOverrides {
    /// Optional replacement `public_parameters`.
    pub public_parameters: Option<C12MpPublicParameters>,
    /// Optional replacement `issuance_secret`.
    pub issuance_secret: Option<C12MpIssuanceSecret>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`SetupC12MpSuccessReturn`].
pub fn build_setup_c12_mp_success_return(
    overrides: SetupC12MpSuccessReturnOverrides,
) -> SetupC12MpSuccessReturn {
    let cached = cached_default_artifacts();
    SetupC12MpSuccessReturn {
        public_parameters: overrides
            .public_parameters
            .unwrap_or_else(|| cached.public_parameters.clone()),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(|| cached.issuance_secret.clone()),
        commit_receipt: overrides
            .commit_receipt
            .unwrap_or_else(default_coin_commit_receipt),
    }
}

/// Fieldless overrides for [`build_reconstruct_a_head_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconstructAHeadParamsOverrides;

/// Builds [`ReconstructAHeadParams`].
pub fn build_reconstruct_a_head_params(
    _overrides: ReconstructAHeadParamsOverrides,
) -> ReconstructAHeadParams {
    ReconstructAHeadParams
}

/// Fieldless overrides for [`build_reconstruct_a_head_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconstructAHeadPayloadOverrides;

/// Builds [`ReconstructAHeadPayload`], taking borrowed references ahead of `overrides`.
pub fn build_reconstruct_a_head_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    credential: &'a C12MpCredential,
    _overrides: ReconstructAHeadPayloadOverrides,
) -> ReconstructAHeadPayload<'a> {
    ReconstructAHeadPayload {
        public_parameters,
        credential,
    }
}

/// Optional field overrides for [`build_reconstruct_a_head_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconstructAHeadSuccessReturnOverrides {
    /// Optional replacement `reconstructed`.
    pub reconstructed: Option<C12MpReconstructedCredential>,
}

/// Builds valid [`ReconstructAHeadSuccessReturn`].
pub fn build_reconstruct_a_head_success_return(
    overrides: ReconstructAHeadSuccessReturnOverrides,
) -> ReconstructAHeadSuccessReturn {
    ReconstructAHeadSuccessReturn {
        reconstructed: overrides
            .reconstructed
            .unwrap_or_else(|| cached_default_artifacts().reconstructed.clone()),
    }
}

/// Fieldless overrides for [`build_check_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCredentialParamsOverrides;

/// Builds [`CheckCredentialParams`].
pub fn build_check_credential_params(
    _overrides: CheckCredentialParamsOverrides,
) -> CheckCredentialParams {
    CheckCredentialParams
}

/// Fieldless overrides for [`build_check_credential_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCredentialPayloadOverrides;

/// Builds [`CheckCredentialPayload`], taking borrowed references ahead of `overrides`.
pub fn build_check_credential_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    credential: &'a C12MpCredential,
    _overrides: CheckCredentialPayloadOverrides,
) -> CheckCredentialPayload<'a> {
    CheckCredentialPayload {
        public_parameters,
        credential,
    }
}

/// Optional field overrides for [`build_check_credential_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckCredentialSuccessReturnOverrides {
    /// Optional replacement `reconstructed`.
    pub reconstructed: Option<C12MpReconstructedCredential>,
}

/// Builds valid [`CheckCredentialSuccessReturn`].
pub fn build_check_credential_success_return(
    overrides: CheckCredentialSuccessReturnOverrides,
) -> CheckCredentialSuccessReturn {
    CheckCredentialSuccessReturn {
        reconstructed: overrides
            .reconstructed
            .unwrap_or_else(|| cached_default_artifacts().reconstructed.clone()),
    }
}

/// Fieldless overrides for [`build_issue_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IssueCredentialParamsOverrides;

/// Builds [`IssueCredentialParams`].
pub fn build_issue_credential_params(
    _overrides: IssueCredentialParamsOverrides,
) -> IssueCredentialParams {
    IssueCredentialParams
}

/// Optional field overrides for [`build_issue_credential_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssueCredentialPayloadOverrides<'a> {
    /// Optional replacement `issuance_coin`.
    pub issuance_coin: Option<SingleUseWrapper>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<&'a [u8]>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds [`IssueCredentialPayload`], taking borrowed references ahead of `overrides`.
pub fn build_issue_credential_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    issuance_secret: &'a C12MpIssuanceSecret,
    overrides: IssueCredentialPayloadOverrides<'a>,
) -> IssueCredentialPayload<'a> {
    IssueCredentialPayload {
        public_parameters,
        issuance_secret,
        issuance_coin: overrides
            .issuance_coin
            .unwrap_or_else(|| build_default_secret_coin(0x42)),
        domain_tag: overrides.domain_tag.unwrap_or(DEFAULT_C12_MP_DOMAIN_TAG),
        transcript_context: overrides
            .transcript_context
            .unwrap_or(DEFAULT_C12_MP_TRANSCRIPT_CONTEXT),
    }
}

/// Optional field overrides for [`build_issue_credential_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssueCredentialSuccessReturnOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
    /// Optional replacement `mint_witness`.
    pub mint_witness: Option<C12MpMintWitness>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`IssueCredentialSuccessReturn`].
pub fn build_issue_credential_success_return(
    overrides: IssueCredentialSuccessReturnOverrides,
) -> IssueCredentialSuccessReturn {
    let cached = cached_default_artifacts();
    IssueCredentialSuccessReturn {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached.issued_credential.clone()),
        mint_witness: overrides
            .mint_witness
            .unwrap_or_else(|| cached.mint_witness.clone()),
        commit_receipt: overrides
            .commit_receipt
            .unwrap_or_else(default_coin_commit_receipt),
    }
}

/// Optional field overrides for [`build_reissue_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReissueCredentialParamsOverrides {
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `purpose`.
    pub purpose: Option<C12MpReissuePurpose>,
}

/// Builds valid [`ReissueCredentialParams`].
pub fn build_reissue_credential_params(
    overrides: ReissueCredentialParamsOverrides,
) -> ReissueCredentialParams {
    ReissueCredentialParams {
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
        purpose: overrides
            .purpose
            .unwrap_or(C12MpReissuePurpose::TransferOrResale),
    }
}

/// Optional field overrides for [`build_reissue_credential_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReissueCredentialPayloadOverrides<'a> {
    /// Optional replacement `reissue_coin`.
    pub reissue_coin: Option<SingleUseWrapper>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<&'a [u8]>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds [`ReissueCredentialPayload`], taking borrowed references ahead of `overrides`.
pub fn build_reissue_credential_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    credential: &'a C12MpCredential,
    overrides: ReissueCredentialPayloadOverrides<'a>,
) -> ReissueCredentialPayload<'a> {
    ReissueCredentialPayload {
        public_parameters,
        credential,
        reissue_coin: overrides
            .reissue_coin
            .unwrap_or_else(|| build_default_secret_coin(0x53)),
        domain_tag: overrides.domain_tag.unwrap_or(DEFAULT_C12_MP_DOMAIN_TAG),
        transcript_context: overrides
            .transcript_context
            .unwrap_or(DEFAULT_C12_MP_TRANSCRIPT_CONTEXT),
    }
}

/// Optional field overrides for [`build_reissue_credential_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReissueCredentialSuccessReturnOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
    /// Optional replacement `transfer_witness`.
    pub transfer_witness: Option<C12MpTransferWitness>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`ReissueCredentialSuccessReturn`].
pub fn build_reissue_credential_success_return(
    overrides: ReissueCredentialSuccessReturnOverrides,
) -> ReissueCredentialSuccessReturn {
    let cached = cached_default_artifacts();
    ReissueCredentialSuccessReturn {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached.reissued_credential.clone()),
        transfer_witness: overrides
            .transfer_witness
            .unwrap_or_else(|| cached.transfer_witness.clone()),
        commit_receipt: overrides
            .commit_receipt
            .unwrap_or_else(default_coin_commit_receipt),
    }
}

/// Optional field overrides for [`build_reissue_single_use_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReissueSingleUseCredentialParamsOverrides {
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `purpose`.
    pub purpose: Option<C12MpReissuePurpose>,
}

/// Builds valid [`ReissueSingleUseCredentialParams`].
pub fn build_reissue_single_use_credential_params(
    overrides: ReissueSingleUseCredentialParamsOverrides,
) -> ReissueSingleUseCredentialParams {
    ReissueSingleUseCredentialParams {
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
        purpose: overrides
            .purpose
            .unwrap_or(C12MpReissuePurpose::TransferOrResale),
    }
}

/// Optional field overrides for [`build_reissue_single_use_credential_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReissueSingleUseCredentialPayloadOverrides<'a> {
    /// Optional replacement `single_use_credential`.
    pub single_use_credential: Option<SingleUseWrapper>,
    /// Optional replacement `reissue_coin`.
    pub reissue_coin: Option<SingleUseWrapper>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<&'a [u8]>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds [`ReissueSingleUseCredentialPayload`], taking `public_parameters` ahead of `overrides`.
pub fn build_reissue_single_use_credential_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    overrides: ReissueSingleUseCredentialPayloadOverrides<'a>,
) -> ReissueSingleUseCredentialPayload<'a> {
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
    ReissueSingleUseCredentialPayload {
        public_parameters,
        single_use_credential,
        reissue_coin: overrides
            .reissue_coin
            .unwrap_or_else(|| build_default_secret_coin(0x54)),
        domain_tag: overrides.domain_tag.unwrap_or(DEFAULT_C12_MP_DOMAIN_TAG),
        transcript_context: overrides
            .transcript_context
            .unwrap_or(DEFAULT_C12_MP_TRANSCRIPT_CONTEXT),
    }
}

/// Optional field overrides for [`build_reissue_single_use_credential_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReissueSingleUseCredentialSuccessReturnOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
    /// Optional replacement `transfer_witness`.
    pub transfer_witness: Option<C12MpTransferWitness>,
    /// Optional replacement `credential_commit_receipt`.
    pub credential_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `coin_commit_receipt`.
    pub coin_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`ReissueSingleUseCredentialSuccessReturn`].
pub fn build_reissue_single_use_credential_success_return(
    overrides: ReissueSingleUseCredentialSuccessReturnOverrides,
) -> ReissueSingleUseCredentialSuccessReturn {
    let cached = cached_default_artifacts();
    let cred_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: cached.descriptor.packed_credential_e_rest_byte_length(),
    };
    let default_cred_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(
            cached
                .descriptor
                .identity_scope()
                .to_single_use_form_descriptor(cred_secret_form),
        ),
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    });
    ReissueSingleUseCredentialSuccessReturn {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached.reissued_credential.clone()),
        transfer_witness: overrides
            .transfer_witness
            .unwrap_or_else(|| cached.transfer_witness.clone()),
        credential_commit_receipt: overrides
            .credential_commit_receipt
            .unwrap_or(default_cred_receipt),
        coin_commit_receipt: overrides
            .coin_commit_receipt
            .unwrap_or_else(default_coin_commit_receipt),
    }
}
