//! Reusable `test-support` builders and `Overrides` structs for [`super::IC12MpKemCapability`] credential `e_rest`,
//! mint-witness, and transfer-witness packing/unpacking/inspection method slot types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    C12MpCredential, C12MpMintWitness, C12MpParameterDescriptor, C12MpTransferWitness,
};
use super::interface_ops::{
    IC12MpKemCapability, InspectSingleUseCredentialERestParams,
    InspectSingleUseCredentialERestPayload, InspectSingleUseCredentialERestSuccessReturn,
    PackCredentialERestParams, PackCredentialERestPayload, PackCredentialERestSuccessReturn,
    PackMintWitnessParams, PackMintWitnessPayload, PackMintWitnessSuccessReturn,
    PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
    PackSingleUseCredentialERestSuccessReturn, PackTransferWitnessParams,
    PackTransferWitnessPayload, PackTransferWitnessSuccessReturn, UnpackCredentialERestParams,
    UnpackCredentialERestPayload, UnpackCredentialERestSuccessReturn, UnpackMintWitnessParams,
    UnpackMintWitnessPayload, UnpackMintWitnessSuccessReturn, UnpackTransferWitnessParams,
    UnpackTransferWitnessPayload, UnpackTransferWitnessSuccessReturn,
};
use super::mock::{cached_default_artifacts, default_concrete_kem_engine};

/// Fieldless overrides for [`build_pack_credential_e_rest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCredentialERestParamsOverrides;

/// Builds [`PackCredentialERestParams`].
pub fn build_pack_credential_e_rest_params(
    _overrides: PackCredentialERestParamsOverrides,
) -> PackCredentialERestParams {
    PackCredentialERestParams
}

/// Fieldless overrides for [`build_pack_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCredentialERestPayloadOverrides;

/// Builds [`PackCredentialERestPayload`], taking `credential` ahead of `overrides`.
pub fn build_pack_credential_e_rest_payload<'a>(
    credential: &'a C12MpCredential,
    _overrides: PackCredentialERestPayloadOverrides,
) -> PackCredentialERestPayload<'a> {
    PackCredentialERestPayload { credential }
}

/// Optional field overrides for [`build_pack_credential_e_rest_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackCredentialERestSuccessReturnOverrides {
    /// Optional replacement `secret_wrapper`.
    pub secret_wrapper: Option<SecretWrapper>,
}

/// Builds valid [`PackCredentialERestSuccessReturn`].
pub fn build_pack_credential_e_rest_success_return(
    overrides: PackCredentialERestSuccessReturnOverrides,
) -> PackCredentialERestSuccessReturn {
    let secret_wrapper = overrides.secret_wrapper.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_credential_e_rest(
                PackCredentialERestParams,
                PackCredentialERestPayload {
                    credential: &cached_default_artifacts().issued_credential,
                },
            )
            .expect("default credential e_rest packs cleanly")
            .secret_wrapper
    });
    PackCredentialERestSuccessReturn { secret_wrapper }
}

/// Optional field overrides for [`build_unpack_credential_e_rest_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackCredentialERestParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackCredentialERestParams`].
pub fn build_unpack_credential_e_rest_params(
    overrides: UnpackCredentialERestParamsOverrides,
) -> UnpackCredentialERestParams {
    UnpackCredentialERestParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackCredentialERestPayloadOverrides;

/// Builds [`UnpackCredentialERestPayload`], taking `secret_wrapper` ahead of `overrides`.
pub fn build_unpack_credential_e_rest_payload<'a>(
    secret_wrapper: &'a SecretWrapper,
    _overrides: UnpackCredentialERestPayloadOverrides,
) -> UnpackCredentialERestPayload<'a> {
    UnpackCredentialERestPayload { secret_wrapper }
}

/// Optional field overrides for [`build_unpack_credential_e_rest_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackCredentialERestSuccessReturnOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
}

/// Builds valid [`UnpackCredentialERestSuccessReturn`].
pub fn build_unpack_credential_e_rest_success_return(
    overrides: UnpackCredentialERestSuccessReturnOverrides,
) -> UnpackCredentialERestSuccessReturn {
    UnpackCredentialERestSuccessReturn {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached_default_artifacts().issued_credential.clone()),
    }
}

/// Fieldless overrides for [`build_pack_single_use_credential_e_rest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseCredentialERestParamsOverrides;

/// Builds [`PackSingleUseCredentialERestParams`].
pub fn build_pack_single_use_credential_e_rest_params(
    _overrides: PackSingleUseCredentialERestParamsOverrides,
) -> PackSingleUseCredentialERestParams {
    PackSingleUseCredentialERestParams
}

/// Fieldless overrides for [`build_pack_single_use_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseCredentialERestPayloadOverrides;

/// Builds [`PackSingleUseCredentialERestPayload`], taking `credential` ahead of `overrides`.
pub fn build_pack_single_use_credential_e_rest_payload<'a>(
    credential: &'a C12MpCredential,
    _overrides: PackSingleUseCredentialERestPayloadOverrides,
) -> PackSingleUseCredentialERestPayload<'a> {
    PackSingleUseCredentialERestPayload { credential }
}

/// Optional field overrides for [`build_pack_single_use_credential_e_rest_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PackSingleUseCredentialERestSuccessReturnOverrides {
    /// Optional replacement `single_use_wrapper`.
    pub single_use_wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`PackSingleUseCredentialERestSuccessReturn`].
pub fn build_pack_single_use_credential_e_rest_success_return(
    overrides: PackSingleUseCredentialERestSuccessReturnOverrides,
) -> PackSingleUseCredentialERestSuccessReturn {
    let single_use_wrapper = overrides.single_use_wrapper.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_single_use_credential_e_rest(
                PackSingleUseCredentialERestParams,
                PackSingleUseCredentialERestPayload {
                    credential: &cached_default_artifacts().issued_credential,
                },
            )
            .expect("default single-use credential e_rest packs cleanly")
            .single_use_wrapper
    });
    PackSingleUseCredentialERestSuccessReturn { single_use_wrapper }
}

/// Optional field overrides for [`build_inspect_single_use_credential_e_rest_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseCredentialERestParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`InspectSingleUseCredentialERestParams`].
pub fn build_inspect_single_use_credential_e_rest_params(
    overrides: InspectSingleUseCredentialERestParamsOverrides,
) -> InspectSingleUseCredentialERestParams {
    InspectSingleUseCredentialERestParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_inspect_single_use_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSingleUseCredentialERestPayloadOverrides;

/// Builds [`InspectSingleUseCredentialERestPayload`], taking `single_use_wrapper` ahead of `overrides`.
pub fn build_inspect_single_use_credential_e_rest_payload<'a>(
    single_use_wrapper: &'a SingleUseWrapper,
    _overrides: InspectSingleUseCredentialERestPayloadOverrides,
) -> InspectSingleUseCredentialERestPayload<'a> {
    InspectSingleUseCredentialERestPayload { single_use_wrapper }
}

/// Optional field overrides for [`build_inspect_single_use_credential_e_rest_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseCredentialERestSuccessReturnOverrides {
    /// Optional replacement `credential`.
    pub credential: Option<C12MpCredential>,
}

/// Builds valid [`InspectSingleUseCredentialERestSuccessReturn`].
pub fn build_inspect_single_use_credential_e_rest_success_return(
    overrides: InspectSingleUseCredentialERestSuccessReturnOverrides,
) -> InspectSingleUseCredentialERestSuccessReturn {
    InspectSingleUseCredentialERestSuccessReturn {
        credential: overrides
            .credential
            .unwrap_or_else(|| cached_default_artifacts().issued_credential.clone()),
    }
}

/// Fieldless overrides for [`build_pack_mint_witness_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackMintWitnessParamsOverrides;

/// Builds [`PackMintWitnessParams`].
pub fn build_pack_mint_witness_params(
    _overrides: PackMintWitnessParamsOverrides,
) -> PackMintWitnessParams {
    PackMintWitnessParams
}

/// Fieldless overrides for [`build_pack_mint_witness_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackMintWitnessPayloadOverrides;

/// Builds [`PackMintWitnessPayload`], taking `mint_witness` ahead of `overrides`.
pub fn build_pack_mint_witness_payload<'a>(
    mint_witness: &'a C12MpMintWitness,
    _overrides: PackMintWitnessPayloadOverrides,
) -> PackMintWitnessPayload<'a> {
    PackMintWitnessPayload { mint_witness }
}

/// Optional field overrides for [`build_pack_mint_witness_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackMintWitnessSuccessReturnOverrides {
    /// Optional replacement `credential_e_rest`.
    pub credential_e_rest: Option<SecretWrapper>,
}

/// Builds valid [`PackMintWitnessSuccessReturn`].
pub fn build_pack_mint_witness_success_return(
    overrides: PackMintWitnessSuccessReturnOverrides,
) -> PackMintWitnessSuccessReturn {
    let credential_e_rest = overrides.credential_e_rest.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_mint_witness(
                PackMintWitnessParams,
                PackMintWitnessPayload {
                    mint_witness: &cached_default_artifacts().mint_witness,
                },
            )
            .expect("default mint_witness packs cleanly")
            .credential_e_rest
    });
    PackMintWitnessSuccessReturn { credential_e_rest }
}

/// Optional field overrides for [`build_unpack_mint_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackMintWitnessParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackMintWitnessParams`].
pub fn build_unpack_mint_witness_params(
    overrides: UnpackMintWitnessParamsOverrides,
) -> UnpackMintWitnessParams {
    UnpackMintWitnessParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_mint_witness_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackMintWitnessPayloadOverrides;

/// Builds [`UnpackMintWitnessPayload`], taking `credential_e_rest` ahead of `overrides`.
pub fn build_unpack_mint_witness_payload<'a>(
    credential_e_rest: &'a SecretWrapper,
    _overrides: UnpackMintWitnessPayloadOverrides,
) -> UnpackMintWitnessPayload<'a> {
    UnpackMintWitnessPayload { credential_e_rest }
}

/// Optional field overrides for [`build_unpack_mint_witness_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackMintWitnessSuccessReturnOverrides {
    /// Optional replacement `mint_witness`.
    pub mint_witness: Option<C12MpMintWitness>,
}

/// Builds valid [`UnpackMintWitnessSuccessReturn`].
pub fn build_unpack_mint_witness_success_return(
    overrides: UnpackMintWitnessSuccessReturnOverrides,
) -> UnpackMintWitnessSuccessReturn {
    UnpackMintWitnessSuccessReturn {
        mint_witness: overrides
            .mint_witness
            .unwrap_or_else(|| cached_default_artifacts().mint_witness.clone()),
    }
}

/// Fieldless overrides for [`build_pack_transfer_witness_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTransferWitnessParamsOverrides;

/// Builds [`PackTransferWitnessParams`].
pub fn build_pack_transfer_witness_params(
    _overrides: PackTransferWitnessParamsOverrides,
) -> PackTransferWitnessParams {
    PackTransferWitnessParams
}

/// Fieldless overrides for [`build_pack_transfer_witness_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTransferWitnessPayloadOverrides;

/// Builds [`PackTransferWitnessPayload`], taking `transfer_witness` ahead of `overrides`.
pub fn build_pack_transfer_witness_payload<'a>(
    transfer_witness: &'a C12MpTransferWitness,
    _overrides: PackTransferWitnessPayloadOverrides,
) -> PackTransferWitnessPayload<'a> {
    PackTransferWitnessPayload { transfer_witness }
}

/// Optional field overrides for [`build_pack_transfer_witness_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackTransferWitnessSuccessReturnOverrides {
    /// Optional replacement `credential_e_rest`.
    pub credential_e_rest: Option<SecretWrapper>,
    /// Optional replacement `coset_perturbation_r`.
    pub coset_perturbation_r: Option<SecretWrapper>,
}

/// Builds valid [`PackTransferWitnessSuccessReturn`].
pub fn build_pack_transfer_witness_success_return(
    overrides: PackTransferWitnessSuccessReturnOverrides,
) -> PackTransferWitnessSuccessReturn {
    let packed = default_concrete_kem_engine()
        .pack_transfer_witness(
            PackTransferWitnessParams,
            PackTransferWitnessPayload {
                transfer_witness: &cached_default_artifacts().transfer_witness,
            },
        )
        .expect("default transfer_witness packs cleanly");
    PackTransferWitnessSuccessReturn {
        credential_e_rest: overrides
            .credential_e_rest
            .unwrap_or(packed.credential_e_rest),
        coset_perturbation_r: overrides
            .coset_perturbation_r
            .unwrap_or(packed.coset_perturbation_r),
    }
}

/// Optional field overrides for [`build_unpack_transfer_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackTransferWitnessParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackTransferWitnessParams`].
pub fn build_unpack_transfer_witness_params(
    overrides: UnpackTransferWitnessParamsOverrides,
) -> UnpackTransferWitnessParams {
    UnpackTransferWitnessParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_transfer_witness_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackTransferWitnessPayloadOverrides;

/// Builds [`UnpackTransferWitnessPayload`], taking borrowed `SecretWrapper`s ahead of `overrides`.
pub fn build_unpack_transfer_witness_payload<'a>(
    credential_e_rest: &'a SecretWrapper,
    coset_perturbation_r: &'a SecretWrapper,
    _overrides: UnpackTransferWitnessPayloadOverrides,
) -> UnpackTransferWitnessPayload<'a> {
    UnpackTransferWitnessPayload {
        credential_e_rest,
        coset_perturbation_r,
    }
}

/// Optional field overrides for [`build_unpack_transfer_witness_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackTransferWitnessSuccessReturnOverrides {
    /// Optional replacement `transfer_witness`.
    pub transfer_witness: Option<C12MpTransferWitness>,
}

/// Builds valid [`UnpackTransferWitnessSuccessReturn`].
pub fn build_unpack_transfer_witness_success_return(
    overrides: UnpackTransferWitnessSuccessReturnOverrides,
) -> UnpackTransferWitnessSuccessReturn {
    UnpackTransferWitnessSuccessReturn {
        transfer_witness: overrides
            .transfer_witness
            .unwrap_or_else(|| cached_default_artifacts().transfer_witness.clone()),
    }
}
