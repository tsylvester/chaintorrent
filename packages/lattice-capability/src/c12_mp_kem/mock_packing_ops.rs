//! Reusable `test-support` builders and `Overrides` structs for [`super::IC12MpKemCapability`] public parameter,
//! capsule, and issuance-secret packing/unpacking/inspection method slot types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    C12MpCapsule, C12MpIssuanceSecret, C12MpParameterDescriptor, C12MpPublicParameters,
    PackedC12MpCapsule, PackedC12MpPublicParameters,
};
use super::interface_ops::{
    IC12MpKemCapability, InspectSingleUseIssuanceSecretParams,
    InspectSingleUseIssuanceSecretPayload, InspectSingleUseIssuanceSecretSuccessReturn,
    PackCapsuleParams, PackCapsulePayload, PackCapsuleSuccessReturn, PackIssuanceSecretParams,
    PackIssuanceSecretPayload, PackIssuanceSecretSuccessReturn, PackPublicParametersParams,
    PackPublicParametersPayload, PackPublicParametersSuccessReturn,
    PackSingleUseIssuanceSecretParams, PackSingleUseIssuanceSecretPayload,
    PackSingleUseIssuanceSecretSuccessReturn, UnpackCapsuleParams, UnpackCapsulePayload,
    UnpackCapsuleSuccessReturn, UnpackIssuanceSecretParams, UnpackIssuanceSecretPayload,
    UnpackIssuanceSecretSuccessReturn, UnpackPublicParametersParams, UnpackPublicParametersPayload,
    UnpackPublicParametersSuccessReturn,
};
use super::mock::{cached_default_artifacts, default_concrete_kem_engine};

/// Fieldless overrides for [`build_pack_public_parameters_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackPublicParametersParamsOverrides;

/// Builds [`PackPublicParametersParams`].
pub fn build_pack_public_parameters_params(
    _overrides: PackPublicParametersParamsOverrides,
) -> PackPublicParametersParams {
    PackPublicParametersParams
}

/// Fieldless overrides for [`build_pack_public_parameters_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackPublicParametersPayloadOverrides;

/// Builds [`PackPublicParametersPayload`], taking `public_parameters` ahead of `overrides`.
pub fn build_pack_public_parameters_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    _overrides: PackPublicParametersPayloadOverrides,
) -> PackPublicParametersPayload<'a> {
    PackPublicParametersPayload { public_parameters }
}

/// Optional field overrides for [`build_pack_public_parameters_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackPublicParametersSuccessReturnOverrides {
    /// Optional replacement `packed`.
    pub packed: Option<PackedC12MpPublicParameters>,
}

/// Builds valid [`PackPublicParametersSuccessReturn`].
pub fn build_pack_public_parameters_success_return(
    overrides: PackPublicParametersSuccessReturnOverrides,
) -> PackPublicParametersSuccessReturn {
    PackPublicParametersSuccessReturn {
        packed: overrides.packed.unwrap_or_else(|| {
            cached_default_artifacts()
                .public_parameters
                .packed_components()
                .clone()
        }),
    }
}

/// Optional field overrides for [`build_unpack_public_parameters_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackPublicParametersParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackPublicParametersParams`].
pub fn build_unpack_public_parameters_params(
    overrides: UnpackPublicParametersParamsOverrides,
) -> UnpackPublicParametersParams {
    UnpackPublicParametersParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_public_parameters_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackPublicParametersPayloadOverrides;

/// Builds [`UnpackPublicParametersPayload`], taking borrowed byte slices ahead of `overrides`.
pub fn build_unpack_public_parameters_payload<'a>(
    matrix_a_bytes: &'a [u8],
    target_syndrome_u_bytes: &'a [u8],
    public_hint_z_pub_bytes: &'a [u8],
    _overrides: UnpackPublicParametersPayloadOverrides,
) -> UnpackPublicParametersPayload<'a> {
    UnpackPublicParametersPayload {
        matrix_a_bytes,
        target_syndrome_u_bytes,
        public_hint_z_pub_bytes,
    }
}

/// Optional field overrides for [`build_unpack_public_parameters_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackPublicParametersSuccessReturnOverrides {
    /// Optional replacement `public_parameters`.
    pub public_parameters: Option<C12MpPublicParameters>,
}

/// Builds valid [`UnpackPublicParametersSuccessReturn`].
pub fn build_unpack_public_parameters_success_return(
    overrides: UnpackPublicParametersSuccessReturnOverrides,
) -> UnpackPublicParametersSuccessReturn {
    UnpackPublicParametersSuccessReturn {
        public_parameters: overrides
            .public_parameters
            .unwrap_or_else(|| cached_default_artifacts().public_parameters.clone()),
    }
}

/// Fieldless overrides for [`build_pack_capsule_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCapsuleParamsOverrides;

/// Builds [`PackCapsuleParams`].
pub fn build_pack_capsule_params(_overrides: PackCapsuleParamsOverrides) -> PackCapsuleParams {
    PackCapsuleParams
}

/// Fieldless overrides for [`build_pack_capsule_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCapsulePayloadOverrides;

/// Builds [`PackCapsulePayload`], taking `capsule` ahead of `overrides`.
pub fn build_pack_capsule_payload<'a>(
    capsule: &'a C12MpCapsule,
    _overrides: PackCapsulePayloadOverrides,
) -> PackCapsulePayload<'a> {
    PackCapsulePayload { capsule }
}

/// Optional field overrides for [`build_pack_capsule_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCapsuleSuccessReturnOverrides {
    /// Optional replacement `packed`.
    pub packed: Option<PackedC12MpCapsule>,
}

/// Builds valid [`PackCapsuleSuccessReturn`].
pub fn build_pack_capsule_success_return(
    overrides: PackCapsuleSuccessReturnOverrides,
) -> PackCapsuleSuccessReturn {
    PackCapsuleSuccessReturn {
        packed: overrides.packed.unwrap_or_else(|| {
            cached_default_artifacts()
                .capsule
                .packed_components()
                .clone()
        }),
    }
}

/// Optional field overrides for [`build_unpack_capsule_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackCapsuleParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackCapsuleParams`].
pub fn build_unpack_capsule_params(overrides: UnpackCapsuleParamsOverrides) -> UnpackCapsuleParams {
    UnpackCapsuleParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_capsule_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackCapsulePayloadOverrides;

/// Builds [`UnpackCapsulePayload`], taking borrowed byte slices ahead of `overrides`.
pub fn build_unpack_capsule_payload<'a>(
    c_a_bytes: &'a [u8],
    c_u_bytes: &'a [u8],
    _overrides: UnpackCapsulePayloadOverrides,
) -> UnpackCapsulePayload<'a> {
    UnpackCapsulePayload {
        c_a_bytes,
        c_u_bytes,
    }
}

/// Optional field overrides for [`build_unpack_capsule_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackCapsuleSuccessReturnOverrides {
    /// Optional replacement `capsule`.
    pub capsule: Option<C12MpCapsule>,
}

/// Builds valid [`UnpackCapsuleSuccessReturn`].
pub fn build_unpack_capsule_success_return(
    overrides: UnpackCapsuleSuccessReturnOverrides,
) -> UnpackCapsuleSuccessReturn {
    UnpackCapsuleSuccessReturn {
        capsule: overrides
            .capsule
            .unwrap_or_else(|| cached_default_artifacts().capsule.clone()),
    }
}

/// Fieldless overrides for [`build_pack_issuance_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackIssuanceSecretParamsOverrides;

/// Builds [`PackIssuanceSecretParams`].
pub fn build_pack_issuance_secret_params(
    _overrides: PackIssuanceSecretParamsOverrides,
) -> PackIssuanceSecretParams {
    PackIssuanceSecretParams
}

/// Fieldless overrides for [`build_pack_issuance_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackIssuanceSecretPayloadOverrides;

/// Builds [`PackIssuanceSecretPayload`], taking `issuance_secret` ahead of `overrides`.
pub fn build_pack_issuance_secret_payload<'a>(
    issuance_secret: &'a C12MpIssuanceSecret,
    _overrides: PackIssuanceSecretPayloadOverrides,
) -> PackIssuanceSecretPayload<'a> {
    PackIssuanceSecretPayload { issuance_secret }
}

/// Optional field overrides for [`build_pack_issuance_secret_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackIssuanceSecretSuccessReturnOverrides {
    /// Optional replacement `secret_wrapper`.
    pub secret_wrapper: Option<SecretWrapper>,
}

/// Builds valid [`PackIssuanceSecretSuccessReturn`].
pub fn build_pack_issuance_secret_success_return(
    overrides: PackIssuanceSecretSuccessReturnOverrides,
) -> PackIssuanceSecretSuccessReturn {
    let secret_wrapper = overrides.secret_wrapper.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_issuance_secret(
                PackIssuanceSecretParams,
                PackIssuanceSecretPayload {
                    issuance_secret: &cached_default_artifacts().issuance_secret,
                },
            )
            .expect("default issuance_secret packs cleanly")
            .secret_wrapper
    });
    PackIssuanceSecretSuccessReturn { secret_wrapper }
}

/// Optional field overrides for [`build_unpack_issuance_secret_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackIssuanceSecretParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`UnpackIssuanceSecretParams`].
pub fn build_unpack_issuance_secret_params(
    overrides: UnpackIssuanceSecretParamsOverrides,
) -> UnpackIssuanceSecretParams {
    UnpackIssuanceSecretParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_unpack_issuance_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackIssuanceSecretPayloadOverrides;

/// Builds [`UnpackIssuanceSecretPayload`], taking `secret_wrapper` ahead of `overrides`.
pub fn build_unpack_issuance_secret_payload<'a>(
    secret_wrapper: &'a SecretWrapper,
    _overrides: UnpackIssuanceSecretPayloadOverrides,
) -> UnpackIssuanceSecretPayload<'a> {
    UnpackIssuanceSecretPayload { secret_wrapper }
}

/// Optional field overrides for [`build_unpack_issuance_secret_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackIssuanceSecretSuccessReturnOverrides {
    /// Optional replacement `issuance_secret`.
    pub issuance_secret: Option<C12MpIssuanceSecret>,
}

/// Builds valid [`UnpackIssuanceSecretSuccessReturn`].
pub fn build_unpack_issuance_secret_success_return(
    overrides: UnpackIssuanceSecretSuccessReturnOverrides,
) -> UnpackIssuanceSecretSuccessReturn {
    UnpackIssuanceSecretSuccessReturn {
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(|| cached_default_artifacts().issuance_secret.clone()),
    }
}

/// Fieldless overrides for [`build_pack_single_use_issuance_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseIssuanceSecretParamsOverrides;

/// Builds [`PackSingleUseIssuanceSecretParams`].
pub fn build_pack_single_use_issuance_secret_params(
    _overrides: PackSingleUseIssuanceSecretParamsOverrides,
) -> PackSingleUseIssuanceSecretParams {
    PackSingleUseIssuanceSecretParams
}

/// Fieldless overrides for [`build_pack_single_use_issuance_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseIssuanceSecretPayloadOverrides;

/// Builds [`PackSingleUseIssuanceSecretPayload`], taking `issuance_secret` ahead of `overrides`.
pub fn build_pack_single_use_issuance_secret_payload<'a>(
    issuance_secret: &'a C12MpIssuanceSecret,
    _overrides: PackSingleUseIssuanceSecretPayloadOverrides,
) -> PackSingleUseIssuanceSecretPayload<'a> {
    PackSingleUseIssuanceSecretPayload { issuance_secret }
}

/// Optional field overrides for [`build_pack_single_use_issuance_secret_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PackSingleUseIssuanceSecretSuccessReturnOverrides {
    /// Optional replacement `single_use_wrapper`.
    pub single_use_wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`PackSingleUseIssuanceSecretSuccessReturn`].
pub fn build_pack_single_use_issuance_secret_success_return(
    overrides: PackSingleUseIssuanceSecretSuccessReturnOverrides,
) -> PackSingleUseIssuanceSecretSuccessReturn {
    let single_use_wrapper = overrides.single_use_wrapper.unwrap_or_else(|| {
        default_concrete_kem_engine()
            .pack_single_use_issuance_secret(
                PackSingleUseIssuanceSecretParams,
                PackSingleUseIssuanceSecretPayload {
                    issuance_secret: &cached_default_artifacts().issuance_secret,
                },
            )
            .expect("default single-use issuance_secret packs cleanly")
            .single_use_wrapper
    });
    PackSingleUseIssuanceSecretSuccessReturn { single_use_wrapper }
}

/// Optional field overrides for [`build_inspect_single_use_issuance_secret_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseIssuanceSecretParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<C12MpParameterDescriptor>,
}

/// Builds valid [`InspectSingleUseIssuanceSecretParams`].
pub fn build_inspect_single_use_issuance_secret_params(
    overrides: InspectSingleUseIssuanceSecretParamsOverrides,
) -> InspectSingleUseIssuanceSecretParams {
    InspectSingleUseIssuanceSecretParams {
        expected_descriptor: overrides
            .expected_descriptor
            .unwrap_or_else(|| cached_default_artifacts().descriptor.clone()),
    }
}

/// Fieldless overrides for [`build_inspect_single_use_issuance_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSingleUseIssuanceSecretPayloadOverrides;

/// Builds [`InspectSingleUseIssuanceSecretPayload`], taking `single_use_wrapper` ahead of `overrides`.
pub fn build_inspect_single_use_issuance_secret_payload<'a>(
    single_use_wrapper: &'a SingleUseWrapper,
    _overrides: InspectSingleUseIssuanceSecretPayloadOverrides,
) -> InspectSingleUseIssuanceSecretPayload<'a> {
    InspectSingleUseIssuanceSecretPayload { single_use_wrapper }
}

/// Optional field overrides for [`build_inspect_single_use_issuance_secret_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseIssuanceSecretSuccessReturnOverrides {
    /// Optional replacement `issuance_secret`.
    pub issuance_secret: Option<C12MpIssuanceSecret>,
}

/// Builds valid [`InspectSingleUseIssuanceSecretSuccessReturn`].
pub fn build_inspect_single_use_issuance_secret_success_return(
    overrides: InspectSingleUseIssuanceSecretSuccessReturnOverrides,
) -> InspectSingleUseIssuanceSecretSuccessReturn {
    InspectSingleUseIssuanceSecretSuccessReturn {
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(|| cached_default_artifacts().issuance_secret.clone()),
    }
}

pub use super::mock_witness_packing_ops::{
    InspectSingleUseCredentialERestParamsOverrides,
    InspectSingleUseCredentialERestPayloadOverrides,
    InspectSingleUseCredentialERestSuccessReturnOverrides, PackCredentialERestParamsOverrides,
    PackCredentialERestPayloadOverrides, PackCredentialERestSuccessReturnOverrides,
    PackMintWitnessParamsOverrides, PackMintWitnessPayloadOverrides,
    PackMintWitnessSuccessReturnOverrides, PackSingleUseCredentialERestParamsOverrides,
    PackSingleUseCredentialERestPayloadOverrides,
    PackSingleUseCredentialERestSuccessReturnOverrides, PackTransferWitnessParamsOverrides,
    PackTransferWitnessPayloadOverrides, PackTransferWitnessSuccessReturnOverrides,
    UnpackCredentialERestParamsOverrides, UnpackCredentialERestPayloadOverrides,
    UnpackCredentialERestSuccessReturnOverrides, UnpackMintWitnessParamsOverrides,
    UnpackMintWitnessPayloadOverrides, UnpackMintWitnessSuccessReturnOverrides,
    UnpackTransferWitnessParamsOverrides, UnpackTransferWitnessPayloadOverrides,
    UnpackTransferWitnessSuccessReturnOverrides, build_inspect_single_use_credential_e_rest_params,
    build_inspect_single_use_credential_e_rest_payload,
    build_inspect_single_use_credential_e_rest_success_return, build_pack_credential_e_rest_params,
    build_pack_credential_e_rest_payload, build_pack_credential_e_rest_success_return,
    build_pack_mint_witness_params, build_pack_mint_witness_payload,
    build_pack_mint_witness_success_return, build_pack_single_use_credential_e_rest_params,
    build_pack_single_use_credential_e_rest_payload,
    build_pack_single_use_credential_e_rest_success_return, build_pack_transfer_witness_params,
    build_pack_transfer_witness_payload, build_pack_transfer_witness_success_return,
    build_unpack_credential_e_rest_params, build_unpack_credential_e_rest_payload,
    build_unpack_credential_e_rest_success_return, build_unpack_mint_witness_params,
    build_unpack_mint_witness_payload, build_unpack_mint_witness_success_return,
    build_unpack_transfer_witness_params, build_unpack_transfer_witness_payload,
    build_unpack_transfer_witness_success_return,
};
