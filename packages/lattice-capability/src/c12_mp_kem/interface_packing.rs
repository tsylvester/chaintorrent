//! Canonical boundary-component serialization (`pack_*`, `unpack_*`) and non-consuming single-use borrow inspection
//! (`inspect_single_use_*`) signature types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    C12MpCapsule, C12MpCredential, C12MpIssuanceSecret, C12MpKemError, C12MpMintWitness,
    C12MpParameterDescriptor, C12MpPublicParameters, C12MpTransferWitness, PackedC12MpCapsule,
    PackedC12MpPublicParameters,
};
#[cfg(doc)]
use super::interface_ops::IC12MpKemCapability;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_public_parameters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackPublicParametersParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_public_parameters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackPublicParametersPayload<'a> {
    /// Validated public parameter bundle to serialize into canonical byte slices.
    pub public_parameters: &'a C12MpPublicParameters,
}

/// Success return value of [`IC12MpKemCapability::pack_public_parameters`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PackPublicParametersSuccessReturn {
    /// Canonical packed byte components `(matrix_a_bytes, target_syndrome_u_bytes, public_hint_z_pub_bytes)`.
    pub packed: PackedC12MpPublicParameters,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_public_parameters`].
pub type PackPublicParametersReturn = Result<PackPublicParametersSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_public_parameters`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackPublicParametersParams {
    /// Expected validated `C12-MP` parameter descriptor matched against headers and component byte bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_public_parameters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnpackPublicParametersPayload<'a> {
    /// Candidate `PACKED_MATRIX_A_MAGIC`-framed public parity matrix bytes.
    pub matrix_a_bytes: &'a [u8],
    /// Candidate `u64le`-packed target syndrome `u` bytes.
    pub target_syndrome_u_bytes: &'a [u8],
    /// Candidate `PACKED_HINT_ZPUB_MAGIC`-framed public 2-column hint bytes.
    pub public_hint_z_pub_bytes: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::unpack_public_parameters`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackPublicParametersSuccessReturn {
    /// Verified and losslessly reconstructed [`C12MpPublicParameters`].
    pub public_parameters: C12MpPublicParameters,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_public_parameters`].
pub type UnpackPublicParametersReturn = Result<UnpackPublicParametersSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_capsule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCapsuleParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackCapsulePayload<'a> {
    /// Validated `O(1)` public capsule to serialize into canonical bit-packed byte slices.
    pub capsule: &'a C12MpCapsule,
}

/// Success return value of [`IC12MpKemCapability::pack_capsule`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PackCapsuleSuccessReturn {
    /// Canonical bit-packed capsule byte slices `(c_a_bytes, c_u_bytes)`.
    pub packed: PackedC12MpCapsule,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_capsule`].
pub type PackCapsuleReturn = Result<PackCapsuleSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_capsule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackCapsuleParams {
    /// Expected validated `C12-MP` parameter descriptor governing capsule bit widths and byte bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnpackCapsulePayload<'a> {
    /// Candidate bit-packed `c_a` byte slice (`4_096..=131_072` B).
    pub c_a_bytes: &'a [u8],
    /// Candidate bit-packed `c_u` byte slice (`128..=4_096` B).
    pub c_u_bytes: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::unpack_capsule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackCapsuleSuccessReturn {
    /// Reconstructed and validated [`C12MpCapsule`].
    pub capsule: C12MpCapsule,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_capsule`].
pub type UnpackCapsuleReturn = Result<UnpackCapsuleSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_issuance_secret`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackIssuanceSecretParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackIssuanceSecretPayload<'a> {
    /// Validated `C12-MP` issuance secret (`T_0`) to pack under `SecretMaterialKind::IssuanceSecret`.
    pub issuance_secret: &'a C12MpIssuanceSecret,
}

/// Success return value of [`IC12MpKemCapability::pack_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackIssuanceSecretSuccessReturn {
    /// Custody-protected `IssuanceSecret` [`SecretWrapper`] (`1_024..=262_144` B).
    pub secret_wrapper: SecretWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_issuance_secret`].
pub type PackIssuanceSecretReturn = Result<PackIssuanceSecretSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_issuance_secret`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackIssuanceSecretParams {
    /// Expected validated `C12-MP` parameter descriptor matched against the packed `T_0` header.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackIssuanceSecretPayload<'a> {
    /// Borrowed `IssuanceSecret` [`SecretWrapper`] decoded in place.
    pub secret_wrapper: &'a SecretWrapper,
}

/// Success return value of [`IC12MpKemCapability::unpack_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackIssuanceSecretSuccessReturn {
    /// Unpacked zeroize-on-drop [`C12MpIssuanceSecret`] (`T_0`).
    pub issuance_secret: C12MpIssuanceSecret,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_issuance_secret`].
pub type UnpackIssuanceSecretReturn = Result<UnpackIssuanceSecretSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_single_use_issuance_secret`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseIssuanceSecretParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_single_use_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackSingleUseIssuanceSecretPayload<'a> {
    /// Validated `C12-MP` issuance secret (`T_0`) to wrap in scoped move-only single-use custody.
    pub issuance_secret: &'a C12MpIssuanceSecret,
}

/// Success return value of [`IC12MpKemCapability::pack_single_use_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct PackSingleUseIssuanceSecretSuccessReturn {
    /// Scoped move-only [`SingleUseWrapper`] carrying the packed `IssuanceSecret` `T_0` payload.
    pub single_use_wrapper: SingleUseWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_single_use_issuance_secret`].
pub type PackSingleUseIssuanceSecretReturn =
    Result<PackSingleUseIssuanceSecretSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::inspect_single_use_issuance_secret`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSingleUseIssuanceSecretParams {
    /// Expected validated `C12-MP` parameter descriptor governing scope and `T_0` header bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::inspect_single_use_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct InspectSingleUseIssuanceSecretPayload<'a> {
    /// Shared reference to an unconsumed [`SingleUseWrapper`] borrow-inspected in place.
    pub single_use_wrapper: &'a SingleUseWrapper,
}

/// Success return value of [`IC12MpKemCapability::inspect_single_use_issuance_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct InspectSingleUseIssuanceSecretSuccessReturn {
    /// Decoded zeroize-on-drop [`C12MpIssuanceSecret`], leaving `single_use_wrapper` unconsumed.
    pub issuance_secret: C12MpIssuanceSecret,
}

/// Two-arm return type for [`IC12MpKemCapability::inspect_single_use_issuance_secret`].
pub type InspectSingleUseIssuanceSecretReturn =
    Result<InspectSingleUseIssuanceSecretSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_credential_e_rest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCredentialERestParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackCredentialERestPayload<'a> {
    /// Compact `I_ν`-omitted credential `e_rest` to pack under `SecretMaterialKind::DecryptedCredential`.
    pub credential: &'a C12MpCredential,
}

/// Success return value of [`IC12MpKemCapability::pack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackCredentialERestSuccessReturn {
    /// Memory-only `DecryptedCredential` [`SecretWrapper`] (`4_096..=131_072` B).
    pub secret_wrapper: SecretWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_credential_e_rest`].
pub type PackCredentialERestReturn = Result<PackCredentialERestSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_credential_e_rest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackCredentialERestParams {
    /// Expected validated `C12-MP` parameter descriptor governing `e_rest` polynomial count and pack bound.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackCredentialERestPayload<'a> {
    /// Borrowed `DecryptedCredential` [`SecretWrapper`] unpacked in place.
    pub secret_wrapper: &'a SecretWrapper,
}

/// Success return value of [`IC12MpKemCapability::unpack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackCredentialERestSuccessReturn {
    /// Unpacked zeroize-on-drop compact [`C12MpCredential`].
    pub credential: C12MpCredential,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_credential_e_rest`].
pub type UnpackCredentialERestReturn = Result<UnpackCredentialERestSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_single_use_credential_e_rest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseCredentialERestParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_single_use_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackSingleUseCredentialERestPayload<'a> {
    /// Compact `I_ν`-omitted credential `e_rest` to wrap in scoped move-only single-use custody.
    pub credential: &'a C12MpCredential,
}

/// Success return value of [`IC12MpKemCapability::pack_single_use_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct PackSingleUseCredentialERestSuccessReturn {
    /// Scoped move-only [`SingleUseWrapper`] carrying the packed `DecryptedCredential` `e_rest` payload.
    pub single_use_wrapper: SingleUseWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_single_use_credential_e_rest`].
pub type PackSingleUseCredentialERestReturn =
    Result<PackSingleUseCredentialERestSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::inspect_single_use_credential_e_rest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSingleUseCredentialERestParams {
    /// Expected validated `C12-MP` parameter descriptor governing scope and `e_rest` packing bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::inspect_single_use_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct InspectSingleUseCredentialERestPayload<'a> {
    /// Shared reference to an unconsumed [`SingleUseWrapper`] borrow-inspected in place.
    pub single_use_wrapper: &'a SingleUseWrapper,
}

/// Success return value of [`IC12MpKemCapability::inspect_single_use_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct InspectSingleUseCredentialERestSuccessReturn {
    /// Decoded zeroize-on-drop compact [`C12MpCredential`], leaving `single_use_wrapper` unconsumed.
    pub credential: C12MpCredential,
}

/// Two-arm return type for [`IC12MpKemCapability::inspect_single_use_credential_e_rest`].
pub type InspectSingleUseCredentialERestReturn =
    Result<InspectSingleUseCredentialERestSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_mint_witness`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackMintWitnessParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_mint_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackMintWitnessPayload<'a> {
    /// Mint witness to pack under `SecretMaterialKind::ProtocolWitness`.
    pub mint_witness: &'a C12MpMintWitness,
}

/// Success return value of [`IC12MpKemCapability::pack_mint_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackMintWitnessSuccessReturn {
    /// Memory-only `ProtocolWitness` [`SecretWrapper`] holding `e_rest` (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_mint_witness`].
pub type PackMintWitnessReturn = Result<PackMintWitnessSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_mint_witness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackMintWitnessParams {
    /// Expected validated `C12-MP` parameter descriptor governing `e_rest` bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_mint_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackMintWitnessPayload<'a> {
    /// Borrowed `ProtocolWitness` [`SecretWrapper`] holding packed `e_rest`.
    pub credential_e_rest: &'a SecretWrapper,
}

/// Success return value of [`IC12MpKemCapability::unpack_mint_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackMintWitnessSuccessReturn {
    /// Unpacked zeroize-on-drop [`C12MpMintWitness`].
    pub mint_witness: C12MpMintWitness,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_mint_witness`].
pub type UnpackMintWitnessReturn = Result<UnpackMintWitnessSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::pack_transfer_witness`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTransferWitnessParams;

/// Borrowed payload slot for [`IC12MpKemCapability::pack_transfer_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackTransferWitnessPayload<'a> {
    /// Transfer witness `(e'_rest, r)` to pack under `SecretMaterialKind::ProtocolWitness`.
    pub transfer_witness: &'a C12MpTransferWitness,
}

/// Success return value of [`IC12MpKemCapability::pack_transfer_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackTransferWitnessSuccessReturn {
    /// Memory-only `ProtocolWitness` [`SecretWrapper`] holding packed `e'_rest` (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
    /// Memory-only `ProtocolWitness` [`SecretWrapper`] holding packed `coset_perturbation_r` (`256..=4_096` B).
    pub coset_perturbation_r: SecretWrapper,
}

/// Two-arm return type for [`IC12MpKemCapability::pack_transfer_witness`].
pub type PackTransferWitnessReturn = Result<PackTransferWitnessSuccessReturn, C12MpKemError>;

/// Parameters slot for [`IC12MpKemCapability::unpack_transfer_witness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackTransferWitnessParams {
    /// Expected validated `C12-MP` parameter descriptor governing `e'_rest` and `coset_perturbation_r` bounds.
    pub expected_descriptor: C12MpParameterDescriptor,
}

/// Borrowed payload slot for [`IC12MpKemCapability::unpack_transfer_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackTransferWitnessPayload<'a> {
    /// Borrowed `ProtocolWitness` [`SecretWrapper`] holding packed `e'_rest`.
    pub credential_e_rest: &'a SecretWrapper,
    /// Borrowed `ProtocolWitness` [`SecretWrapper`] holding packed `coset_perturbation_r`.
    pub coset_perturbation_r: &'a SecretWrapper,
}

/// Success return value of [`IC12MpKemCapability::unpack_transfer_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackTransferWitnessSuccessReturn {
    /// Unpacked zeroize-on-drop [`C12MpTransferWitness`].
    pub transfer_witness: C12MpTransferWitness,
}

/// Two-arm return type for [`IC12MpKemCapability::unpack_transfer_witness`].
pub type UnpackTransferWitnessReturn = Result<UnpackTransferWitnessSuccessReturn, C12MpKemError>;
