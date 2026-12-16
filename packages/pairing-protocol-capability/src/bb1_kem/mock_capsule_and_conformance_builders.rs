//! Reusable `test-support` `Overrides`, `build_*` builders, and `mock_run_bb1_kem_conformance` for capsule method inputs and [`super::run_bb1_kem_conformance`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{IPairingCapability, PairingCurveIdentifier};
use protocol_products::credential_forms::{ParameterSetFormDescriptor, ParameterSetProduct};

use super::interface::{
    Bb1KemCapability, Bb1KemConformanceCheck, Bb1KemConformanceDeps, Bb1KemConformanceError,
    Bb1KemConformanceParams, Bb1KemConformancePayload, Bb1KemConformanceReturn,
    Bb1KemConformanceSuccessReturn,
};
use super::interface_capability::{
    Bb1CheckCapsuleParams, Bb1CheckCapsulePayload, Bb1DecapsulateMaterialParams,
    Bb1DecapsulateMaterialPayload, Bb1DecapsulateParams, Bb1DecapsulatePayload,
    Bb1EncapsulateMaterialParams, Bb1EncapsulateMaterialPayload, Bb1EncapsulateParams,
    Bb1EncapsulatePayload,
};
use super::interface_types::{Bb1BoundIdentity, Bb1CapsuleRef, Bb1CredentialRef};
use super::mock::{Bb1KemCapabilityConstructorParamsOverrides, build_bb1_kem_capability};

const DEFAULT_MULTI_HOP_REISSUE_DEPTH: usize = 4;
const DEFAULT_PRIMARY_ASSET_ID: &[u8] = b"chaintorrent-conformance-asset-primary";
const DEFAULT_PRIMARY_ENTITLEMENT_ID: &[u8] = b"chaintorrent-conformance-entitlement-alpha";
const DEFAULT_SECONDARY_ENTITLEMENT_ID: &[u8] = b"chaintorrent-conformance-entitlement-beta";

/// Optional field overrides for [`build_bb1_encapsulate_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulateMaterialParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1EncapsulateMaterialParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_encapsulate_material_params(
    overrides: Bb1EncapsulateMaterialParamsOverrides,
) -> Bb1EncapsulateMaterialParams {
    Bb1EncapsulateMaterialParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_encapsulate_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulateMaterialPayloadOverrides;

/// Builds [`Bb1EncapsulateMaterialPayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_encapsulate_material_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    encapsulation_coin_t: &'a SecretWrapper,
    _overrides: Bb1EncapsulateMaterialPayloadOverrides,
) -> Bb1EncapsulateMaterialPayload<'a> {
    Bb1EncapsulateMaterialPayload {
        parameter_set,
        encapsulation_coin_t,
    }
}

/// Optional field overrides for [`build_bb1_encapsulate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulateParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1EncapsulateParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_encapsulate_params(
    overrides: Bb1EncapsulateParamsOverrides,
) -> Bb1EncapsulateParams {
    Bb1EncapsulateParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_encapsulate_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulatePayloadOverrides;

/// Builds [`Bb1EncapsulatePayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_encapsulate_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    encapsulation_coin_t: &'a SecretWrapper,
    _overrides: Bb1EncapsulatePayloadOverrides,
) -> Bb1EncapsulatePayload<'a> {
    Bb1EncapsulatePayload {
        parameter_set,
        encapsulation_coin_t,
    }
}

/// Optional field overrides for [`build_bb1_check_capsule_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsuleParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1CheckCapsuleParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_check_capsule_params(
    overrides: Bb1CheckCapsuleParamsOverrides,
) -> Bb1CheckCapsuleParams {
    Bb1CheckCapsuleParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_check_capsule_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsulePayloadOverrides;

/// Builds [`Bb1CheckCapsulePayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_check_capsule_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    capsule: Bb1CapsuleRef<'a>,
    _overrides: Bb1CheckCapsulePayloadOverrides,
) -> Bb1CheckCapsulePayload<'a> {
    Bb1CheckCapsulePayload {
        parameter_set,
        capsule,
    }
}

/// Optional field overrides for [`build_bb1_decapsulate_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulateMaterialParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1DecapsulateMaterialParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_decapsulate_material_params(
    overrides: Bb1DecapsulateMaterialParamsOverrides,
) -> Bb1DecapsulateMaterialParams {
    Bb1DecapsulateMaterialParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_decapsulate_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulateMaterialPayloadOverrides;

/// Builds [`Bb1DecapsulateMaterialPayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_decapsulate_material_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    credential: Bb1CredentialRef<'a>,
    capsule: Bb1CapsuleRef<'a>,
    _overrides: Bb1DecapsulateMaterialPayloadOverrides,
) -> Bb1DecapsulateMaterialPayload<'a, S, G1> {
    Bb1DecapsulateMaterialPayload {
        parameter_set,
        bound_identity,
        credential,
        capsule,
    }
}

/// Optional field overrides for [`build_bb1_decapsulate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulateParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1DecapsulateParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_decapsulate_params(
    overrides: Bb1DecapsulateParamsOverrides,
) -> Bb1DecapsulateParams {
    Bb1DecapsulateParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_decapsulate_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulatePayloadOverrides;

/// Builds [`Bb1DecapsulatePayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_decapsulate_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    credential: Bb1CredentialRef<'a>,
    capsule: Bb1CapsuleRef<'a>,
    _overrides: Bb1DecapsulatePayloadOverrides,
) -> Bb1DecapsulatePayload<'a, S, G1> {
    Bb1DecapsulatePayload {
        parameter_set,
        bound_identity,
        credential,
        capsule,
    }
}

/// Generic optional field overrides for [`build_bb1_kem_conformance_deps`] without `Default` bounds on `P` or `H`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1KemConformanceDepsOverrides<P, H> {
    /// Optional replacement [`Bb1KemCapability`].
    pub capability: Option<Bb1KemCapability<P, H>>,
}

impl<P, H> Default for Bb1KemConformanceDepsOverrides<P, H> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`Bb1KemConformanceDeps`] over handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_bb1_kem_conformance_deps<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: Bb1KemConformanceDepsOverrides<P, H>,
) -> Bb1KemConformanceDeps<P, H> {
    Bb1KemConformanceDeps {
        capability: overrides.capability.unwrap_or_else(|| {
            build_bb1_kem_capability(
                pairing,
                scalar_hash,
                Bb1KemCapabilityConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_bb1_kem_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1KemConformanceParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_hash_algorithm`.
    pub expected_hash_algorithm: Option<HashToScalarAlgorithmId>,
    /// Optional replacement `multi_hop_reissue_depth`.
    pub multi_hop_reissue_depth: Option<usize>,
}

/// Builds [`Bb1KemConformanceParams`].
#[must_use]
pub fn build_bb1_kem_conformance_params(
    overrides: Bb1KemConformanceParamsOverrides,
) -> Bb1KemConformanceParams {
    Bb1KemConformanceParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
        expected_hash_algorithm: overrides
            .expected_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::Keccak256),
        multi_hop_reissue_depth: overrides
            .multi_hop_reissue_depth
            .unwrap_or(DEFAULT_MULTI_HOP_REISSUE_DEPTH),
    }
}

/// Optional field overrides for [`build_bb1_kem_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1KemConformancePayloadOverrides {
    /// Optional replacement `primary_asset_id`.
    pub primary_asset_id: Option<Vec<u8>>,
    /// Optional replacement `primary_entitlement_id`.
    pub primary_entitlement_id: Option<Vec<u8>>,
    /// Optional replacement `secondary_entitlement_id`.
    pub secondary_entitlement_id: Option<Vec<u8>>,
}

/// Builds [`Bb1KemConformancePayload`] with valid distinct asset and entitlement slices.
#[must_use]
pub fn build_bb1_kem_conformance_payload(
    overrides: Bb1KemConformancePayloadOverrides,
) -> Bb1KemConformancePayload {
    Bb1KemConformancePayload {
        primary_asset_id: overrides
            .primary_asset_id
            .unwrap_or_else(|| DEFAULT_PRIMARY_ASSET_ID.to_vec()),
        primary_entitlement_id: overrides
            .primary_entitlement_id
            .unwrap_or_else(|| DEFAULT_PRIMARY_ENTITLEMENT_ID.to_vec()),
        secondary_entitlement_id: overrides
            .secondary_entitlement_id
            .unwrap_or_else(|| DEFAULT_SECONDARY_ENTITLEMENT_ID.to_vec()),
    }
}

/// Optional field overrides for [`build_bb1_kem_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1KemConformanceSuccessReturnOverrides {
    /// Optional replacement `checks_verified`.
    pub checks_verified: Option<usize>,
}

/// Builds [`Bb1KemConformanceSuccessReturn`].
#[must_use]
pub fn build_bb1_kem_conformance_success_return(
    overrides: Bb1KemConformanceSuccessReturnOverrides,
) -> Bb1KemConformanceSuccessReturn {
    Bb1KemConformanceSuccessReturn {
        checks_verified: overrides
            .checks_verified
            .unwrap_or(Bb1KemConformanceCheck::ALL.len()),
    }
}

/// Optional field overrides for [`build_bb1_kem_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1KemConformanceErrorOverrides {
    /// Optional replacement `failed_check`.
    pub failed_check: Option<Bb1KemConformanceCheck>,
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
}

/// Builds [`Bb1KemConformanceError`].
#[must_use]
pub fn build_bb1_kem_conformance_error(
    overrides: Bb1KemConformanceErrorOverrides,
) -> Bb1KemConformanceError {
    Bb1KemConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(Bb1KemConformanceCheck::CollaboratorAdmissionAndCurveGating),
        curve: overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance check failed")),
    }
}

/// Production-typed function mock matching [`super::interface::Bb1KemConformanceFn`].
pub fn mock_run_bb1_kem_conformance<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    _deps: &Bb1KemConformanceDeps<P, H>,
    _params: Bb1KemConformanceParams,
    _payload: Bb1KemConformancePayload,
) -> Bb1KemConformanceReturn {
    Ok(build_bb1_kem_conformance_success_return(
        Bb1KemConformanceSuccessReturnOverrides::default(),
    ))
}
