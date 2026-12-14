//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, `mock_admit_pairing_collaborator`, and generic element builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use super::interface::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    AdmitPairingCollaboratorReturn, AdmitPairingCollaboratorSuccessReturn,
    PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParams,
    PairingCurveIdentifier, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarZeroPolicy, TargetGroupEncodingIdentifier, WIDE_SCALAR_REDUCTION_BYTES,
};
use super::interface_capability::{
    DeclarationParams, DeclarationPayload, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodeScalarParams, EncodeSecretScalarParams, EncodedScalar,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload,
    ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams,
    ScalarUnaryPayload,
};

const DEFAULT_CANONICAL_SCALAR_BYTES: [u8; SCALAR_CANONICAL_BYTES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
];
const DEFAULT_WIDE_SCALAR_BYTES: [u8; WIDE_SCALAR_REDUCTION_BYTES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
];

/// Optional field overrides for [`build_pairing_capability_declaration_constructor_params`] and [`build_pairing_capability_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingCapabilityDeclarationConstructorParamsOverrides {
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement [`PairingVerifierFormIdentifier`].
    pub verifier_form: Option<PairingVerifierFormIdentifier>,
    /// Optional replacement [`TargetGroupEncodingIdentifier`].
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    /// Optional replacement `32`-byte big-endian scalar modulus.
    pub scalar_modulus_be: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

/// Builds curve-consistent [`PairingCapabilityDeclarationConstructorParams`] (`BN254` by default) with field overrides.
#[must_use]
pub fn build_pairing_capability_declaration_constructor_params(
    overrides: PairingCapabilityDeclarationConstructorParamsOverrides,
) -> PairingCapabilityDeclarationConstructorParams {
    let curve = overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254);
    PairingCapabilityDeclarationConstructorParams {
        curve,
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| curve.verifier_form()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| curve.canonical_target_group_encoding()),
        scalar_modulus_be: overrides
            .scalar_modulus_be
            .unwrap_or_else(|| curve.scalar_modulus_be()),
    }
}

/// Builds a real validated [`PairingCapabilityDeclaration`] via [`PairingCapabilityDeclaration::try_new`].
#[must_use]
pub fn build_pairing_capability_declaration(
    overrides: PairingCapabilityDeclarationConstructorParamsOverrides,
) -> PairingCapabilityDeclaration {
    PairingCapabilityDeclaration::try_new(build_pairing_capability_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built PairingCapabilityDeclarationConstructorParams satisfy curve declaration invariants",
    )
}

/// Optional field overrides for [`build_admit_pairing_collaborator_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorDepsOverrides;

/// Builds [`AdmitPairingCollaboratorDeps`].
#[must_use]
pub const fn build_admit_pairing_collaborator_deps(
    _overrides: AdmitPairingCollaboratorDepsOverrides,
) -> AdmitPairingCollaboratorDeps {
    AdmitPairingCollaboratorDeps
}

/// Optional field overrides for [`build_admit_pairing_collaborator_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_verifier_form`.
    pub expected_verifier_form: Option<PairingVerifierFormIdentifier>,
    /// Optional replacement `expected_target_group_encoding`.
    pub expected_target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    /// Optional replacement `expected_scalar_modulus_be`.
    pub expected_scalar_modulus_be: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

/// Builds curve-consistent [`AdmitPairingCollaboratorParams`] (`BN254` by default) with field overrides.
#[must_use]
pub fn build_admit_pairing_collaborator_params(
    overrides: AdmitPairingCollaboratorParamsOverrides,
) -> AdmitPairingCollaboratorParams {
    let expected_curve = overrides
        .expected_curve
        .unwrap_or(PairingCurveIdentifier::Bn254);
    AdmitPairingCollaboratorParams {
        expected_curve,
        expected_verifier_form: overrides
            .expected_verifier_form
            .unwrap_or_else(|| expected_curve.verifier_form()),
        expected_target_group_encoding: overrides
            .expected_target_group_encoding
            .unwrap_or_else(|| expected_curve.canonical_target_group_encoding()),
        expected_scalar_modulus_be: overrides
            .expected_scalar_modulus_be
            .unwrap_or_else(|| expected_curve.scalar_modulus_be()),
    }
}

/// Optional field overrides for [`build_admit_pairing_collaborator_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorPayloadOverrides {
    /// Optional replacement [`PairingCapabilityDeclaration`].
    pub declaration: Option<PairingCapabilityDeclaration>,
}

/// Builds [`AdmitPairingCollaboratorPayload`] carrying a valid [`PairingCapabilityDeclaration`].
#[must_use]
pub fn build_admit_pairing_collaborator_payload(
    overrides: AdmitPairingCollaboratorPayloadOverrides,
) -> AdmitPairingCollaboratorPayload {
    AdmitPairingCollaboratorPayload {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_pairing_capability_declaration(
                PairingCapabilityDeclarationConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_admit_pairing_collaborator_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorSuccessReturnOverrides {
    /// Optional replacement [`PairingCapabilityDeclaration`].
    pub declaration: Option<PairingCapabilityDeclaration>,
}

/// Builds [`AdmitPairingCollaboratorSuccessReturn`].
#[must_use]
pub fn build_admit_pairing_collaborator_success_return(
    overrides: AdmitPairingCollaboratorSuccessReturnOverrides,
) -> AdmitPairingCollaboratorSuccessReturn {
    AdmitPairingCollaboratorSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_pairing_capability_declaration(
                PairingCapabilityDeclarationConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Production-typed function mock matching [`super::interface::AdmitPairingCollaboratorFn`].
pub fn mock_admit_pairing_collaborator(
    _deps: &AdmitPairingCollaboratorDeps,
    _params: AdmitPairingCollaboratorParams,
    _payload: AdmitPairingCollaboratorPayload,
) -> AdmitPairingCollaboratorReturn {
    Ok(build_admit_pairing_collaborator_success_return(
        AdmitPairingCollaboratorSuccessReturnOverrides::default(),
    ))
}

/// Optional field overrides for [`build_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclarationParamsOverrides;

/// Builds [`DeclarationParams`].
#[must_use]
pub const fn build_declaration_params(_overrides: DeclarationParamsOverrides) -> DeclarationParams {
    DeclarationParams
}

/// Optional field overrides for [`build_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclarationPayloadOverrides;

/// Builds [`DeclarationPayload`].
#[must_use]
pub const fn build_declaration_payload(
    _overrides: DeclarationPayloadOverrides,
) -> DeclarationPayload {
    DeclarationPayload
}

/// Optional field overrides for [`build_scalar_constant_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarConstantParamsOverrides;

/// Builds [`ScalarConstantParams`].
#[must_use]
pub const fn build_scalar_constant_params(
    _overrides: ScalarConstantParamsOverrides,
) -> ScalarConstantParams {
    ScalarConstantParams
}

/// Optional field overrides for [`build_scalar_constant_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarConstantPayloadOverrides;

/// Builds [`ScalarConstantPayload`].
#[must_use]
pub const fn build_scalar_constant_payload(
    _overrides: ScalarConstantPayloadOverrides,
) -> ScalarConstantPayload {
    ScalarConstantPayload
}

/// Optional field overrides for [`build_scalar_inspect_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarInspectParamsOverrides;

/// Builds [`ScalarInspectParams`].
#[must_use]
pub const fn build_scalar_inspect_params(
    _overrides: ScalarInspectParamsOverrides,
) -> ScalarInspectParams {
    ScalarInspectParams
}

/// Optional field overrides for [`build_scalar_inspect_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarInspectPayloadOverrides;

/// Builds [`ScalarInspectPayload`] over a handed `scalar` borrow.
#[must_use]
pub const fn build_scalar_inspect_payload<'a, S>(
    scalar: &'a S,
    _overrides: ScalarInspectPayloadOverrides,
) -> ScalarInspectPayload<'a, S> {
    ScalarInspectPayload { scalar }
}

/// Optional field overrides for [`build_scalar_unary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarUnaryParamsOverrides;

/// Builds [`ScalarUnaryParams`].
#[must_use]
pub const fn build_scalar_unary_params(
    _overrides: ScalarUnaryParamsOverrides,
) -> ScalarUnaryParams {
    ScalarUnaryParams
}

/// Optional field overrides for [`build_scalar_unary_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarUnaryPayloadOverrides;

/// Builds [`ScalarUnaryPayload`] over a handed `scalar` borrow.
#[must_use]
pub const fn build_scalar_unary_payload<'a, S>(
    scalar: &'a S,
    _overrides: ScalarUnaryPayloadOverrides,
) -> ScalarUnaryPayload<'a, S> {
    ScalarUnaryPayload { scalar }
}

/// Optional field overrides for [`build_scalar_binary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarBinaryParamsOverrides;

/// Builds [`ScalarBinaryParams`].
#[must_use]
pub const fn build_scalar_binary_params(
    _overrides: ScalarBinaryParamsOverrides,
) -> ScalarBinaryParams {
    ScalarBinaryParams
}

/// Optional field overrides for [`build_scalar_binary_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarBinaryPayloadOverrides;

/// Builds [`ScalarBinaryPayload`] over handed `lhs` and `rhs` borrows.
#[must_use]
pub const fn build_scalar_binary_payload<'a, S>(
    lhs: &'a S,
    rhs: &'a S,
    _overrides: ScalarBinaryPayloadOverrides,
) -> ScalarBinaryPayload<'a, S> {
    ScalarBinaryPayload { lhs, rhs }
}

/// Optional field overrides for [`build_scalar_invert_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScalarInvertParamsOverrides;

/// Builds [`ScalarInvertParams`].
#[must_use]
pub const fn build_scalar_invert_params(
    _overrides: ScalarInvertParamsOverrides,
) -> ScalarInvertParams {
    ScalarInvertParams
}

/// Optional field overrides for [`build_decode_scalar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeScalarParamsOverrides {
    /// Optional replacement [`ScalarZeroPolicy`].
    pub zero_policy: Option<ScalarZeroPolicy>,
}

/// Builds [`DecodeScalarParams`] (`ScalarZeroPolicy::Allow` by default).
#[must_use]
pub fn build_decode_scalar_params(overrides: DecodeScalarParamsOverrides) -> DecodeScalarParams {
    DecodeScalarParams {
        zero_policy: overrides.zero_policy.unwrap_or(ScalarZeroPolicy::Allow),
    }
}

/// Optional field overrides for [`build_decode_scalar_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeScalarPayloadOverrides<'a> {
    /// Optional replacement `32`-byte big-endian scalar slice.
    pub bytes: Option<&'a [u8]>,
}

/// Builds [`DecodeScalarPayload`] defaulting to a canonical nonzero `32`-byte big-endian scalar (`7`).
#[must_use]
pub fn build_decode_scalar_payload<'a>(
    overrides: DecodeScalarPayloadOverrides<'a>,
) -> DecodeScalarPayload<'a> {
    DecodeScalarPayload {
        bytes: overrides.bytes.unwrap_or(&DEFAULT_CANONICAL_SCALAR_BYTES),
    }
}

/// Optional field overrides for [`build_decode_secret_scalar_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSecretScalarPayloadOverrides;

/// Builds [`DecodeSecretScalarPayload`] over a handed [`SecretWrapper`] borrow.
#[must_use]
pub const fn build_decode_secret_scalar_payload<'a>(
    secret: &'a SecretWrapper,
    _overrides: DecodeSecretScalarPayloadOverrides,
) -> DecodeSecretScalarPayload<'a> {
    DecodeSecretScalarPayload { secret }
}

/// Optional field overrides for [`build_reduce_wide_scalar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReduceWideScalarParamsOverrides {
    /// Optional replacement [`ScalarZeroPolicy`].
    pub zero_policy: Option<ScalarZeroPolicy>,
}

/// Builds [`ReduceWideScalarParams`] (`ScalarZeroPolicy::Allow` by default).
#[must_use]
pub fn build_reduce_wide_scalar_params(
    overrides: ReduceWideScalarParamsOverrides,
) -> ReduceWideScalarParams {
    ReduceWideScalarParams {
        zero_policy: overrides.zero_policy.unwrap_or(ScalarZeroPolicy::Allow),
    }
}

/// Optional field overrides for [`build_reduce_wide_scalar_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReduceWideScalarPayloadOverrides<'a> {
    /// Optional replacement `64`-byte big-endian wide-scalar slice.
    pub wide_bytes: Option<&'a [u8]>,
}

/// Builds [`ReduceWideScalarPayload`] defaulting to a nonzero `64`-byte big-endian integer.
#[must_use]
pub fn build_reduce_wide_scalar_payload<'a>(
    overrides: ReduceWideScalarPayloadOverrides<'a>,
) -> ReduceWideScalarPayload<'a> {
    ReduceWideScalarPayload {
        wide_bytes: overrides.wide_bytes.unwrap_or(&DEFAULT_WIDE_SCALAR_BYTES),
    }
}

/// Optional field overrides for [`build_reduce_secret_wide_scalar_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReduceSecretWideScalarPayloadOverrides;

/// Builds [`ReduceSecretWideScalarPayload`] over a handed [`SecretWrapper`] borrow.
#[must_use]
pub const fn build_reduce_secret_wide_scalar_payload<'a>(
    secret: &'a SecretWrapper,
    _overrides: ReduceSecretWideScalarPayloadOverrides,
) -> ReduceSecretWideScalarPayload<'a> {
    ReduceSecretWideScalarPayload { secret }
}

/// Optional field overrides for [`build_encode_scalar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeScalarParamsOverrides;

/// Builds [`EncodeScalarParams`].
#[must_use]
pub const fn build_encode_scalar_params(
    _overrides: EncodeScalarParamsOverrides,
) -> EncodeScalarParams {
    EncodeScalarParams
}

/// Optional field overrides for [`build_encoded_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodedScalarOverrides {
    /// Optional replacement `32`-byte canonical big-endian scalar array.
    pub bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

/// Builds [`EncodedScalar`] defaulting to a canonical nonzero `32`-byte big-endian scalar (`7`).
#[must_use]
pub fn build_encoded_scalar(overrides: EncodedScalarOverrides) -> EncodedScalar {
    EncodedScalar {
        bytes: overrides.bytes.unwrap_or(DEFAULT_CANONICAL_SCALAR_BYTES),
    }
}

/// Optional field overrides for [`build_encode_secret_scalar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeSecretScalarParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub form_descriptor: Option<SecretFormDescriptor>,
}

/// Builds [`EncodeSecretScalarParams`] defaulting to `EphemeralPairingSecret { declared_byte_length: 32 }`.
#[must_use]
pub fn build_encode_secret_scalar_params(
    overrides: EncodeSecretScalarParamsOverrides,
) -> EncodeSecretScalarParams {
    EncodeSecretScalarParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or_else(|| PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form()),
    }
}
