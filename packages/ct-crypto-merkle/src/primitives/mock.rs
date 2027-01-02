//! Reusable `test-support` builders and standalone `mock_evaluate_crypto_primitive` for
//! [`super`].

use ct_boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    BYTES64_DIGEST_BYTES, Digest64, KeyCommitment64, KeyCommitment64ConstructorParams,
    KeyCommitmentSchemeId, SpongeOutputTarget,
};
use super::interface_ops::{
    ConstantTimeComparePayload, Cshake256DigestOpPayload, Cshake256Params, Cshake256Payload,
    Cshake256Xof, Cshake256XofOpPayload, DeriveKeyCommitmentOpPayload, EvaluateCryptoPrimitiveDeps,
    EvaluateCryptoPrimitiveParams, EvaluateCryptoPrimitivePayload, EvaluateCryptoPrimitiveReturn,
    EvaluateCryptoPrimitiveSuccessReturn, Kmac256DualPrfKeyPayload, Kmac256DualPrfOpPayload,
    Kmac256InitParams, Kmac256KeyPayload, Kmac256KeySource, Kmac256Payload,
    Kmac256SingleKeyPayload, KmacCustomizationMode, KmacOutputParams, SecretKmacOutputParams,
    SecretXofOutputParams, Sha512DigestPayload, Sha512State, Sha512StateParams,
    Shake256DigestPayload, Shake256StateParams, Shake256Xof, Shake256XofPayload,
    SpongeChunkPayload, VerifyKeyCommitmentOpPayload, XofOutputParams,
};

const DEFAULT_DIGEST_FILL_BYTE: u8 = 0x5C;
const DEFAULT_COMMITMENT_FILL_BYTE: u8 = 0xA3;
const DEFAULT_XOF_OUTPUT_BYTES: usize = 64;
const DEFAULT_KMAC_OUTPUT_BYTES: usize = 32;
const DEFAULT_CUSTOMIZATION_TAG: &[u8] = b"ct-crypto-merkle.test.v1";

/// Optional field overrides for [`build_digest64`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Digest64Overrides {
    /// Optional replacement `64`-byte digest array.
    pub bytes: Option<[u8; BYTES64_DIGEST_BYTES]>,
}

/// Builds a valid [`Digest64`] value object.
#[must_use]
pub fn build_digest64(overrides: Digest64Overrides) -> Digest64 {
    Digest64::from_bytes(
        overrides
            .bytes
            .unwrap_or([DEFAULT_DIGEST_FILL_BYTE; BYTES64_DIGEST_BYTES]),
    )
}

/// Optional field overrides for [`build_key_commitment64_constructor_params`] and
/// [`build_key_commitment64`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyCommitment64ConstructorParamsOverrides {
    /// Optional replacement [`KeyCommitmentSchemeId`].
    pub scheme_id: Option<KeyCommitmentSchemeId>,
    /// Optional replacement non-zero `64`-byte commitment array.
    pub bytes: Option<[u8; BYTES64_DIGEST_BYTES]>,
}

/// Builds valid [`KeyCommitment64ConstructorParams`].
#[must_use]
pub fn build_key_commitment64_constructor_params(
    overrides: KeyCommitment64ConstructorParamsOverrides,
) -> KeyCommitment64ConstructorParams {
    KeyCommitment64ConstructorParams {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(KeyCommitmentSchemeId::MlDsa87),
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_COMMITMENT_FILL_BYTE; BYTES64_DIGEST_BYTES]),
    }
}

/// Builds a valid non-zero [`KeyCommitment64`] instance.
#[must_use]
pub fn build_key_commitment64(
    overrides: KeyCommitment64ConstructorParamsOverrides,
) -> KeyCommitment64 {
    let params = build_key_commitment64_constructor_params(overrides);
    KeyCommitment64::try_new(params).unwrap_or(KeyCommitment64 {
        scheme_id: params.scheme_id,
        bytes: [DEFAULT_COMMITMENT_FILL_BYTE; BYTES64_DIGEST_BYTES],
    })
}

/// Optional field overrides for [`build_derive_key_commitment_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveKeyCommitmentParamsOverrides {
    /// Optional replacement [`KeyCommitmentSchemeId`].
    pub scheme_id: Option<KeyCommitmentSchemeId>,
}

/// Builds [`super::interface::DeriveKeyCommitmentParams`].
#[must_use]
pub fn build_derive_key_commitment_params(
    overrides: DeriveKeyCommitmentParamsOverrides,
) -> super::interface::DeriveKeyCommitmentParams {
    super::interface::DeriveKeyCommitmentParams {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(KeyCommitmentSchemeId::MlDsa87),
    }
}

/// Empty overrides for [`build_derive_key_commitment_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveKeyCommitmentPayloadOverrides;

/// Builds [`super::interface::DeriveKeyCommitmentPayload`] over handed `public_key_bytes`.
#[must_use]
pub fn build_derive_key_commitment_payload<'a>(
    public_key_bytes: &'a [u8],
    _overrides: DeriveKeyCommitmentPayloadOverrides,
) -> super::interface::DeriveKeyCommitmentPayload<'a> {
    super::interface::DeriveKeyCommitmentPayload { public_key_bytes }
}

/// Empty overrides for [`build_sha512_digest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sha512DigestPayloadOverrides;

/// Builds [`Sha512DigestPayload`] over handed `input_bytes`.
#[must_use]
pub fn build_sha512_digest_payload<'a>(
    input_bytes: &'a [u8],
    _overrides: Sha512DigestPayloadOverrides,
) -> Sha512DigestPayload<'a> {
    Sha512DigestPayload { input_bytes }
}

/// Empty overrides for [`build_shake256_digest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shake256DigestPayloadOverrides;

/// Builds [`Shake256DigestPayload`] over handed `input_bytes`.
#[must_use]
pub fn build_shake256_digest_payload<'a>(
    input_bytes: &'a [u8],
    _overrides: Shake256DigestPayloadOverrides,
) -> Shake256DigestPayload<'a> {
    Shake256DigestPayload { input_bytes }
}

/// Empty overrides for [`build_cshake256_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cshake256ParamsOverrides;

/// Builds [`Cshake256Params`] over handed `(function_name, customization)`.
#[must_use]
pub fn build_cshake256_params<'a>(
    function_name: &'a [u8],
    customization: &'a [u8],
    _overrides: Cshake256ParamsOverrides,
) -> Cshake256Params<'a> {
    Cshake256Params {
        function_name,
        customization,
    }
}

/// Empty overrides for [`build_cshake256_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cshake256PayloadOverrides;

/// Builds [`Cshake256Payload`] over handed `input_bytes`.
#[must_use]
pub fn build_cshake256_payload<'a>(
    input_bytes: &'a [u8],
    _overrides: Cshake256PayloadOverrides,
) -> Cshake256Payload<'a> {
    Cshake256Payload { input_bytes }
}

/// Empty overrides for [`build_kmac256_init_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256InitParamsOverrides;

/// Builds [`Kmac256InitParams`] over handed `customization_mode`.
#[must_use]
pub fn build_kmac256_init_params<'a>(
    customization_mode: KmacCustomizationMode<'a>,
    _overrides: Kmac256InitParamsOverrides,
) -> Kmac256InitParams<'a> {
    Kmac256InitParams { customization_mode }
}

/// Empty overrides for [`build_kmac256_key_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256KeyPayloadOverrides;

/// Builds [`Kmac256KeyPayload`] over handed `key`.
#[must_use]
pub fn build_kmac256_key_payload<'a>(
    key: Kmac256KeySource<'a>,
    _overrides: Kmac256KeyPayloadOverrides,
) -> Kmac256KeyPayload<'a> {
    Kmac256KeyPayload { key }
}

/// Empty overrides for [`build_kmac256_dual_prf_key_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256DualPrfKeyPayloadOverrides;

/// Builds [`Kmac256DualPrfKeyPayload`] over handed `(primary_key, secondary_key)`.
#[must_use]
pub fn build_kmac256_dual_prf_key_payload<'a>(
    primary_key: Kmac256KeySource<'a>,
    secondary_key: Kmac256KeySource<'a>,
    _overrides: Kmac256DualPrfKeyPayloadOverrides,
) -> Kmac256DualPrfKeyPayload<'a> {
    Kmac256DualPrfKeyPayload {
        primary_key,
        secondary_key,
    }
}

/// Empty overrides for [`build_kmac256_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256PayloadOverrides;

/// Builds [`Kmac256Payload`] over handed `(key, input_bytes)`.
#[must_use]
pub fn build_kmac256_payload<'a>(
    key: Kmac256KeySource<'a>,
    input_bytes: &'a [u8],
    _overrides: Kmac256PayloadOverrides,
) -> Kmac256Payload<'a> {
    Kmac256Payload { key, input_bytes }
}

/// Empty overrides for [`build_sha512_state_params`] and [`build_sha512_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sha512StateParamsOverrides;

/// Builds [`Sha512StateParams`].
#[must_use]
pub fn build_sha512_state_params(_overrides: Sha512StateParamsOverrides) -> Sha512StateParams {
    Sha512StateParams
}

/// Builds a fresh [`Sha512State`].
#[must_use]
pub fn build_sha512_state(overrides: Sha512StateParamsOverrides) -> Sha512State {
    Sha512State::new(build_sha512_state_params(overrides))
}

/// Empty overrides for [`build_shake256_state_params`] and [`build_shake256_xof`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shake256StateParamsOverrides;

/// Builds [`Shake256StateParams`].
#[must_use]
pub fn build_shake256_state_params(
    _overrides: Shake256StateParamsOverrides,
) -> Shake256StateParams {
    Shake256StateParams
}

/// Builds a fresh [`Shake256Xof`].
#[must_use]
pub fn build_shake256_xof(overrides: Shake256StateParamsOverrides) -> Shake256Xof {
    Shake256Xof::new(build_shake256_state_params(overrides))
}

/// Builds a fresh [`Cshake256Xof`] over handed `(function_name, customization)`, falling back to a
/// non-empty default tag when both slices are empty.
#[must_use]
pub fn build_cshake256_xof(
    function_name: &[u8],
    customization: &[u8],
    overrides: Cshake256ParamsOverrides,
) -> Cshake256Xof {
    let params = build_cshake256_params(function_name, customization, overrides);
    if let Ok(xof) = Cshake256Xof::try_new(params) {
        return xof;
    }
    Cshake256Xof {
        inner: tiny_keccak::CShake::v256(b"", DEFAULT_CUSTOMIZATION_TAG),
        absorbed_bytes: 0,
    }
}

/// Empty overrides for [`build_sponge_chunk_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpongeChunkPayloadOverrides;

/// Builds [`SpongeChunkPayload`] over handed `chunk_bytes`.
#[must_use]
pub fn build_sponge_chunk_payload<'a>(
    chunk_bytes: &'a [u8],
    _overrides: SpongeChunkPayloadOverrides,
) -> SpongeChunkPayload<'a> {
    SpongeChunkPayload { chunk_bytes }
}

/// Optional field overrides for [`build_xof_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XofOutputParamsOverrides {
    /// Optional replacement `output_byte_length`.
    pub output_byte_length: Option<usize>,
}

/// Builds valid [`XofOutputParams`].
#[must_use]
pub fn build_xof_output_params(overrides: XofOutputParamsOverrides) -> XofOutputParams {
    XofOutputParams {
        output_byte_length: overrides
            .output_byte_length
            .unwrap_or(DEFAULT_XOF_OUTPUT_BYTES),
    }
}

/// Optional field overrides for [`build_secret_xof_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecretXofOutputParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub output_secret_form: Option<SecretFormDescriptor>,
}

/// Builds valid [`SecretXofOutputParams`].
#[must_use]
pub fn build_secret_xof_output_params(
    overrides: SecretXofOutputParamsOverrides,
) -> SecretXofOutputParams {
    SecretXofOutputParams {
        output_secret_form: overrides.output_secret_form.unwrap_or(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: DEFAULT_XOF_OUTPUT_BYTES,
            },
        ),
    }
}

/// Optional field overrides for [`build_kmac_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KmacOutputParamsOverrides {
    /// Optional replacement `output_byte_length`.
    pub output_byte_length: Option<usize>,
}

/// Builds valid [`KmacOutputParams`].
#[must_use]
pub fn build_kmac_output_params(overrides: KmacOutputParamsOverrides) -> KmacOutputParams {
    KmacOutputParams {
        output_byte_length: overrides
            .output_byte_length
            .unwrap_or(DEFAULT_KMAC_OUTPUT_BYTES),
    }
}

/// Optional field overrides for [`build_secret_kmac_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecretKmacOutputParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub output_secret_form: Option<SecretFormDescriptor>,
}

/// Builds valid [`SecretKmacOutputParams`].
#[must_use]
pub fn build_secret_kmac_output_params(
    overrides: SecretKmacOutputParamsOverrides,
) -> SecretKmacOutputParams {
    SecretKmacOutputParams {
        output_secret_form: overrides.output_secret_form.unwrap_or(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: DEFAULT_KMAC_OUTPUT_BYTES,
            },
        ),
    }
}

/// Optional field overrides for [`build_shake256_xof_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shake256XofPayloadOverrides {
    /// Optional replacement [`SpongeOutputTarget`].
    pub output_target: Option<SpongeOutputTarget>,
}

/// Builds [`Shake256XofPayload`] over handed `input_bytes`.
#[must_use]
pub fn build_shake256_xof_payload<'a>(
    input_bytes: &'a [u8],
    overrides: Shake256XofPayloadOverrides,
) -> Shake256XofPayload<'a> {
    Shake256XofPayload {
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(SpongeOutputTarget::PublicBytes {
                output_byte_length: DEFAULT_XOF_OUTPUT_BYTES,
            }),
    }
}

/// Empty overrides for [`build_cshake256_digest_op_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cshake256DigestOpPayloadOverrides;

/// Builds [`Cshake256DigestOpPayload`] over handed `(domain_params, input_bytes)`.
#[must_use]
pub fn build_cshake256_digest_op_payload<'a>(
    domain_params: Cshake256Params<'a>,
    input_bytes: &'a [u8],
    _overrides: Cshake256DigestOpPayloadOverrides,
) -> Cshake256DigestOpPayload<'a> {
    Cshake256DigestOpPayload {
        domain_params,
        input_bytes,
    }
}

/// Optional field overrides for [`build_cshake256_xof_op_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cshake256XofOpPayloadOverrides {
    /// Optional replacement [`SpongeOutputTarget`].
    pub output_target: Option<SpongeOutputTarget>,
}

/// Builds [`Cshake256XofOpPayload`] over handed `(domain_params, input_bytes)`.
#[must_use]
pub fn build_cshake256_xof_op_payload<'a>(
    domain_params: Cshake256Params<'a>,
    input_bytes: &'a [u8],
    overrides: Cshake256XofOpPayloadOverrides,
) -> Cshake256XofOpPayload<'a> {
    Cshake256XofOpPayload {
        domain_params,
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(SpongeOutputTarget::PublicBytes {
                output_byte_length: DEFAULT_XOF_OUTPUT_BYTES,
            }),
    }
}

/// Optional field overrides for [`build_kmac256_single_key_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256SingleKeyPayloadOverrides {
    /// Optional replacement [`SpongeOutputTarget`].
    pub output_target: Option<SpongeOutputTarget>,
}

/// Builds [`Kmac256SingleKeyPayload`] over handed `(init_params, key, input_bytes)`.
#[must_use]
pub fn build_kmac256_single_key_payload<'a>(
    init_params: Kmac256InitParams<'a>,
    key: Kmac256KeySource<'a>,
    input_bytes: &'a [u8],
    overrides: Kmac256SingleKeyPayloadOverrides,
) -> Kmac256SingleKeyPayload<'a> {
    Kmac256SingleKeyPayload {
        init_params,
        key,
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(SpongeOutputTarget::PublicBytes {
                output_byte_length: DEFAULT_KMAC_OUTPUT_BYTES,
            }),
    }
}

/// Optional field overrides for [`build_kmac256_dual_prf_op_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmac256DualPrfOpPayloadOverrides {
    /// Optional replacement [`SpongeOutputTarget`].
    pub output_target: Option<SpongeOutputTarget>,
}

/// Builds [`Kmac256DualPrfOpPayload`] over handed `(init_params, keys, input_bytes)`.
#[must_use]
pub fn build_kmac256_dual_prf_op_payload<'a>(
    init_params: Kmac256InitParams<'a>,
    keys: Kmac256DualPrfKeyPayload<'a>,
    input_bytes: &'a [u8],
    overrides: Kmac256DualPrfOpPayloadOverrides,
) -> Kmac256DualPrfOpPayload<'a> {
    Kmac256DualPrfOpPayload {
        init_params,
        keys,
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(SpongeOutputTarget::PublicBytes {
                output_byte_length: DEFAULT_KMAC_OUTPUT_BYTES,
            }),
    }
}

/// Optional field overrides for [`build_derive_key_commitment_op_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveKeyCommitmentOpPayloadOverrides {
    /// Optional replacement [`KeyCommitmentSchemeId`].
    pub scheme_id: Option<KeyCommitmentSchemeId>,
}

/// Builds [`DeriveKeyCommitmentOpPayload`] over handed `public_key_bytes`.
#[must_use]
pub fn build_derive_key_commitment_op_payload<'a>(
    public_key_bytes: &'a [u8],
    overrides: DeriveKeyCommitmentOpPayloadOverrides,
) -> DeriveKeyCommitmentOpPayload<'a> {
    DeriveKeyCommitmentOpPayload {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(KeyCommitmentSchemeId::MlDsa87),
        public_key_bytes,
    }
}

/// Optional field overrides for [`build_verify_key_commitment_op_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyKeyCommitmentOpPayloadOverrides {
    /// Optional replacement expected [`KeyCommitment64`].
    pub expected_commitment: Option<KeyCommitment64>,
}

/// Builds [`VerifyKeyCommitmentOpPayload`] over handed `public_key_bytes`.
#[must_use]
pub fn build_verify_key_commitment_op_payload<'a>(
    public_key_bytes: &'a [u8],
    overrides: VerifyKeyCommitmentOpPayloadOverrides,
) -> VerifyKeyCommitmentOpPayload<'a> {
    VerifyKeyCommitmentOpPayload {
        expected_commitment: overrides
            .expected_commitment
            .unwrap_or_else(|| build_key_commitment64(Default::default())),
        public_key_bytes,
    }
}

/// Empty overrides for [`build_constant_time_compare_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConstantTimeComparePayloadOverrides;

/// Builds [`ConstantTimeComparePayload`] over handed `(left_bytes, right_bytes)`.
#[must_use]
pub fn build_constant_time_compare_payload<'a>(
    left_bytes: &'a [u8],
    right_bytes: &'a [u8],
    _overrides: ConstantTimeComparePayloadOverrides,
) -> ConstantTimeComparePayload<'a> {
    ConstantTimeComparePayload {
        left_bytes,
        right_bytes,
    }
}

/// Empty overrides for [`build_evaluate_crypto_primitive_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluateCryptoPrimitiveDepsOverrides;

/// Builds [`EvaluateCryptoPrimitiveDeps`].
#[must_use]
pub fn build_evaluate_crypto_primitive_deps(
    _overrides: EvaluateCryptoPrimitiveDepsOverrides,
) -> EvaluateCryptoPrimitiveDeps {
    EvaluateCryptoPrimitiveDeps
}

/// Empty overrides for [`build_evaluate_crypto_primitive_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluateCryptoPrimitiveParamsOverrides;

/// Builds [`EvaluateCryptoPrimitiveParams`].
#[must_use]
pub fn build_evaluate_crypto_primitive_params(
    _overrides: EvaluateCryptoPrimitiveParamsOverrides,
) -> EvaluateCryptoPrimitiveParams {
    EvaluateCryptoPrimitiveParams
}

/// Standalone function mock conforming to [`super::interface_ops::EvaluateCryptoPrimitiveFn`].
pub fn mock_evaluate_crypto_primitive(
    _deps: &EvaluateCryptoPrimitiveDeps,
    _params: EvaluateCryptoPrimitiveParams,
    payload: EvaluateCryptoPrimitivePayload<'_>,
) -> EvaluateCryptoPrimitiveReturn {
    let out = match payload {
        EvaluateCryptoPrimitivePayload::Sha512(_)
        | EvaluateCryptoPrimitivePayload::Shake256Digest(_)
        | EvaluateCryptoPrimitivePayload::Cshake256Digest(_) => {
            EvaluateCryptoPrimitiveSuccessReturn::Digested64(build_digest64(Default::default()))
        }
        EvaluateCryptoPrimitivePayload::Shake256Stream(op) => match op.output_target {
            SpongeOutputTarget::PublicBytes { output_byte_length } => {
                EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(vec![
                    DEFAULT_DIGEST_FILL_BYTE;
                    output_byte_length
                ])
            }
            SpongeOutputTarget::SecretWrapped { output_secret_form } => {
                EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(
                    ct_boundary_wrappers::secret_wrapper::build_secret_wrapper(
                        ct_boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(output_secret_form),
                            secret_bytes: None,
                        },
                    ),
                )
            }
        },
        EvaluateCryptoPrimitivePayload::Cshake256Stream(op) => match op.output_target {
            SpongeOutputTarget::PublicBytes { output_byte_length } => {
                EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(vec![
                    DEFAULT_DIGEST_FILL_BYTE;
                    output_byte_length
                ])
            }
            SpongeOutputTarget::SecretWrapped { output_secret_form } => {
                EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(
                    ct_boundary_wrappers::secret_wrapper::build_secret_wrapper(
                        ct_boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(output_secret_form),
                            secret_bytes: None,
                        },
                    ),
                )
            }
        },
        EvaluateCryptoPrimitivePayload::Kmac256SingleKey(op) => match op.output_target {
            SpongeOutputTarget::PublicBytes { output_byte_length } => {
                EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(vec![
                    DEFAULT_DIGEST_FILL_BYTE;
                    output_byte_length
                ])
            }
            SpongeOutputTarget::SecretWrapped { output_secret_form } => {
                EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(
                    ct_boundary_wrappers::secret_wrapper::build_secret_wrapper(
                        ct_boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(output_secret_form),
                            secret_bytes: None,
                        },
                    ),
                )
            }
        },
        EvaluateCryptoPrimitivePayload::Kmac256DualPrf(op) => match op.output_target {
            SpongeOutputTarget::PublicBytes { output_byte_length } => {
                EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(vec![
                    DEFAULT_DIGEST_FILL_BYTE;
                    output_byte_length
                ])
            }
            SpongeOutputTarget::SecretWrapped { output_secret_form } => {
                EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(
                    ct_boundary_wrappers::secret_wrapper::build_secret_wrapper(
                        ct_boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(output_secret_form),
                            secret_bytes: None,
                        },
                    ),
                )
            }
        },
        EvaluateCryptoPrimitivePayload::DeriveCommitment(op) => {
            EvaluateCryptoPrimitiveSuccessReturn::DerivedCommitment(build_key_commitment64(
                KeyCommitment64ConstructorParamsOverrides {
                    scheme_id: Some(op.scheme_id),
                    bytes: None,
                },
            ))
        }
        EvaluateCryptoPrimitivePayload::VerifyCommitment(_) => {
            EvaluateCryptoPrimitiveSuccessReturn::VerifiedCommitment
        }
        EvaluateCryptoPrimitivePayload::CompareConstantTime(_) => {
            EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(true)
        }
    };
    Ok(out)
}
