//! `#[cfg(any(test, feature = "test-support"))]` precompile builders, fuzz regression fixtures, and standalone mocks for [`super`].

use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::bn254_arkworks::{
    Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES,
    EncodePointParams, GroupConstantParams, GroupConstantPayload, GroupInspectPayload,
    IPairingCapability, SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat,
};

use super::interface::{BaseAbiFunctionKind, BasePairingPrecompileKind, RIP7212_P256_INPUT_BYTES};
use super::interface_codecs::{
    BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload, BaseAbiDecodeReturn,
    BaseAbiEncodeDeps, BaseAbiEncodeParams, BaseAbiEncodePayload, BaseAbiEncodeReturn,
    BaseAbiFuzzRegressionCase, BasePrecompileCodecDeps, BasePrecompileDecodeParams,
    BasePrecompileDecodePayload, BasePrecompileDecodeReturn, BasePrecompileEncodeParams,
    BasePrecompileEncodePayload, BasePrecompileEncodeReturn, Bls12G1MsmTerm, Bls12G2MsmTerm,
    Bls12PairingPair, Bn254PairingPair, DecodedBaseContractReturn, DecodedBasePrecompileReturn,
    EncodedBaseContractCall, EncodedBasePrecompileCall, Rip7212P256AttestationInput,
};
use super::mock::{BaseBooleanAckViewOverrides, build_base_boolean_ack_view};

/// Returns canonical `128`-byte `EIP-2537` `BLS12-381` `G1` generator bytes.
#[must_use]
pub fn sample_bls12_g1_evm_bytes() -> [u8; BLS12_381_G1_EVM_BYTES] {
    let mut out = [0_u8; BLS12_381_G1_EVM_BYTES];
    if let Ok(cap) = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams) {
        let g1 = cap.g1_generator(GroupConstantParams, GroupConstantPayload);
        let enc = cap.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &g1 },
        );
        if enc.bytes.len() == BLS12_381_G1_EVM_BYTES {
            out.copy_from_slice(&enc.bytes);
        }
    }
    out
}

/// Returns canonical `256`-byte `EIP-2537` `BLS12-381` `G2` generator bytes.
#[must_use]
pub fn sample_bls12_g2_evm_bytes() -> [u8; BLS12_381_G2_EVM_BYTES] {
    let mut out = [0_u8; BLS12_381_G2_EVM_BYTES];
    if let Ok(cap) = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams) {
        let g2 = cap.g2_generator(GroupConstantParams, GroupConstantPayload);
        let enc = cap.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &g2 },
        );
        if enc.bytes.len() == BLS12_381_G2_EVM_BYTES {
            out.copy_from_slice(&enc.bytes);
        }
    }
    out
}

/// Returns canonical `64`-byte `EIP-196` `BN254` `G1` generator bytes.
#[must_use]
pub fn sample_bn254_g1_evm_bytes() -> [u8; BN254_G1_EVM_BYTES] {
    let mut out = [0_u8; BN254_G1_EVM_BYTES];
    if let Ok(cap) =
        Bn254ArkworksPairingCapability::try_new(Bn254ArkworksPairingCapabilityConstructorParams)
    {
        let g1 = cap.g1_generator(GroupConstantParams, GroupConstantPayload);
        let enc = cap.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &g1 },
        );
        if enc.bytes.len() == BN254_G1_EVM_BYTES {
            out.copy_from_slice(&enc.bytes);
        }
    }
    out
}

/// Returns canonical `128`-byte `EIP-197` `BN254` `G2` generator bytes.
#[must_use]
pub fn sample_bn254_g2_evm_bytes() -> [u8; BN254_G2_EVM_BYTES] {
    let mut out = [0_u8; BN254_G2_EVM_BYTES];
    if let Ok(cap) =
        Bn254ArkworksPairingCapability::try_new(Bn254ArkworksPairingCapabilityConstructorParams)
    {
        let g2 = cap.g2_generator(GroupConstantParams, GroupConstantPayload);
        let enc = cap.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &g2 },
        );
        if enc.bytes.len() == BN254_G2_EVM_BYTES {
            out.copy_from_slice(&enc.bytes);
        }
    }
    out
}

/// Returns a canonical `32`-byte nonzero scalar (`0x00..0x07`).
#[must_use]
pub const fn sample_canonical_scalar_bytes() -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut scalar = [0_u8; SCALAR_CANONICAL_BYTES];
    scalar[31] = 7_u8;
    scalar
}

/// Overrides for [`Rip7212P256AttestationInput`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rip7212P256AttestationInputOverrides {
    /// Optional message hash override.
    pub message_hash: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional `r` scalar override.
    pub r: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional `s` scalar override.
    pub s: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional `x` coordinate override.
    pub public_key_x: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional `y` coordinate override.
    pub public_key_y: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

/// Builds a valid [`Rip7212P256AttestationInput`].
#[must_use]
pub fn build_rip7212_p256_attestation_input(
    overrides: Rip7212P256AttestationInputOverrides,
) -> Rip7212P256AttestationInput {
    let mut msg = [0_u8; SCALAR_CANONICAL_BYTES];
    msg[31] = 0x11_u8;
    let mut r = [0_u8; SCALAR_CANONICAL_BYTES];
    r[31] = 0x22_u8;
    let mut s = [0_u8; SCALAR_CANONICAL_BYTES];
    s[31] = 0x33_u8;
    let mut x = [0_u8; SCALAR_CANONICAL_BYTES];
    x[31] = 0x44_u8;
    let mut y = [0_u8; SCALAR_CANONICAL_BYTES];
    y[31] = 0x55_u8;
    Rip7212P256AttestationInput {
        message_hash: overrides.message_hash.unwrap_or(msg),
        r: overrides.r.unwrap_or(r),
        s: overrides.s.unwrap_or(s),
        public_key_x: overrides.public_key_x.unwrap_or(x),
        public_key_y: overrides.public_key_y.unwrap_or(y),
    }
}

/// Overrides for [`BasePrecompileCodecDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BasePrecompileCodecDepsOverrides {}

/// Builds [`BasePrecompileCodecDeps`].
#[must_use]
pub const fn build_base_precompile_codec_deps(
    _overrides: BasePrecompileCodecDepsOverrides,
) -> BasePrecompileCodecDeps {
    BasePrecompileCodecDeps {}
}

/// Overrides for [`BasePrecompileEncodeParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BasePrecompileEncodeParamsOverrides {
    /// Optional precompile kind override.
    pub kind: Option<BasePairingPrecompileKind>,
}

/// Builds [`BasePrecompileEncodeParams`].
#[must_use]
pub fn build_base_precompile_encode_params(
    overrides: BasePrecompileEncodeParamsOverrides,
) -> BasePrecompileEncodeParams {
    BasePrecompileEncodeParams {
        kind: overrides
            .kind
            .unwrap_or(BasePairingPrecompileKind::Eip2537Bls12G1Add),
    }
}

/// Overrides for [`BasePrecompileDecodeParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BasePrecompileDecodeParamsOverrides {
    /// Optional precompile kind override.
    pub kind: Option<BasePairingPrecompileKind>,
}

/// Builds [`BasePrecompileDecodeParams`].
#[must_use]
pub fn build_base_precompile_decode_params(
    overrides: BasePrecompileDecodeParamsOverrides,
) -> BasePrecompileDecodeParams {
    BasePrecompileDecodeParams {
        kind: overrides
            .kind
            .unwrap_or(BasePairingPrecompileKind::Eip2537Bls12PairingCheck),
    }
}

/// Overrides for [`BasePrecompileDecodePayload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BasePrecompileDecodePayloadOverrides {
    /// Optional raw output bytes override.
    pub raw_output_bytes: Option<Vec<u8>>,
}

/// Builds [`BasePrecompileDecodePayload`].
#[must_use]
pub fn build_base_precompile_decode_payload(
    overrides: BasePrecompileDecodePayloadOverrides,
) -> BasePrecompileDecodePayload {
    let mut valid_bool = vec![0_u8; 32];
    valid_bool[31] = 1_u8;
    BasePrecompileDecodePayload {
        raw_output_bytes: overrides.raw_output_bytes.unwrap_or(valid_bool),
    }
}

/// Builds a valid [`BasePrecompileEncodePayload`] matching `kind`.
#[must_use]
pub fn build_base_precompile_encode_payload_for_kind(
    kind: BasePairingPrecompileKind,
) -> BasePrecompileEncodePayload {
    let bls_g1 = sample_bls12_g1_evm_bytes();
    let bls_g2 = sample_bls12_g2_evm_bytes();
    let bn_g1 = sample_bn254_g1_evm_bytes();
    let bn_g2 = sample_bn254_g2_evm_bytes();
    let scalar = sample_canonical_scalar_bytes();
    match kind {
        BasePairingPrecompileKind::Eip2537Bls12G1Add => BasePrecompileEncodePayload::Bls12G1Add {
            lhs: bls_g1,
            rhs: bls_g1,
        },
        BasePairingPrecompileKind::Eip2537Bls12G1Msm => BasePrecompileEncodePayload::Bls12G1Msm {
            terms: vec![Bls12G1MsmTerm {
                point: bls_g1,
                scalar,
            }],
        },
        BasePairingPrecompileKind::Eip2537Bls12G2Add => BasePrecompileEncodePayload::Bls12G2Add {
            lhs: Box::new(bls_g2),
            rhs: Box::new(bls_g2),
        },
        BasePairingPrecompileKind::Eip2537Bls12G2Msm => BasePrecompileEncodePayload::Bls12G2Msm {
            terms: vec![Bls12G2MsmTerm {
                point: bls_g2,
                scalar,
            }],
        },
        BasePairingPrecompileKind::Eip2537Bls12PairingCheck => {
            BasePrecompileEncodePayload::Bls12PairingCheck {
                pairs: vec![Bls12PairingPair {
                    g1: bls_g1,
                    g2: bls_g2,
                }],
            }
        }
        BasePairingPrecompileKind::Eip196Bn254G1Add => BasePrecompileEncodePayload::Bn254G1Add {
            lhs: bn_g1,
            rhs: bn_g1,
        },
        BasePairingPrecompileKind::Eip196Bn254G1Mul => BasePrecompileEncodePayload::Bn254G1Mul {
            point: bn_g1,
            scalar,
        },
        BasePairingPrecompileKind::Eip197Bn254PairingCheck => {
            BasePrecompileEncodePayload::Bn254PairingCheck {
                pairs: vec![Bn254PairingPair {
                    g1: bn_g1,
                    g2: bn_g2,
                }],
            }
        }
        BasePairingPrecompileKind::Rip7212P256Verify => {
            BasePrecompileEncodePayload::Rip7212P256Verify(build_rip7212_p256_attestation_input(
                Rip7212P256AttestationInputOverrides::default(),
            ))
        }
    }
}

/// Overrides for [`BaseAbiFuzzRegressionCase`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiFuzzRegressionCaseOverrides {
    /// Optional function override.
    pub function: Option<BaseAbiFunctionKind>,
    /// Optional precompile override.
    pub precompile: Option<Option<BasePairingPrecompileKind>>,
    /// Optional raw untrusted wire input override.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`BaseAbiFuzzRegressionCase`].
#[must_use]
pub fn build_base_abi_fuzz_regression_case(
    overrides: BaseAbiFuzzRegressionCaseOverrides,
) -> BaseAbiFuzzRegressionCase {
    BaseAbiFuzzRegressionCase {
        function: overrides
            .function
            .unwrap_or(BaseAbiFunctionKind::ReadDeploymentView),
        precompile: overrides.precompile.unwrap_or(None),
        raw_input: overrides.raw_input.unwrap_or_else(|| vec![0xFF_u8; 31]),
    }
}

/// Returns persisted fail-closed fuzz regression fixtures replayed by unit tests and `fuzz/fuzz_targets/abi_bindings.rs`.
#[must_use]
pub fn base_abi_fuzz_regression_cases() -> Vec<BaseAbiFuzzRegressionCase> {
    let mut non_canonical_bool = vec![0_u8; 32];
    non_canonical_bool[31] = 2_u8;
    let mut dirty_pad_bool = vec![0_u8; 32];
    dirty_pad_bool[0] = 1_u8;
    dirty_pad_bool[31] = 1_u8;
    vec![
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            precompile: Some(None),
            raw_input: Some(Vec::new()),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::VerifyP256Attestation),
            precompile: Some(None),
            raw_input: Some(non_canonical_bool.clone()),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadEntitlementState),
            precompile: Some(None),
            raw_input: Some(vec![0_u8; 31]),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            precompile: Some(Some(BasePairingPrecompileKind::Eip2537Bls12PairingCheck)),
            raw_input: Some(dirty_pad_bool),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::VerifyP256Attestation),
            precompile: Some(Some(BasePairingPrecompileKind::Rip7212P256Verify)),
            raw_input: Some(non_canonical_bool),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            precompile: Some(Some(BasePairingPrecompileKind::Eip2537Bls12G1Add)),
            raw_input: Some(vec![0xFF_u8; BLS12_381_G1_EVM_BYTES]),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            precompile: Some(Some(BasePairingPrecompileKind::Eip196Bn254G1Add)),
            raw_input: Some(vec![0xFF_u8; BN254_G1_EVM_BYTES]),
        }),
        build_base_abi_fuzz_regression_case(BaseAbiFuzzRegressionCaseOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            precompile: Some(Some(BasePairingPrecompileKind::Eip2537Bls12G2Add)),
            raw_input: Some(vec![0x01_u8; RIP7212_P256_INPUT_BYTES]),
        }),
    ]
}

/// Standalone mock implementation of [`super::EncodeBaseContractCallFn`].
pub fn mock_encode_base_contract_call(
    _deps: &BaseAbiEncodeDeps,
    params: BaseAbiEncodeParams,
    _payload: BaseAbiEncodePayload,
) -> BaseAbiEncodeReturn {
    let selector = params.function.selector();
    let mut calldata = Vec::with_capacity(36);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&[0_u8; 32]);
    Ok(EncodedBaseContractCall {
        contract: params.function.contract(),
        function: params.function,
        selector,
        calldata,
    })
}

/// Standalone mock implementation of [`super::DecodeBaseContractReturnFn`].
pub fn mock_decode_base_contract_return(
    _deps: &BaseAbiDecodeDeps,
    _params: BaseAbiDecodeParams,
    _payload: BaseAbiDecodePayload,
) -> BaseAbiDecodeReturn {
    Ok(DecodedBaseContractReturn::BooleanAckView(
        build_base_boolean_ack_view(BaseBooleanAckViewOverrides::default()),
    ))
}

/// Standalone mock implementation of [`super::EncodeBasePrecompileCallFn`].
pub fn mock_encode_base_precompile_call(
    _deps: &BasePrecompileCodecDeps,
    params: BasePrecompileEncodeParams,
    _payload: BasePrecompileEncodePayload,
) -> BasePrecompileEncodeReturn {
    Ok(EncodedBasePrecompileCall {
        kind: params.kind,
        precompile_address: params.kind.precompile_address(),
        input_bytes: vec![0_u8; 32],
    })
}

/// Standalone mock implementation of [`super::DecodeBasePrecompileReturnFn`].
pub fn mock_decode_base_precompile_return(
    _deps: &BasePrecompileCodecDeps,
    params: BasePrecompileDecodeParams,
    _payload: BasePrecompileDecodePayload,
) -> BasePrecompileDecodeReturn {
    let view = match params.kind {
        BasePairingPrecompileKind::Eip2537Bls12G1Add
        | BasePairingPrecompileKind::Eip2537Bls12G1Msm => {
            DecodedBasePrecompileReturn::Bls12G1Point(sample_bls12_g1_evm_bytes())
        }
        BasePairingPrecompileKind::Eip2537Bls12G2Add
        | BasePairingPrecompileKind::Eip2537Bls12G2Msm => {
            DecodedBasePrecompileReturn::Bls12G2Point(sample_bls12_g2_evm_bytes())
        }
        BasePairingPrecompileKind::Eip196Bn254G1Add
        | BasePairingPrecompileKind::Eip196Bn254G1Mul => {
            DecodedBasePrecompileReturn::Bn254G1Point(sample_bn254_g1_evm_bytes())
        }
        BasePairingPrecompileKind::Eip2537Bls12PairingCheck
        | BasePairingPrecompileKind::Eip197Bn254PairingCheck => {
            DecodedBasePrecompileReturn::PairingCheckValid(true)
        }
        BasePairingPrecompileKind::Rip7212P256Verify => {
            DecodedBasePrecompileReturn::Rip7212AttestationValid(true)
        }
    };
    Ok(view)
}
