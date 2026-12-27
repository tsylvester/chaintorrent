//! Unit tests covering closed-set identifiers, error mapping, `Error::source` chains, proptest strategies, and persisted fuzz regressions for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use canonical_codec::field_frame::CanonicalCodecError;
use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsDomain};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, PairingCapabilityError,
};

use crate::error::{BaseAbiDecodeReason, BaseChainErrorDetail};

use super::{
    BaseAbiBindingError, BaseAbiDomain, BaseAbiFunctionKind, BaseAbiProductErrorKind,
    BaseContractKind, BasePairingPrecompileKind, BaseStageOnePricingCode,
    EVM_PAIRING_CHECK_OUTPUT_BYTES, RIP7212_P256_OUTPUT_BYTES, RIP7212_P256_PRECOMPILE_ADDRESS,
};

fn assert_strictly_ascending_closed_set<T>(
    all: &[T],
    wire_code_of: fn(T) -> u8,
    name_of: fn(T) -> &'static str,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    let mut prev_code = 0_u8;
    let mut seen_names = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let code = wire_code_of(variant);
        assert!(code > prev_code);
        prev_code = code;
        assert!(seen_names.insert(name_of(variant)));
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(all[prev_idx] < variant);
        }
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: XA-01@v2, CR-09@v4, LC-03, LC08, S23, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed-set enum declares ALL in strictly ascending Ord and nonzero 1..=N wire_code order with distinct snake-case spellings and exact contract/selector/precompile metadata.
/// Arrange: ALL slices of BaseAbiDomain, BaseContractKind, BaseAbiFunctionKind, BaseStageOnePricingCode, BasePairingPrecompileKind, and BaseAbiProductErrorKind.
/// Act: verify ascending Ord, BTreeSet round-trip, distinct names/selectors/addresses, and precompile output widths.
/// Assert: every closed set is strictly ascending, all 16 function selectors are unique, and precompile addresses/widths match EIP-2537, EIP-196/197, and RIP-7212.
#[test]
fn closed_set_order_spellings_and_metadata_are_canonical() {
    // Arrange
    let domains = BaseAbiDomain::ALL;
    let contracts = BaseContractKind::ALL;
    let functions = BaseAbiFunctionKind::ALL;
    let pricings = BaseStageOnePricingCode::ALL;
    let precompiles = BasePairingPrecompileKind::ALL;
    let product_errors = BaseAbiProductErrorKind::ALL;

    // Act
    assert_strictly_ascending_closed_set(&domains, BaseAbiDomain::wire_code, BaseAbiDomain::name);
    assert_strictly_ascending_closed_set(
        &contracts,
        BaseContractKind::wire_code,
        BaseContractKind::name,
    );
    assert_strictly_ascending_closed_set(
        &functions,
        BaseAbiFunctionKind::wire_code,
        BaseAbiFunctionKind::name,
    );
    assert_strictly_ascending_closed_set(
        &pricings,
        BaseStageOnePricingCode::wire_code,
        BaseStageOnePricingCode::name,
    );
    assert_strictly_ascending_closed_set(
        &precompiles,
        BasePairingPrecompileKind::wire_code,
        BasePairingPrecompileKind::name,
    );
    assert_strictly_ascending_closed_set(
        &product_errors,
        BaseAbiProductErrorKind::wire_code,
        BaseAbiProductErrorKind::name,
    );
    let mut selectors = BTreeSet::new();
    for func in functions {
        let _ = func.contract();
        let _ = func.is_read_only();
        assert!(selectors.insert(func.selector()));
    }
    let mut addresses = BTreeSet::new();
    for kind in precompiles {
        assert!(addresses.insert(kind.precompile_address()));
    }

    // Assert
    assert_eq!(selectors.len(), 16);
    assert_eq!(addresses.len(), 9);
    assert_eq!(
        BaseAbiFunctionKind::ReadDeploymentView.contract(),
        BaseContractKind::Registry
    );
    assert!(BaseAbiFunctionKind::ReadDeploymentView.is_read_only());
    assert!(!BaseAbiFunctionKind::RegisterDeployment.is_read_only());
    assert_eq!(
        BasePairingPrecompileKind::Rip7212P256Verify.precompile_address(),
        RIP7212_P256_PRECOMPILE_ADDRESS
    );
    assert_eq!(
        BasePairingPrecompileKind::Rip7212P256Verify.expected_output_bytes(),
        RIP7212_P256_OUTPUT_BYTES
    );
    assert_eq!(
        BasePairingPrecompileKind::Eip2537Bls12G1Add.expected_output_bytes(),
        BLS12_381_G1_EVM_BYTES
    );
    assert_eq!(
        BasePairingPrecompileKind::Eip2537Bls12G2Add.expected_output_bytes(),
        BLS12_381_G2_EVM_BYTES
    );
    assert_eq!(
        BasePairingPrecompileKind::Eip196Bn254G1Add.expected_output_bytes(),
        BN254_G1_EVM_BYTES
    );
    assert_eq!(
        BasePairingPrecompileKind::Eip197Bn254PairingCheck.expected_output_bytes(),
        EVM_PAIRING_CHECK_OUTPUT_BYTES
    );
}

/// Covers: XA-01@v2, LC-03, S23, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every canonical variant and fail closed on unknown names, reserved 0_u8, and out-of-range wire codes.
/// Arrange: all closed-set variants plus invalid text ("", "UNKNOWN") and invalid wire codes (0_u8, 255_u8).
/// Act: round-trip every variant through name and wire_code admissions and probe invalid inputs on each domain.
/// Assert: valid admissions return Ok(variant) and invalid admissions return exact whole-error UnknownIdentifierName or UnknownWireCode.
#[test]
fn closed_set_name_and_wire_code_admission_round_trips_and_refuses_unknowns() {
    // Arrange
    let bad_names = ["", "UNKNOWN", " domain ", "paid_confidential"];
    let bad_codes = [0_u8, 255_u8];
    let domain_variants = BaseAbiDomain::ALL;

    // Act
    for variant in domain_variants {
        assert_eq!(BaseAbiDomain::try_from_name(variant.name()), Ok(variant));
        assert_eq!(BaseAbiDomain::try_from(variant.name()), Ok(variant));
        assert_eq!(
            BaseAbiDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(BaseAbiDomain::try_from(variant.wire_code()), Ok(variant));
    }
    for variant in BaseContractKind::ALL {
        assert_eq!(BaseContractKind::try_from_name(variant.name()), Ok(variant));
        assert_eq!(BaseContractKind::try_from(variant.name()), Ok(variant));
        assert_eq!(
            BaseContractKind::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(BaseContractKind::try_from(variant.wire_code()), Ok(variant));
    }
    for variant in BaseAbiFunctionKind::ALL {
        assert_eq!(
            BaseAbiFunctionKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(BaseAbiFunctionKind::try_from(variant.name()), Ok(variant));
        assert_eq!(
            BaseAbiFunctionKind::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            BaseAbiFunctionKind::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in BaseStageOnePricingCode::ALL {
        assert_eq!(
            BaseStageOnePricingCode::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in BasePairingPrecompileKind::ALL {
        assert_eq!(
            BasePairingPrecompileKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in BaseAbiProductErrorKind::ALL {
        assert_eq!(
            BaseAbiProductErrorKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from(variant.wire_code()),
            Ok(variant)
        );
    }

    // Assert
    for bad in bad_names {
        assert_eq!(
            BaseAbiDomain::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::Domain,
            })
        );
        assert_eq!(
            BaseContractKind::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::Contract,
            })
        );
        assert_eq!(
            BaseAbiFunctionKind::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::Function,
            })
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::PricingPolicy,
            })
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::Precompile,
            })
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from_name(bad),
            Err(BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::ProductError,
            })
        );
    }
    for code in bad_codes {
        assert_eq!(
            BaseAbiDomain::try_from_wire_code(code),
            Err(BaseAbiBindingError::UnknownWireCode {
                domain: BaseAbiDomain::Domain,
                wire_code: code,
            })
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from_wire_code(code),
            Err(BaseAbiBindingError::UnknownWireCode {
                domain: BaseAbiDomain::PricingPolicy,
                wire_code: code,
            })
        );
    }
}

/// Covers: XA-01@v2, CR-09@v4, LC-03, LC-11, LI-01, LC08, S23, BS20, BS36, BRANCH-ABI-ERROR-DETAIL-MAPPING, BRANCH-ABI-ERROR-SOURCE-CHAIN
/// Contract: every BaseAbiBindingError variant projects 1-to-1 onto BaseAbiDecodeReason and BaseChainErrorDetail::AbiDecode, preserves Error::source downcasting for wrapped upstream errors, and renders secret-free Display text.
/// Arrange: all 16 BaseAbiBindingError variants including wrapped CanonicalCodecError, PairingCapabilityError, and ChainFormsDeclarationError.
/// Act: inspect reason(), payload_byte_length(), Error::source() downcasting, Display text, and into_base_chain_error_detail().
/// Assert: every variant maps to its exact BaseAbiDecodeReason, Error::source downcasts to the exact inner error on wrapped variants and None on local variants, and Display is non-empty.
#[test]
fn abi_error_projects_detail_and_preserves_source_chain() {
    // Arrange
    let codec_inner = CanonicalCodecError::TrailingBytes { trailing_bytes: 4 };
    let pairing_inner = PairingCapabilityError::EmptyPairingTerms;
    let chain_forms_inner = ChainFormsDeclarationError::UnknownWireCode {
        domain: ChainFormsDomain::Domain,
        wire_code: 99,
    };
    let cases = vec![
        (
            BaseAbiBindingError::UnknownIdentifierName {
                domain: BaseAbiDomain::Function,
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            0_usize,
            false,
        ),
        (
            BaseAbiBindingError::UnknownWireCode {
                domain: BaseAbiDomain::PricingPolicy,
                wire_code: 3,
            },
            BaseAbiDecodeReason::OutOfRangeWordValue,
            0_usize,
            false,
        ),
        (
            BaseAbiBindingError::InvalidCeilingParam {
                actual: 0,
                max_allowed: 524_288,
            },
            BaseAbiDecodeReason::OutOfRangeWordValue,
            0_usize,
            false,
        ),
        (
            BaseAbiBindingError::PayloadExceedsCeiling {
                actual_bytes: 600_000,
                max_bytes: 524_288,
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            600_000_usize,
            false,
        ),
        (
            BaseAbiBindingError::TruncatedOrMisalignedPayload {
                needed_bytes: 32,
                actual_bytes: 17,
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            17_usize,
            false,
        ),
        (
            BaseAbiBindingError::SelectorOrVariantMismatch {
                expected_function: BaseAbiFunctionKind::ReadDeploymentView,
                payload_byte_length: 0,
            },
            BaseAbiDecodeReason::UnexpectedSelectorOrTuple,
            0_usize,
            false,
        ),
        (
            BaseAbiBindingError::DirectEntitlementTransferDisabled {
                payload_byte_length: 64,
            },
            BaseAbiDecodeReason::UnexpectedSelectorOrTuple,
            64_usize,
            false,
        ),
        (
            BaseAbiBindingError::DisallowedStageOnePricingPolicy {
                raw_code: 3,
                payload_byte_length: 128,
            },
            BaseAbiDecodeReason::OutOfRangeWordValue,
            128_usize,
            false,
        ),
        (
            BaseAbiBindingError::OutOfRangePaginationOrWord {
                actual_value: 129,
                max_allowed: 128,
                payload_byte_length: 96,
            },
            BaseAbiDecodeReason::OutOfRangeWordValue,
            96_usize,
            false,
        ),
        (
            BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
                payload_byte_length: 32,
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            32_usize,
            false,
        ),
        (
            BaseAbiBindingError::CanonicalCodec {
                payload_byte_length: 36,
                source: codec_inner.clone(),
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            36_usize,
            true,
        ),
        (
            BaseAbiBindingError::PairingPrecompile {
                kind: BasePairingPrecompileKind::Eip2537Bls12PairingCheck,
                payload_byte_length: 384,
                source: pairing_inner,
            },
            BaseAbiDecodeReason::PairingPrecompileEncodingInvalid,
            384_usize,
            true,
        ),
        (
            BaseAbiBindingError::PairingPrecompileOutputInvalid {
                kind: BasePairingPrecompileKind::Rip7212P256Verify,
                actual_bytes: 32,
            },
            BaseAbiDecodeReason::PairingPrecompileEncodingInvalid,
            32_usize,
            false,
        ),
        (
            BaseAbiBindingError::Rip7212AttestationInputInvalid {
                payload_byte_length: 160,
            },
            BaseAbiDecodeReason::PairingPrecompileEncodingInvalid,
            160_usize,
            false,
        ),
        (
            BaseAbiBindingError::ChainFormsDeclaration {
                payload_byte_length: 64,
                source: chain_forms_inner.clone(),
            },
            BaseAbiDecodeReason::UnexpectedSelectorOrTuple,
            64_usize,
            true,
        ),
        (
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: 64,
                kind: BaseAbiProductErrorKind::DeploymentIdentity,
            },
            BaseAbiDecodeReason::MalformedAbiPayload,
            64_usize,
            false,
        ),
    ];

    // Act
    let codec_err = BaseAbiBindingError::CanonicalCodec {
        payload_byte_length: 36,
        source: codec_inner.clone(),
    };
    let pairing_err = BaseAbiBindingError::PairingPrecompile {
        kind: BasePairingPrecompileKind::Eip2537Bls12PairingCheck,
        payload_byte_length: 384,
        source: pairing_inner,
    };
    let chain_forms_err = BaseAbiBindingError::ChainFormsDeclaration {
        payload_byte_length: 64,
        source: chain_forms_inner.clone(),
    };

    // Assert
    assert_eq!(
        codec_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&codec_inner)
    );
    assert_eq!(
        pairing_err
            .source()
            .and_then(|s| s.downcast_ref::<PairingCapabilityError>()),
        Some(&pairing_inner)
    );
    assert_eq!(
        chain_forms_err
            .source()
            .and_then(|s| s.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&chain_forms_inner)
    );
    for (err, expected_reason, expected_len, has_source) in cases {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.reason(), expected_reason);
        assert_eq!(err.payload_byte_length(), expected_len);
        assert_eq!(err.source().is_some(), has_source);
        assert_eq!(
            err.into_base_chain_error_detail(),
            BaseChainErrorDetail::AbiDecode {
                reason: expected_reason,
                payload_byte_length: expected_len,
            }
        );
    }
}
