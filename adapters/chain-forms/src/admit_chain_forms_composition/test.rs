#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::admit_chain_forms_composition;
use super::interface::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionFn, AdmitChainFormsCompositionParams,
    AdmitChainFormsCompositionPayload, AdmitChainFormsCompositionReturn,
    AdmitChainFormsCompositionSuccessReturn,
};
use super::mock::{
    AdmitChainFormsCompositionDepsOverrides, AdmitChainFormsCompositionParamsOverrides,
    AdmitChainFormsCompositionPayloadOverrides, AdmitChainFormsCompositionSuccessReturnOverrides,
    build_admit_chain_forms_composition_deps, build_admit_chain_forms_composition_params,
    build_admit_chain_forms_composition_payload,
    build_admit_chain_forms_composition_success_return,
};
use crate::factory::provides::{ChainFormsConcrete, ChainFormsIdentifier};
use encoding::EncodingConcrete;

/// Contract: the member `ChainFormsConcrete::Evm` with `required_forms`
///   `ChainFormsIdentifier::EvmV1` and `encoder` `EncodingConcrete::Abi`, whose
///   declarations the handles return agreeing on both provisions, maps to
///   `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Arrange: the params built with `concrete` `Evm`, `required_forms` `EvmV1`,
///   and `encoder` `Abi`; the deps and payload built with no override.
/// Act:     `admit_chain_forms_composition` over the member `Evm`.
/// Assert:  the result equals `Ok` holding the built fieldless success return.
#[test]
fn the_declared_member_is_admitted_against_its_required_forms_and_encoder() {
    // Arrange
    let deps: AdmitChainFormsCompositionDeps = build_admit_chain_forms_composition_deps(
        AdmitChainFormsCompositionDepsOverrides::default(),
    );
    let params: AdmitChainFormsCompositionParams =
        build_admit_chain_forms_composition_params(AdmitChainFormsCompositionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
            required_forms: Some(ChainFormsIdentifier::EvmV1),
            encoder: Some(EncodingConcrete::Abi),
        });
    let payload: AdmitChainFormsCompositionPayload =
        build_admit_chain_forms_composition_payload(AdmitChainFormsCompositionPayloadOverrides);

    // Act
    let function: AdmitChainFormsCompositionFn = admit_chain_forms_composition;
    let result: AdmitChainFormsCompositionReturn = function(&deps, params, payload);

    // Assert
    let expected: AdmitChainFormsCompositionSuccessReturn =
        build_admit_chain_forms_composition_success_return(
            AdmitChainFormsCompositionSuccessReturnOverrides,
        );
    assert_eq!(result, Ok(expected));
}
// the_declared_member_is_admitted_against_its_required_forms_and_encoder

/// Contract: the member `ChainFormsConcrete::Mock` with `required_forms`
///   `ChainFormsIdentifier::EvmV1` — the identifier the mock member's
///   declaration lists — and `encoder` `EncodingConcrete::Abi` or
///   `EncodingConcrete::Mock`, whose declaration carries the encoding
///   identifier the mock declaration requires, maps to
///   `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Arrange: the params built with `concrete` `Mock`, `required_forms` `EvmV1`,
///   and `encoder` first `Abi` then `Mock`; the deps and payload built with no
///   override.
/// Act:     `admit_chain_forms_composition` over each encoder.
/// Assert:  each result equals `Ok` holding the built fieldless success return.
#[test]
fn the_mock_member_is_admitted_against_its_required_forms_and_encoder() {
    for encoder in [EncodingConcrete::Abi, EncodingConcrete::Mock] {
        // Arrange
        let deps: AdmitChainFormsCompositionDeps = build_admit_chain_forms_composition_deps(
            AdmitChainFormsCompositionDepsOverrides::default(),
        );
        let params: AdmitChainFormsCompositionParams =
            build_admit_chain_forms_composition_params(AdmitChainFormsCompositionParamsOverrides {
                concrete: Some(ChainFormsConcrete::Mock),
                required_forms: Some(ChainFormsIdentifier::EvmV1),
                encoder: Some(encoder),
            });
        let payload: AdmitChainFormsCompositionPayload =
            build_admit_chain_forms_composition_payload(AdmitChainFormsCompositionPayloadOverrides);

        // Act
        let function: AdmitChainFormsCompositionFn = admit_chain_forms_composition;
        let result: AdmitChainFormsCompositionReturn = function(&deps, params, payload);

        // Assert
        let expected: AdmitChainFormsCompositionSuccessReturn =
            build_admit_chain_forms_composition_success_return(
                AdmitChainFormsCompositionSuccessReturnOverrides,
            );
        assert_eq!(result, Ok(expected));
    }
}
// the_mock_member_is_admitted_against_its_required_forms_and_encoder
