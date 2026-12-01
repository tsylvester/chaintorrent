#![cfg(feature = "mocks")]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ADMIT_CHAIN_FORMS_SELECTION_DEPS,
    AdmitChainFormsCompositionParams, AdmitChainFormsCompositionPayload,
    AdmitChainFormsCompositionSuccessReturn, AdmitChainFormsSelectionParams, CHAIN_FORMS_CONCRETES,
    ChainFormsConcrete, ChainFormsIdentifier, admit_chain_forms_composition,
    admit_chain_forms_selection,
};
use encoding::{
    ENCODING_CONCRETES, EncodingConcrete, EncodingIdentifier,
    LookupEncodingDeclarationParamsOverrides, build_lookup_encoding_declaration_deps,
    build_lookup_encoding_declaration_params, build_lookup_encoding_declaration_payload,
    lookup_encoding_declaration,
};

/// Contract: own entry
///   `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`
///   as observed from outside: for each member of `CHAIN_FORMS_CONCRETES`,
///   composition over `required_forms` `ChainFormsIdentifier::EvmV1` and each
///   encoder member of `ENCODING_CONCRETES` whose looked-up declaration carries
///   `EncodingIdentifier::EthereumAbiV1` → `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Arrange:  per member, the admitted selection and the encoder members
///   filtered through `lookup_encoding_declaration` built over its official
///   deps, params, and payload builders.
/// Act:      `admit_chain_forms_composition` over each member and qualifying
///   encoder.
/// Assert:   each result equals `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Boundary: the public `admit_chain_forms_composition`; the real chain is
///   `admit_chain_forms_selection`, `lookup_chain_forms_declaration`, and
///   `lookup_encoding_declaration`.
/// Mocked:   nothing.
#[test]
fn admit_chain_forms_composition_admits_each_declared_member_against_its_required_forms_and_encoder_for_an_outside_caller()
 {
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let selection = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        )
        .expect("each declared member is admitted by selection");
        let lookup_deps = build_lookup_encoding_declaration_deps(Default::default());

        for &encoder in ENCODING_CONCRETES {
            let encoder_looked_up = lookup_encoding_declaration(
                &lookup_deps,
                build_lookup_encoding_declaration_params(
                    LookupEncodingDeclarationParamsOverrides {
                        concrete: Some(encoder),
                    },
                ),
                build_lookup_encoding_declaration_payload(Default::default()),
            )
            .expect("each encoder member has a declaration");

            // Act
            if encoder_looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1 {
                let result = admit_chain_forms_composition(
                    &ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
                    AdmitChainFormsCompositionParams {
                        concrete: selection.selection,
                        required_forms: ChainFormsIdentifier::EvmV1,
                        encoder,
                    },
                    AdmitChainFormsCompositionPayload,
                );

                // Assert
                assert_eq!(result, Ok(AdmitChainFormsCompositionSuccessReturn));
            }
        }
    }
}
// admit_chain_forms_composition_admits_each_declared_member_against_its_required_forms_and_encoder_for_an_outside_caller

/// Contract: own entry
///   `the_mock_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`
///   as observed from outside: the member `ChainFormsConcrete::Mock` and the
///   encoder `EncodingConcrete::Mock`, whose declaration carries the encoding
///   identifier the mock declaration requires →
///   `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Arrange:  the admitted `Mock` selection and the mock encoder member,
///   reached through the public mocks.
/// Act:      `admit_chain_forms_composition`.
/// Assert:   the result equals `Ok(AdmitChainFormsCompositionSuccessReturn)`.
/// Boundary: the public `admit_chain_forms_composition`.
/// Mocked:   nothing, because the mock members are the families' own mock
///   members.
#[test]
fn admit_chain_forms_composition_admits_the_mock_member_against_its_required_forms_and_the_mock_encoder()
 {
    // Arrange
    let selection = admit_chain_forms_selection(
        &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
        AdmitChainFormsSelectionParams {
            concrete: ChainFormsConcrete::Mock,
        },
        serde_json::Value::Null,
    )
    .expect("the mock member is admitted by selection");

    // Act
    let result = admit_chain_forms_composition(
        &ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
        AdmitChainFormsCompositionParams {
            concrete: selection.selection,
            required_forms: ChainFormsIdentifier::EvmV1,
            encoder: EncodingConcrete::Mock,
        },
        AdmitChainFormsCompositionPayload,
    );

    // Assert
    assert_eq!(result, Ok(AdmitChainFormsCompositionSuccessReturn));
}
// admit_chain_forms_composition_admits_the_mock_member_against_its_required_forms_and_the_mock_encoder

// Public-surface enumeration: the own entries
//   `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`,
//   proven by
//   `admit_chain_forms_composition_admits_each_declared_member_against_its_required_forms_and_encoder_for_an_outside_caller`,
//   and
//   `the_mock_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`,
//   proven by
//   `admit_chain_forms_composition_admits_the_mock_member_against_its_required_forms_and_the_mock_encoder`.
