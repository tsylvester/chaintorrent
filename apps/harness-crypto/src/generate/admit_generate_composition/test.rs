#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{ChainFormsDeclarationOverrides, build_chain_forms_declaration};
use encoding::{
    EncodingDeclarationOverrides, EncodingIdentifier, build_encoding_declaration, mock_type_name,
};

use super::admit_generate_composition;
use super::mock::*;

/// Contract: a chain forms declaration carrying `ChainFormsIdentifier::
///   EvmV1` and an encoder declaration carrying `EncodingIdentifier::
///   EthereumAbiV1`, the identifiers the handle's declaration requires →
///   `Ok(AdmitGenerateCompositionSuccessReturn)`.
/// Arrange: the encoder declaration built with `identifier`
///   `Some(EncodingIdentifier::EthereumAbiV1)` and the chain forms
///   declaration at its defaults.
/// Act:    `admit_generate_composition`.
/// Assert: the result equals `Ok(build_admit_generate_composition_
///   success_return(Default::default()))`.
#[test]
fn a_chain_forms_declaration_and_an_encoder_declaration_at_the_required_identifiers_are_admitted() {
    // Arrange
    let deps = build_admit_generate_composition_deps(Default::default());
    let params = build_admit_generate_composition_params(Default::default());
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides::default());
    let encoder = build_encoding_declaration(
        mock_type_name,
        EncodingDeclarationOverrides {
            identifier: Some(EncodingIdentifier::EthereumAbiV1),
            ..Default::default()
        },
    );
    let payload =
        build_admit_generate_composition_payload(&chain_forms, &encoder, Default::default());

    // Act
    let result = admit_generate_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_generate_composition_success_return(
            Default::default()
        ))
    );
}
// a_chain_forms_declaration_and_an_encoder_declaration_at_the_required_identifiers_are_admitted
