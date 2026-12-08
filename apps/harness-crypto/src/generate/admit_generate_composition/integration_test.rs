#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{ChainFormsDeclarationOverrides, build_chain_forms_declaration};
use encoding::{EncodingDeclarationOverrides, build_encoding_declaration, mock_type_name};

use super::super::factory::provides::GENERATE_CONCRETES;
use super::super::lookup_generate_declaration::provides::{
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload, lookup_generate_declaration,
};
use super::admit_generate_composition;
use super::mock::*;

/// Contract: for each member of the declared set, a chain forms
///   declaration carrying the member's `chain_forms_identifier` and an
///   encoder declaration carrying its `encoding_identifier` →
///   `Ok(AdmitGenerateCompositionSuccessReturn)`.
/// Boundary: `admit_generate_composition` over the real
///   `lookup_generate_declaration`.
/// Mocked:  nothing, the lookup reading constants alone.
/// Arrange: per member of `GENERATE_CONCRETES`, the member's declaration
///   read through the real `lookup_generate_declaration`, the chain forms
///   declaration built with `identifier` the declaration's
///   `chain_forms_identifier`, the encoder declaration built with
///   `identifier` the declaration's `encoding_identifier`, the deps built
///   with the real `lookup_generate_declaration` as the handle, and the
///   params naming the member; the body names no concrete.
/// Act:    `admit_generate_composition`, once per member.
/// Assert: the result equals `Ok(build_admit_generate_composition_
///   success_return(Default::default()))` for every member.
#[test]
fn every_declared_member_is_admitted_against_the_identifiers_it_requires() {
    for &identifier in GENERATE_CONCRETES {
        // Arrange
        let deps = build_admit_generate_composition_deps(AdmitGenerateCompositionDepsOverrides {
            lookup_generate_declaration: Some(lookup_generate_declaration),
        });
        let params =
            build_admit_generate_composition_params(AdmitGenerateCompositionParamsOverrides {
                identifier: Some(identifier),
            });
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams { identifier },
            LookupGenerateDeclarationPayload,
        );
        let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
            identifier: Some(looked_up.declaration.chain_forms_identifier),
            ..Default::default()
        });
        let encoder = build_encoding_declaration(
            mock_type_name,
            EncodingDeclarationOverrides {
                identifier: Some(looked_up.declaration.encoding_identifier),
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
}
// every_declared_member_is_admitted_against_the_identifiers_it_requires

// Private-surface enumeration: the own entry
//   `every_declared_member_is_admitted_against_the_identifiers_it_requires`,
//   proven by the block of the same name above, and the absorbed
//   `lookup_generate_declaration` entry `Own entries`, also proven by that
//   block.
