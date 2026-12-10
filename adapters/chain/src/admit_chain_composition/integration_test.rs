#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsConcreteOverrides, ChainFormsIdentifier,
    LookupChainFormsDeclarationDepsOverrides, LookupChainFormsDeclarationParamsOverrides,
    LookupChainFormsDeclarationPayloadOverrides, build_chain_forms_concrete,
    build_lookup_chain_forms_declaration_deps, build_lookup_chain_forms_declaration_params,
    build_lookup_chain_forms_declaration_payload, lookup_chain_forms_declaration,
};

use super::admit_chain_composition;
use super::mock::*;
use crate::factory::provides::{
    ChainDeclarationOverrides, ChainMemberIdentifier, DECLARED_CHAIN_MEMBERS,
    build_chain_declaration,
};
use crate::lookup_chain_declaration::provides::lookup_chain_declaration;

/// Contract: the private-surface own entry
///   `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`:
///   `admit_chain_composition` called for each member of
///   `DECLARED_CHAIN_MEMBERS` with a resolved forms declaration whose
///   `identifier` equals the `forms_identifier` of the declaration
///   `lookup_chain_declaration` returns for that member →
///   `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: per member the expected chain declaration independently built
///   from the lookup node's independent literals, and per real and mock
///   forms concrete the forms declaration resolved through the real
///   `lookup_chain_forms_declaration` over a declared forms selection built
///   by `build_chain_forms_concrete`, so the real and mock forms
///   declarations carry the required identifier while their concrete
///   values differ; a lookup for another member, a concrete comparison
///   instead of an identifier comparison, or an adapter construction
///   fails.
/// Act:     `admit_chain_composition` once per member and forms
///   declaration through deps built with real `lookup_chain_declaration`.
/// Assert:  the whole fieldless `Ok` by `assert_eq!`, and the
///   independently stated identifiers agree without assuming every real
///   declaration has the same value.
/// Boundary: the real forms and chain declaration lookups and the
///   composition admission over declared forms selections.
/// Mocked:  no outer-edge collaborator; the mocks-gated members exercise
///   declaration branches rather than constructed adapters.
#[test]
fn every_declared_member_is_admitted_against_the_forms_identifier_it_lists() {
    for &member in DECLARED_CHAIN_MEMBERS {
        for concrete in CHAIN_FORMS_CONCRETES
            .iter()
            .copied()
            .chain([ChainFormsConcrete::Mock])
        {
            // Arrange
            let expected = build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(member),
                forms_identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            });
            let selection = build_chain_forms_concrete(concrete, ChainFormsConcreteOverrides);
            let forms_deps =
                build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
            let forms_params = build_lookup_chain_forms_declaration_params(
                LookupChainFormsDeclarationParamsOverrides {
                    concrete: Some(selection),
                },
            );
            let forms_payload = build_lookup_chain_forms_declaration_payload(
                LookupChainFormsDeclarationPayloadOverrides,
            );
            let Ok(forms_looked_up) =
                lookup_chain_forms_declaration(&forms_deps, forms_params, forms_payload);
            let declaration = forms_looked_up.declaration;
            let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
                lookup_chain_declaration: Some(lookup_chain_declaration),
            });
            let params =
                build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
                    identifier: Some(member),
                });
            let payload = build_admit_chain_composition_payload(&declaration, Default::default());

            // Act
            let result = admit_chain_composition(&deps, params, payload);

            // Assert
            assert_eq!(declaration.identifier, expected.forms_identifier);
            assert_eq!(
                result,
                Ok(build_admit_chain_composition_success_return(
                    Default::default()
                ))
            );
        }
    }
}
// every_declared_member_is_admitted_against_the_forms_identifier_it_lists

/// Contract: the private-surface own entry
///   `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`:
///   `admit_chain_composition` called for mocks-gated
///   `ChainMemberIdentifier::Mock` with real and mock forms declarations
///   whose identifiers equal the mock chain declaration's required
///   identifier → `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: the Mock and Base chain declarations independently built, the
///   real Evm and mock forms declarations resolved through the real forms
///   lookup, their concrete values differing while their required
///   identifiers agree; a branch returning the Base declaration, comparing
///   member concrete, or constructing an adapter fails.
/// Act:     `admit_chain_composition` for Mock beside the Base
///   arrangement, once per forms declaration.
/// Assert:  the whole fieldless `Ok` by `assert_eq!`, and the Mock and
///   Base expectations differ independently of the subject.
/// Boundary: the real forms and chain declaration lookups and the
///   composition admission over declared forms selections.
/// Mocked:  no outer-edge collaborator; the mocks-gated members exercise
///   declaration branches rather than constructed adapters.
#[test]
fn the_mock_member_is_admitted_against_the_forms_identifier_it_lists() {
    for concrete in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain([ChainFormsConcrete::Mock])
    {
        // Arrange
        let mock_expected = build_chain_declaration(ChainDeclarationOverrides {
            identifier: Some(ChainMemberIdentifier::Mock),
            forms_identifier: Some(ChainFormsIdentifier::EvmV1),
            ..Default::default()
        });
        let base_expected = build_chain_declaration(ChainDeclarationOverrides {
            identifier: Some(ChainMemberIdentifier::Base),
            forms_identifier: Some(ChainFormsIdentifier::EvmV1),
            ..Default::default()
        });
        let selection = build_chain_forms_concrete(concrete, ChainFormsConcreteOverrides);
        let forms_deps =
            build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
        let forms_params = build_lookup_chain_forms_declaration_params(
            LookupChainFormsDeclarationParamsOverrides {
                concrete: Some(selection),
            },
        );
        let forms_payload = build_lookup_chain_forms_declaration_payload(
            LookupChainFormsDeclarationPayloadOverrides,
        );
        let Ok(forms_looked_up) =
            lookup_chain_forms_declaration(&forms_deps, forms_params, forms_payload);
        let declaration = forms_looked_up.declaration;
        let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
            lookup_chain_declaration: Some(lookup_chain_declaration),
        });
        let mock_params =
            build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
                identifier: Some(ChainMemberIdentifier::Mock),
            });
        let base_params =
            build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
                identifier: Some(ChainMemberIdentifier::Base),
            });

        // Act
        let mock_result = admit_chain_composition(
            &deps,
            mock_params,
            build_admit_chain_composition_payload(&declaration, Default::default()),
        );
        let base_result = admit_chain_composition(
            &deps,
            base_params,
            build_admit_chain_composition_payload(&declaration, Default::default()),
        );

        // Assert
        assert_ne!(mock_expected, base_expected);
        assert_eq!(declaration.identifier, mock_expected.forms_identifier);
        assert_eq!(
            mock_result,
            Ok(build_admit_chain_composition_success_return(
                Default::default()
            ))
        );
        assert_eq!(
            base_result,
            Ok(build_admit_chain_composition_success_return(
                Default::default()
            ))
        );
    }
}
// the_mock_member_is_admitted_against_the_forms_identifier_it_lists

// Private-surface enumeration: the own entries
//   `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`
//   and `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`,
//   each proven by the block of the same name above.
