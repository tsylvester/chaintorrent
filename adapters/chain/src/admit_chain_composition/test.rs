#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{
    ChainFormsConcrete, ChainFormsDeclarationOverrides, ChainFormsIdentifier,
    build_chain_forms_declaration,
};

use super::admit_chain_composition;
use super::mock::*;
use crate::factory::provides::{
    ChainDeclarationOverrides, ChainMemberIdentifier, build_chain_declaration,
};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    LookupChainDeclarationReturn, LookupChainDeclarationSuccessReturn,
};

/// Contract: a compatible Base composition — the borrowed forms declaration
///   carries the `ChainFormsIdentifier` the independently built Base
///   declaration lists — returns `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: a production-typed lookup returning an independently built Base
///   declaration, params for Base, and a borrowed mock forms declaration
///   whose `concrete` differs from the Base chain member's concrete while
///   its identifier is the same `ChainFormsIdentifier::EvmV1`.
/// Act:     `admit_chain_composition` once.
/// Assert:  the whole fieldless success by `assert_eq!`, so a lookup for
///   another member or a comparison of member concrete fails.
#[test]
fn base_is_admitted_against_the_forms_identifier_its_declaration_lists() {
    // Arrange
    fn lookup_base_declaration(
        _deps: &LookupChainDeclarationDeps,
        _params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(ChainMemberIdentifier::Base),
                forms_identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            }),
        })
    }
    let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
        lookup_chain_declaration: Some(lookup_base_declaration),
    });
    let params = build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let declaration = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        concrete: Some(ChainFormsConcrete::Mock),
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let payload = build_admit_chain_composition_payload(&declaration, Default::default());

    // Act
    let result = admit_chain_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_chain_composition_success_return(
            Default::default()
        ))
    );
}
// base_is_admitted_against_the_forms_identifier_its_declaration_lists

/// Contract: a compatible mocks-gated Mock composition — the borrowed forms
///   declaration carries the `ChainFormsIdentifier` the independently built
///   Mock declaration lists — returns
///   `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: a production-typed lookup returning an independently built Mock
///   declaration, params for Mock, and a borrowed real Evm forms declaration
///   whose concrete differs from the mock chain member's concrete while its
///   identifier is the same `ChainFormsIdentifier::EvmV1`; the Mock and Base
///   declaration expectations independently stated rather than read from the
///   subject.
/// Act:     `admit_chain_composition` once.
/// Assert:  the whole fieldless success by `assert_eq!`.
#[test]
fn mock_is_admitted_against_the_forms_identifier_its_declaration_lists() {
    // Arrange
    fn lookup_mock_declaration(
        _deps: &LookupChainDeclarationDeps,
        _params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(ChainMemberIdentifier::Mock),
                forms_identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            }),
        })
    }
    let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
        lookup_chain_declaration: Some(lookup_mock_declaration),
    });
    let params = build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let declaration = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        concrete: Some(ChainFormsConcrete::Evm),
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let payload = build_admit_chain_composition_payload(&declaration, Default::default());

    // Act
    let result = admit_chain_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_chain_composition_success_return(
            Default::default()
        ))
    );
}
// mock_is_admitted_against_the_forms_identifier_its_declaration_lists

/// Contract: the declaration lookup receives `params.identifier`.
/// Arrange: a production-typed lookup handle asserting its params carry
///   `ChainMemberIdentifier::Base` before returning a built declaration,
///   default composition params for Base, and a compatible forms
///   declaration.
/// Act:     `admit_chain_composition` once.
/// Assert:  the lookup assertion holds and the result is `Ok`.
#[test]
fn the_selected_identifier_reaches_the_declaration_lookup() {
    // Arrange
    fn lookup_asserting_base(
        _deps: &LookupChainDeclarationDeps,
        params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        assert_eq!(params.identifier, ChainMemberIdentifier::Base);
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(ChainMemberIdentifier::Base),
                forms_identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            }),
        })
    }
    let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
        lookup_chain_declaration: Some(lookup_asserting_base),
    });
    let params = build_admit_chain_composition_params(Default::default());
    let declaration = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let payload = build_admit_chain_composition_payload(&declaration, Default::default());

    // Act
    let result = admit_chain_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_chain_composition_success_return(
            Default::default()
        ))
    );
}
// the_selected_identifier_reaches_the_declaration_lookup
