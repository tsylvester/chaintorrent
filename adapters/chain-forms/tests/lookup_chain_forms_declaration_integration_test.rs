#![cfg(feature = "mocks")]

use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, LookupChainFormsDeclarationDepsOverrides,
    LookupChainFormsDeclarationParamsOverrides, LookupChainFormsDeclarationPayloadOverrides,
    build_lookup_chain_forms_declaration_deps, build_lookup_chain_forms_declaration_params,
    build_lookup_chain_forms_declaration_payload, lookup_chain_forms_declaration,
};

/// Contract: own entry `each_declared_member_is_looked_up_to_the_declaration_it_owns` —
///   `lookup_chain_forms_declaration` called once for each member of `CHAIN_FORMS_CONCRETES` by a
///   caller outside the crate returns `Ok` whose `declaration.concrete` equals the identifier
///   looked up.
/// Arrange: each identifier in `CHAIN_FORMS_CONCRETES`.
/// Act:     `lookup_chain_forms_declaration` over each identifier, through the crate's public
///   surface.
/// Assert:  each result is `Ok` whose `declaration.concrete` equals the identifier looked up, no
///   declaration constant being named.
/// Boundary: the public `lookup_chain_forms_declaration`.
/// Mocked:  nothing.
#[test]
fn lookup_chain_forms_declaration_returns_each_declared_member_its_own_declaration_for_an_outside_caller()
 {
    // Arrange
    for concrete in CHAIN_FORMS_CONCRETES {
        let deps =
            build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
        let params = build_lookup_chain_forms_declaration_params(
            LookupChainFormsDeclarationParamsOverrides {
                concrete: Some(*concrete),
            },
        );
        let payload = build_lookup_chain_forms_declaration_payload(
            LookupChainFormsDeclarationPayloadOverrides,
        );

        // Act
        let result = lookup_chain_forms_declaration(&deps, params, payload);

        // Assert
        assert_eq!(
            result.map(|success| success.declaration.concrete),
            Ok(*concrete)
        );
    }
}
// lookup_chain_forms_declaration_returns_each_declared_member_its_own_declaration_for_an_outside_caller

/// Contract: own entry `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns` —
///   `lookup_chain_forms_declaration` called over `ChainFormsConcrete::Mock` and over the first
///   member of `CHAIN_FORMS_CONCRETES` returns `Ok` whose `declaration.concrete` is
///   `ChainFormsConcrete::Mock` and differs from the declaration the declared member returns.
/// Arrange: the member `ChainFormsConcrete::Mock`, and the first member of `CHAIN_FORMS_CONCRETES`.
/// Act:     `lookup_chain_forms_declaration` over each, through the crate's public surface.
/// Assert:  the mock result is `Ok` whose `declaration.concrete` equals
///   `ChainFormsConcrete::Mock` and whose declaration is not equal to the declaration the declared
///   member's result holds.
/// Boundary: the public `lookup_chain_forms_declaration`.
/// Mocked:  nothing, because the mock member is the family's own mock concrete.
#[test]
fn lookup_chain_forms_declaration_returns_the_mock_member_its_own_declaration_for_an_outside_caller()
 {
    // Arrange
    let deps = build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
    let mock_params =
        build_lookup_chain_forms_declaration_params(LookupChainFormsDeclarationParamsOverrides {
            concrete: Some(ChainFormsConcrete::Mock),
        });
    let declared_params =
        build_lookup_chain_forms_declaration_params(LookupChainFormsDeclarationParamsOverrides {
            concrete: Some(CHAIN_FORMS_CONCRETES[0]),
        });

    // Act
    let mock_result = lookup_chain_forms_declaration(
        &deps,
        mock_params,
        build_lookup_chain_forms_declaration_payload(LookupChainFormsDeclarationPayloadOverrides),
    );
    let declared_result = lookup_chain_forms_declaration(
        &deps,
        declared_params,
        build_lookup_chain_forms_declaration_payload(LookupChainFormsDeclarationPayloadOverrides),
    );

    // Assert
    assert_eq!(
        mock_result.map(|success| success.declaration.concrete),
        Ok(ChainFormsConcrete::Mock)
    );
    assert_ne!(
        mock_result.map(|success| success.declaration),
        declared_result.map(|success| success.declaration)
    );
}
// lookup_chain_forms_declaration_returns_the_mock_member_its_own_declaration_for_an_outside_caller
