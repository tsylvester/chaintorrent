#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::interface::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationFn,
    LookupChainFormsDeclarationParams, LookupChainFormsDeclarationPayload,
    LookupChainFormsDeclarationReturn, LookupChainFormsDeclarationSuccessReturn,
};
use super::lookup_chain_forms_declaration;
use super::mock::{
    LookupChainFormsDeclarationDepsOverrides, LookupChainFormsDeclarationParamsOverrides,
    LookupChainFormsDeclarationPayloadOverrides, LookupChainFormsDeclarationSuccessReturnOverrides,
    build_lookup_chain_forms_declaration_deps, build_lookup_chain_forms_declaration_params,
    build_lookup_chain_forms_declaration_payload,
    build_lookup_chain_forms_declaration_success_return,
};
use crate::evm::provides::EVM_FORMS_DECLARATION;
use crate::factory::provides::{
    CHAIN_FORMS_INTERFACE_VERSION, ChainFormsConcrete, ChainFormsIdentifier,
    MOCK_I_CHAIN_FORMS_DECLARATION,
};

/// Contract: the member `ChainFormsConcrete::Evm` maps to `Ok` holding `EVM_FORMS_DECLARATION`.
/// Arrange: the member `Evm`, whose declaration differs from the mock concrete's declaration, so a
///   branch that returned the mock concrete's declaration, or a declaration built from the
///   identifier, fails.
/// Act:     `lookup_chain_forms_declaration` over the member `Evm`.
/// Assert:  the result equals the built success return holding `EVM_FORMS_DECLARATION`; the returned
///   declaration differs from `MOCK_I_CHAIN_FORMS_DECLARATION`; its `concrete` equals
///   `ChainFormsConcrete::Evm`; its `identifier` equals `ChainFormsIdentifier::EvmV1`; its
///   `adapter_version` equals `1`; its `interface_version` equals `CHAIN_FORMS_INTERFACE_VERSION`.
#[test]
fn the_evm_member_returns_the_declaration_its_member_owns() {
    // Arrange
    let deps: LookupChainFormsDeclarationDeps =
        build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
    let params: LookupChainFormsDeclarationParams =
        build_lookup_chain_forms_declaration_params(LookupChainFormsDeclarationParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload: LookupChainFormsDeclarationPayload =
        build_lookup_chain_forms_declaration_payload(LookupChainFormsDeclarationPayloadOverrides);

    // Act
    let function: LookupChainFormsDeclarationFn = lookup_chain_forms_declaration;
    let result: LookupChainFormsDeclarationReturn = function(&deps, params, payload);

    // Assert
    let expected: LookupChainFormsDeclarationSuccessReturn =
        build_lookup_chain_forms_declaration_success_return(
            LookupChainFormsDeclarationSuccessReturnOverrides {
                declaration: Some(EVM_FORMS_DECLARATION),
            },
        );
    assert_eq!(result, Ok(expected));
    let declaration = result
        .expect("every member identifier admits a declaration")
        .declaration;
    assert_ne!(declaration, MOCK_I_CHAIN_FORMS_DECLARATION);
    assert_eq!(declaration.concrete, ChainFormsConcrete::Evm);
    assert_eq!(declaration.identifier, ChainFormsIdentifier::EvmV1);
    assert_eq!(declaration.adapter_version, 1);
    assert_eq!(declaration.interface_version, CHAIN_FORMS_INTERFACE_VERSION);
}
// the_evm_member_returns_the_declaration_its_member_owns

/// Contract: the member `ChainFormsConcrete::Mock` maps to `Ok` holding
///   `MOCK_I_CHAIN_FORMS_DECLARATION`.
/// Arrange: the member `Mock`, whose declaration differs from the Evm member's declaration, so a
///   branch that returned the Evm declaration fails.
/// Act:     `lookup_chain_forms_declaration` over the member `Mock`.
/// Assert:  the result equals the built success return holding `MOCK_I_CHAIN_FORMS_DECLARATION`; the
///   returned declaration differs from `EVM_FORMS_DECLARATION`; its `concrete` equals
///   `ChainFormsConcrete::Mock`; its `identifier` equals `ChainFormsIdentifier::EvmV1`.
#[test]
fn the_mock_member_returns_the_declaration_its_member_owns() {
    // Arrange
    let deps: LookupChainFormsDeclarationDeps =
        build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
    let params: LookupChainFormsDeclarationParams =
        build_lookup_chain_forms_declaration_params(LookupChainFormsDeclarationParamsOverrides {
            concrete: Some(ChainFormsConcrete::Mock),
        });
    let payload: LookupChainFormsDeclarationPayload =
        build_lookup_chain_forms_declaration_payload(LookupChainFormsDeclarationPayloadOverrides);

    // Act
    let function: LookupChainFormsDeclarationFn = lookup_chain_forms_declaration;
    let result: LookupChainFormsDeclarationReturn = function(&deps, params, payload);

    // Assert
    let expected: LookupChainFormsDeclarationSuccessReturn =
        build_lookup_chain_forms_declaration_success_return(
            LookupChainFormsDeclarationSuccessReturnOverrides {
                declaration: Some(MOCK_I_CHAIN_FORMS_DECLARATION),
            },
        );
    assert_eq!(result, Ok(expected));
    let declaration = result
        .expect("every member identifier admits a declaration")
        .declaration;
    assert_ne!(declaration, EVM_FORMS_DECLARATION);
    assert_eq!(declaration.concrete, ChainFormsConcrete::Mock);
    assert_eq!(declaration.identifier, ChainFormsIdentifier::EvmV1);
}
// the_mock_member_returns_the_declaration_its_member_owns
