#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::ChainFormsIdentifier;
use encoding::EncodingIdentifier;

use super::super::factory::provides::{
    ContractSuiteIdentifier, GENERATE_CONCRETES, GENERATE_INTERFACE_VERSION, GenerateConcrete,
    VectorKind,
};
use super::interface::*;
use super::lookup_generate_declaration;
use super::mock::*;

/// Contract: each member of `GENERATE_CONCRETES` → `Ok` holding the declaration
///   whose `concrete` is that member.
/// Arrange: the identifier each member of `GENERATE_CONCRETES` in order, so a
///   branch that returned the wrong member's declaration fails on `concrete`, and
///   a branch that returned `build_generate_declaration`'s defaults, which declare
///   no kind, fails on the first kind.
/// Act:    `lookup_generate_declaration` for each member in turn.
/// Assert: each returned declaration's `concrete` equals the looked-up member,
///   its `encoding_identifier` equals `EncodingIdentifier::EthereumAbiV1`, its
///   `chain_forms_identifier` equals `ChainFormsIdentifier::EvmV1`, its
///   `contract_suite` equals `ContractSuiteIdentifier::Evm`, its first kind's
///   `kind` equals `VectorKind::G1Addition`, and its `interface_version` equals
///   `GENERATE_INTERFACE_VERSION`, each by `assert_eq!`.
#[test]
fn each_real_member_returns_the_declaration_its_member_owns() {
    for member in GENERATE_CONCRETES {
        // Arrange
        let deps: LookupGenerateDeclarationDeps =
            build_lookup_generate_declaration_deps(Default::default());
        let params: LookupGenerateDeclarationParams =
            build_lookup_generate_declaration_params(LookupGenerateDeclarationParamsOverrides {
                identifier: Some(*member),
            });
        let payload: LookupGenerateDeclarationPayload =
            build_lookup_generate_declaration_payload(Default::default());

        // Act
        let subject: LookupGenerateDeclarationFn = lookup_generate_declaration;
        let result: LookupGenerateDeclarationReturn = subject(&deps, params, payload);

        // Assert
        let Ok(success) = result;
        assert_eq!(success.declaration.concrete, *member);
        assert_eq!(
            success.declaration.encoding_identifier,
            EncodingIdentifier::EthereumAbiV1
        );
        assert_eq!(
            success.declaration.chain_forms_identifier,
            ChainFormsIdentifier::EvmV1
        );
        assert_eq!(
            success.declaration.contract_suite,
            ContractSuiteIdentifier::Evm
        );
        assert_eq!(success.declaration.kinds[0].kind, VectorKind::G1Addition);
        assert_eq!(
            success.declaration.interface_version,
            GENERATE_INTERFACE_VERSION
        );
    }
}
// each_real_member_returns_the_declaration_its_member_owns

/// Contract: the identifier `GenerateConcrete::Mock` → `Ok` holding the mock
///   member's declaration.
/// Arrange: the identifier `Mock`, whose member's `concrete` differs from every
///   real member's, so a branch that returned a real member's declaration fails
///   on `concrete`.
/// Act:    `lookup_generate_declaration`.
/// Assert: the returned declaration's `concrete` equals `GenerateConcrete::Mock`
///   and differs from every member of `GENERATE_CONCRETES`, while its
///   `encoding_identifier` equals real `EncodingIdentifier::EthereumAbiV1`, its
///   `chain_forms_identifier` equals `ChainFormsIdentifier::EvmV1`, its
///   `contract_suite` equals `ContractSuiteIdentifier::Evm`, its first kind's
///   `kind` equals `VectorKind::G1Addition`, and its `interface_version` equals
///   `GENERATE_INTERFACE_VERSION`, each by `assert_eq!`.
#[test]
fn the_mock_member_returns_the_declaration_its_member_owns() {
    // Arrange
    let deps: LookupGenerateDeclarationDeps =
        build_lookup_generate_declaration_deps(Default::default());
    let params: LookupGenerateDeclarationParams =
        build_lookup_generate_declaration_params(LookupGenerateDeclarationParamsOverrides {
            identifier: Some(GenerateConcrete::Mock),
        });
    let payload: LookupGenerateDeclarationPayload =
        build_lookup_generate_declaration_payload(Default::default());

    // Act
    let subject: LookupGenerateDeclarationFn = lookup_generate_declaration;
    let result: LookupGenerateDeclarationReturn = subject(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration.concrete, GenerateConcrete::Mock);
    for member in GENERATE_CONCRETES {
        assert_ne!(success.declaration.concrete, *member);
    }
    assert_eq!(
        success.declaration.encoding_identifier,
        EncodingIdentifier::EthereumAbiV1
    );
    assert_eq!(
        success.declaration.chain_forms_identifier,
        ChainFormsIdentifier::EvmV1
    );
    assert_eq!(
        success.declaration.contract_suite,
        ContractSuiteIdentifier::Evm
    );
    assert_eq!(success.declaration.kinds[0].kind, VectorKind::G1Addition);
    assert_eq!(
        success.declaration.interface_version,
        GENERATE_INTERFACE_VERSION
    );
}
// the_mock_member_returns_the_declaration_its_member_owns
