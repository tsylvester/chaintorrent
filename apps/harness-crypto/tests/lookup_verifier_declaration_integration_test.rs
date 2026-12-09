#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::ChainValueIdentifier;
use chain_forms::ChainFormsIdentifier;
use encoding::EncodingIdentifier;
use harness_crypto::{
    LookupVerifierDeclarationDepsOverrides, LookupVerifierDeclarationParamsOverrides,
    LookupVerifierDeclarationPayloadOverrides, VERIFIER_CONCRETES, VerifierConcreteKind,
    VerifierDeclarationOverrides, build_lookup_verifier_declaration_deps,
    build_lookup_verifier_declaration_params, build_lookup_verifier_declaration_payload,
    build_verifier_declaration, lookup_verifier_declaration,
};
use pairing::VerifierGroupArithmetic;
use proof::DeliveryStatementVersionIdentifier;

/// Contract: each identifier in `VERIFIER_CONCRETES` → `Ok` holding the
///   declaration equal by `assert_eq!` to the independently built fixture
///   `build_verifier_declaration` produces with `identifier` the identifier
///   looked up.
/// Arrange: each identifier in `VERIFIER_CONCRETES`.
/// Act:    `lookup_verifier_declaration` over each identifier.
/// Assert: each result is `Ok` whose declaration equals the independently
///   built fixture.
#[test]
fn every_declared_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = build_lookup_verifier_declaration_deps(LookupVerifierDeclarationDepsOverrides);

    for &identifier in VERIFIER_CONCRETES {
        let params =
            build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
                identifier: Some(identifier),
            });
        let payload =
            build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides);
        let expected = build_verifier_declaration(VerifierDeclarationOverrides {
            identifier: Some(identifier),
            verifier_forms: Some(&[
                VerifierGroupArithmetic::FirstGroupOnly,
                VerifierGroupArithmetic::BothGroups,
            ]),
            statement_versions: Some(&[DeliveryStatementVersionIdentifier::V1]),
            adapter_version: Some(1),
            interface_version: Some(1),
            chain_forms_identifier: Some(ChainFormsIdentifier::EvmV1),
            chain_value_identifier: Some(ChainValueIdentifier::Base),
            encoding_identifier: Some(EncodingIdentifier::EthereumAbiV1),
            contract_suite: Some(harness_crypto::ContractSuiteIdentifier::Evm),
            settings: Some(&[]),
        });

        // Act
        let result = lookup_verifier_declaration(&deps, params, payload);

        // Assert
        let Ok(success) = result;
        assert_eq!(success.declaration, expected);
    }
}
// every_declared_member_returns_the_declaration_it_owns

/// Contract: the identifier `VerifierConcreteKind::Mock` → `Ok` holding the
///   declaration equal by `assert_eq!` to the independently built fixture with
///   `identifier` `VerifierConcreteKind::Mock`, and not equal by `assert_ne!`
///   to the declaration a declared member's result holds.
/// Arrange: the identifier `Mock` and the first identifier of
///   `VERIFIER_CONCRETES`.
/// Act:    `lookup_verifier_declaration` over each.
/// Assert: the mock result is `Ok` whose declaration equals the independently
///   built fixture and is not equal to the declared member's declaration.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = build_lookup_verifier_declaration_deps(LookupVerifierDeclarationDepsOverrides);
    let declared = VERIFIER_CONCRETES[0];
    let expected_mock = build_verifier_declaration(VerifierDeclarationOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
        verifier_forms: Some(&[
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ]),
        statement_versions: Some(&[DeliveryStatementVersionIdentifier::V1]),
        adapter_version: Some(1),
        interface_version: Some(1),
        chain_forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        chain_value_identifier: Some(ChainValueIdentifier::Base),
        encoding_identifier: Some(EncodingIdentifier::EthereumAbiV1),
        contract_suite: Some(harness_crypto::ContractSuiteIdentifier::Evm),
        settings: Some(&[]),
    });

    // Act
    let mock_result = lookup_verifier_declaration(
        &deps,
        build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
            identifier: Some(VerifierConcreteKind::Mock),
        }),
        build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides),
    );
    let declared_result = lookup_verifier_declaration(
        &deps,
        build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
            identifier: Some(declared),
        }),
        build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides),
    );

    // Assert
    let Ok(mock_success) = mock_result;
    assert_eq!(mock_success.declaration, expected_mock);
    let Ok(declared_success) = declared_result;
    assert_ne!(mock_success.declaration, declared_success.declaration);
}
// the_mock_member_returns_the_declaration_it_owns
