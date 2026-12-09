#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::factory::provides::{
    VERIFIER_CONCRETES, VerifierConcreteKind, VerifierDeclarationOverrides,
    build_verifier_declaration,
};
use super::interface::*;
use super::lookup_verifier_declaration;
use super::mock::*;

/// Contract: each identifier in `VERIFIER_CONCRETES` → `Ok` holding that
///   member's declaration.
/// Arrange: each identifier in `VERIFIER_CONCRETES`, so a branch that
///   returned one member's declaration for every identifier, or a
///   declaration built from the identifier, fails.
/// Act:    `lookup_verifier_declaration` over each identifier.
/// Assert: each result is `Ok` whose declaration equals by `assert_eq!` the
///   independently built declaration `build_verifier_declaration` produces.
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
                pairing::VerifierGroupArithmetic::FirstGroupOnly,
                pairing::VerifierGroupArithmetic::BothGroups,
            ]),
            statement_versions: Some(&[proof::DeliveryStatementVersionIdentifier::V1]),
            adapter_version: Some(1),
            interface_version: Some(1),
            chain_forms_identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
            chain_value_identifier: Some(chain::ChainValueIdentifier::Base),
            encoding_identifier: Some(encoding::EncodingIdentifier::EthereumAbiV1),
            contract_suite: Some(crate::generate::provides::ContractSuiteIdentifier::Evm),
            settings: Some(&[]),
        });

        // Act
        let result: LookupVerifierDeclarationReturn =
            lookup_verifier_declaration(&deps, params, payload);

        // Assert
        let Ok(success) = result;
        assert_eq!(success.declaration, expected);
    }
}
// every_declared_member_returns_the_declaration_it_owns

/// Contract: the identifier `VerifierConcreteKind::Mock` → `Ok` holding the
///   mock member's own declaration, which no declared member holds.
/// Arrange: the identifier `Mock` and the first identifier of
///   `VERIFIER_CONCRETES`, so a branch that returned a declared member's
///   declaration for the mock identifier fails.
/// Act:    `lookup_verifier_declaration` over each.
/// Assert: the mock result is `Ok` whose declaration equals by `assert_eq!`
///   the independently built declaration `build_verifier_declaration` produces
///   with `identifier` `VerifierConcreteKind::Mock` and `settings` `&[]`, and
///   which is not equal by `assert_ne!` to the declaration the declared
///   member's result holds.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = build_lookup_verifier_declaration_deps(LookupVerifierDeclarationDepsOverrides);
    let declared = VERIFIER_CONCRETES[0];
    let expected_mock = build_verifier_declaration(VerifierDeclarationOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
        verifier_forms: Some(&[
            pairing::VerifierGroupArithmetic::FirstGroupOnly,
            pairing::VerifierGroupArithmetic::BothGroups,
        ]),
        statement_versions: Some(&[proof::DeliveryStatementVersionIdentifier::V1]),
        adapter_version: Some(1),
        interface_version: Some(1),
        chain_forms_identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
        chain_value_identifier: Some(chain::ChainValueIdentifier::Base),
        encoding_identifier: Some(encoding::EncodingIdentifier::EthereumAbiV1),
        contract_suite: Some(crate::generate::provides::ContractSuiteIdentifier::Evm),
        settings: Some(&[]),
    });

    // Act
    let mock_result: LookupVerifierDeclarationReturn = lookup_verifier_declaration(
        &deps,
        build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
            identifier: Some(VerifierConcreteKind::Mock),
        }),
        build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides),
    );
    let declared_result: LookupVerifierDeclarationReturn = lookup_verifier_declaration(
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
