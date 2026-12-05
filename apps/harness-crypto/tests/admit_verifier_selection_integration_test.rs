#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harness_crypto::{
    ADMIT_VERIFIER_SELECTION_DEPS, AdmitVerifierSelectionDeps, AdmitVerifierSelectionErrorReturn,
    AdmitVerifierSelectionParams, AdmitVerifierSelectionSuccessReturn,
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, MockIVerifierAdapterFailureMode, VERIFIER_CONCRETES,
    VerifierConcrete, VerifierConcreteKind, VerifierDeclarationOverrides, admit_verifier_selection,
    build_verifier_declaration, lookup_verifier_declaration,
};
/// Contract: for each member `VerifierConcreteKind::Evm` and
///   `VerifierConcreteKind::Mock`, the supplied-key object
///   `serde_json::json!({ "unexpected": true })` and the non-table
///   `serde_json::json!(7)` → `Err(AdmitVerifierSelectionErrorReturn::
///   UnexpectedSettings { member })`.
/// Arrange: the deps `ADMIT_VERIFIER_SELECTION_DEPS` and each of the four
///   cases.
/// Act:    `admit_verifier_selection` over each case.
/// Assert: each whole error equals the variant built with the case's
///   identifier.
#[test]
fn a_member_without_settings_refuses_every_nonempty_document() {
    // Arrange
    let deps: &AdmitVerifierSelectionDeps = &ADMIT_VERIFIER_SELECTION_DEPS;
    let cases = [
        (
            VerifierConcreteKind::Evm,
            serde_json::json!({ "unexpected": true }),
        ),
        (VerifierConcreteKind::Evm, serde_json::json!(7)),
        (
            VerifierConcreteKind::Mock,
            serde_json::json!({ "unexpected": true }),
        ),
        (VerifierConcreteKind::Mock, serde_json::json!(7)),
    ];

    // Act
    for (member, payload) in cases {
        let params = AdmitVerifierSelectionParams { identifier: member };
        let result = admit_verifier_selection(deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings { member })
        );
    }
}
// a_member_without_settings_refuses_every_nonempty_document

/// Contract: an empty object over `VerifierConcreteKind::Evm` → `Ok` holding
///   the fieldless `VerifierConcrete::Evm`, and `lookup_verifier_declaration`
///   over the same identifier returns the independently built fixture.
/// Arrange: the deps `ADMIT_VERIFIER_SELECTION_DEPS`, the identifier `Evm`,
///   and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`, then `lookup_verifier_declaration`.
/// Assert: the whole selection equals `VerifierConcrete::Evm`, and the whole
///   declaration equals the fixture with `identifier` `VerifierConcreteKind::
///   Evm`.
#[test]
fn the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup() {
    // Arrange
    let deps: &AdmitVerifierSelectionDeps = &ADMIT_VERIFIER_SELECTION_DEPS;
    let params = AdmitVerifierSelectionParams {
        identifier: VerifierConcreteKind::Evm,
    };
    let payload = serde_json::json!({});

    // Act
    let result = admit_verifier_selection(deps, params, payload);
    let looked_up = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Evm,
        },
        LookupVerifierDeclarationPayload,
    );

    // Assert
    let expected: AdmitVerifierSelectionSuccessReturn = AdmitVerifierSelectionSuccessReturn {
        selection: VerifierConcrete::Evm,
    };
    assert_eq!(result, Ok(expected));
    let Ok(looked_up) = looked_up;
    assert_eq!(
        looked_up.declaration,
        build_verifier_declaration(VerifierDeclarationOverrides {
            identifier: Some(VerifierConcreteKind::Evm),
            ..Default::default()
        })
    );
}
// the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup

/// Contract: an empty object over `VerifierConcreteKind::Mock` → `Ok` holding
///   `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`,
///   and the looked-up declaration equals the independently built fixture.
/// Arrange: the deps `ADMIT_VERIFIER_SELECTION_DEPS`, the identifier `Mock`,
///   and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`, then `lookup_verifier_declaration`.
/// Assert: the whole selection equals the mock concrete under `NoFailure`,
///   and the whole declaration equals the fixture with `identifier`
///   `VerifierConcreteKind::Mock`.
#[test]
fn the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup() {
    // Arrange
    let deps: &AdmitVerifierSelectionDeps = &ADMIT_VERIFIER_SELECTION_DEPS;
    let params = AdmitVerifierSelectionParams {
        identifier: VerifierConcreteKind::Mock,
    };
    let payload = serde_json::json!({});

    // Act
    let result = admit_verifier_selection(deps, params, payload);
    let looked_up = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );

    // Assert
    let expected: AdmitVerifierSelectionSuccessReturn = AdmitVerifierSelectionSuccessReturn {
        selection: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
    };
    assert_eq!(result, Ok(expected));
    let Ok(looked_up) = looked_up;
    assert_eq!(
        looked_up.declaration,
        build_verifier_declaration(VerifierDeclarationOverrides {
            identifier: Some(VerifierConcreteKind::Mock),
            ..Default::default()
        })
    );
}
// the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup

/// Contract: `lookup_verifier_declaration` over each member of
///   `VERIFIER_CONCRETES` returns `Ok` holding the declaration equal to the
///   independently built fixture with `identifier` the identifier looked up.
/// Arrange: each member of `VERIFIER_CONCRETES`.
/// Act:    `lookup_verifier_declaration` over each member.
/// Assert: each whole declaration equals its independently built fixture.
#[test]
fn every_declared_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = LookupVerifierDeclarationDeps;

    // Act
    for &identifier in VERIFIER_CONCRETES {
        let looked_up = lookup_verifier_declaration(
            &deps,
            LookupVerifierDeclarationParams { identifier },
            LookupVerifierDeclarationPayload,
        );

        // Assert
        let Ok(looked_up) = looked_up;
        assert_eq!(
            looked_up.declaration,
            build_verifier_declaration(VerifierDeclarationOverrides {
                identifier: Some(identifier),
                ..Default::default()
            })
        );
    }
}
// every_declared_member_returns_the_declaration_it_owns

/// Contract: `lookup_verifier_declaration` over `VerifierConcreteKind::Mock`
///   returns `Ok` holding the declaration equal to the independently built
///   fixture with `identifier` `VerifierConcreteKind::Mock`, and not equal to
///   a declared member's declaration.
/// Arrange: the identifiers `Mock` and the first member of
///   `VERIFIER_CONCRETES`.
/// Act:    `lookup_verifier_declaration` over each identifier.
/// Assert: the mock declaration equals its fixture and does not equal the
///   declared member's declaration.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = LookupVerifierDeclarationDeps;
    let declared = VERIFIER_CONCRETES[0];

    // Act
    let mock_looked_up = lookup_verifier_declaration(
        &deps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );
    let declared_looked_up = lookup_verifier_declaration(
        &deps,
        LookupVerifierDeclarationParams {
            identifier: declared,
        },
        LookupVerifierDeclarationPayload,
    );

    // Assert
    let Ok(mock_looked_up) = mock_looked_up;
    assert_eq!(
        mock_looked_up.declaration,
        build_verifier_declaration(VerifierDeclarationOverrides {
            identifier: Some(VerifierConcreteKind::Mock),
            ..Default::default()
        })
    );
    let Ok(declared_looked_up) = declared_looked_up;
    assert_ne!(mock_looked_up.declaration, declared_looked_up.declaration);
}
// the_mock_member_returns_the_declaration_it_owns

// Enumeration:
// - a_member_without_settings_refuses_every_nonempty_document
// - the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup
// - the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup
// - every_declared_member_returns_the_declaration_it_owns (carried)
// - the_mock_member_returns_the_declaration_it_owns (carried)
