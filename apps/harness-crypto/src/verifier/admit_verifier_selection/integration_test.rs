#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::factory::provides::{
    MockIVerifierAdapterFailureMode, VERIFIER_CONCRETES, VerifierConcrete, VerifierConcreteKind,
    VerifierConcreteOverrides, VerifierDeclarationOverrides, build_verifier_concrete,
    build_verifier_declaration,
};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, lookup_verifier_declaration,
};
use super::admit_verifier_selection;
use super::interface::*;
use super::mock::*;

/// Contract: an empty-object payload over `VerifierConcreteKind::Evm` → `Ok`
///   holding the fieldless `VerifierConcrete::Evm`, the declaration read
///   through the real lookup.
/// Arrange: the deps `&ADMIT_VERIFIER_SELECTION_DEPS`, the params from their
///   builder naming `Evm`, and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`, then `lookup_verifier_declaration`
///   over the same identifier.
/// Assert: the result equals `Ok` of the success return built over
///   `VerifierConcrete::Evm`, and the looked-up declaration equals the
///   independently expected fixture with `identifier` `VerifierConcreteKind::
///   Evm`.
/// Boundary: `admit_verifier_selection` and `lookup_verifier_declaration`,
///   both real.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup() {
    // Arrange
    let deps = &ADMIT_VERIFIER_SELECTION_DEPS;
    let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Evm),
    });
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
    assert_eq!(
        result,
        Ok(build_admit_verifier_selection_success_return(
            AdmitVerifierSelectionSuccessReturnOverrides {
                selection: Some(VerifierConcrete::Evm),
            },
        ))
    );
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

/// Contract: an empty-object payload over `VerifierConcreteKind::Mock` → `Ok`
///   holding `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::
///   NoFailure)`, the declaration read through the real lookup.
/// Arrange: the deps `&ADMIT_VERIFIER_SELECTION_DEPS`, the params from their
///   builder naming `Mock`, and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`, then `lookup_verifier_declaration`
///   over the same identifier.
/// Assert: the result equals `Ok` of the success return built over
///   `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`,
///   and the looked-up declaration equals the independently expected fixture
///   with `identifier` `VerifierConcreteKind::Mock`.
/// Boundary: `admit_verifier_selection` and `lookup_verifier_declaration`,
///   both real.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup() {
    // Arrange
    let deps = &ADMIT_VERIFIER_SELECTION_DEPS;
    let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
    });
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
    assert_eq!(
        result,
        Ok(build_admit_verifier_selection_success_return(
            AdmitVerifierSelectionSuccessReturnOverrides {
                selection: Some(VerifierConcrete::Mock(
                    MockIVerifierAdapterFailureMode::NoFailure,
                )),
            },
        ))
    );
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

/// Contract: each member of `VERIFIER_CONCRETES` with an empty-object payload
///   → `Ok` whose selection equals `build_verifier_concrete` for that member.
/// Arrange: for each identifier of `VERIFIER_CONCRETES`, the deps
///   `&ADMIT_VERIFIER_SELECTION_DEPS` and the params from their builder
///   naming the identifier, and the payload `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`, once per identifier.
/// Assert: the result equals `Ok` of the success return built over the
///   selection `build_verifier_concrete` returns for that member.
/// Boundary: `admit_verifier_selection` over
///   `ADMIT_VERIFIER_SELECTION_DEPS` and the real
///   `lookup_verifier_declaration`.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain() {
    for &identifier in VERIFIER_CONCRETES {
        // Arrange
        let deps = &ADMIT_VERIFIER_SELECTION_DEPS;
        let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
            identifier: Some(identifier),
        });
        let payload = serde_json::json!({});

        // Act
        let result = admit_verifier_selection(deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(build_admit_verifier_selection_success_return(
                AdmitVerifierSelectionSuccessReturnOverrides {
                    selection: Some(build_verifier_concrete(
                        identifier,
                        VerifierConcreteOverrides::default(),
                    )),
                },
            ))
        );
    }
}
// every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain

// Enumeration:
// - the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup
// - the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup
// - every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain
// - every_declared_member_returns_the_declaration_it_owns (carried)
// - the_mock_member_returns_the_declaration_it_owns (carried)
