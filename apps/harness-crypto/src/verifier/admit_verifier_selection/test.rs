#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use super::super::factory::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_verifier_declaration,
};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationReturn,
    LookupVerifierDeclarationSuccessReturn,
};
use super::admit_verifier_selection;
use super::interface::*;
use super::mock::*;

static COUNTING_LOOKUP_CALLS: AtomicUsize = AtomicUsize::new(0);
static EVM_RECORDED_IDENTIFIER: Mutex<Option<VerifierConcreteKind>> = Mutex::new(None);
static MOCK_RECORDED_IDENTIFIER: Mutex<Option<VerifierConcreteKind>> = Mutex::new(None);

fn counting_lookup(
    _deps: &LookupVerifierDeclarationDeps,
    _params: LookupVerifierDeclarationParams,
    _payload: LookupVerifierDeclarationPayload,
) -> LookupVerifierDeclarationReturn {
    COUNTING_LOOKUP_CALLS.fetch_add(1, Ordering::SeqCst);
    Ok(LookupVerifierDeclarationSuccessReturn {
        declaration: build_verifier_declaration(Default::default()),
    })
}

fn recording_evm_lookup(
    _deps: &LookupVerifierDeclarationDeps,
    params: LookupVerifierDeclarationParams,
    _payload: LookupVerifierDeclarationPayload,
) -> LookupVerifierDeclarationReturn {
    let mut recorded: MutexGuard<'_, Option<VerifierConcreteKind>> =
        EVM_RECORDED_IDENTIFIER.lock().unwrap();
    *recorded = Some(params.identifier);
    Ok(LookupVerifierDeclarationSuccessReturn {
        declaration: build_verifier_declaration(Default::default()),
    })
}

fn recording_mock_lookup(
    _deps: &LookupVerifierDeclarationDeps,
    params: LookupVerifierDeclarationParams,
    _payload: LookupVerifierDeclarationPayload,
) -> LookupVerifierDeclarationReturn {
    let mut recorded: MutexGuard<'_, Option<VerifierConcreteKind>> =
        MOCK_RECORDED_IDENTIFIER.lock().unwrap();
    *recorded = Some(params.identifier);
    Ok(LookupVerifierDeclarationSuccessReturn {
        declaration: build_verifier_declaration(Default::default()),
    })
}

/// Contract: a payload that is not an object with no entries →
///   `Err(UnexpectedSettings { member })` before the lookup is called.
/// Arrange: for each member `VerifierConcreteKind::Evm` and
///   `VerifierConcreteKind::Mock`, a supplied-key object
///   `serde_json::json!({ "unexpected": true })` and a non-table
///   `serde_json::json!(7)`, the deps handed a call-counting lookup.
/// Act:    `admit_verifier_selection` over each of the four cases.
/// Assert: each result equals `Err(AdmitVerifierSelectionErrorReturn::
///   UnexpectedSettings { member })` with `member` the case's identifier,
///   and the lookup's count is `0`.
#[test]
fn a_member_without_settings_refuses_every_nonempty_document() {
    // Arrange
    let deps = build_admit_verifier_selection_deps(counting_lookup, Default::default());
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
        let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
            identifier: Some(member),
        });
        let result = admit_verifier_selection(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings { member })
        );
    }
    assert_eq!(COUNTING_LOOKUP_CALLS.load(Ordering::SeqCst), 0);
}
// a_member_without_settings_refuses_every_nonempty_document

/// Contract: an empty-object payload over `Evm` → `Ok` holding the fieldless
///   `VerifierConcrete::Evm`.
/// Arrange: the identifier `Evm`, the deps handed a lookup that records its
///   params' identifier, and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`.
/// Assert: the result equals `Ok` of the success return built over the
///   selection `VerifierConcrete::Evm`, and the recorded identifier equals
///   `VerifierConcreteKind::Evm`.
#[test]
fn the_evm_member_selects_its_fieldless_concrete() {
    // Arrange
    let deps = build_admit_verifier_selection_deps(recording_evm_lookup, Default::default());
    let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Evm),
    });
    let payload = serde_json::json!({});

    // Act
    let result = admit_verifier_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_verifier_selection_success_return(
            AdmitVerifierSelectionSuccessReturnOverrides {
                selection: Some(VerifierConcrete::Evm),
            },
        ))
    );
    assert_eq!(
        *EVM_RECORDED_IDENTIFIER.lock().unwrap(),
        Some(VerifierConcreteKind::Evm)
    );
}
// the_evm_member_selects_its_fieldless_concrete

/// Contract: an empty-object payload over `Mock` → `Ok` holding
///   `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`.
/// Arrange: the identifier `Mock`, the deps handed a lookup that records its
///   params' identifier, and `serde_json::json!({})`.
/// Act:    `admit_verifier_selection`.
/// Assert: the result equals `Ok` of the success return built over the
///   selection `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::
///   NoFailure)`, and the recorded identifier equals `VerifierConcreteKind::
///   Mock`.
#[test]
fn the_mock_member_selects_the_mock_concrete_under_no_failure() {
    // Arrange
    let deps = build_admit_verifier_selection_deps(recording_mock_lookup, Default::default());
    let params = build_admit_verifier_selection_params(AdmitVerifierSelectionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
    });
    let payload = serde_json::json!({});

    // Act
    let result = admit_verifier_selection(&deps, params, payload);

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
    assert_eq!(
        *MOCK_RECORDED_IDENTIFIER.lock().unwrap(),
        Some(VerifierConcreteKind::Mock)
    );
}
// the_mock_member_selects_the_mock_concrete_under_no_failure
