#![cfg(feature = "mocks")]

use proof::{
    AdmitProofSelectionErrorReturn, AdmitProofSelectionParamsOverrides,
    AdmitProofSelectionPayloadErrorReturn, DELIVERY_PROOF_CONCRETES, DeliveryProofConcrete,
    MockIDeliveryProofAdapterFailureMode, admit_proof_selection, build_admit_proof_selection_deps,
    build_admit_proof_selection_params,
};
use serde_json::{Map, Value};

/// Contract: every real identifier and an empty object returns its selection.
/// Arrange: every member of `DELIVERY_PROOF_CONCRETES`.
/// Act:     the public admission.
/// Assert:  the result is `Ok` and the selection equals `DeliveryProofConcrete::SchnorrFs`.
/// Boundary: the public admission and family declared set.
/// Mocked:  no outer-edge collaborator.
#[test]
fn each_declared_real_member_returns_its_selection() {
    // Arrange
    let deps = build_admit_proof_selection_deps(Default::default());

    for identifier in DELIVERY_PROOF_CONCRETES {
        let params = build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(*identifier),
        });

        // Act
        let result = admit_proof_selection(&deps, params, Value::Object(Map::new()));

        // Assert
        let selection = result.ok().map(|success| success.selection);
        assert_eq!(selection, Some(DeliveryProofConcrete::SchnorrFs));
    }
}
// each_declared_real_member_returns_its_selection

/// Contract: every mock failure mode and an empty object returns a selection carrying that mode.
/// Arrange: `NoFailure` and `NonceDrawRefused`.
/// Act:     the public admission.
/// Assert:  the first selection equals the `NoFailure` mock member and the second equals the `NonceDrawRefused` mock member.
/// Boundary: the public admission and official mocks.
/// Mocked:  no outer-edge collaborator; the mock member is the input.
#[test]
fn each_mock_failure_mode_returns_its_selection() {
    // Arrange
    let deps = build_admit_proof_selection_deps(Default::default());
    let no_failure_params =
        build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            )),
        });
    let nonce_draw_refused_params =
        build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
            )),
        });

    // Act
    let no_failure_result =
        admit_proof_selection(&deps, no_failure_params, Value::Object(Map::new()));
    let nonce_draw_refused_result =
        admit_proof_selection(&deps, nonce_draw_refused_params, Value::Object(Map::new()));

    // Assert
    assert_eq!(
        no_failure_result.ok().map(|success| success.selection),
        Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure
        ))
    );
    assert_eq!(
        nonce_draw_refused_result
            .ok()
            .map(|success| success.selection),
        Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
        ))
    );
}
// each_mock_failure_mode_returns_its_selection

/// Contract: every real member and a non-empty object returns the member's whole refusal.
/// Arrange: every real member and distinct setting values.
/// Act:     the public admission.
/// Assert:  the whole `Payload` error names `DeliveryProofConcrete::SchnorrFs` and carries `UnexpectedSettings`.
/// Boundary: the public admission.
/// Mocked:  nothing.
#[test]
fn a_real_member_document_supplying_any_setting_is_refused_with_the_members_error() {
    // Arrange
    let deps = build_admit_proof_selection_deps(Default::default());

    for identifier in DELIVERY_PROOF_CONCRETES {
        for setting in [Value::Null, Value::from(true), Value::from(1)] {
            let params = build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
                identifier: Some(*identifier),
            });
            let mut document = Map::new();
            document.insert("setting".to_string(), setting);

            // Act
            let result = admit_proof_selection(&deps, params, Value::Object(document));

            // Assert
            assert_eq!(
                result.err(),
                Some(AdmitProofSelectionErrorReturn::Payload {
                    identifier: DeliveryProofConcrete::SchnorrFs,
                    error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
                })
            );
        }
    }
}
// a_real_member_document_supplying_any_setting_is_refused_with_the_members_error

/// Contract: every mock failure mode and a non-empty object returns the whole `Payload` refusal carrying that mode and `UnexpectedSettings`.
/// Arrange: both failure modes and distinct setting values.
/// Act:     the public admission.
/// Assert:  the `NoFailure` case and the `NonceDrawRefused` case each return their whole independently stated `Payload` error.
/// Boundary: the public admission and official mocks.
/// Mocked:  no outer-edge collaborator.
#[test]
fn a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error() {
    // Arrange
    let deps = build_admit_proof_selection_deps(Default::default());
    let no_failure_params =
        build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            )),
        });
    let nonce_draw_refused_params =
        build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
            )),
        });
    let mut no_failure_document = Map::new();
    no_failure_document.insert("setting".to_string(), Value::Null);
    let mut nonce_draw_refused_document = Map::new();
    nonce_draw_refused_document.insert("setting".to_string(), Value::from(2));

    // Act
    let no_failure_result =
        admit_proof_selection(&deps, no_failure_params, Value::Object(no_failure_document));
    let nonce_draw_refused_result = admit_proof_selection(
        &deps,
        nonce_draw_refused_params,
        Value::Object(nonce_draw_refused_document),
    );

    // Assert
    assert_eq!(
        no_failure_result.err(),
        Some(AdmitProofSelectionErrorReturn::Payload {
            identifier: DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure
            ),
            error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
        })
    );
    assert_eq!(
        nonce_draw_refused_result.err(),
        Some(AdmitProofSelectionErrorReturn::Payload {
            identifier: DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
            ),
            error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
        })
    );
}
// a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error

/// Contract: scalar, array, and null documents return the member's whole `Payload` refusal carrying `UnexpectedSettings`.
/// Arrange: every non-object kind for the real and mock member kinds.
/// Act:     the public admission.
/// Assert:  the real case, the `NoFailure` mock case, and the `NonceDrawRefused` mock case each return their whole independently stated `Payload` error.
/// Boundary: the public admission.
/// Mocked:  nothing.
#[test]
fn a_non_object_document_is_refused_with_the_members_error() {
    // Arrange
    let deps = build_admit_proof_selection_deps(Default::default());

    for document in [Value::Null, Value::from(true), Value::Array(Vec::new())] {
        let real_params = build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
            identifier: Some(DeliveryProofConcrete::SchnorrFs),
        });
        let no_failure_params =
            build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
                identifier: Some(DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                )),
            });
        let nonce_draw_refused_params =
            build_admit_proof_selection_params(AdmitProofSelectionParamsOverrides {
                identifier: Some(DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                )),
            });

        // Act
        let real_result = admit_proof_selection(&deps, real_params, document.clone());
        let no_failure_result = admit_proof_selection(&deps, no_failure_params, document.clone());
        let nonce_draw_refused_result =
            admit_proof_selection(&deps, nonce_draw_refused_params, document);

        // Assert
        assert_eq!(
            real_result.err(),
            Some(AdmitProofSelectionErrorReturn::Payload {
                identifier: DeliveryProofConcrete::SchnorrFs,
                error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
            })
        );
        assert_eq!(
            no_failure_result.err(),
            Some(AdmitProofSelectionErrorReturn::Payload {
                identifier: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure
                ),
                error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
            })
        );
        assert_eq!(
            nonce_draw_refused_result.err(),
            Some(AdmitProofSelectionErrorReturn::Payload {
                identifier: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                error: AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings,
            })
        );
    }
}
// a_non_object_document_is_refused_with_the_members_error

// Public-surface enumeration: the own entries
//   `each_declared_real_member_returns_its_selection`,
//   `each_mock_failure_mode_returns_its_selection`,
//   `a_real_member_document_supplying_any_setting_is_refused_with_the_members_error`,
//   `a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error`,
//   and `a_non_object_document_is_refused_with_the_members_error`, each proven
//   by the block of the same name above.
