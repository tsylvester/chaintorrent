use serde_json::{Map, Value};

use crate::factory::provides::SignatureConcrete;

use super::admit_signature_selection;
use super::provides::{
    AdmitSignatureSelectionDepsOverrides, AdmitSignatureSelectionErrorReturn,
    AdmitSignatureSelectionParamsOverrides, AdmitSignatureSelectionSuccessReturnOverrides,
    build_admit_signature_selection_deps, build_admit_signature_selection_params,
    build_admit_signature_selection_success_return,
};

/// Contract: `SignatureConcrete::Ed25519` with `Value::Null` returns `Ok` with `selection: Ed25519`.
/// Arrange: the fieldless deps builder; the params builder overriding `concrete` with `Ed25519`; payload `Value::Null`.
/// Act:     `admit_signature_selection` once on the built deps and params and the null payload.
/// Assert:  the whole result equals `Ok` with `selection: SignatureConcrete::Ed25519`.
#[test]
fn ed25519_admits_a_null_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Ed25519),
    });
    let payload = Value::Null;

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Ed25519),
            },
        )),
    );
    // ed25519_admits_a_null_settings_document
}

/// Contract: `SignatureConcrete::Ed25519` with an empty object returns `Ok` with `selection: Ed25519`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Ed25519`; payload `Value::Object(Map::new())`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `Ed25519` selection.
#[test]
fn ed25519_admits_an_empty_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Ed25519),
    });
    let payload = Value::Object(Map::new());

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Ed25519),
            },
        )),
    );
    // ed25519_admits_an_empty_settings_document
}

/// Contract: `SignatureConcrete::Secp256k1` with `Value::Null` returns `Ok` with `selection: Secp256k1`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Secp256k1`; payload `Value::Null`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `Secp256k1` selection.
#[test]
fn secp256k1_admits_a_null_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Secp256k1),
    });
    let payload = Value::Null;

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Secp256k1),
            },
        )),
    );
    // secp256k1_admits_a_null_settings_document
}

/// Contract: `SignatureConcrete::Secp256k1` with an empty object returns `Ok` with `selection: Secp256k1`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Secp256k1`; payload `Value::Object(Map::new())`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `Secp256k1` selection.
#[test]
fn secp256k1_admits_an_empty_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Secp256k1),
    });
    let payload = Value::Object(Map::new());

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Secp256k1),
            },
        )),
    );
    // secp256k1_admits_an_empty_settings_document
}

/// Contract: `SignatureConcrete::MlDsa65` with `Value::Null` returns `Ok` with `selection: MlDsa65`.
/// Arrange: the fieldless deps; params overriding `concrete` with `MlDsa65`; payload `Value::Null`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `MlDsa65` selection.
#[test]
fn ml_dsa_65_admits_a_null_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::MlDsa65),
    });
    let payload = Value::Null;

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::MlDsa65),
            },
        )),
    );
    // ml_dsa_65_admits_a_null_settings_document
}

/// Contract: `SignatureConcrete::MlDsa65` with an empty object returns `Ok` with `selection: MlDsa65`.
/// Arrange: the fieldless deps; params overriding `concrete` with `MlDsa65`; payload `Value::Object(Map::new())`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `MlDsa65` selection.
#[test]
fn ml_dsa_65_admits_an_empty_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::MlDsa65),
    });
    let payload = Value::Object(Map::new());

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::MlDsa65),
            },
        )),
    );
    // ml_dsa_65_admits_an_empty_settings_document
}

/// Contract: `SignatureConcrete::Mock` with `Value::Null` returns `Ok` with `selection: Mock`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Mock`; payload `Value::Null`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `Mock` selection.
#[test]
fn mock_admits_a_null_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Mock),
    });
    let payload = Value::Null;

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Mock),
            },
        )),
    );
    // mock_admits_a_null_settings_document
}

/// Contract: `SignatureConcrete::Mock` with an empty object returns `Ok` with `selection: Mock`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Mock`; payload `Value::Object(Map::new())`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole success equals the independently stated `Mock` selection.
#[test]
fn mock_admits_an_empty_settings_document() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Mock),
    });
    let payload = Value::Object(Map::new());

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_signature_selection_success_return(
            AdmitSignatureSelectionSuccessReturnOverrides {
                selection: Some(SignatureConcrete::Mock),
            },
        )),
    );
    // mock_admits_an_empty_settings_document
}

/// Contract: `SignatureConcrete::Ed25519` with an object containing a setting returns `Err(UnexpectedSettings { concrete: Ed25519 })`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Ed25519`; payload an object whose sole key is `unexpected` with value `true`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole result equals `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: SignatureConcrete::Ed25519 })`.
#[test]
fn ed25519_refuses_a_document_supplying_a_setting() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Ed25519),
    });
    let mut document = Map::new();
    document.insert("unexpected".into(), Value::Bool(true));
    let payload = Value::Object(document);

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
            concrete: SignatureConcrete::Ed25519,
        }),
    );
    // ed25519_refuses_a_document_supplying_a_setting
}

/// Contract: `SignatureConcrete::Secp256k1` with an object containing a setting returns `Err(UnexpectedSettings { concrete: Secp256k1 })`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Secp256k1`; payload an object whose sole key is `unexpected` with value `false`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole error equals `UnexpectedSettings { concrete: SignatureConcrete::Secp256k1 }`.
#[test]
fn secp256k1_refuses_a_document_supplying_a_setting() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Secp256k1),
    });
    let mut document = Map::new();
    document.insert("unexpected".into(), Value::Bool(false));
    let payload = Value::Object(document);

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
            concrete: SignatureConcrete::Secp256k1,
        }),
    );
    // secp256k1_refuses_a_document_supplying_a_setting
}

/// Contract: `SignatureConcrete::MlDsa65` with an object containing a setting returns `Err(UnexpectedSettings { concrete: MlDsa65 })`.
/// Arrange: the fieldless deps; params overriding `concrete` with `MlDsa65`; payload an object whose sole key is `unexpected` with value `0`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole error equals `UnexpectedSettings { concrete: SignatureConcrete::MlDsa65 }`.
#[test]
fn ml_dsa_65_refuses_a_document_supplying_a_setting() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::MlDsa65),
    });
    let mut document = Map::new();
    document.insert("unexpected".into(), Value::from(0));
    let payload = Value::Object(document);

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
            concrete: SignatureConcrete::MlDsa65,
        }),
    );
    // ml_dsa_65_refuses_a_document_supplying_a_setting
}

/// Contract: `SignatureConcrete::Mock` with an object containing a setting returns `Err(UnexpectedSettings { concrete: Mock })`.
/// Arrange: the fieldless deps; params overriding `concrete` with `Mock`; payload an object whose sole key is `unexpected` with value `null`.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole error equals `UnexpectedSettings { concrete: SignatureConcrete::Mock }`.
#[test]
fn mock_refuses_a_document_supplying_a_setting() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Mock),
    });
    let mut document = Map::new();
    document.insert("unexpected".into(), Value::Null);
    let payload = Value::Object(document);

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
            concrete: SignatureConcrete::Mock,
        }),
    );
    // mock_refuses_a_document_supplying_a_setting
}

/// Contract: a member with a payload that is neither null nor an object returns `Err(UnexpectedSettings { concrete })` naming that member.
/// Arrange: the fieldless deps; params overriding `concrete` with `Ed25519`; payload `Value::Bool(true)`, which is not a settings document.
/// Act:     `admit_signature_selection` once.
/// Assert:  the whole error equals `UnexpectedSettings { concrete: SignatureConcrete::Ed25519 }`.
#[test]
fn a_non_object_settings_document_is_refused() {
    // Arrange
    let deps = build_admit_signature_selection_deps(AdmitSignatureSelectionDepsOverrides);
    let params = build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
        concrete: Some(SignatureConcrete::Ed25519),
    });
    let payload = Value::Bool(true);

    // Act
    let result = admit_signature_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
            concrete: SignatureConcrete::Ed25519,
        }),
    );
    // a_non_object_settings_document_is_refused
}
