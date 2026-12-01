#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::admit_chain_forms_selection;
use super::interface::{
    AdmitChainFormsSelectionErrorReturn, AdmitChainFormsSelectionSuccessReturn,
};
use super::mock::{
    AdmitChainFormsSelectionParamsOverrides, build_admit_chain_forms_selection_deps,
    build_admit_chain_forms_selection_params,
};
use crate::factory::provides::{CHAIN_FORMS_CONCRETES, ChainFormsConcrete};

/// Contract: a `Value::Null` payload → `Ok` whose `selection` is the params' member.
/// Arrange: a real member of `CHAIN_FORMS_CONCRETES` and the payload `serde_json::Value::Null`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Ok(AdmitChainFormsSelectionSuccessReturn { selection })` with `selection` the member named.
#[test]
fn a_null_document_selects_the_params_member() {
    // Arrange
    let member = CHAIN_FORMS_CONCRETES[0];
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(member),
        });
    let payload = serde_json::Value::Null;

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitChainFormsSelectionSuccessReturn { selection: member })
    );
}
// a_null_document_selects_the_params_member

/// Contract: an empty `Value::Object` payload → `Ok` whose `selection` is the params' member.
/// Arrange: a real member of `CHAIN_FORMS_CONCRETES` and the payload `serde_json::json!({})`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Ok(AdmitChainFormsSelectionSuccessReturn { selection })` with `selection` the member named.
#[test]
fn an_empty_object_selects_the_params_member() {
    // Arrange
    let member = CHAIN_FORMS_CONCRETES[0];
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(member),
        });
    let payload = serde_json::json!({});

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitChainFormsSelectionSuccessReturn { selection: member })
    );
}
// an_empty_object_selects_the_params_member

/// Contract: a `Value::Null` payload over `ChainFormsConcrete::Mock` → `Ok` whose `selection` is `Mock`.
/// Arrange: the member `Mock` and the payload `serde_json::Value::Null`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Ok(AdmitChainFormsSelectionSuccessReturn { selection: ChainFormsConcrete::Mock })`.
#[test]
fn a_null_document_selects_the_mock_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Mock),
        });
    let payload = serde_json::Value::Null;

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitChainFormsSelectionSuccessReturn {
            selection: ChainFormsConcrete::Mock
        })
    );
}
// a_null_document_selects_the_mock_member

/// Contract: a nonempty `Value::Object` → `Err(SettingSupplied { concrete })` naming the member passed.
/// Arrange: the member `ChainFormsConcrete::Evm` and the payload `serde_json::json!({ "key": "value" })`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Evm })`.
#[test]
fn a_nonempty_object_is_refused_naming_the_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload = serde_json::json!({ "key": "value" });

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Evm
        })
    );
}
// a_nonempty_object_is_refused_naming_the_member

/// Contract: a scalar payload → `Err(SettingSupplied { concrete })`.
/// Arrange: the member `ChainFormsConcrete::Evm` and the payload `serde_json::json!(3)`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Evm })`.
#[test]
fn a_scalar_is_refused_naming_the_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload = serde_json::json!(3);

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Evm
        })
    );
}
// a_scalar_is_refused_naming_the_member

/// Contract: an array payload → `Err(SettingSupplied { concrete })`.
/// Arrange: the member `ChainFormsConcrete::Evm` and the payload `serde_json::json!([])`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Evm })`.
#[test]
fn an_array_is_refused_naming_the_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload = serde_json::json!([]);

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Evm
        })
    );
}
// an_array_is_refused_naming_the_member

/// Contract: a boolean payload → `Err(SettingSupplied { concrete })`.
/// Arrange: the member `ChainFormsConcrete::Evm` and the payload `serde_json::json!(true)`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Evm })`.
#[test]
fn a_boolean_is_refused_naming_the_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload = serde_json::json!(true);

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Evm
        })
    );
}
// a_boolean_is_refused_naming_the_member

/// Contract: a string payload → `Err(SettingSupplied { concrete })`.
/// Arrange: the member `ChainFormsConcrete::Evm` and the payload `serde_json::json!("text")`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Evm })`.
#[test]
fn a_string_is_refused_naming_the_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
        });
    let payload = serde_json::json!("text");

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Evm
        })
    );
}
// a_string_is_refused_naming_the_member

/// Contract: a number payload over `ChainFormsConcrete::Mock` → `Err(SettingSupplied { concrete: ChainFormsConcrete::Mock })`.
/// Arrange: the member `Mock` and the payload `serde_json::json!(7)`.
/// Act: `admit_chain_forms_selection`.
/// Assert: the result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: ChainFormsConcrete::Mock })`.
#[test]
fn a_number_is_refused_naming_the_mock_member() {
    // Arrange
    let deps = build_admit_chain_forms_selection_deps(Default::default());
    let params =
        build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
            concrete: Some(ChainFormsConcrete::Mock),
        });
    let payload = serde_json::json!(7);

    // Act
    let result = admit_chain_forms_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
            concrete: ChainFormsConcrete::Mock
        })
    );
}
// a_number_is_refused_naming_the_mock_member
