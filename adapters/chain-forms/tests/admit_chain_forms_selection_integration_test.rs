#![cfg(feature = "mocks")]

use chain_forms::{
    ADMIT_CHAIN_FORMS_SELECTION_DEPS, AdmitChainFormsSelectionErrorReturn,
    AdmitChainFormsSelectionParamsOverrides, AdmitChainFormsSelectionSuccessReturn,
    AdmitChainFormsSelectionSuccessReturnOverrides, CHAIN_FORMS_CONCRETES, ChainFormsConcrete,
    admit_chain_forms_selection, build_admit_chain_forms_selection_params,
    build_admit_chain_forms_selection_success_return,
};

/// Contract: own entry `a_document_supplying_no_setting_selects_the_params_member`.
/// Arrange: each member of `CHAIN_FORMS_CONCRETES`, once with `serde_json::Value::Null` and once with `serde_json::json!({})`.
/// Act: `admit_chain_forms_selection` over each member and document.
/// Assert: each result equals `Ok(build_admit_chain_forms_selection_success_return(AdmitChainFormsSelectionSuccessReturnOverrides { selection: Some(member) }))` with `member` the member named.
/// Boundary: the public `admit_chain_forms_selection`.
/// Mocked: nothing.
#[test]
fn admit_chain_forms_selection_selects_each_declared_member_under_no_setting_for_an_outside_caller()
{
    // Arrange
    let documents = [serde_json::Value::Null, serde_json::json!({})];

    // Act
    for &member in CHAIN_FORMS_CONCRETES {
        for document in &documents {
            let params =
                build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
                    concrete: Some(member),
                    ..Default::default()
                });
            let result = admit_chain_forms_selection(
                &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
                params,
                document.clone(),
            );

            // Assert
            assert_eq!(
                result,
                Ok(build_admit_chain_forms_selection_success_return(
                    AdmitChainFormsSelectionSuccessReturnOverrides {
                        selection: Some(member),
                        ..Default::default()
                    }
                ))
            );
        }
    }
}
// admit_chain_forms_selection_selects_each_declared_member_under_no_setting_for_an_outside_caller

/// Contract: own entry `a_document_supplying_no_setting_selects_the_params_member`, over the mock member.
/// Arrange: the member `ChainFormsConcrete::Mock`, once with `serde_json::Value::Null` and once with `serde_json::json!({})`.
/// Act: `admit_chain_forms_selection` over each document.
/// Assert: each result equals `Ok(AdmitChainFormsSelectionSuccessReturn { selection: ChainFormsConcrete::Mock })`.
/// Boundary: the public `admit_chain_forms_selection`.
/// Mocked: nothing, because the mock member is the family's own mock member.
#[test]
fn admit_chain_forms_selection_selects_the_mock_member_under_no_setting_for_an_outside_caller() {
    // Arrange
    let member = ChainFormsConcrete::Mock;
    let documents = [serde_json::Value::Null, serde_json::json!({})];

    // Act
    for document in &documents {
        let params =
            build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
                concrete: Some(member),
                ..Default::default()
            });
        let result = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            params,
            document.clone(),
        );

        // Assert
        assert_eq!(
            result,
            Ok(AdmitChainFormsSelectionSuccessReturn {
                selection: ChainFormsConcrete::Mock
            })
        );
    }
}
// admit_chain_forms_selection_selects_the_mock_member_under_no_setting_for_an_outside_caller

/// Contract: own entry `a_document_supplying_a_setting_is_refused_naming_the_member`.
/// Arrange: the member `ChainFormsConcrete::Evm` and each of a nonempty object `serde_json::json!({ "key": "value" })`, a scalar `serde_json::json!(3)`, an array `serde_json::json!([])`, a boolean `serde_json::json!(true)`, a string `serde_json::json!("text")`, and a number `serde_json::json!(7)`; the same documents over `ChainFormsConcrete::Mock`.
/// Act: `admit_chain_forms_selection` over each member and document.
/// Assert: each result equals `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: member })` naming the member passed.
/// Boundary: the public `admit_chain_forms_selection`.
/// Mocked: nothing.
#[test]
fn admit_chain_forms_selection_refuses_each_supplied_document_kind_naming_the_member() {
    // Arrange
    let members = [ChainFormsConcrete::Evm, ChainFormsConcrete::Mock];
    let documents = [
        serde_json::json!({ "key": "value" }),
        serde_json::json!(3),
        serde_json::json!([]),
        serde_json::json!(true),
        serde_json::json!("text"),
        serde_json::json!(7),
    ];

    // Act
    for member in members {
        for document in &documents {
            let params =
                build_admit_chain_forms_selection_params(AdmitChainFormsSelectionParamsOverrides {
                    concrete: Some(member),
                    ..Default::default()
                });
            let result = admit_chain_forms_selection(
                &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
                params,
                document.clone(),
            );

            // Assert
            assert_eq!(
                result,
                Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: member })
            );
        }
    }
}
// admit_chain_forms_selection_refuses_each_supplied_document_kind_naming_the_member
