#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::admit_chain_selection;
use super::interface::*;
use super::mock::*;
use crate::base::provides::{
    AdmitBaseChainSettingsDeps, AdmitBaseChainSettingsErrorReturn, AdmitBaseChainSettingsParams,
    AdmitBaseChainSettingsPayload, AdmitBaseChainSettingsReturn,
    AdmitBaseChainSettingsSuccessReturnOverrides, BaseChainSettings,
    BaseChainSettingsDocumentErrorReturn, BaseChainSettingsOverrides,
    build_admit_base_chain_settings_success_return, build_base_chain_settings,
};
use crate::factory::provides::{
    ChainDeclarationOverrides, ChainEndpoint, ChainMemberIdentifier, ChainSelection,
    ChainSettingIdentifier, MockIChainAdapterFailureMode, build_chain_declaration,
};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    LookupChainDeclarationReturn, LookupChainDeclarationSuccessReturn,
};

/// Contract: Base's admitted settings are carried in its selection.
/// Arrange: the default deps except a production-typed settings handle
///   returning settings built with `endpoint` `http://localhost:8545`,
///   the default lookup, params for Base, and an empty document.
/// Act:     `admit_chain_selection` once.
/// Assert:  the whole success is `ChainSelection::Base` whose endpoint is
///   `http://localhost:8545`, settlement endpoint is
///   `https://ethereum-rpc.publicnode.com`, chain identifier is `8453`
///   big-endian, registry bytes are each `0xdd`, entitlement-contract
///   bytes are each `0x00`, anchor-state-registry bytes are those of
///   `0x909f6cf47ed12f010a796527f562bfc26c7f4e72`, and batch page limit
///   is `64`, each an independent literal.
#[test]
fn base_returns_a_selection_carrying_the_admitted_settings() {
    // Arrange
    fn admit_with_localhost<'a>(
        _deps: &AdmitBaseChainSettingsDeps<'a>,
        _params: AdmitBaseChainSettingsParams,
        _payload: AdmitBaseChainSettingsPayload,
    ) -> AdmitBaseChainSettingsReturn {
        Ok(build_admit_base_chain_settings_success_return(
            AdmitBaseChainSettingsSuccessReturnOverrides {
                settings: Some(build_base_chain_settings(BaseChainSettingsOverrides {
                    endpoint: Some(ChainEndpoint {
                        text: "http://localhost:8545".into(),
                    }),
                    ..Default::default()
                })),
            },
        ))
    }
    let deps = build_admit_chain_selection_deps(AdmitChainSelectionDepsOverrides {
        admit_base_chain_settings: Some(admit_with_localhost),
        ..Default::default()
    });
    let params = build_admit_chain_selection_params(Default::default());
    let payload = serde_json::json!({});

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitChainSelectionSuccessReturn {
            selection: ChainSelection::Base {
                settings: BaseChainSettings {
                    endpoint: ChainEndpoint {
                        text: "http://localhost:8545".into(),
                    },
                    settlement_endpoint: ChainEndpoint {
                        text: "https://ethereum-rpc.publicnode.com".into(),
                    },
                    chain_identifier: [
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0x21, 0x05,
                    ],
                    registry: [0xdd; 20],
                    entitlement_contract: [0x00; 20],
                    anchor_state_registry: [
                        0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27,
                        0xf5, 0x62, 0xbf, 0xc2, 0x6c, 0x7f, 0x4e, 0x72,
                    ],
                    batch_page_limit: 64,
                },
            },
        })
    );
}
// base_returns_a_selection_carrying_the_admitted_settings

/// Contract: the settings handle receives the declaration returned for
///   the selected member.
/// Arrange: a production-typed lookup handle returning
///   `build_chain_declaration` with `adapter_version` `7`, and a
///   production-typed settings handle asserting
///   `deps.declaration.adapter_version` equals `7` before returning a
///   built success.
/// Act:     `admit_chain_selection` for Base.
/// Assert:  the declaration assertion holds and the result is `Ok`,
///   proving no caller-restated declaration reaches settings admission.
#[test]
fn base_settings_admission_receives_the_looked_up_declaration() {
    // Arrange
    fn lookup_seven(
        _deps: &LookupChainDeclarationDeps,
        _params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: build_chain_declaration(ChainDeclarationOverrides {
                adapter_version: Some(7),
                ..Default::default()
            }),
        })
    }
    fn admit_asserting_declaration<'a>(
        deps: &AdmitBaseChainSettingsDeps<'a>,
        _params: AdmitBaseChainSettingsParams,
        _payload: AdmitBaseChainSettingsPayload,
    ) -> AdmitBaseChainSettingsReturn {
        assert_eq!(deps.declaration.adapter_version, 7);
        Ok(build_admit_base_chain_settings_success_return(
            Default::default(),
        ))
    }
    let deps = build_admit_chain_selection_deps(AdmitChainSelectionDepsOverrides {
        lookup_chain_declaration: Some(lookup_seven),
        admit_base_chain_settings: Some(admit_asserting_declaration),
    });
    let params = build_admit_chain_selection_params(Default::default());
    let payload = serde_json::json!({});

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert!(result.is_ok());
}
// base_settings_admission_receives_the_looked_up_declaration

/// Contract: a Base document-guard refusal is returned intact.
/// Arrange: the default handles, params for Base, and a document holding
///   the unknown key `network` — the untrusted table no builder owns,
///   stated as literal json.
/// Act:     `admit_chain_selection` for Base.
/// Assert:  the whole error equals `BaseDocument(UnknownKey {
///   path: String::new(), key: "network".into() })` by `assert_eq!`.
#[test]
fn base_carries_a_document_refusal_whole() {
    // Arrange
    let deps = build_admit_chain_selection_deps(Default::default());
    let params = build_admit_chain_selection_params(Default::default());
    let payload = serde_json::json!({ "network": "unused" });

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainSelectionErrorReturn::BaseDocument(
            BaseChainSettingsDocumentErrorReturn::UnknownKey {
                path: String::new(),
                key: "network".into(),
            },
        ))
    );
}
// base_carries_a_document_refusal_whole

/// Contract: a Base settings-admission refusal is returned intact.
/// Arrange: a production-typed settings handle returning `OutOfBounds {
///   setting: ChainSettingIdentifier::Endpoint, supplied:
///   "ftp://example.test" }` and a valid empty document.
/// Act:     `admit_chain_selection` for Base.
/// Assert:  the whole error equals `Base` carrying that independently
///   stated refusal by `assert_eq!`.
#[test]
fn base_carries_a_settings_admission_refusal_whole() {
    // Arrange
    fn refusing_admission<'a>(
        _deps: &AdmitBaseChainSettingsDeps<'a>,
        _params: AdmitBaseChainSettingsParams,
        _payload: AdmitBaseChainSettingsPayload,
    ) -> AdmitBaseChainSettingsReturn {
        Err(AdmitBaseChainSettingsErrorReturn::OutOfBounds {
            setting: ChainSettingIdentifier::Endpoint,
            supplied: "ftp://example.test".into(),
        })
    }
    let deps = build_admit_chain_selection_deps(AdmitChainSelectionDepsOverrides {
        admit_base_chain_settings: Some(refusing_admission),
        ..Default::default()
    });
    let params = build_admit_chain_selection_params(Default::default());
    let payload = serde_json::json!({});

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainSelectionErrorReturn::Base(
            AdmitBaseChainSettingsErrorReturn::OutOfBounds {
                setting: ChainSettingIdentifier::Endpoint,
                supplied: "ftp://example.test".into(),
            },
        ))
    );
}
// base_carries_a_settings_admission_refusal_whole

/// Contract: the member without settings accepts an empty table.
/// Arrange: mocks-gated `ChainMemberIdentifier::Mock`, the default deps,
///   and the payload `serde_json::json!({})`.
/// Act:     `admit_chain_selection`.
/// Assert:  the whole success equals `ChainSelection::Mock {
///   failure_mode: MockIChainAdapterFailureMode::NoFailure }`.
#[test]
fn mock_returns_its_selection_for_an_empty_document() {
    // Arrange
    let deps = build_admit_chain_selection_deps(Default::default());
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let payload = serde_json::json!({});

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitChainSelectionSuccessReturn {
            selection: ChainSelection::Mock {
                failure_mode: MockIChainAdapterFailureMode::NoFailure,
            },
        })
    );
}
// mock_returns_its_selection_for_an_empty_document

/// Contract: a member without settings refuses a supplied setting.
/// Arrange: `ChainMemberIdentifier::Mock` and an object with the key
///   `failure_mode`.
/// Act:     `admit_chain_selection`.
/// Assert:  the whole error equals `UnexpectedSettings {
///   member: ChainMemberIdentifier::Mock }`.
#[test]
fn mock_refuses_a_document_that_supplies_a_setting() {
    // Arrange
    let deps = build_admit_chain_selection_deps(Default::default());
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let payload = serde_json::json!({ "failure_mode": "transport_refused" });

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainSelectionErrorReturn::UnexpectedSettings {
            member: ChainMemberIdentifier::Mock,
        })
    );
}
// mock_refuses_a_document_that_supplies_a_setting

/// Contract: a member without settings accepts only an empty table.
/// Arrange: `ChainMemberIdentifier::Mock` and `serde_json::json!(7)`.
/// Act:     `admit_chain_selection`.
/// Assert:  the same whole `UnexpectedSettings` error, with no settings
///   guard or adapter invoked.
#[test]
fn mock_refuses_a_document_that_is_not_a_table() {
    // Arrange
    let deps = build_admit_chain_selection_deps(Default::default());
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let payload = serde_json::json!(7);

    // Act
    let result = admit_chain_selection(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitChainSelectionErrorReturn::UnexpectedSettings {
            member: ChainMemberIdentifier::Mock,
        })
    );
}
// mock_refuses_a_document_that_is_not_a_table
