#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::admit_chain_selection;
use super::interface::*;
use super::mock::*;
use crate::base::provides::{
    AdmitBaseChainSettingsErrorReturn, BaseChainSettingsDocumentCorruptions,
    BaseChainSettingsDocumentErrorReturn, BaseChainSettingsOverrides, build_base_chain_settings,
    invalidate_base_chain_settings_document,
};
use crate::factory::provides::{
    ChainEndpointOverrides, ChainMemberIdentifier, ChainSelection, ChainSettingIdentifier,
    build_chain_endpoint,
};

/// Contract: the call over `ChainMemberIdentifier::Base` with a document
///   that supplies nothing returns `Ok` whose selection is
///   `ChainSelection::Base` holding every setting admitted from its
///   declaration default.
/// Arrange: `invalidate_base_chain_settings_document` with no corruption.
/// Act:    `admit_chain_selection` over `Base`, the deps
///   `&ADMIT_CHAIN_SELECTION_DEPS`.
/// Assert: the selection equals `ChainSelection::Base` holding
///   `build_base_chain_settings` with every field overridden by an
///   independent literal: `endpoint` over the text
///   `https://mainnet.base.org`, `settlement_endpoint` over
///   `https://ethereum-rpc.publicnode.com`, `chain_identifier` the 32
///   big-endian bytes of `8453`, `registry` twenty bytes each `0xdd`,
///   `entitlement_contract` twenty bytes each `0x00`,
///   `anchor_state_registry` the twenty bytes of
///   `0x909f6cf47ed12f010a796527f562bfc26c7f4e72`, and `batch_page_limit`
///   `64`.
/// Boundary: `admit_chain_selection` over `ADMIT_CHAIN_SELECTION_DEPS`,
///   the real `lookup_chain_declaration`, the real document guard, and
///   the real `admit_base_chain_settings`.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn the_declared_settings_are_admitted_through_the_real_constructors() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = invalidate_base_chain_settings_document(Default::default());

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

    // Assert
    let mut chain_identifier = [0u8; 32];
    chain_identifier[30] = 0x21;
    chain_identifier[31] = 0x05;
    assert_eq!(
        result,
        Ok(build_admit_chain_selection_success_return(
            AdmitChainSelectionSuccessReturnOverrides {
                selection: Some(ChainSelection::Base {
                    settings: build_base_chain_settings(BaseChainSettingsOverrides {
                        endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                            text: Some("https://mainnet.base.org".into()),
                        })),
                        settlement_endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                            text: Some("https://ethereum-rpc.publicnode.com".into()),
                        })),
                        chain_identifier: Some(chain_identifier),
                        registry: Some([0xdd; 20]),
                        entitlement_contract: Some([0x00; 20]),
                        anchor_state_registry: Some([
                            0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27,
                            0xf5, 0x62, 0xbf, 0xc2, 0x6c, 0x7f, 0x4e, 0x72,
                        ]),
                        batch_page_limit: Some(64),
                    }),
                }),
            },
        ))
    );
}
// the_declared_settings_are_admitted_through_the_real_constructors

/// Contract: a table supplying `endpoint`, `chain_identifier`,
///   `entitlement_contract`, and `batch_page_limit` → `Ok` whose Base
///   selection carries those supplied values and the declared defaults
///   of the three remaining settings.
/// Arrange: `invalidate_base_chain_settings_document` with `endpoint`
///   `http://localhost:8545`, `chain_identifier` `84532`,
///   `entitlement_contract` `0x` followed by forty `a` digits, and
///   `batch_page_limit` `128`, each differing from its declared default
///   and from every other setting's value.
/// Act:    `admit_chain_selection` over `Base`, the deps
///   `&ADMIT_CHAIN_SELECTION_DEPS`.
/// Assert: the selection equals `ChainSelection::Base` holding
///   `build_base_chain_settings` with every field overridden by an
///   independent literal: `endpoint` over the text
///   `http://localhost:8545`, `settlement_endpoint` over
///   `https://ethereum-rpc.publicnode.com`, `chain_identifier` the 32
///   big-endian bytes of `84532`, `registry` twenty bytes each `0xdd`,
///   `entitlement_contract` twenty bytes each `0xaa`,
///   `anchor_state_registry` the twenty bytes of
///   `0x909f6cf47ed12f010a796527f562bfc26c7f4e72`, and `batch_page_limit`
///   `128`.
/// Boundary: `admit_chain_selection` over `ADMIT_CHAIN_SELECTION_DEPS`,
///   the real `lookup_chain_declaration`, the real document guard, and
///   the real `admit_base_chain_settings`.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn a_base_selection_carries_settings_admitted_from_its_own_document() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = invalidate_base_chain_settings_document(BaseChainSettingsDocumentCorruptions {
        endpoint: Some(serde_json::json!("http://localhost:8545")),
        chain_identifier: Some(serde_json::json!("84532")),
        entitlement_contract: Some(serde_json::json!(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )),
        batch_page_limit: Some(serde_json::json!("128")),
        ..Default::default()
    });

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

    // Assert
    let mut chain_identifier = [0u8; 32];
    chain_identifier[29] = 0x01;
    chain_identifier[30] = 0x4a;
    chain_identifier[31] = 0x34;
    assert_eq!(
        result,
        Ok(build_admit_chain_selection_success_return(
            AdmitChainSelectionSuccessReturnOverrides {
                selection: Some(ChainSelection::Base {
                    settings: build_base_chain_settings(BaseChainSettingsOverrides {
                        endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                            text: Some("http://localhost:8545".into()),
                        })),
                        settlement_endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                            text: Some("https://ethereum-rpc.publicnode.com".into()),
                        })),
                        chain_identifier: Some(chain_identifier),
                        registry: Some([0xdd; 20]),
                        entitlement_contract: Some([0xaa; 20]),
                        anchor_state_registry: Some([
                            0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27,
                            0xf5, 0x62, 0xbf, 0xc2, 0x6c, 0x7f, 0x4e, 0x72,
                        ]),
                        batch_page_limit: Some(128),
                    }),
                }),
            },
        ))
    );
}
// a_base_selection_carries_settings_admitted_from_its_own_document

/// Contract: a document-guard refusal is carried whole in the
///   `BaseDocument` variant.
/// Arrange: `invalidate_base_chain_settings_document` with `endpoint`
///   holding `7`, the unknown key `network` inserted beside it — the
///   unknown key no declared setting owns.
/// Act:    `admit_chain_selection` over `Base`, the deps
///   `&ADMIT_CHAIN_SELECTION_DEPS`.
/// Assert: the whole error equals `BaseDocument(UnknownKey {
///   path: String::new(), key: "network".into() })` by `assert_eq!`.
/// Boundary: `admit_chain_selection` over `ADMIT_CHAIN_SELECTION_DEPS`
///   and the real document guard; declaration lookup and settings
///   admission do not run after the refusal.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn a_base_document_refusal_is_carried_whole() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let mut payload =
        invalidate_base_chain_settings_document(BaseChainSettingsDocumentCorruptions {
            endpoint: Some(serde_json::json!(7)),
            ..Default::default()
        });
    if let serde_json::Value::Object(ref mut table) = payload {
        table.insert("network".to_string(), serde_json::json!("unused"));
    }

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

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
// a_base_document_refusal_is_carried_whole

/// Contract: a settings-admission refusal is carried whole in the `Base`
///   variant.
/// Arrange: `invalidate_base_chain_settings_document` with `endpoint`
///   `ftp://example.test`, outside the looked-up declaration's prefixes
///   but naming a usable endpoint scheme.
/// Act:    `admit_chain_selection` over `Base`, the deps
///   `&ADMIT_CHAIN_SELECTION_DEPS`.
/// Assert: the whole error equals `Base(OutOfBounds {
///   setting: ChainSettingIdentifier::Endpoint,
///   supplied: "ftp://example.test".into() })` by `assert_eq!`.
/// Boundary: `admit_chain_selection` over `ADMIT_CHAIN_SELECTION_DEPS`,
///   the real `lookup_chain_declaration`, the real document guard, and
///   the real `admit_base_chain_settings`; no adapter is constructed.
/// Mocked:  nothing, because the chain has no outer-edge collaborator.
#[test]
fn a_base_settings_refusal_is_carried_whole() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = invalidate_base_chain_settings_document(BaseChainSettingsDocumentCorruptions {
        endpoint: Some(serde_json::json!("ftp://example.test")),
        ..Default::default()
    });

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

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
// a_base_settings_refusal_is_carried_whole

// Private-surface enumeration: the own entries
//   `a_base_selection_carries_settings_admitted_from_its_own_document`,
//   `a_base_document_refusal_is_carried_whole`, and
//   `a_base_settings_refusal_is_carried_whole`, plus the absorbed
//   `chain/base/settings` entry
//   `the_declared_settings_are_admitted_through_the_real_constructors`,
//   each proven by the block of the same name above.
