#![cfg(feature = "mocks")]

use chain::{
    ADMIT_CHAIN_SELECTION_DEPS, AdmitChainSelectionDepsOverrides,
    AdmitChainSelectionParamsOverrides, ChainDeclaration, ChainDeclarationOverrides,
    ChainMemberIdentifier, ChainSelection, ChainSettingBounds, ChainSettingIdentifier,
    ChainSettingStatement, ChainSettingStatementOverrides, ChainValueIdentifier,
    DECLARED_CHAIN_MEMBERS, FeeEntryDeclaration, FeeEntryDeclarationOverrides,
    LookupChainDeclarationDeps, LookupChainDeclarationDepsOverrides, LookupChainDeclarationParams,
    LookupChainDeclarationParamsOverrides, LookupChainDeclarationPayload,
    LookupChainDeclarationPayloadOverrides, LookupChainDeclarationReturn,
    LookupChainDeclarationSuccessReturn, MockIChainAdapterFailureMode, admit_chain_selection,
    build_admit_chain_selection_deps, build_admit_chain_selection_params, build_chain_declaration,
    build_chain_setting_statement, build_fee_entry_declaration,
    build_lookup_chain_declaration_deps, build_lookup_chain_declaration_params,
    build_lookup_chain_declaration_payload, lookup_chain_declaration,
};
use chain_forms::ChainFormsIdentifier;
use pairing::PrecompileEncoding;
use url::ParseError;

/// Contract: the own entry
///   `a_base_selection_carries_settings_admitted_from_its_own_document`
///   as observed from outside: a table supplying `endpoint`
///   `http://localhost:8545`, `chain_identifier` `84532`,
///   `entitlement_contract` `0x` followed by forty `a` digits, and
///   `batch_page_limit` `128` → `Ok` whose Base selection carries those
///   supplied values and the declared defaults of the three remaining
///   settings.
/// Arrange: the identifier `Base`; params built by
///   `build_admit_chain_selection_params` from the crate's public
///   surface; deps `&ADMIT_CHAIN_SELECTION_DEPS`; the payload
///   `serde_json::json!` holding the four supplied values, each
///   differing from its declared default and from every other setting's
///   value.
/// Act:     `admit_chain_selection`.
/// Assert:  the result is `Ok`, the selection is the `Base` variant, and
///   its settings read through their public fields equal the independent
///   literals `endpoint` text `http://localhost:8545`,
///   `settlement_endpoint` text `https://ethereum-rpc.publicnode.com`,
///   `chain_identifier` the 32 big-endian bytes of `84532`, `registry`
///   twenty bytes each `0xdd`, `entitlement_contract` twenty bytes each
///   `0xaa`, `anchor_state_registry` the twenty bytes of
///   `0x909f6cf47ed12f010a796527f562bfc26c7f4e72`, and `batch_page_limit`
///   `128`.
/// Boundary: the public `admit_chain_selection`; the real chain is the
///   member's guard, the real declaration lookup, and the member's
///   settings admission.
/// Mocked:  nothing.
#[test]
fn a_base_selection_carries_settings_admitted_from_its_own_document() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = serde_json::json!({
        "endpoint": "http://localhost:8545",
        "chain_identifier": "84532",
        "entitlement_contract": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "batch_page_limit": "128",
    });

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

    // Assert
    assert!(result.is_ok());
    let selection = result.ok().map(|success| success.selection);
    assert!(matches!(selection, Some(ChainSelection::Base { .. })));
    let settings = selection.and_then(|selection| match selection {
        ChainSelection::Base { settings } => Some(settings),
        _ => None,
    });
    let mut chain_identifier = [0u8; 32];
    chain_identifier[29] = 0x01;
    chain_identifier[30] = 0x4a;
    chain_identifier[31] = 0x34;
    assert_eq!(
        settings
            .as_ref()
            .map(|settings| settings.endpoint.text.as_str()),
        Some("http://localhost:8545")
    );
    assert_eq!(
        settings
            .as_ref()
            .map(|settings| settings.settlement_endpoint.text.as_str()),
        Some("https://ethereum-rpc.publicnode.com")
    );
    assert_eq!(
        settings.as_ref().map(|settings| settings.chain_identifier),
        Some(chain_identifier)
    );
    assert_eq!(
        settings.as_ref().map(|settings| settings.registry),
        Some([0xdd; 20])
    );
    assert_eq!(
        settings
            .as_ref()
            .map(|settings| settings.entitlement_contract),
        Some([0xaa; 20])
    );
    assert_eq!(
        settings
            .as_ref()
            .map(|settings| settings.anchor_state_registry),
        Some([
            0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27, 0xf5, 0x62,
            0xbf, 0xc2, 0x6c, 0x7f, 0x4e, 0x72,
        ])
    );
    assert_eq!(
        settings.map(|settings| settings.batch_page_limit),
        Some(128)
    );
}
// a_base_selection_carries_settings_admitted_from_its_own_document

/// Contract: the own entry `a_base_document_refusal_is_carried_whole` as
///   observed from outside: a table with the unknown key `network`
///   beside `endpoint` holding `7` → `Err(BaseDocument(UnknownKey {
///   path: "", key: "network" }))` carrying the guard's exact path and
///   key.
/// Arrange: the identifier `Base`; deps `&ADMIT_CHAIN_SELECTION_DEPS`;
///   the payload `serde_json::json!` holding the unknown key `network`
///   beside `endpoint` the number `7`, the unknown key and the non-text
///   declared value discriminating the unknown-key-first decision.
/// Act:     `admit_chain_selection`.
/// Assert:  the `Debug` rendering of the whole return equals
///   `Err(BaseDocument(UnknownKey { path: "", key: "network" }))` by
///   `assert_eq!`.
/// Boundary: the public `admit_chain_selection` and the real document
///   guard.
/// Mocked:  nothing; declaration lookup and settings admission do not
///   run after the refusal.
#[test]
fn a_base_document_refusal_is_carried_whole() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = serde_json::json!({
        "endpoint": 7,
        "network": "unused",
    });

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

    // Assert
    assert_eq!(
        format!("{result:?}"),
        "Err(BaseDocument(UnknownKey { path: \"\", key: \"network\" }))"
    );
}
// a_base_document_refusal_is_carried_whole

/// Contract: the own entry `a_base_settings_refusal_is_carried_whole` as
///   observed from outside: `endpoint` `ftp://example.test`, outside the
///   looked-up declaration's prefixes → `Err(Base(OutOfBounds {
///   setting: Endpoint, supplied: "ftp://example.test" }))` carrying
///   the exact setting and supplied text.
/// Arrange: the identifier `Base`; deps `&ADMIT_CHAIN_SELECTION_DEPS`;
///   the payload `serde_json::json!` holding `endpoint`
///   `ftp://example.test`, a text outside the bounds but naming a usable
///   endpoint scheme.
/// Act:     `admit_chain_selection`.
/// Assert:  the `Debug` rendering of the whole return equals
///   `Err(Base(OutOfBounds { setting: Endpoint, supplied:
///   "ftp://example.test" }))` by `assert_eq!`.
/// Boundary: the public `admit_chain_selection`, the real document
///   guard, the real declaration lookup, and the real settings
///   admission.
/// Mocked:  nothing; no adapter is constructed.
#[test]
fn a_base_settings_refusal_is_carried_whole() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = serde_json::json!({
        "endpoint": "ftp://example.test",
    });

    // Act
    let result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, payload);

    // Assert
    assert_eq!(
        format!("{result:?}"),
        "Err(Base(OutOfBounds { setting: Endpoint, supplied: \"ftp://example.test\" }))"
    );
}
// a_base_settings_refusal_is_carried_whole

/// Contract: the own entry `base_document_shape_refusals_are_carried_whole`
///   as observed from outside: `serde_json::json!(7)` →
///   `Err(BaseDocument(NotATable { path: "" }))`, and a table whose
///   `endpoint` is `7` → `Err(BaseDocument(NotText {
///   path: "endpoint" }))`, each whole.
/// Arrange: the identifier `Base`; deps `&ADMIT_CHAIN_SELECTION_DEPS`;
///   the payloads `serde_json::json!(7)` and `serde_json::json!` holding
///   `endpoint` the number `7`, a non-table and a declared key with
///   non-text content separating the two guard refusals.
/// Act:     `admit_chain_selection` over each payload.
/// Assert:  the `Debug` renderings of the whole returns equal
///   `Err(BaseDocument(NotATable { path: "" }))` and
///   `Err(BaseDocument(NotText { path: "endpoint" }))` respectively by
///   `assert_eq!`.
/// Boundary: the public `admit_chain_selection` and the real document
///   guard.
/// Mocked:  nothing; declaration lookup and settings admission are not
///   reached.
#[test]
fn base_document_shape_refusals_are_carried_whole() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let not_a_table = serde_json::json!(7);
    let not_text = serde_json::json!({
        "endpoint": 7,
    });

    // Act
    let table_result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, not_a_table);
    let text_result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, not_text);

    // Assert
    assert_eq!(
        format!("{table_result:?}"),
        "Err(BaseDocument(NotATable { path: \"\" }))"
    );
    assert_eq!(
        format!("{text_result:?}"),
        "Err(BaseDocument(NotText { path: \"endpoint\" }))"
    );
}
// base_document_shape_refusals_are_carried_whole

/// Contract: the own entry `base_value_refusals_are_carried_whole` as
///   observed from outside: each of the five independent input failures
///   → the corresponding whole `Base` error, with no conversion or loss
///   of a field.
/// Arrange: the identifier `Base`; for the undeclared setting, deps
///   built by `build_admit_chain_selection_deps` carrying a
///   production-typed lookup handle returning `build_chain_declaration`
///   with `settings: &[]` and the real `admit_base_chain_settings`
///   handle read from the public `ADMIT_CHAIN_SELECTION_DEPS`; for every
///   other variation, deps `&ADMIT_CHAIN_SELECTION_DEPS`; the document
///   empty or supplying the failing text the variation names.
/// Act:     `admit_chain_selection` once per variation.
/// Assert:  the `Debug` rendering of each whole return equals the
///   variation's error by `assert_eq!`, the parser error stated
///   independently through `ParseError::EmptyHost`.
/// Boundary: the public `admit_chain_selection`, the real document
///   guard, and the real settings admission.
/// Mocked:  the declaration lookup only in the
///   declaration-without-statements case; no other collaborator is
///   mocked.
#[test]
fn base_value_refusals_are_carried_whole() {
    // Arrange
    fn lookup_without_settings(
        _deps: &LookupChainDeclarationDeps,
        _params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: build_chain_declaration(ChainDeclarationOverrides {
                settings: Some(&[]),
                ..Default::default()
            }),
        })
    }
    let undeclared_deps = build_admit_chain_selection_deps(AdmitChainSelectionDepsOverrides {
        lookup_chain_declaration: Some(lookup_without_settings),
        admit_base_chain_settings: Some(ADMIT_CHAIN_SELECTION_DEPS.admit_base_chain_settings),
    });
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });

    // Act
    let undeclared = admit_chain_selection(&undeclared_deps, params, serde_json::json!({}));
    let unparsable_endpoint = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        params,
        serde_json::json!({ "endpoint": "https://" }),
    );
    let nondecimal_chain_identifier = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        params,
        serde_json::json!({ "chain_identifier": "84x32" }),
    );
    let malformed_address = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        params,
        serde_json::json!({ "entitlement_contract": "0x1234" }),
    );
    let zero_batch_page_limit = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        params,
        serde_json::json!({ "batch_page_limit": "0" }),
    );

    // Assert
    assert_eq!(
        format!("{undeclared:?}"),
        "Err(Base(UndeclaredSetting { setting: Endpoint }))"
    );
    assert_eq!(
        format!("{unparsable_endpoint:?}"),
        format!(
            "Err(Base(Endpoint {{ setting: Endpoint, error: {:?} }}))",
            ParseError::EmptyHost
        )
    );
    assert_eq!(
        format!("{nondecimal_chain_identifier:?}"),
        "Err(Base(ChainIdentifier { setting: ChainIdentifier, text: \"84x32\" }))"
    );
    assert_eq!(
        format!("{malformed_address:?}"),
        "Err(Base(Address { setting: EntitlementContract, text: \"0x1234\" }))"
    );
    assert_eq!(
        format!("{zero_batch_page_limit:?}"),
        "Err(Base(BatchPageLimit { setting: BatchPageLimit, text: \"0\" }))"
    );
}
// base_value_refusals_are_carried_whole

/// Contract: the own entry
///   `a_member_without_settings_refuses_every_nonempty_document` as
///   observed from outside: Mock receiving an object with the key
///   `failure_mode` or receiving `serde_json::json!(7)` →
///   `Err(UnexpectedSettings { member: ChainMemberIdentifier::Mock })`
///   from each.
/// Arrange: the identifier `Mock`; deps `&ADMIT_CHAIN_SELECTION_DEPS`;
///   the payloads `serde_json::json!` holding the key `failure_mode`
///   and `serde_json::json!(7)`, a supplied key and a non-table
///   distinguishing the two documents that are not an empty table.
/// Act:     `admit_chain_selection` over each payload.
/// Assert:  the `Debug` rendering of each whole return equals
///   `Err(UnexpectedSettings { member: Mock })` by `assert_eq!`.
/// Boundary: the public `admit_chain_selection` and the empty-table
///   decision.
/// Mocked:  nothing; declaration lookup is not reached.
#[test]
fn a_member_without_settings_refuses_every_nonempty_document() {
    // Arrange
    let params = build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let supplied_key = serde_json::json!({ "failure_mode": "transport_refused" });
    let not_a_table = serde_json::json!(7);

    // Act
    let key_result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, supplied_key);
    let table_result = admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, params, not_a_table);

    // Assert
    assert_eq!(
        format!("{key_result:?}"),
        "Err(UnexpectedSettings { member: Mock })"
    );
    assert_eq!(
        format!("{table_result:?}"),
        "Err(UnexpectedSettings { member: Mock })"
    );
}
// a_member_without_settings_refuses_every_nonempty_document

/// Contract: the carried `chain/lookup_chain_declaration` entry
///   `every_chain_member_declaration_is_read_without_constructing_the_member`:
///   for each real declared member and the mocks-gated `Mock`, the
///   public declaration lookup returns that member's declaration and
///   the public selection admission produces the selection through the
///   same route.
/// Arrange: lookup deps, params, and payload built through the official
///   builders of the crate's public surface; an independently built
///   `ChainDeclaration` expectation per member, every field overridden
///   to an independent literal and every nested fixture built directly
///   through its owning builder, no builder default supplying an
///   expected field and no concrete constructed; the real and mock
///   member identifiers and their distinct declarations are the
///   variation.
/// Act:     `lookup_chain_declaration` and `admit_chain_selection` once
///   per member through the public crate surface, the selection
///   admission over the empty table.
/// Assert:  the whole lookup success equals
///   `Ok(LookupChainDeclarationSuccessReturn { declaration: expected })`
///   per member by `assert_eq!`; the selection admission returns `Ok`,
///   the Base selection carrying the declared endpoint text
///   `https://mainnet.base.org` through its public field, the Mock
///   selection equalling `ChainSelection::Mock { failure_mode:
///   MockIChainAdapterFailureMode::NoFailure }` for the empty table.
/// Boundary: both public calls and the carried route
///   `lookup_chain_declaration` then the member's guard or the
///   empty-table decision, ending at `admit_chain_selection`.
/// Mocked:  no outer-edge collaborator; no adapter is constructed.
#[test]
fn every_chain_member_declaration_is_read_without_constructing_the_member() {
    // Arrange
    let lookup_deps = build_lookup_chain_declaration_deps(LookupChainDeclarationDepsOverrides);
    let precompile_encodings: &'static [PrecompileEncoding] = &[
        PrecompileEncoding::Eip196Eip197,
        PrecompileEncoding::Eip2537,
    ];
    let fee_entries: &'static [FeeEntryDeclaration] = Box::leak(Box::new([
        build_fee_entry_declaration(FeeEntryDeclarationOverrides {
            name: Some("execution_gas"),
            unit: Some("gas"),
        }),
        build_fee_entry_declaration(FeeEntryDeclarationOverrides {
            name: Some("l1_data_fee"),
            unit: Some("wei"),
        }),
    ]));
    let base_settings: &'static [ChainSettingStatement] = Box::leak(Box::new([
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::Endpoint),
            bounds: Some(ChainSettingBounds::TextPrefixedBy {
                prefixes: &["http://", "https://"],
            }),
            default: Some("https://mainnet.base.org"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::SettlementEndpoint),
            bounds: Some(ChainSettingBounds::TextPrefixedBy {
                prefixes: &["http://", "https://"],
            }),
            default: Some("https://ethereum-rpc.publicnode.com"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::ChainIdentifier),
            bounds: Some(ChainSettingBounds::Unbounded),
            default: Some("8453"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::Registry),
            bounds: Some(ChainSettingBounds::Unbounded),
            default: Some("0xdddddddddddddddddddddddddddddddddddddddd"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::EntitlementContract),
            bounds: Some(ChainSettingBounds::Unbounded),
            default: Some("0x0000000000000000000000000000000000000000"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::AnchorStateRegistry),
            bounds: Some(ChainSettingBounds::Unbounded),
            default: Some("0x909f6cf47ed12f010a796527f562bfc26c7f4e72"),
        }),
        build_chain_setting_statement(ChainSettingStatementOverrides {
            setting: Some(ChainSettingIdentifier::BatchPageLimit),
            bounds: Some(ChainSettingBounds::Unbounded),
            default: Some("64"),
        }),
    ]));
    let mock_settings: &'static [ChainSettingStatement] = &[];
    let base_expected: ChainDeclaration = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(base_settings),
    });
    let mock_expected: ChainDeclaration = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(mock_settings),
    });

    for identifier in DECLARED_CHAIN_MEMBERS
        .iter()
        .copied()
        .chain([ChainMemberIdentifier::Mock])
    {
        let lookup_params =
            build_lookup_chain_declaration_params(LookupChainDeclarationParamsOverrides {
                identifier: Some(identifier),
            });
        let lookup_payload =
            build_lookup_chain_declaration_payload(LookupChainDeclarationPayloadOverrides);
        let expected = match identifier {
            ChainMemberIdentifier::Base => base_expected,
            ChainMemberIdentifier::Mock => mock_expected,
        };
        let selection_params =
            build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
                identifier: Some(identifier),
            });

        // Act
        let declaration_result =
            lookup_chain_declaration(&lookup_deps, lookup_params, lookup_payload);
        let selection_result = admit_chain_selection(
            &ADMIT_CHAIN_SELECTION_DEPS,
            selection_params,
            serde_json::json!({}),
        );

        // Assert
        assert_eq!(
            declaration_result,
            Ok(LookupChainDeclarationSuccessReturn {
                declaration: expected
            })
        );
        match identifier {
            ChainMemberIdentifier::Base => {
                let settings = selection_result
                    .ok()
                    .and_then(|success| match success.selection {
                        ChainSelection::Base { settings } => Some(settings),
                        _ => None,
                    });
                assert_eq!(
                    settings
                        .as_ref()
                        .map(|settings| settings.endpoint.text.as_str()),
                    Some("https://mainnet.base.org")
                );
            }
            ChainMemberIdentifier::Mock => {
                assert!(matches!(
                    selection_result,
                    Ok(ref success) if success.selection
                        == ChainSelection::Mock {
                            failure_mode: MockIChainAdapterFailureMode::NoFailure,
                        }
                ));
            }
        }
    }
}
// every_chain_member_declaration_is_read_without_constructing_the_member

// Public-surface enumeration: the own entries
//   `a_base_selection_carries_settings_admitted_from_its_own_document`,
//   `a_base_document_refusal_is_carried_whole`,
//   `a_base_settings_refusal_is_carried_whole`,
//   `base_document_shape_refusals_are_carried_whole`,
//   `base_value_refusals_are_carried_whole`, and
//   `a_member_without_settings_refuses_every_nonempty_document`, plus
//   the carried `chain/lookup_chain_declaration` entry
//   `every_chain_member_declaration_is_read_without_constructing_the_member`,
//   each proven by the block of the same name above; the absorbed
//   `chain/base/settings` entry
//   `the_declared_settings_are_admitted_through_the_real_constructors`
//   remains enumerated by the private integration test and is not
//   silently dropped.
