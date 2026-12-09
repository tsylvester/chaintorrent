#![cfg(feature = "mocks")]

use chain::{
    ChainDeclaration, ChainDeclarationOverrides, ChainMemberIdentifier, ChainSettingBounds,
    ChainSettingIdentifier, ChainSettingStatement, ChainSettingStatementOverrides,
    ChainValueIdentifier, DECLARED_CHAIN_MEMBERS, FeeEntryDeclaration,
    FeeEntryDeclarationOverrides, LookupChainDeclarationDepsOverrides,
    LookupChainDeclarationParamsOverrides, LookupChainDeclarationPayloadOverrides,
    LookupChainDeclarationSuccessReturn, build_chain_declaration, build_chain_setting_statement,
    build_fee_entry_declaration, build_lookup_chain_declaration_deps,
    build_lookup_chain_declaration_params, build_lookup_chain_declaration_payload,
    lookup_chain_declaration,
};
use chain_forms::ChainFormsIdentifier;
use pairing::PrecompileEncoding;

/// Contract: the public-surface own entry
///   `every_chain_member_declaration_is_read_without_constructing_the_member`:
///   `lookup_chain_declaration` called once for each member of
///   `DECLARED_CHAIN_MEMBERS` and, under the mocks gate, for
///   `ChainMemberIdentifier::Mock` → `Ok` carrying that member's
///   interface- or mock-owned declaration, each declaration carrying
///   its own member identifier and the mock carrying only real
///   provided values.
/// Arrange: deps, params, and payload built through the official
///   builders of the crate's public surface; an independently built
///   `ChainDeclaration` expectation per member, every field overridden
///   to an independent literal and every nested fixture built directly
///   through its owning builder, no builder default supplying an
///   expected field and no concrete constructed; the real and mock
///   member identifiers and their distinct declarations are the
///   variation.
/// Act:     `lookup_chain_declaration` once per member through the
///   public crate surface.
/// Assert:  the whole success return equals
///   `Ok(LookupChainDeclarationSuccessReturn { declaration: expected })`
///   per member by `assert_eq!`.
/// Boundary: the public crate call and its route to the selected
///   member's declaration.
/// Mocked:  no outer-edge collaborator; the `Mock` identifier selects
///   only the mock declaration branch and constructs no adapter.
#[test]
fn every_chain_member_declaration_is_read_without_constructing_the_member() {
    // Arrange
    let deps = build_lookup_chain_declaration_deps(LookupChainDeclarationDepsOverrides);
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
        let params = build_lookup_chain_declaration_params(LookupChainDeclarationParamsOverrides {
            identifier: Some(identifier),
        });
        let payload =
            build_lookup_chain_declaration_payload(LookupChainDeclarationPayloadOverrides);
        let expected = match identifier {
            ChainMemberIdentifier::Base => base_expected,
            ChainMemberIdentifier::Mock => mock_expected,
        };

        // Act
        let result = lookup_chain_declaration(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(LookupChainDeclarationSuccessReturn {
                declaration: expected
            })
        );
    }
}
// every_chain_member_declaration_is_read_without_constructing_the_member
