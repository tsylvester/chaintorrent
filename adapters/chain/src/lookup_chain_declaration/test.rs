use super::interface::LookupChainDeclarationSuccessReturn;
use super::lookup_chain_declaration;
use super::mock::*;
use crate::factory::provides::{
    ChainDeclaration, ChainDeclarationOverrides, ChainMemberIdentifier, ChainSettingBounds,
    ChainSettingIdentifier, ChainSettingStatement, ChainSettingStatementOverrides,
    ChainValueIdentifier, FeeEntryDeclaration, FeeEntryDeclarationOverrides,
    build_chain_declaration, build_chain_setting_statement, build_fee_entry_declaration,
};
use chain_forms::ChainFormsIdentifier;
use pairing::PrecompileEncoding;

/// Contract: `ChainMemberIdentifier::Base` → `Ok` carrying the Base
///   declaration.
/// Arrange: default deps and payload, params whose identifier is `Base`,
///   and an expected `ChainDeclaration` from `build_chain_declaration`
///   with every field overridden to an independent literal and every
///   nested fixture built directly through its owning builder, with no
///   chain adapter or transport constructed; the branch is
///   discriminated by the member identifier.
/// Act:     `lookup_chain_declaration` once.
/// Assert:  the whole result equals
///   `Ok(LookupChainDeclarationSuccessReturn { declaration: expected })`
///   by `assert_eq!`, no expected field coming from the result or a
///   builder default.
#[test]
fn base_returns_its_interface_declaration_without_constructing_the_member() {
    // Arrange
    let deps = build_lookup_chain_declaration_deps(Default::default());
    let params = build_lookup_chain_declaration_params(LookupChainDeclarationParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
    });
    let payload = build_lookup_chain_declaration_payload(Default::default());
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
    let settings: &'static [ChainSettingStatement] = Box::leak(Box::new([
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
    let expected: ChainDeclaration = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(settings),
    });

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
// base_returns_its_interface_declaration_without_constructing_the_member

/// Contract: mocks-gated `ChainMemberIdentifier::Mock` → `Ok` carrying
///   the mock declaration, whose identifier differs from Base's and
///   whose provided values are real.
/// Arrange: default deps and payload, params overriding `identifier` to
///   `Mock`, and an expected `ChainDeclaration` from
///   `build_chain_declaration` with every field overridden to an
///   independent literal and each fee entry built directly through its
///   owning builder, with no mock adapter constructed; the branch is
///   discriminated by the member identifier.
/// Act:     `lookup_chain_declaration` once.
/// Assert:  the whole result equals
///   `Ok(LookupChainDeclarationSuccessReturn { declaration: expected })`
///   by `assert_eq!`, no expected field coming from the result or a
///   builder default.
#[test]
fn mock_returns_its_independent_declaration_without_constructing_the_member() {
    // Arrange
    let deps = build_lookup_chain_declaration_deps(Default::default());
    let params = build_lookup_chain_declaration_params(LookupChainDeclarationParamsOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
    });
    let payload = build_lookup_chain_declaration_payload(Default::default());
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
    let settings: &'static [ChainSettingStatement] = &[];
    let expected: ChainDeclaration = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(settings),
    });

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
// mock_returns_its_independent_declaration_without_constructing_the_member
