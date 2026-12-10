#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    AdmitChainCompositionDepsOverrides, AdmitChainCompositionParamsOverrides,
    ChainDeclarationOverrides, ChainMemberIdentifier, ChainSettingBounds, ChainSettingIdentifier,
    ChainSettingStatement, ChainSettingStatementOverrides, ChainValueIdentifier,
    DECLARED_CHAIN_MEMBERS, FeeEntryDeclaration, FeeEntryDeclarationOverrides,
    LookupChainDeclarationDepsOverrides, LookupChainDeclarationParamsOverrides,
    LookupChainDeclarationPayloadOverrides, admit_chain_composition,
    build_admit_chain_composition_deps, build_admit_chain_composition_params,
    build_admit_chain_composition_payload, build_admit_chain_composition_success_return,
    build_chain_declaration, build_chain_setting_statement, build_fee_entry_declaration,
    build_lookup_chain_declaration_deps, build_lookup_chain_declaration_params,
    build_lookup_chain_declaration_payload, lookup_chain_declaration,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsConcreteOverrides, ChainFormsDeclaration,
    ChainFormsIdentifier, LookupChainFormsDeclarationDepsOverrides,
    LookupChainFormsDeclarationParamsOverrides, LookupChainFormsDeclarationPayloadOverrides,
    build_chain_forms_concrete, build_lookup_chain_forms_declaration_deps,
    build_lookup_chain_forms_declaration_params, build_lookup_chain_forms_declaration_payload,
    lookup_chain_forms_declaration,
};
use pairing::PrecompileEncoding;

fn resolve_forms_declaration(concrete: ChainFormsConcrete) -> ChainFormsDeclaration {
    let selection = build_chain_forms_concrete(concrete, ChainFormsConcreteOverrides);
    let deps = build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
    let params =
        build_lookup_chain_forms_declaration_params(LookupChainFormsDeclarationParamsOverrides {
            concrete: Some(selection),
        });
    let payload =
        build_lookup_chain_forms_declaration_payload(LookupChainFormsDeclarationPayloadOverrides);
    let Ok(looked_up) = lookup_chain_forms_declaration(&deps, params, payload);
    looked_up.declaration
}

fn compose(member: ChainMemberIdentifier, declaration: &ChainFormsDeclaration) -> bool {
    let deps = build_admit_chain_composition_deps(AdmitChainCompositionDepsOverrides {
        lookup_chain_declaration: Some(lookup_chain_declaration),
    });
    let params = build_admit_chain_composition_params(AdmitChainCompositionParamsOverrides {
        identifier: Some(member),
    });
    let payload = build_admit_chain_composition_payload(declaration, Default::default());
    let result = admit_chain_composition(&deps, params, payload);
    result
        == Ok(build_admit_chain_composition_success_return(
            Default::default(),
        ))
}

/// Contract: the public-surface own entry
///   `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`:
///   `admit_chain_composition` called through the public crate surface for
///   each member of `DECLARED_CHAIN_MEMBERS` with a resolved forms
///   declaration whose `identifier` equals the `forms_identifier` the
///   member's independently built declaration states →
///   `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: per member the expected declaration independently built and
///   the real and mock forms declarations resolved through the public
///   forms lookup over declared selections built by
///   `build_chain_forms_concrete`, their concrete values differing while
///   their identifiers carry the required identifier.
/// Act:     `admit_chain_composition` once per member and forms
///   declaration, through the public crate surface.
/// Assert:  the fieldless `Ok` and the independently stated identifiers
///   agreeing, no adapter or selection constructed.
/// Boundary: the public `lookup_chain_forms_declaration`,
///   `lookup_chain_declaration` route, and `admit_chain_composition`.
/// Mocked:  no outer-edge collaborator.
#[test]
fn every_declared_member_is_admitted_against_the_forms_identifier_it_lists_for_an_outside_caller() {
    for &member in DECLARED_CHAIN_MEMBERS {
        for concrete in CHAIN_FORMS_CONCRETES
            .iter()
            .copied()
            .chain([ChainFormsConcrete::Mock])
        {
            // Arrange
            let expected = build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(member),
                forms_identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            });
            let declaration = resolve_forms_declaration(concrete);

            // Act
            let admitted = compose(member, &declaration);

            // Assert
            assert_eq!(declaration.identifier, expected.forms_identifier);
            assert!(admitted);
        }
    }
}
// every_declared_member_is_admitted_against_the_forms_identifier_it_lists_for_an_outside_caller

/// Contract: the public-surface own entry
///   `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`:
///   `admit_chain_composition` called through the public crate surface for
///   mocks-gated `ChainMemberIdentifier::Mock` with real and mock forms
///   declarations whose identifiers equal the mock chain declaration's
///   required identifier → `Ok(AdmitChainCompositionSuccessReturn)`.
/// Arrange: the Mock and Base declarations independently built, the real
///   and mock forms declarations resolved through the public forms lookup,
///   their concrete values differing while their identifiers agree.
/// Act:     `admit_chain_composition` for Mock beside the Base
///   arrangement, once per forms declaration.
/// Assert:  the fieldless `Ok` and the Mock and Base declaration
///   expectations differing independently of the subject.
/// Boundary: the public `lookup_chain_forms_declaration`,
///   `lookup_chain_declaration` route, and `admit_chain_composition`.
/// Mocked:  no outer-edge collaborator; the mocks-gated members exercise
///   declaration branches rather than constructed adapters.
#[test]
fn the_mock_member_is_admitted_against_the_forms_identifier_it_lists_for_an_outside_caller() {
    for concrete in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain([ChainFormsConcrete::Mock])
    {
        // Arrange
        let mock_expected = build_chain_declaration(ChainDeclarationOverrides {
            identifier: Some(ChainMemberIdentifier::Mock),
            forms_identifier: Some(ChainFormsIdentifier::EvmV1),
            ..Default::default()
        });
        let base_expected = build_chain_declaration(ChainDeclarationOverrides {
            identifier: Some(ChainMemberIdentifier::Base),
            forms_identifier: Some(ChainFormsIdentifier::EvmV1),
            ..Default::default()
        });
        let declaration = resolve_forms_declaration(concrete);

        // Act
        let mock_admitted = compose(ChainMemberIdentifier::Mock, &declaration);
        let base_admitted = compose(ChainMemberIdentifier::Base, &declaration);

        // Assert
        assert_ne!(mock_expected, base_expected);
        assert_eq!(declaration.identifier, mock_expected.forms_identifier);
        assert!(mock_admitted);
        assert!(base_admitted);
    }
}
// the_mock_member_is_admitted_against_the_forms_identifier_it_lists_for_an_outside_caller

/// Contract: the public-surface carried entry
///   `every_chain_member_declaration_is_read_without_constructing_the_member`:
///   `lookup_chain_declaration` called once for each real declared chain
///   member and for mocks-gated `ChainMemberIdentifier::Mock` → `Ok`
///   carrying that member's declaration, and the composition the
///   declaration enables with a matching forms declaration is `Ok`.
/// Arrange: an independently built `ChainDeclaration` expectation per
///   member, every field overridden to an independent literal and every
///   nested fixture built directly through its owning builder, no builder
///   default supplying an expected field and no concrete constructed.
/// Act:     `lookup_chain_declaration` once per member through the public
///   crate surface, then `admit_chain_composition` with the forms
///   declaration the matching public forms lookup resolves.
/// Assert:  the whole declaration equals the independent expectation per
///   member, and the composition result is the fieldless `Ok`, with no
///   adapter constructed.
/// Boundary: the public `lookup_chain_declaration` ending at
///   `admit_chain_composition`.
/// Mocked:  no outer-edge collaborator; the `Mock` identifier selects
///   only the mock declaration branch and constructs no adapter.
#[test]
fn every_chain_member_declaration_is_read_without_constructing_the_member_for_an_outside_caller() {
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
    let base_expected = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(base_settings),
    });
    let mock_expected = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        value_identifier: Some(ChainValueIdentifier::Base),
        adapter_version: Some(1),
        interface_version: Some(1),
        forms_identifier: Some(ChainFormsIdentifier::EvmV1),
        precompile_encodings: Some(precompile_encodings),
        fee_entries: Some(fee_entries),
        settings: Some(mock_settings),
    });
    let declaration = resolve_forms_declaration(CHAIN_FORMS_CONCRETES[0]);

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
        let admitted = compose(identifier, &declaration);

        // Assert
        assert_eq!(result.map(|success| success.declaration), Ok(expected));
        assert!(admitted);
    }
}
// every_chain_member_declaration_is_read_without_constructing_the_member_for_an_outside_caller

/// Contract: the public-surface carried entry
///   `each_declared_member_is_looked_up_to_the_declaration_it_owns`:
///   `lookup_chain_forms_declaration` called once for each member of
///   `CHAIN_FORMS_CONCRETES` → `Ok` whose `declaration.concrete` equals
///   the concrete looked up, and the composition that declaration enables
///   is `Ok`.
/// Arrange: each concrete in `CHAIN_FORMS_CONCRETES` as a declared
///   selection built by `build_chain_forms_concrete`.
/// Act:     `lookup_chain_forms_declaration` over each concrete through
///   the public crate surface, then `admit_chain_composition` with the
///   resolved declaration.
/// Assert:  each declaration's `concrete` equals the concrete looked up,
///   no forms declaration constant named, and the composition result is
///   the fieldless `Ok`.
/// Boundary: the public `lookup_chain_forms_declaration`, then
///   `lookup_chain_declaration`, ending at `admit_chain_composition`.
/// Mocked:  no outer-edge collaborator.
#[test]
fn each_declared_member_is_looked_up_to_the_declaration_it_owns_for_an_outside_caller() {
    for &concrete in CHAIN_FORMS_CONCRETES {
        // Arrange
        let selection = build_chain_forms_concrete(concrete, ChainFormsConcreteOverrides);
        let deps =
            build_lookup_chain_forms_declaration_deps(LookupChainFormsDeclarationDepsOverrides);
        let params = build_lookup_chain_forms_declaration_params(
            LookupChainFormsDeclarationParamsOverrides {
                concrete: Some(selection),
            },
        );
        let payload = build_lookup_chain_forms_declaration_payload(
            LookupChainFormsDeclarationPayloadOverrides,
        );

        // Act
        let result = lookup_chain_forms_declaration(&deps, params, payload);

        // Assert
        assert_eq!(
            result.map(|success| success.declaration.concrete),
            Ok(concrete)
        );
        let Ok(looked_up) = result;
        assert!(compose(ChainMemberIdentifier::Base, &looked_up.declaration));
    }
}
// each_declared_member_is_looked_up_to_the_declaration_it_owns_for_an_outside_caller

/// Contract: the public-surface carried entry
///   `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`:
///   `lookup_chain_forms_declaration` called over `ChainFormsConcrete::Mock`
///   beside the first real declared forms member → the mock declaration's
///   `concrete` is `Mock` and differs from the declared member's
///   declaration, and the composition the mock declaration enables is
///   `Ok`.
/// Arrange: the concrete `ChainFormsConcrete::Mock` and the first member
///   of `CHAIN_FORMS_CONCRETES` as declared selections.
/// Act:     `lookup_chain_forms_declaration` over each through the public
///   crate surface, then `admit_chain_composition` with the mock
///   declaration.
/// Assert:  the declarations differ, the mock declaration's `concrete` is
///   `Mock`, and the composition result is the fieldless `Ok`.
/// Boundary: the public `lookup_chain_forms_declaration`, then
///   `lookup_chain_declaration`, ending at `admit_chain_composition`.
/// Mocked:  no outer-edge collaborator, the mock member being the
///   family's own mock concrete.
#[test]
fn the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns_for_an_outside_caller() {
    // Arrange
    let mock_declaration = resolve_forms_declaration(ChainFormsConcrete::Mock);
    let declared_declaration = resolve_forms_declaration(CHAIN_FORMS_CONCRETES[0]);

    // Act
    let admitted = compose(ChainMemberIdentifier::Base, &mock_declaration);

    // Assert
    assert_eq!(mock_declaration.concrete, ChainFormsConcrete::Mock);
    assert_ne!(mock_declaration, declared_declaration);
    assert!(admitted);
}
// the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns_for_an_outside_caller

// Public-surface enumeration: the own entries
//   `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`
//   and `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`,
//   the carried chain lookup entry
//   `every_chain_member_declaration_is_read_without_constructing_the_member`,
//   and the carried forms lookup entries
//   `each_declared_member_is_looked_up_to_the_declaration_it_owns` and
//   `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`,
//   each proven by the block of the same name above.
