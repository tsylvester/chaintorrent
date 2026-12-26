//! Unit tests for `ChainEndpointOrdinal`, `ChainRegisteredEndpoint`, `ChainCallDeps`, and `ChainCallDepsBuildError` diagnostics.

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainAccessScopeOverrides, ChainMemberDeclarationOverrides,
    ChainNamespaceTargetScope, ChainOperation, ChainServiceCapabilities,
    build_base_service_capabilities, build_chain_access_scope, build_chain_member_declaration,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainCallDeps, ChainCallDepsBuildError, ChainCallDomain, ChainEndpointOrdinal,
    ChainRegisteredEndpoint, MAX_CONFIGURED_ENDPOINTS_PER_CHAIN, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use super::mock::{
    ChainCallDepsConstructorParamsOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps_constructor_params,
    build_chain_endpoint_ordinal, build_chain_endpoint_ordinal_constructor_params,
    build_chain_registered_endpoint, build_chain_registered_endpoint_constructor_params,
};
use super::test_port_fixture::TestChainPort;

/// Covers: XA-06@v3, BRANCH-ENDPOINT-ORDINAL-OUT-OF-BOUNDS, BRANCH-ENDPOINT-ORDINAL-VALID-AND-PRIMARY
/// Contract: ChainEndpointOrdinal::try_new admits 0..16 with exact index() and as_usize() projections and refuses >= 16 with OrdinalExceedsCeiling.
/// Arrange: valid ordinals 0 and 15 plus invalid ordinals 16 and 255.
/// Act: invoke ChainEndpointOrdinal::try_new on each candidate.
/// Assert: 0 and 15 succeed with matching index()/as_usize(); 16 and 255 fail with OrdinalExceedsCeiling { max_ordinal: 15 }.
#[test]
fn endpoint_ordinal_bounds_enforced_strictly() {
    // Arrange
    let primary_params = build_chain_endpoint_ordinal_constructor_params(
        ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(PRIMARY_CHAIN_ENDPOINT_INDEX),
        },
    );
    let max_valid_params = build_chain_endpoint_ordinal_constructor_params(
        ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(15_u8),
        },
    );
    let at_ceiling_params = build_chain_endpoint_ordinal_constructor_params(
        ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(MAX_CONFIGURED_ENDPOINTS_PER_CHAIN),
        },
    );
    let way_over_params = build_chain_endpoint_ordinal_constructor_params(
        ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(u8::MAX),
        },
    );

    // Act
    let primary = ChainEndpointOrdinal::try_new(primary_params);
    let max_valid = ChainEndpointOrdinal::try_new(max_valid_params);
    let at_ceiling = ChainEndpointOrdinal::try_new(at_ceiling_params);
    let way_over = ChainEndpointOrdinal::try_new(way_over_params);

    // Assert
    let primary = primary.expect("0 is valid");
    let max_valid = max_valid.expect("15 is valid");
    assert_eq!(primary.index(), 0_u8);
    assert_eq!(primary.as_usize(), 0);
    assert_eq!(max_valid.index(), 15_u8);
    assert_eq!(max_valid.as_usize(), 15);
    assert_eq!(
        at_ceiling,
        Err(ChainCallDepsBuildError::OrdinalExceedsCeiling {
            supplied_ordinal: 16_u8,
            max_ordinal: 15_u8,
        })
    );
    assert_eq!(
        way_over,
        Err(ChainCallDepsBuildError::OrdinalExceedsCeiling {
            supplied_ordinal: u8::MAX,
            max_ordinal: 15_u8,
        })
    );
} // endpoint_ordinal_bounds_enforced_strictly

/// Covers: XA-06@v3, BRANCH-REGISTERED-ENDPOINT-PRE-FOLD-ONLY-SCOPE-REFUSAL, BRANCH-REGISTERED-ENDPOINT-TRY-NEW-AND-METADATA-DEBUG
/// Contract: ChainRegisteredEndpoint::try_new refuses pre-fold-only ReadServiceDeclaration declarations and accepts post-admission declarations with adapter-free metadata-only Debug formatting.
/// Arrange: one Base declaration admitting solely ReadServiceDeclaration and one default Base declaration admitting post-admission operations.
/// Act: construct both via ChainRegisteredEndpoint::try_new and inspect accessors and Debug formatting on the valid endpoint.
/// Assert: pre-fold-only returns PreFoldOnlyAccessScopeRejected; valid endpoint projects ordinal/chain/declaration and formats metadata without exposing adapter internals.
#[test]
fn registered_endpoint_refuses_pre_fold_only_and_hides_port_in_debug() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let pre_fold_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(BTreeSet::from([ChainOperation::ReadServiceDeclaration])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });
    let pre_fold_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(pre_fold_scope),
        ..ChainMemberDeclarationOverrides::default()
    });
    let valid_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let pre_fold_params = build_chain_registered_endpoint_constructor_params(
        TestChainPort::compliant(ChainIdentifier::Base),
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(ord0),
            declaration: Some(pre_fold_decl),
        },
    );
    let valid_params = build_chain_registered_endpoint_constructor_params(
        TestChainPort::compliant(ChainIdentifier::Base),
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(ord0),
            declaration: Some(valid_decl.clone()),
        },
    );

    // Act
    let rejected = ChainRegisteredEndpoint::try_new(pre_fold_params);
    let valid = ChainRegisteredEndpoint::try_new(valid_params)
        .expect("post-admission declaration registers cleanly");
    let debug_text = format!("{valid:?}");

    // Assert
    assert_eq!(
        rejected.err(),
        Some(ChainCallDepsBuildError::PreFoldOnlyAccessScopeRejected {
            chain: ChainIdentifier::Base,
            endpoint_ordinal: ord0,
        })
    );
    assert_eq!(valid.endpoint_ordinal(), ord0);
    assert_eq!(valid.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(valid.declaration(), &valid_decl);
    assert!(debug_text.contains("ChainRegisteredEndpoint"));
    assert!(debug_text.contains("base"));
    assert!(!debug_text.contains("TestChainPort"));
} // registered_endpoint_refuses_pre_fold_only_and_hides_port_in_debug

/// Covers: XA-06@v3, BRANCH-CALL-DEPS-EMPTY-OR-LIMIT-REFUSAL, BRANCH-CALL-DEPS-ORDINAL-SEQUENCE-OR-CHAIN-BINDING-REFUSAL, BRANCH-CALL-DEPS-TRY-NEW-AND-PROJECTIONS, BRANCH-DEPS-BUILD-ERROR-DISPLAY-AND-SOURCE
/// Contract: ChainCallDeps::try_new refuses empty tables, >16 per-chain endpoints, gapped or duplicate ordinals, and divergent chain/contract bindings; accepts contiguous uniform pools with adapter-free Debug and exact projections; and every ChainCallDepsBuildError formats secret-free Display with Error::source() == None.
/// Arrange: empty table, 17-endpoint overflow list, gapped [0, 2] list, duplicate [0, 0] list, divergent-contract [0, 1] list, and valid 3-endpoint Base pool.
/// Act: invoke ChainCallDeps::try_new on each fixture, query projections/Debug on the valid pool, and check Display/source on every ChainCallDepsBuildError variant.
/// Assert: every invalid table returns its exact ChainCallDepsBuildError, the valid 3-endpoint pool reports count 3 and ordinals [0, 1, 2] while ChainPq reports 0/empty/None, and every error renders non-empty Display with source None.
#[test]
fn call_deps_validation_projections_and_build_error_display() {
    // Arrange
    let ord0 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(0),
    });
    let ord1 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(1),
    });
    let ord2 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(2),
    });
    let ord3 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(3),
    });
    let empty_params = build_chain_call_deps_constructor_params(
        Vec::new(),
        ChainCallDepsConstructorParamsOverrides,
    );
    let over_limit_eps: Vec<ChainRegisteredEndpoint> = (0_u8..17_u8)
        .map(|i| {
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                        ChainEndpointOrdinalConstructorParamsOverrides {
                            ordinal: Some(i.min(15_u8)),
                        },
                    )),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            )
        })
        .collect();
    let over_limit_params = build_chain_call_deps_constructor_params(
        over_limit_eps,
        ChainCallDepsConstructorParamsOverrides,
    );
    let gapped_params = build_chain_call_deps_constructor_params(
        vec![
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord0),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord2),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
        ],
        ChainCallDepsConstructorParamsOverrides,
    );
    let duplicate_params = build_chain_call_deps_constructor_params(
        vec![
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord0),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord0),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
        ],
        ChainCallDepsConstructorParamsOverrides,
    );

    let alt_registry = build_principal_id(PrincipalIdConstructorParamsOverrides {
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xFE_u8; 20]),
            }),
        )),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let alt_caps = ChainServiceCapabilities::Base(build_base_service_capabilities(
        BaseServiceCapabilitiesOverrides {
            registry_contract: Some(alt_registry),
            ..BaseServiceCapabilitiesOverrides::default()
        },
    ));
    let divergent_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        service_capabilities: Some(alt_caps),
        ..ChainMemberDeclarationOverrides::default()
    });
    let mismatched_params = build_chain_call_deps_constructor_params(
        vec![
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord0),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord1),
                    declaration: Some(divergent_decl),
                },
            ),
        ],
        ChainCallDepsConstructorParamsOverrides,
    );
    let valid_params = build_chain_call_deps_constructor_params(
        vec![
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord2),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord0),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
            build_chain_registered_endpoint(
                TestChainPort::compliant(ChainIdentifier::Base),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(ord1),
                    ..ChainRegisteredEndpointConstructorParamsOverrides::default()
                },
            ),
        ],
        ChainCallDepsConstructorParamsOverrides,
    );
    let all_errors = [
        ChainCallDepsBuildError::UnknownDomainSpelling {
            domain: ChainCallDomain::Domain,
        },
        ChainCallDepsBuildError::UnrecognizedWireTag {
            domain: ChainCallDomain::RunnerSuite,
            wire_code: 0_u8,
        },
        ChainCallDepsBuildError::OrdinalExceedsCeiling {
            supplied_ordinal: 16_u8,
            max_ordinal: 15_u8,
        },
        ChainCallDepsBuildError::PreFoldOnlyAccessScopeRejected {
            chain: ChainIdentifier::Base,
            endpoint_ordinal: ord0,
        },
        ChainCallDepsBuildError::EmptyEndpointTable,
        ChainCallDepsBuildError::ChainEndpointLimitExceeded {
            chain: ChainIdentifier::Base,
            actual_count: 17,
            max_count: MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
        },
        ChainCallDepsBuildError::NonContiguousOrdinalSequence {
            chain: ChainIdentifier::Base,
            expected_ordinal: 1_u8,
            actual_ordinal: 2_u8,
        },
        ChainCallDepsBuildError::MismatchedEndpointChainBinding {
            chain: ChainIdentifier::Base,
            offending_ordinal: ord1,
        },
    ];

    // Act
    let empty = ChainCallDeps::try_new(empty_params);
    let over_limit = ChainCallDeps::try_new(over_limit_params);
    let gapped = ChainCallDeps::try_new(gapped_params);
    let duplicate = ChainCallDeps::try_new(duplicate_params);
    let mismatched = ChainCallDeps::try_new(mismatched_params);
    let valid_deps = ChainCallDeps::try_new(valid_params)
        .expect("3 contiguous uniform Base endpoints build cleanly");
    let debug_text = format!("{valid_deps:?}");
    let formatted_errors: Vec<(String, bool)> = all_errors
        .into_iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    assert_eq!(
        empty.err(),
        Some(ChainCallDepsBuildError::EmptyEndpointTable)
    );
    assert_eq!(
        over_limit.err(),
        Some(ChainCallDepsBuildError::ChainEndpointLimitExceeded {
            chain: ChainIdentifier::Base,
            actual_count: 17,
            max_count: MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
        })
    );
    assert_eq!(
        gapped.err(),
        Some(ChainCallDepsBuildError::NonContiguousOrdinalSequence {
            chain: ChainIdentifier::Base,
            expected_ordinal: 1_u8,
            actual_ordinal: 2_u8,
        })
    );
    assert_eq!(
        duplicate.err(),
        Some(ChainCallDepsBuildError::NonContiguousOrdinalSequence {
            chain: ChainIdentifier::Base,
            expected_ordinal: 1_u8,
            actual_ordinal: 0_u8,
        })
    );
    assert_eq!(
        mismatched.err(),
        Some(ChainCallDepsBuildError::MismatchedEndpointChainBinding {
            chain: ChainIdentifier::Base,
            offending_ordinal: ord1,
        })
    );

    assert!(valid_deps.has_chain(ChainIdentifier::Base));
    assert!(!valid_deps.has_chain(ChainIdentifier::ChainPq));
    assert_eq!(
        valid_deps.configured_endpoint_count(ChainIdentifier::Base),
        3_u8
    );
    assert_eq!(
        valid_deps.configured_endpoint_count(ChainIdentifier::ChainPq),
        0_u8
    );
    assert_eq!(
        valid_deps.endpoint_ordinals(ChainIdentifier::Base),
        vec![ord0, ord1, ord2]
    );
    assert!(
        valid_deps
            .endpoint_ordinals(ChainIdentifier::ChainPq)
            .is_empty()
    );
    assert!(
        valid_deps
            .endpoint_declaration(ChainIdentifier::Base, ord0)
            .is_some()
    );
    assert!(
        valid_deps
            .endpoint_declaration(ChainIdentifier::Base, ord3)
            .is_none()
    );
    assert!(
        valid_deps
            .endpoint_declaration(ChainIdentifier::ChainPq, ord0)
            .is_none()
    );
    assert!(debug_text.contains("ChainCallDeps"));
    assert!(!debug_text.contains("TestChainPort"));

    for (rendered, source_is_none) in formatted_errors {
        assert!(!rendered.is_empty());
        assert!(source_is_none);
    }
} // call_deps_validation_projections_and_build_error_display
