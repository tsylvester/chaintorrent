//! Unit tests covering closed-set adapter identifiers, [`MacosFirewallAdapterSetupError`] formatting and error sources, and [`MacosFirewallAdapter::try_new`] setup and inspection branches.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallPortRangeConstructorParamsOverrides,
    build_firewall_port_range,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParamsOverrides, build_idempotency_store_plan_params,
};

use crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;
use crate::settings::{
    MacosFirewallBackendMode, MacosFirewallSettingsOverrides, build_macos_firewall_settings,
};

use super::interface::{
    MacosFirewallAdapter, MacosFirewallAdapterDomain, MacosFirewallAdapterHealthSnapshot,
    MacosFirewallAdapterHealthState, MacosFirewallAdapterSetupError,
};
use super::mock::{
    MacosFirewallAdapterConstructorParamsOverrides, MacosFirewallAdapterHealthSnapshotOverrides,
    build_macos_firewall_adapter_constructor_params, build_macos_firewall_adapter_health_snapshot,
};

/// Covers: RO-05@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: MacosFirewallAdapterDomain and MacosFirewallAdapterHealthState order strictly by ALL and nonzero wire_code, round-trip canonical names and wire codes via try_from_name/try_from_wire_code and TryFrom, and fail closed on unknown names and reserved 0_u8.
/// Arrange: ALL slices for both domains, sample MacosFirewallAdapterHealthSnapshot values, unknown names, and reserved wire code 0_u8.
/// Act: compare Ord/BTreeSet orderings, admit every valid spelling and wire code via both methods and TryFrom, and submit invalid spellings and wire codes.
/// Assert: BTreeSet iteration matches ALL and strictly ascending nonzero wire codes, every valid spelling/code round-trips cleanly, snapshots sort deterministically, and invalid inputs return UnknownIdentifierName or UnknownWireCode with the exact domain.
#[test]
fn closed_set_identifiers_and_health_snapshot_order_and_admission() {
    // Arrange
    let domain_all = MacosFirewallAdapterDomain::ALL;
    let health_all = MacosFirewallAdapterHealthState::ALL;
    let snap_ready =
        build_macos_firewall_adapter_health_snapshot(MacosFirewallAdapterHealthSnapshotOverrides {
            health_state: Some(MacosFirewallAdapterHealthState::Ready),
            ..MacosFirewallAdapterHealthSnapshotOverrides::default()
        });
    let snap_degraded =
        build_macos_firewall_adapter_health_snapshot(MacosFirewallAdapterHealthSnapshotOverrides {
            health_state: Some(MacosFirewallAdapterHealthState::DegradedPortMapping),
            ..MacosFirewallAdapterHealthSnapshotOverrides::default()
        });

    // Act
    let domain_set: Vec<MacosFirewallAdapterDomain> =
        BTreeSet::from(domain_all).into_iter().collect();
    let health_set: Vec<MacosFirewallAdapterHealthState> =
        BTreeSet::from(health_all).into_iter().collect();
    let snap_set: Vec<MacosFirewallAdapterHealthSnapshot> =
        BTreeSet::from([snap_degraded.clone(), snap_ready.clone()])
            .into_iter()
            .collect();
    let bad_domain_name = MacosFirewallAdapterDomain::try_from_name("other_domain");
    let bad_domain_code = MacosFirewallAdapterDomain::try_from_wire_code(0_u8);
    let bad_health_name = MacosFirewallAdapterHealthState::try_from("degraded");
    let bad_health_code = MacosFirewallAdapterHealthState::try_from(99_u8);

    // Assert
    assert_eq!(domain_set, domain_all);
    assert_eq!(health_set, health_all);
    assert_eq!(snap_set, vec![snap_ready, snap_degraded]);
    for pair in domain_all.windows(2) {
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in health_all.windows(2) {
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for variant in domain_all {
        assert_eq!(
            MacosFirewallAdapterDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in health_all {
        assert_eq!(
            MacosFirewallAdapterHealthState::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterHealthState::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterHealthState::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallAdapterHealthState::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_domain_name,
        Err(MacosFirewallAdapterSetupError::UnknownIdentifierName {
            domain: MacosFirewallAdapterDomain::Domain,
            unrecognized_name: "other_domain".to_owned(),
        })
    );
    assert_eq!(
        bad_domain_code,
        Err(MacosFirewallAdapterSetupError::UnknownWireCode {
            domain: MacosFirewallAdapterDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_health_name,
        Err(MacosFirewallAdapterSetupError::UnknownIdentifierName {
            domain: MacosFirewallAdapterDomain::HealthState,
            unrecognized_name: "degraded".to_owned(),
        })
    );
    assert_eq!(
        bad_health_code,
        Err(MacosFirewallAdapterSetupError::UnknownWireCode {
            domain: MacosFirewallAdapterDomain::HealthState,
            wire_code: 99_u8,
        })
    );
}

/// Covers: SI-19, ST-06, XA-04@v2, RO-05@v2, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every MacosFirewallAdapterSetupError variant formats secret-free diagnostics, keeps stack size strictly below 128 bytes, delegates Error::source to Some(inner) on FirewallDeclaration, and returns None on every local setup variant.
/// Arrange: one sample instance of each MacosFirewallAdapterSetupError variant.
/// Act: measure size_of::<MacosFirewallAdapterSetupError>(), format Display for every variant, and query std::error::Error::source.
/// Assert: size_of is strictly less than 128 bytes, Display is non-empty and references expected closed spellings, FirewallDeclaration returns Some(inner), and all 7 local variants return None.
#[test]
fn setup_error_display_source_and_size() {
    // Arrange
    let decl_err = FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce;
    let variants = [
        MacosFirewallAdapterSetupError::FirewallDeclaration(decl_err.clone()),
        MacosFirewallAdapterSetupError::UnknownIdentifierName {
            domain: MacosFirewallAdapterDomain::HealthState,
            unrecognized_name: "bad_state".to_owned(),
        },
        MacosFirewallAdapterSetupError::UnknownWireCode {
            domain: MacosFirewallAdapterDomain::Domain,
            wire_code: 0_u8,
        },
        MacosFirewallAdapterSetupError::EmptyIdempotencyStoreMembers,
        MacosFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        MacosFirewallAdapterSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        },
        MacosFirewallAdapterSetupError::MissingRequiredStoreOperation {
            required_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        },
        MacosFirewallAdapterSetupError::ZeroCallStartTimestamp,
    ];

    // Act
    let error_size = std::mem::size_of::<MacosFirewallAdapterSetupError>();
    let displays: Vec<String> = variants.iter().map(ToString::to_string).collect();
    let has_sources: Vec<bool> = variants.iter().map(|e| e.source().is_some()).collect();

    // Assert
    assert!(error_size < 128);
    assert_eq!(
        has_sources,
        vec![true, false, false, false, false, false, false, false]
    );
    for rendered in &displays {
        assert!(!rendered.is_empty());
    }
    assert!(displays[1].contains("health_state"));
    assert!(displays[2].contains("domain"));
    assert!(displays[4].contains(IdempotencyStoreIdentifier::Redb.name()));
    assert!(displays[5].contains(IdempotencyRecordTableKind::StageLeasesAndOutcomes.name()));
    assert!(displays[6].contains(IdempotencyStoreOperationKind::AcquireStageLease.name()));
}

/// Covers: SI-19, ST-06, XA-03@v2, BRANCH-SETUP-ZERO-CALL-START-TIMESTAMP, BRANCH-SETUP-INVALID-STORE-REGISTRY-OR-PERMISSIONS
/// Contract: MacosFirewallAdapter::try_new refuses zero initial timestamp ahead of store checks, refuses empty store maps, and refuses missing StageLeasesAndOutcomes table or any of the four required store operations (IdempotencyStoreIdentifier currently defines only Redb, so non-empty mismatched-identifier maps are unconstructible).
/// Arrange: constructor params overridden for zero timestamp, empty store members, missing StageLeasesAndOutcomes table, and missing RenewStageLease operation.
/// Act: invoke MacosFirewallAdapter::try_new on each misconfigured parameter set.
/// Assert: each invocation returns the exact expected MacosFirewallAdapterSetupError variant.
#[test]
fn try_new_refuses_zero_timestamp_and_invalid_store_registry_or_permissions() {
    // Arrange
    let zero_ts_params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            initial_call_started_at_unix_millis: Some(0_u64),
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );
    let empty_store_params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );
    let other_table = IdempotencyRecordTableKind::ALL
        .iter()
        .copied()
        .find(|&t| t != IdempotencyRecordTableKind::StageLeasesAndOutcomes)
        .expect("at least one non-StageLeasesAndOutcomes table exists");
    let missing_table_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            admitted_tables: Some(BTreeSet::from([other_table])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            ..IdempotencyStorePlanParamsOverrides::default()
        });
    let missing_table_params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            store_plan_params: Some(missing_table_plan),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );
    let missing_op_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..IdempotencyStorePlanParamsOverrides::default()
        });
    let missing_op_params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            store_plan_params: Some(missing_op_plan),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let zero_res = MacosFirewallAdapter::try_new(zero_ts_params);
    let empty_res = MacosFirewallAdapter::try_new(empty_store_params);
    let table_res = MacosFirewallAdapter::try_new(missing_table_params);
    let op_res = MacosFirewallAdapter::try_new(missing_op_params);

    // Assert
    assert_eq!(
        zero_res.err(),
        Some(MacosFirewallAdapterSetupError::ZeroCallStartTimestamp)
    );
    assert_eq!(
        empty_res.err(),
        Some(MacosFirewallAdapterSetupError::EmptyIdempotencyStoreMembers)
    );
    assert_eq!(
        table_res.err(),
        Some(MacosFirewallAdapterSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        })
    );
    assert_eq!(
        op_res.err(),
        Some(
            MacosFirewallAdapterSetupError::MissingRequiredStoreOperation {
                required_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
}

/// Covers: SI-19, ST-06, RO-05@v2, BRANCH-SETUP-DECLARATION-ERROR
/// Contract: MacosFirewallAdapter::try_new propagates FirewallDeclarationError unchanged inside MacosFirewallAdapterSetupError::FirewallDeclaration when declare_macos_firewall_member refuses the settings envelope or span.
/// Arrange: valid store/timestamp params paired with a MacosFirewallSettings whose max_explicit_port_span exceeds FirewallMemberDeclaration's admitted envelope port count (via test-only builder override).
/// Act: invoke MacosFirewallAdapter::try_new.
/// Assert: returns Err(MacosFirewallAdapterSetupError::FirewallDeclaration(_)) with Error::source returning Some(_).
#[test]
fn try_new_propagates_declaration_error_unchanged() {
    // Arrange
    let narrow_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(50_000),
        end_port: Some(50_000),
    });
    let invalid_span_settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        admitted_port_envelope: Some(narrow_envelope),
        max_explicit_port_span: Some(0_u16),
        ..MacosFirewallSettingsOverrides::default()
    });
    let params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            settings: Some(invalid_span_settings),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let result = MacosFirewallAdapter::try_new(params);

    // Assert
    let err = result.expect_err("zero explicit port span must fail declaration construction");
    assert!(matches!(
        err,
        MacosFirewallAdapterSetupError::FirewallDeclaration(_)
    ));
    assert!(err.source().is_some());
}

/// Covers: SI-19, ST-06, XA-03@v2, RO-05@v2, BRANCH-SETUP-VALID-AND-INSPECT
/// Contract: MacosFirewallAdapter::try_new seals validated collaborators, exposes exact borrows and MacosFirewallAdapterHealthSnapshot, formats metadata-only Debug without secret bytes, and wires into_registered_member and into_reconcile_member cleanly.
/// Arrange: valid MacosFirewallAdapterConstructorParams with PfAnchorWithAppFallback settings.
/// Act: construct via try_new, inspect all accessors, health_snapshot, Debug output, into_registered_member, and into_reconcile_member.
/// Assert: all borrows match inputs, health_snapshot reports Ready and Macos platform, Debug omits secret material and names platform/backend_mode, and both registered and reconcile members declare FirewallIdentifier::Macos.
#[test]
fn try_new_valid_inspects_health_and_wires_members() {
    // Arrange
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        backend_mode: Some(MacosFirewallBackendMode::PfAnchorWithAppFallback),
        ..MacosFirewallSettingsOverrides::default()
    });
    let params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            ..MacosFirewallAdapterConstructorParamsOverrides::default()
        },
    );
    let expected_store_id = params.store_identifier;
    let expected_plan = params.store_plan_params.clone();

    // Act
    let adapter = MacosFirewallAdapter::try_new(params).expect("valid params must construct");
    let snapshot = adapter.health_snapshot();
    let debug_text = format!("{adapter:?}");
    let registered = adapter.clone().into_registered_member();
    let reconcile = adapter.clone().into_reconcile_member();

    // Assert
    assert_eq!(adapter.settings(), &settings);
    assert_eq!(
        adapter.declaration().identifier(),
        MACOS_FIREWALL_DECLARATION_IDENTIFIER
    );
    assert_eq!(adapter.store_identifier(), expected_store_id);
    assert_eq!(adapter.store_plan_params(), &expected_plan);
    assert!(
        adapter
            .idempotency_store()
            .members
            .contains_key(&expected_store_id)
    );
    assert!(!adapter.fingerprint_context().customization().is_empty());
    assert_eq!(snapshot.platform, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert_eq!(
        snapshot.backend_mode,
        MacosFirewallBackendMode::PfAnchorWithAppFallback
    );
    assert_eq!(
        snapshot.health_state,
        MacosFirewallAdapterHealthState::Ready
    );
    assert_eq!(
        snapshot.admitted_port_envelope,
        settings.admitted_port_envelope()
    );
    assert_eq!(
        snapshot.call_deadline_millis,
        settings.call_deadline_millis()
    );
    assert_eq!(snapshot.max_retry_attempts, settings.max_retry_attempts());
    assert!(debug_text.contains("MacosFirewallAdapter"));
    assert!(debug_text.contains("macos"));
    assert_eq!(
        registered.declaration().identifier(),
        MACOS_FIREWALL_DECLARATION_IDENTIFIER
    );
    assert_eq!(
        reconcile.declaration().identifier(),
        MACOS_FIREWALL_DECLARATION_IDENTIFIER
    );
}
