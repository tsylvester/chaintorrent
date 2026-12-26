//! Unit tests covering setup validation, factory construction, handle overrides, state transitions, virtual clock control, rule seeding/staging, and snapshots for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationConstructorParamsOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallIdentifier, FirewallPortMappingPolicy,
    FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_rule_base_form, build_firewall_rule_label, build_firewall_rule_spec,
};
use crate::port::{FirewallPortConstructionError, FirewallPortMappingStatus};

use super::super::{
    AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortSubstitute,
    FirewallPortSubstituteConstructorParamsOverrides, FirewallSubstituteClockAdvanced,
    FirewallSubstituteControlError, FirewallSubstituteFromFactoryParams,
    FirewallSubstituteSetupError, FirewallSubstituteState, FirewallSubstituteStateTransitioned,
    FirewallSubstituteSubjectFactory, FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectFirewallSubstituteSnapshotParams, InspectFirewallSubstituteSnapshotPayload,
    OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
    SeedFirewallHostRuleParams, SeedFirewallHostRulePayload, StageFirewallInFlightSpecPayload,
    TransitionFirewallSubstituteStateParams, TransitionFirewallSubstituteStatePayload,
    build_firewall_port_substitute_constructor_params, build_firewall_substitute_subject_factory,
    build_firewall_substitute_subject_factory_constructor_params,
    build_stage_firewall_in_flight_spec_params,
};
use super::test_harness::build_wired_store_substitute;

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-INVALID-STORE-REGISTRY-OR-PERMISSIONS, BRANCH-SETUP-INVALID-OR-ZERO-STORE-WRAPPING-KEY, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: try_new refuses zero timestamps, empty/unregistered store registries, missing store tables/operations, invalid wrapping-key forms, and all-zero wrapping keys, while valid inputs and from_subject_factory succeed cleanly.
/// Arrange: valid wired store substitute plus invalid variations for timestamp, registry, table/operation permissions, and wrapping keys.
/// Act: invoke FirewallPortSubstitute::try_new, FirewallSubstituteSubjectFactory::try_new, and FirewallPortSubstitute::from_subject_factory across invalid and valid cases.
/// Assert: each invalid input returns its exact FirewallSubstituteSetupError and valid construction exposes expected getters and empty initial tables.
#[test]
fn setup_and_factory_constructors_enforce_all_invariants() {
    // Arrange
    let wired = build_wired_store_substitute(1_700_000_000_000);
    let zero_sub_params = build_firewall_port_substitute_constructor_params(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let empty_store_params = build_firewall_port_substitute_constructor_params(
        IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        FirewallPortSubstituteConstructorParamsOverrides::default(),
    );
    let missing_table_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            ..Default::default()
        });
    let missing_table_params = build_firewall_port_substitute_constructor_params(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(missing_table_plan.clone()),
            ..Default::default()
        },
    );
    let missing_op_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            admitted_tables: Some(BTreeSet::from([
                IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            ])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::RenewStageLease,
            ])),
            ..Default::default()
        });
    let missing_op_params = build_firewall_port_substitute_constructor_params(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(missing_op_plan.clone()),
            ..Default::default()
        },
    );
    let missing_decl_op = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..Default::default()
        },
    );
    let wrong_key_form = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x33_u8; 32],
    })
    .expect("verification secret builds");
    let all_zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
    })
    .expect("zero wrapping key builds in SecretWrapper");
    let valid_sub_params = build_firewall_port_substitute_constructor_params(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(wired.store_plan_params.clone()),
            ..Default::default()
        },
    );
    let valid_factory_params = build_firewall_substitute_subject_factory_constructor_params(
        FirewallSubstituteSubjectFactoryConstructorParamsOverrides::default(),
    );

    // Act
    let zero_sub_err = FirewallPortSubstitute::try_new(zero_sub_params).err();
    let empty_store_err = FirewallPortSubstitute::try_new(empty_store_params).err();
    let missing_table_err = FirewallPortSubstitute::try_new(missing_table_params).err();
    let missing_op_err = FirewallPortSubstitute::try_new(missing_op_params).err();
    let zero_factory_err = FirewallSubstituteSubjectFactory::try_new(
        build_firewall_substitute_subject_factory_constructor_params(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(0),
                ..Default::default()
            },
        ),
    )
    .err();
    let missing_factory_table_err = FirewallSubstituteSubjectFactory::try_new(
        build_firewall_substitute_subject_factory_constructor_params(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                store_plan_params: Some(missing_table_plan),
                ..Default::default()
            },
        ),
    )
    .err();
    let missing_factory_decl_op_err = FirewallSubstituteSubjectFactory::try_new(
        build_firewall_substitute_subject_factory_constructor_params(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                store_declaration: Some(missing_decl_op),
                ..Default::default()
            },
        ),
    )
    .err();
    let wrong_key_form_err = FirewallSubstituteSubjectFactory::try_new(
        build_firewall_substitute_subject_factory_constructor_params(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                store_wrapping_key: Some(wrong_key_form),
                ..Default::default()
            },
        ),
    )
    .err();
    let all_zero_key_err = FirewallSubstituteSubjectFactory::try_new(
        build_firewall_substitute_subject_factory_constructor_params(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                store_wrapping_key: Some(all_zero_key),
                ..Default::default()
            },
        ),
    )
    .err();
    let sub = FirewallPortSubstitute::try_new(valid_sub_params).expect("valid try_new succeeds");
    let factory = FirewallSubstituteSubjectFactory::try_new(valid_factory_params)
        .expect("valid factory succeeds");
    let from_factory =
        FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
            initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
            factory: factory.clone(),
            initial_state: FirewallSubstituteState::PortMappingGatewayUnavailable,
        });
    let sub_snap = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: None,
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let from_factory_snap = from_factory.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: None,
        },
        InspectFirewallSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(
        zero_sub_err,
        Some(FirewallSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        empty_store_err,
        Some(FirewallSubstituteSetupError::EmptyIdempotencyStoreMembers)
    );
    assert_eq!(
        missing_table_err,
        Some(FirewallSubstituteSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        })
    );
    assert_eq!(
        missing_op_err,
        Some(
            FirewallSubstituteSetupError::MissingRequiredStoreOperation {
                required_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert_eq!(
        zero_factory_err,
        Some(FirewallSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        missing_factory_table_err,
        Some(FirewallSubstituteSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        })
    );
    assert_eq!(
        missing_factory_decl_op_err,
        Some(
            FirewallSubstituteSetupError::MissingRequiredStoreOperation {
                required_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
    assert_eq!(
        wrong_key_form_err,
        Some(FirewallSubstituteSetupError::InvalidStoreWrappingKeyForm {
            actual_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
        })
    );
    assert_eq!(
        all_zero_key_err,
        Some(FirewallSubstituteSetupError::AllZeroStoreWrappingKey)
    );

    assert_eq!(sub.identifier(), FirewallIdentifier::Linux);
    assert_eq!(sub.store_identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(sub.handle_state_override(), None);
    assert_eq!(sub.store_plan_params(), &wired.store_plan_params);
    assert!(!sub.idempotency_store().members.is_empty());

    assert_eq!(
        factory.declaration().identifier(),
        FirewallIdentifier::Linux
    );
    assert_eq!(
        factory.store_declaration().identifier(),
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(from_factory.identifier(), FirewallIdentifier::Linux);
    assert_eq!(from_factory.handle_state_override(), None);
    assert_eq!(from_factory.declaration(), factory.declaration());
    assert_eq!(
        from_factory.fingerprint_context(),
        factory.fingerprint_context()
    );
    assert!(sub_snap.rules.is_empty());
    assert_eq!(sub_snap.staged_spec_count, 0);
    assert!(from_factory_snap.rules.is_empty());
    assert_eq!(from_factory_snap.staged_spec_count, 0);
} // setup_and_factory_constructors_enforce_all_invariants

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-HANDLE-STATE-OVERRIDE-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-OVERFLOW, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-SEED-OR-STAGE-RULE-INVALID, BRANCH-SEED-OR-STAGE-RULE-VALID-AND-SNAPSHOT
/// Contract: handle overrides share backing state without mutating global state, transitions update shared state, virtual clock checks u64 overflow, seeding/staging refuse invalid specs and project secret-free snapshots.
/// Arrange: a FirewallPortSubstitute from factory, valid/cross-platform/malformed-principal rule specs, and invalid projection params.
/// Act: derive an override handle, transition state, advance clock normally and to overflow, attempt invalid seed/stage calls, then seed, stage, inspect filtered/unfiltered snapshots, and clear via Absent.
/// Assert: every refusal returns its exact FirewallSubstituteControlError, valid operations mutate shared backing maps atomically, and snapshots carry PrincipalIdFormDescriptor alone.
#[test]
fn control_clock_seeding_staging_and_snapshot_methods_enforce_invariants() {
    // Arrange
    let factory = build_firewall_substitute_subject_factory(Default::default());
    let sub = FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
        initial_unix_millis: NonZeroU64::new(1_700_000_000_000).expect("nonzero"),
        factory,
        initial_state: FirewallSubstituteState::Healthy,
    });
    let pinned = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PrivilegeRefused),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let valid_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let macos_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Macos),
        ..Default::default()
    });
    let macos_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: macos_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x21_u8; 32]),
    );
    let malformed_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed principal generated")
        .current();
    let expected_principal_err = malformed_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed principal fails receipt decode");
    let malformed_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        authorizing_principal: Some(malformed_principal),
        ..Default::default()
    });
    let stage_params = build_stage_firewall_in_flight_spec_params(Default::default());

    // Act
    let transitioned = sub.transition_service_state(
        TransitionFirewallSubstituteStateParams {
            target_state: FirewallSubstituteState::PortMappingGatewayUnavailable,
        },
        TransitionFirewallSubstituteStatePayload,
    );
    let advanced = sub
        .advance_virtual_clock(
            AdvanceFirewallSubstituteClockParams { delta_millis: 750 },
            AdvanceFirewallSubstituteClockPayload,
        )
        .expect("valid clock advance succeeds");
    let overflow_err = sub
        .advance_virtual_clock(
            AdvanceFirewallSubstituteClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceFirewallSubstituteClockPayload,
        )
        .expect_err("clock overflow refused");
    let platform_seed_err = sub
        .seed_host_rule(
            SeedFirewallHostRuleParams {
                applied_status: FirewallRuleAppliedStatus::Provisional,
                port_mapping_status: FirewallPortMappingStatus::MappedActive,
                settled_fencing_token: Some(FencingToken::initial()),
            },
            SeedFirewallHostRulePayload {
                effective_port_range: macos_spec.port_range(),
                effective_interface_target: macos_spec.interface_target(),
                rule_spec: macos_spec.clone(),
            },
        )
        .expect_err("cross-platform seed refused");
    let malformed_stage_err = sub
        .stage_in_flight_spec(
            stage_params,
            StageFirewallInFlightSpecPayload {
                rule_spec: malformed_spec,
            },
        )
        .expect_err("malformed principal stage refused");
    let bad_proj_err = sub
        .seed_host_rule(
            SeedFirewallHostRuleParams {
                applied_status: FirewallRuleAppliedStatus::Provisional,
                port_mapping_status: FirewallPortMappingStatus::NotRequested,
                settled_fencing_token: Some(FencingToken::initial()),
            },
            SeedFirewallHostRulePayload {
                effective_port_range: valid_spec.port_range(),
                effective_interface_target: valid_spec.interface_target(),
                rule_spec: valid_spec.clone(),
            },
        )
        .expect_err("incompatible port_mapping_status projection refused");
    let seeded_snap = sub
        .seed_host_rule(
            SeedFirewallHostRuleParams {
                applied_status: FirewallRuleAppliedStatus::Provisional,
                port_mapping_status: FirewallPortMappingStatus::MappedActive,
                settled_fencing_token: Some(FencingToken::initial()),
            },
            SeedFirewallHostRulePayload {
                effective_port_range: valid_spec.port_range(),
                effective_interface_target: valid_spec.interface_target(),
                rule_spec: valid_spec.clone(),
            },
        )
        .expect("valid seed succeeds");
    let staged_label = sub
        .stage_in_flight_spec(
            stage_params,
            StageFirewallInFlightSpecPayload {
                rule_spec: valid_spec.clone(),
            },
        )
        .expect("valid stage succeeds");
    let snap_all = pinned.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: None,
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let snap_miss = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: Some(build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("other.label".to_owned()),
                },
            )),
        },
        InspectFirewallSubstituteSnapshotPayload,
    );
    let cleared_snap = sub
        .seed_host_rule(
            SeedFirewallHostRuleParams {
                applied_status: FirewallRuleAppliedStatus::Absent,
                port_mapping_status: FirewallPortMappingStatus::Unmapped,
                settled_fencing_token: None,
            },
            SeedFirewallHostRulePayload {
                effective_port_range: valid_spec.port_range(),
                effective_interface_target: valid_spec.interface_target(),
                rule_spec: valid_spec.clone(),
            },
        )
        .expect("clearing seed via Absent succeeds");
    let snap_after_clear = sub.inspect_snapshot(
        InspectFirewallSubstituteSnapshotParams {
            rule_label_filter: None,
        },
        InspectFirewallSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(
        transitioned,
        FirewallSubstituteStateTransitioned {
            previous_state: FirewallSubstituteState::Healthy,
            active_state: FirewallSubstituteState::PortMappingGatewayUnavailable,
        }
    );
    assert_eq!(
        advanced,
        FirewallSubstituteClockAdvanced {
            previous_unix_millis: 1_700_000_000_000,
            current_unix_millis: 1_700_000_000_750,
        }
    );
    assert_eq!(
        overflow_err,
        FirewallSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: 1_700_000_000_750,
            delta_millis: u64::MAX,
        }
    );
    assert_eq!(
        platform_seed_err,
        FirewallSubstituteControlError::PlatformMismatch {
            declared_identifier: FirewallIdentifier::Linux,
            actual_platform: FirewallIdentifier::Macos,
        }
    );
    assert_eq!(
        malformed_stage_err,
        FirewallSubstituteControlError::InvalidPrincipalReceipt(Box::new(expected_principal_err))
    );
    assert_eq!(
        bad_proj_err,
        FirewallSubstituteControlError::InvalidRuleProjection(Box::new(
            FirewallPortConstructionError::IncompatiblePortMappingStatus {
                policy: FirewallPortMappingPolicy::On,
                applied_status: FirewallRuleAppliedStatus::Provisional,
                status: FirewallPortMappingStatus::NotRequested,
            },
        ))
    );
    assert_eq!(seeded_snap.rule_label, *valid_spec.rule_label());
    assert_eq!(
        seeded_snap.principal_form,
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(staged_label, *valid_spec.rule_label());
    assert_eq!(
        snap_all.handle_state_override,
        Some(FirewallSubstituteState::PrivilegeRefused)
    );
    assert_eq!(
        snap_all.effective_state,
        FirewallSubstituteState::PrivilegeRefused
    );
    assert_eq!(
        snap_all.shared_active_state,
        FirewallSubstituteState::PortMappingGatewayUnavailable
    );
    assert_eq!(snap_all.current_unix_millis, 1_700_000_000_750);
    assert_eq!(snap_all.staged_spec_count, 1);
    assert_eq!(snap_all.rules, vec![seeded_snap]);
    assert!(snap_miss.rules.is_empty());
    assert_eq!(
        cleared_snap.applied_status,
        FirewallRuleAppliedStatus::Absent
    );
    assert!(snap_after_clear.rules.is_empty());
} // control_clock_seeding_staging_and_snapshot_methods_enforce_invariants
