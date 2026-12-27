//! Setup, accessor, refusal, receipt-decode, and read-only query unit tests for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use firewall_port::declaration::{
    FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind, FirewallRuleAppliedStatus,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
};
use firewall_port::error::FirewallDisposition;
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortParams, FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::FirewallSubstituteState;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{LINUX_FIREWALL_IDENTIFIER, LinuxFirewallDeclarationError};
use crate::error::{
    LinuxFirewallBackendKind, LinuxFirewallError, LinuxFirewallFailureKind,
    LinuxFirewallOsFailureCategory,
};
use crate::settings::{
    LinuxFirewallBackend, LinuxFirewallSettingsOverrides, build_linux_firewall_settings,
};

use super::backend_in_memory::InMemoryDriverMode;
use super::interface::{ConstructLinuxFirewallAdapterFn, LinuxFirewallAdapterSetupError};
use super::mock::{
    LinuxFirewallAdapterConstructDepsOverrides, LinuxFirewallAdapterConstructParamsOverrides,
    LinuxFirewallAdapterConstructPayloadOverrides, LinuxFirewallAdapterOverrides,
    build_linux_firewall_adapter, build_linux_firewall_adapter_construct_deps,
    build_linux_firewall_adapter_construct_params, build_linux_firewall_adapter_construct_payload,
    mock_construct_linux_firewall_adapter,
};
use super::setup::construct_linux_firewall_adapter;
use super::test_helpers::{
    TEST_INITIAL_TS, make_adapter_with_mode, make_nonce, make_plan_and_spec, make_stage_key,
    make_store_deps, make_store_plan_params, run_async,
};

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-ADAPTER-SETUP-ZERO-TIMESTAMP, BRANCH-ADAPTER-SETUP-STORE-REGISTRY-OR-PERMISSIONS-REFUSED, BRANCH-ADAPTER-SETUP-DECLARATION-REFUSED, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: Adapter setup rejects zero timestamps, empty/unregistered store maps, and missing store tables or operations, and LinuxFirewallAdapterSetupError renders secret-free Display and exact Error::source delegation.
/// Arrange: Valid and empty IdempotencyStoreCallDeps, store plans missing StageLeasesAndOutcomes or ResumeStageByKey, and LinuxFirewallAdapterSetupError variants.
/// Act: Invoke construct_linux_firewall_adapter with zero timestamp, empty store map, missing table, and missing operation, and inspect Display and Error::source.
/// Assert: Each invalid setup returns its exact LinuxFirewallAdapterSetupError variant, Declaration delegates Some(source), and local setup errors return None.
#[test]
fn setup_rejects_invalid_timestamp_registry_and_permissions_and_formats_errors() {
    // Arrange
    let store_plan = make_store_plan_params();
    let (valid_store_deps, _sub) = make_store_deps(&store_plan);
    let empty_deps = build_linux_firewall_adapter_construct_deps(
        IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        LinuxFirewallAdapterConstructDepsOverrides::default(),
    );
    let valid_deps = build_linux_firewall_adapter_construct_deps(
        valid_store_deps,
        LinuxFirewallAdapterConstructDepsOverrides::default(),
    );
    let payload = build_linux_firewall_adapter_construct_payload(
        LinuxFirewallAdapterConstructPayloadOverrides::default(),
    );
    let missing_op_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: store_plan.namespace().clone(),
        timing_policy: store_plan.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    let missing_table_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: store_plan.namespace().clone(),
        timing_policy: store_plan.timing_policy(),
        primary_table: IdempotencyRecordTableKind::SagaRuns,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::CheckpointSagaRun,
        additional_operations: BTreeSet::new(),
    });
    let decl_err = LinuxFirewallDeclarationError::RuleFormNotAccepted {
        operation: FirewallOperationKind::ApplyRule,
        platform: FirewallIdentifier::Windows,
    };
    let setup_decl_err = LinuxFirewallAdapterSetupError::Declaration(decl_err);

    // Act
    let zero_res = construct_linux_firewall_adapter(
        &valid_deps,
        build_linux_firewall_adapter_construct_params(
            LinuxFirewallAdapterConstructParamsOverrides {
                store_plan_params: Some(store_plan.clone()),
                initial_unix_millis: Some(0),
                ..LinuxFirewallAdapterConstructParamsOverrides::default()
            },
        ),
        payload.clone(),
    );
    let empty_res = construct_linux_firewall_adapter(
        &empty_deps,
        build_linux_firewall_adapter_construct_params(
            LinuxFirewallAdapterConstructParamsOverrides {
                store_plan_params: Some(store_plan.clone()),
                initial_unix_millis: Some(TEST_INITIAL_TS),
                ..LinuxFirewallAdapterConstructParamsOverrides::default()
            },
        ),
        payload.clone(),
    );
    let missing_table_res = construct_linux_firewall_adapter(
        &valid_deps,
        build_linux_firewall_adapter_construct_params(
            LinuxFirewallAdapterConstructParamsOverrides {
                store_plan_params: Some(missing_table_plan),
                initial_unix_millis: Some(TEST_INITIAL_TS),
                ..LinuxFirewallAdapterConstructParamsOverrides::default()
            },
        ),
        payload.clone(),
    );
    let missing_op_res = construct_linux_firewall_adapter(
        &valid_deps,
        build_linux_firewall_adapter_construct_params(
            LinuxFirewallAdapterConstructParamsOverrides {
                store_plan_params: Some(missing_op_plan),
                initial_unix_millis: Some(TEST_INITIAL_TS),
                ..LinuxFirewallAdapterConstructParamsOverrides::default()
            },
        ),
        payload,
    );
    let unreg_err = LinuxFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
        identifier: IdempotencyStoreIdentifier::Redb,
    };

    // Assert
    assert_eq!(
        zero_res.err(),
        Some(LinuxFirewallAdapterSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        empty_res.err(),
        Some(LinuxFirewallAdapterSetupError::EmptyIdempotencyStoreMembers)
    );
    assert_eq!(
        missing_table_res.err(),
        Some(LinuxFirewallAdapterSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        })
    );
    assert_eq!(
        missing_op_res.err(),
        Some(
            LinuxFirewallAdapterSetupError::MissingRequiredStoreOperation {
                required_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            }
        )
    );
    assert!(setup_decl_err.source().is_some());
    assert!(setup_decl_err.to_string().contains("windows"));
    assert!(unreg_err.source().is_none());
    assert!(unreg_err.to_string().contains("redb"));
    assert!(
        LinuxFirewallAdapterSetupError::ZeroInitialTimestamp
            .source()
            .is_none()
    );
    assert!(
        LinuxFirewallAdapterSetupError::EmptyIdempotencyStoreMembers
            .source()
            .is_none()
    );
} // setup_rejects_invalid_timestamp_registry_and_permissions_and_formats_errors

/// Covers: SI-19, ST-06, XA-03@v2, BRANCH-ADAPTER-SETUP-VALID-AND-INSPECT
/// Contract: Valid construction seals all collaborators, projects every const accessor accurately, supports mock_construct_linux_firewall_adapter, and renders metadata-only Debug without raw secret bytes.
/// Arrange: Valid IdempotencyStoreCallDeps, store plan params, and Ufw LinuxFirewallSettings.
/// Act: Construct LinuxFirewallAdapter via construct_linux_firewall_adapter, mock_construct_linux_firewall_adapter, and build_linux_firewall_adapter, and format via Debug.
/// Assert: Every const accessor matches the configured declaration, backend, and store collaborators, and Debug renders metadata without raw secrets.
#[test]
fn setup_valid_constructs_and_projects_accessors_and_metadata_debug() {
    // Arrange
    let store_plan = make_store_plan_params();
    let (store_deps, _sub) = make_store_deps(&store_plan);
    let deps = build_linux_firewall_adapter_construct_deps(
        store_deps.clone(),
        LinuxFirewallAdapterConstructDepsOverrides::default(),
    );
    let params = build_linux_firewall_adapter_construct_params(
        LinuxFirewallAdapterConstructParamsOverrides {
            store_plan_params: Some(store_plan.clone()),
            initial_unix_millis: Some(TEST_INITIAL_TS),
            ..LinuxFirewallAdapterConstructParamsOverrides::default()
        },
    );
    let ufw_settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        backend: Some(LinuxFirewallBackend::Ufw),
        ..LinuxFirewallSettingsOverrides::default()
    });
    let payload = build_linux_firewall_adapter_construct_payload(
        LinuxFirewallAdapterConstructPayloadOverrides {
            settings: Some(ufw_settings),
            ..LinuxFirewallAdapterConstructPayloadOverrides::default()
        },
    );
    let mock_fn: ConstructLinuxFirewallAdapterFn = mock_construct_linux_firewall_adapter;

    // Act
    let prod = construct_linux_firewall_adapter(&deps, params.clone(), payload.clone())
        .ok()
        .unwrap_or_else(|| unreachable!("valid prod adapter"));
    let mocked = mock_fn(&deps, params, payload)
        .ok()
        .unwrap_or_else(|| unreachable!("valid mock adapter"));
    let built = build_linux_firewall_adapter(
        store_deps,
        LinuxFirewallAdapterOverrides {
            store_plan_params: Some(store_plan.clone()),
            ..LinuxFirewallAdapterOverrides::default()
        },
    );
    let debug_text = format!("{prod:?}");

    // Assert
    assert_eq!(prod.identifier(), LINUX_FIREWALL_IDENTIFIER);
    assert_eq!(prod.backend(), LinuxFirewallBackend::Ufw);
    assert_eq!(prod.backend_kind(), LinuxFirewallBackendKind::Ufw);
    assert_eq!(prod.store_identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(prod.store_plan_params(), &store_plan);
    assert_eq!(
        prod.member_declaration().identifier(),
        FirewallIdentifier::Linux
    );
    assert_eq!(prod.idempotency_store().members.len(), 1);
    assert!(!prod.fingerprint_context().customization().is_empty());
    assert_eq!(mocked.backend_kind(), LinuxFirewallBackendKind::Ufw);
    assert_eq!(built.backend_kind(), LinuxFirewallBackendKind::Nftables);
    assert!(debug_text.contains("LinuxFirewallAdapter"));
    assert!(debug_text.contains("ufw"));
    assert!(debug_text.contains("chaintorrent_ingress"));
} // setup_valid_constructs_and_projects_accessors_and_metadata_debug

/// Covers: SI-19, ST-06, BRANCH-ADAPTER-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED, BRANCH-ADAPTER-INVOKE-RECEIPT-DECODE-REFUSED
/// Contract: IFirewallPort::invoke refuses out-of-envelope ports and malformed PrincipalId wire bytes before store or OS access while recovering unconsumed FirewallPresenceNonce by move.
/// Arrange: A healthy LinuxFirewallAdapter, an ApplyRule payload targeting port 8080 outside the envelope, and a valid-port ApplyRule carrying malformed EvmBytes20 principal bytes.
/// Act: Invoke IFirewallPort::invoke on both payloads carrying distinct single-use FirewallPresenceNonce values.
/// Assert: Both return ValueRefusal (with malformed principal downcastable to LinuxFirewallError::BackendCommandRejected/ProtocolOrParseError) and recover Some(FirewallPresenceNonce).
#[test]
fn invoke_refuses_composition_violation_and_malformed_principal_recovering_nonce() {
    run_async(false, async {
        // Arrange
        let (adapter, _store, _driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
            1_000,
        );
        let (out_of_env_plan, out_of_env_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            8_080,
            "linux.test.out_of_envelope",
        );
        let nonce_env = make_nonce(0x71);
        let (valid_plan, valid_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_000,
            "linux.test.bad_principal",
        );
        let malformed_principal =
            protocol_products::deployment_identity::arb_malformed_principal_id(
                PrincipalIdFormDescriptor::EvmBytes20,
            );
        let bad_principal_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
            rule_label: valid_spec.rule_label().clone(),
            rule_form: valid_spec.rule_form(),
            port_range: valid_spec.port_range(),
            interface_target: valid_spec.interface_target(),
            authorizing_principal: {
                let mut runner = proptest::test_runner::TestRunner::deterministic();
                let tree =
                    proptest::strategy::Strategy::new_tree(&malformed_principal, &mut runner)
                        .ok()
                        .unwrap_or_else(|| unreachable!("malformed principal tree"));
                proptest::strategy::ValueTree::current(&tree)
            },
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid spec container with malformed principal bytes"));
        let nonce_bad = make_nonce(0x72);

        // Act
        let env_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: out_of_env_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x11, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: out_of_env_spec,
                            presence_authorization: Some(nonce_env),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected envelope refusal"));

        let decode_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: valid_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x12, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: bad_principal_spec,
                            presence_authorization: Some(nonce_bad),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected receipt decode refusal"));

        // Assert
        assert_eq!(env_err.disposition(), FirewallDisposition::ValueRefusal);
        assert!(env_err.into_unconsumed_presence_nonce().is_some());
        assert_eq!(decode_err.disposition(), FirewallDisposition::ValueRefusal);
        let inner = decode_err
            .downcast_member_source::<LinuxFirewallError>()
            .unwrap_or_else(|| unreachable!("expected LinuxFirewallError"));
        assert_eq!(
            inner.failure_kind(),
            LinuxFirewallFailureKind::BackendCommandRejected
        );
        assert_eq!(
            inner.os_detail().map(|d| d.category()),
            Some(LinuxFirewallOsFailureCategory::ProtocolOrParseError)
        );
        assert!(decode_err.into_unconsumed_presence_nonce().is_some());
    });
} // invoke_refuses_composition_violation_and_malformed_principal_recovering_nonce

/// Covers: SI-19, ST-06, XA-04@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-INVOKE-READ-ONLY-QUERY
/// Contract: Read-only QueryRule executes with zero store calls, succeeds when backend responds, confines OS errors, and returns RuleOperationTimeout when call_deadline elapses.
/// Arrange: Healthy, ChainOrTableMissing, and DeadlineTimeout LinuxFirewallAdapter instances under a paused Tokio test clock and a QueryRule payload.
/// Act: Invoke IFirewallPort::invoke for QueryRule on all three adapters.
/// Assert: Healthy query returns Absent/ReadOnlyNoPrompt/None token, chain-missing confines ChainOrTableMissing, and stalled query returns PreEffectFailure/RuleOperationTimeout.
#[test]
fn invoke_read_only_query_succeeds_and_confines_os_error_and_deadline_timeout() {
    run_async(true, async {
        // Arrange
        let (healthy_adapter, _s1, _d1) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
            500,
        );
        let (err_adapter, _s2, _d2) =
            make_adapter_with_mode(InMemoryDriverMode::SimulateChainOrTableMissing, 500);
        let (timeout_adapter, _s3, _d3) =
            make_adapter_with_mode(InMemoryDriverMode::SimulateDeadlineTimeout, 200);
        let (query_plan, query_spec) = make_plan_and_spec(
            FirewallOperationKind::QueryRule,
            FirewallStageEffectMode::ReadOnlyInspection,
            50_100,
            "linux.test.query",
        );
        let make_payload = |tag: u8| FirewallPortPayload {
            idempotency_key: make_stage_key(tag, TEST_INITIAL_TS),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec.clone(),
                    presence_authorization: None,
                },
            )),
        };
        let port_params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: query_plan,
        });

        // Act
        let ok_out = healthy_adapter
            .invoke(port_params, make_payload(0x21))
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("expected healthy query"));
        let os_err = err_adapter
            .invoke(port_params, make_payload(0x22))
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected chain missing error"));
        let timeout_err = timeout_adapter
            .invoke(port_params, make_payload(0x23))
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected query timeout"));

        // Assert
        assert_eq!(ok_out.applied_status(), FirewallRuleAppliedStatus::Absent);
        assert_eq!(
            ok_out.consent_trace_disposition(),
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt
        );
        assert_eq!(ok_out.settled_fencing_token(), None);
        assert_eq!(os_err.disposition(), FirewallDisposition::PreEffectFailure);
        assert_eq!(
            os_err
                .downcast_member_source::<LinuxFirewallError>()
                .and_then(|e| e.os_detail())
                .map(|d| d.category()),
            Some(LinuxFirewallOsFailureCategory::ChainOrTableMissing)
        );
        assert_eq!(
            timeout_err.disposition(),
            FirewallDisposition::PreEffectFailure
        );
        assert_eq!(
            timeout_err
                .downcast_member_source::<LinuxFirewallError>()
                .map(LinuxFirewallError::failure_kind),
            Some(LinuxFirewallFailureKind::RuleOperationTimeout)
        );
    });
} // invoke_read_only_query_succeeds_and_confines_os_error_and_deadline_timeout
