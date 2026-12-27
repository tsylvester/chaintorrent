//! Unit tests covering `IFirewallPort::invoke` branches on [`WindowsFirewallAdapter`]: receipt refusals, rule-name bounds, read-only queries, deadlines, COM faults, store replay/refusals, reclaimed leases, pre-mutation refusals, in-flight faults, post-effect drift, and commits.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallConsentPolicy, FirewallFinalityMode,
    FirewallInterfaceScope, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleAppliedStatus,
    FirewallRuleLabel, FirewallRuleLabelConstructorParams, FirewallRuleSpec,
    FirewallRuleSpecConstructorParams, FirewallStageEffectMode, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
    MAX_FIREWALL_RULE_LABEL_BYTES,
};
use firewall_port::error::{FirewallDisposition, FirewallRefusalKind};
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortLeaseContext, FirewallPortParams, FirewallPortParamsConstructorParams,
    FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::{
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallSubstituteState,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::build_idempotency_store_declaration;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use subtle::ConstantTimeEq;

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;
use crate::error::{WindowsFirewallError, WindowsFirewallFailureKind};
use crate::settings::{WindowsFirewallSettingsOverrides, build_windows_firewall_settings};

use super::rules::validate_windows_os_rule_name;
use super::{
    MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES, SimulatedWindowsFirewallControl,
    SimulatedWindowsFirewallMode, TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
    WindowsFirewallAdapter, WindowsFirewallAdapterDepsOverrides,
    WindowsFirewallAdapterParamsOverrides, WindowsFirewallAdapterPayloadOverrides,
    build_default_windows_firewall_store_plan_params, build_simulated_windows_firewall_adapter,
    build_windows_firewall_adapter_deps, build_windows_firewall_adapter_params,
    build_windows_firewall_adapter_payload,
};

fn build_harness(
    initial_mode: SimulatedWindowsFirewallMode,
    call_deadline_millis: u64,
) -> (WindowsFirewallAdapter, SimulatedWindowsFirewallControl) {
    let decl = build_idempotency_store_declaration(Default::default());
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x66_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
    })
    .expect("wrapping key");
    let factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
            declaration: decl.clone(),
            default_initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
            wrapping_key,
        },
    )
    .expect("store factory");
    let store_sub =
        IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
            factory,
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis: NonZeroU64::new(TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS)
                .expect("nonzero"),
            confined_namespace: Some(
                build_default_windows_firewall_store_plan_params()
                    .namespace()
                    .clone(),
            ),
        });
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: decl,
                port: Arc::new(store_sub),
            },
        )]),
    };
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
        call_deadline_millis: Some(call_deadline_millis),
        ..Default::default()
    });
    let deps = build_windows_firewall_adapter_deps(store_deps, WindowsFirewallAdapterDepsOverrides);
    let params = build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides {
        settings: Some(settings),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_adapter_payload(WindowsFirewallAdapterPayloadOverrides::default());
    build_simulated_windows_firewall_adapter(&deps, params, payload, initial_mode)
        .expect("simulated adapter")
}

fn make_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
    })
    .expect("stage key")
}

fn make_nonce(tag: u8) -> FirewallPresenceNonce {
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        nonce_bytes: vec![tag; FIREWALL_PRESENCE_NONCE_BYTES],
    })
    .expect("nonce")
}

fn make_plan_and_spec(
    operation_kind: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
    label: &str,
) -> (FirewallStagePlanParams, FirewallRuleSpec) {
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: 6_881,
        end_port: 6_881,
    })
    .expect("port range");
    let plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind,
        effect_mode,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        port_range,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        consent_policy: FirewallConsentPolicy::Prompt,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
    })
    .expect("plan");
    let rule_form = plan.expected_rule_form(
        WINDOWS_FIREWALL_IDENTIFIER,
        PrincipalIdFormDescriptor::EvmBytes20,
    );
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xAB_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("principal");
    let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: label.to_owned(),
        })
        .expect("rule label"),
        rule_form,
        port_range,
        interface_target: FirewallInterfaceTarget::try_new(
            FirewallInterfaceTargetConstructorParams {
                target: FirewallInterfaceTargetKind::AllInterfaces,
            },
        )
        .expect("interface target"),
        authorizing_principal: principal,
    })
    .expect("rule spec");
    (plan, spec)
}

fn run_paused<F: std::future::Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("tokio current_thread runtime")
        .block_on(future);
}

/// Covers: SI-19, ST-06, BRANCH-INVOKE-RECEIPT-DECODE-OR-RULE-NAME-REFUSED, BRANCH-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS
/// Contract: a 128-byte port-level FirewallRuleLabel succeeds under MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES (255) while preserving the 128-byte rule_label on FirewallOutput, and validate_windows_os_rule_name refuses > 255-byte or non-ASCII-[A-Za-z0-9._-] names.
/// Arrange: healthy adapter (18-byte prefix "chaintorrent.winfw"), an ApplyRule spec with a 128-byte FirewallRuleLabel, plus overlong (256-byte) and invalid-character OS rule-name samples.
/// Act: invoke ApplyRule with the 128-byte label and evaluate validate_windows_os_rule_name on valid, overlong, and invalid-character names.
/// Assert: invoke returns Ok with output.rule_label().as_str().len() == 128, and validate_windows_os_rule_name accepts 255-byte ASCII names while refusing 256-byte and space-containing names.
#[test]
fn invoke_admits_max_port_rule_label_and_os_name_validator_enforces_255_byte_ceiling() {
    run_paused(async {
        // Arrange
        let (adapter, _ctrl) = build_harness(
            SimulatedWindowsFirewallMode::SubstituteState(FirewallSubstituteState::Healthy),
            500,
        );
        let max_port_label = "z".repeat(MAX_FIREWALL_RULE_LABEL_BYTES);
        let (plan, spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            &max_port_label,
        );
        let valid_255 = "a".repeat(MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES);
        let overlong_256 = "a".repeat(MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES + 1);
        let invalid_chars = "chaintorrent.winfw.bad name";

        // Act
        let output = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x10),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec,
                            presence_authorization: Some(make_nonce(0x44)),
                        },
                    )),
                },
            )
            .await
            .expect("128-byte port rule_label must succeed under 255-byte OS ceiling");
        let accepts_255 = validate_windows_os_rule_name(&valid_255);
        let rejects_256 = !validate_windows_os_rule_name(&overlong_256);
        let rejects_space = !validate_windows_os_rule_name(invalid_chars);

        // Assert
        assert_eq!(output.rule_label().as_str(), max_port_label);
        assert_eq!(
            output.rule_label().as_str().len(),
            MAX_FIREWALL_RULE_LABEL_BYTES
        );
        assert!(accepts_255);
        assert!(rejects_256);
        assert!(rejects_space);
    });
} // invoke_admits_max_port_rule_label_and_os_name_validator_enforces_255_byte_ceiling

/// Covers: SI-19, ST-06, BRANCH-INVOKE-READ-ONLY-QUERY-DEADLINE-OR-BACKEND-FAULT
/// Contract: read-only QueryRule enforces call_deadline_millis via tokio::time::timeout and maps ComApiFault / timeout to PreEffectFailure downcastable to &WindowsFirewallError.
/// Arrange: adapter with 500ms deadline configured in HangPastDeadline and then ComApiFault mode, using paused Tokio time.
/// Act: invoke QueryRule under HangPastDeadline (auto-advancing virtual time) and under ComApiFault.
/// Assert: both return PreEffectFailure downcastable to WindowsFirewallError with CallDeadlineElapsed and ComApiFault respectively and zero unconsumed nonce.
#[test]
fn invoke_read_only_query_enforces_deadline_and_maps_com_fault() {
    run_paused(async {
        // Arrange
        let (adapter, ctrl) = build_harness(SimulatedWindowsFirewallMode::HangPastDeadline, 500);
        let (plan, spec) = make_plan_and_spec(
            FirewallOperationKind::QueryRule,
            FirewallStageEffectMode::ReadOnlyInspection,
            "query.deadline.rule",
        );

        // Act
        let timeout_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x21),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec.clone(),
                            presence_authorization: None,
                        },
                    )),
                },
            )
            .await
            .expect_err("hanging query must time out");
        ctrl.set_mode(SimulatedWindowsFirewallMode::ComApiFault);
        let com_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x22),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: spec,
                            presence_authorization: None,
                        },
                    )),
                },
            )
            .await
            .expect_err("COM fault query must fail");

        // Assert
        assert_eq!(
            timeout_err.disposition(),
            FirewallDisposition::PreEffectFailure
        );
        assert!(!timeout_err.has_unconsumed_presence_nonce());
        assert_eq!(
            timeout_err
                .downcast_member_source::<WindowsFirewallError>()
                .and_then(WindowsFirewallError::local_detail)
                .map(|d| d.failure_kind()),
            Some(WindowsFirewallFailureKind::CallDeadlineElapsed)
        );
        assert_eq!(com_err.disposition(), FirewallDisposition::PreEffectFailure);
        assert_eq!(
            com_err
                .downcast_member_source::<WindowsFirewallError>()
                .and_then(WindowsFirewallError::local_detail)
                .map(|d| d.failure_kind()),
            Some(WindowsFirewallFailureKind::ComApiFault)
        );
    });
} // invoke_read_only_query_enforces_deadline_and_maps_com_fault

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-INVOKE-DEFINITIVE-PRE-MUTATION-REFUSAL, BRANCH-INVOKE-STANDARD-STORE-REPLAY-OR-REFUSAL, BRANCH-INVOKE-IN-FLIGHT-DEADLINE-OR-AMBIGUOUS-FAULT, BRANCH-INVOKE-POST-EFFECT-DRIFT-OR-ROLLBACK-FAILURE, BRANCH-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS, BRANCH-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC
/// Contract: ProfilePolicyDisabled settles NoEffectObserved and recovers nonce (replaying as ReplayedFailure on retry); HangPastDeadline in-flight returns AmbiguousInFlightFailure; PostEffectRollbackFailed returns SettledPostEffectFailure; healthy ApplyRule commits, replays identically, and ReclaimedLease with stale token fails fenced.
/// Arrange: simulated adapter exercised across ProfilePolicyDisabled, HangPastDeadline, PostEffectRollbackFailed, Healthy commit + replay, and stale ReclaimedLease.
/// Act: execute each scenario via IFirewallPort::invoke.
/// Assert: every disposition, downcast failure kind, nonce recovery, replay parity, and fencing refusal matches contract.
#[test]
fn invoke_covers_refusal_replay_inflight_deadline_drift_commit_and_fencing() {
    run_paused(async {
        // Arrange
        let (adapter, ctrl) =
            build_harness(SimulatedWindowsFirewallMode::ProfilePolicyDisabled, 500);
        let (apply_plan, apply_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            "winfw.lifecycle.rule",
        );
        let key_policy = make_key(IdempotencyScopeKind::StageExecution, 0x31);
        let expected_nonce = make_nonce(0x71);

        // Act
        let policy_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: key_policy,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x71)),
                        },
                    )),
                },
            )
            .await
            .expect_err("profile policy disabled must refuse");
        let policy_kind = policy_err
            .downcast_member_source::<WindowsFirewallError>()
            .and_then(WindowsFirewallError::local_detail)
            .map(|d| d.failure_kind());
        let policy_nonce = policy_err.into_unconsumed_presence_nonce();

        let replayed_failure = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: key_policy,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x71)),
                        },
                    )),
                },
            )
            .await
            .expect_err("retry after NoEffectObserved must replay failure");

        ctrl.set_mode(SimulatedWindowsFirewallMode::HangPastDeadline);
        let inflight_timeout = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x32),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x72)),
                        },
                    )),
                },
            )
            .await
            .expect_err("in-flight deadline must fail ambiguously");

        ctrl.set_mode(SimulatedWindowsFirewallMode::SubstituteState(
            FirewallSubstituteState::PostEffectRollbackFailed,
        ));
        let drift_err = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x33),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x73)),
                        },
                    )),
                },
            )
            .await
            .expect_err("rollback failure must return SettledPostEffectFailure");

        ctrl.set_mode(SimulatedWindowsFirewallMode::SubstituteState(
            FirewallSubstituteState::Healthy,
        ));
        let key_ok = make_key(IdempotencyScopeKind::StageExecution, 0x34);
        let committed = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: key_ok,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x74)),
                        },
                    )),
                },
            )
            .await
            .expect("healthy apply succeeds");
        let replayed_ok = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: key_ok,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec,
                            presence_authorization: Some(make_nonce(0x74)),
                        },
                    )),
                },
            )
            .await
            .expect("duplicate apply replays settled output");

        let stale_reclaim_err = adapter
            .invoke(
                FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                    plan_params: apply_plan,
                    lease_context: FirewallPortLeaseContext::ReclaimedLease {
                        fencing_token: FencingToken::initial(),
                    },
                })
                .expect("reclaimed params"),
                FirewallPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x35),
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("unknown reclaimed lease must fail");

        // Assert
        assert_eq!(
            policy_kind,
            Some(WindowsFirewallFailureKind::ProfilePolicyDisabled)
        );
        assert!(bool::from(
            policy_nonce.expect("nonce").ct_eq(&expected_nonce)
        ));
        assert_eq!(
            replayed_failure.refusal_kind(),
            Some(FirewallRefusalKind::ReplayedFailure)
        );
        assert_eq!(
            inflight_timeout.disposition(),
            FirewallDisposition::AmbiguousInFlightFailure
        );
        assert!(!inflight_timeout.has_unconsumed_presence_nonce());
        assert_eq!(
            inflight_timeout
                .downcast_member_source::<WindowsFirewallError>()
                .and_then(WindowsFirewallError::local_detail)
                .map(|d| d.failure_kind()),
            Some(WindowsFirewallFailureKind::CallDeadlineElapsed)
        );
        assert_eq!(
            drift_err.disposition(),
            FirewallDisposition::SettledPostEffectFailure
        );
        assert_eq!(
            committed.applied_status(),
            FirewallRuleAppliedStatus::Provisional
        );
        assert_eq!(
            committed.consent_trace_disposition(),
            FirewallConsentTraceDisposition::PromptShownAndApproved
        );
        assert_eq!(replayed_ok, committed);
        assert!(
            stale_reclaim_err
                .downcast_member_source::<WindowsFirewallError>()
                .and_then(WindowsFirewallError::idempotency_store_error)
                .is_some()
        );
    });
} // invoke_covers_refusal_replay_inflight_deadline_drift_commit_and_fencing
