//! Unit tests for [`super`] production types (`IpcCallParams`, `IpcCallDeps`, `IpcCallPayload`), contract-record total ordering, and function-pointer aliases.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, IpcPlanParametersConstructorParamsOverrides,
    IpcPrincipalAuthMechanism, MIN_CONTROL_AUTH_TOKEN_BYTES, PresenceNonceViewOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_member_declaration, build_ipc_plan_parameters,
    build_presence_nonce_view, build_single_use_presence_nonce,
};
use crate::port::{
    IpcInputOverrides, IpcOutputOverrides, IpcPortParamsOverrides, build_ipc_input,
    build_ipc_output, build_ipc_port_params,
};

use super::interface::{CallIpcFn, IpcCallParams, SharedIpcPort};
use super::mock::{
    IpcCallDepsOverrides, IpcCallParamsOverrides, IpcCallPayloadOverrides,
    IpcConsumerContractReportOverrides, IpcContractFixturePayloadOverrides,
    IpcContractRunnerParamsOverrides, IpcProducerContractReportOverrides, build_ipc_call_deps,
    build_ipc_call_params, build_ipc_call_payload, build_ipc_consumer_contract_report,
    build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
    build_ipc_producer_contract_report, mock_call_ipc, mock_run_ipc_consumer_contract,
    mock_run_ipc_producer_contract,
};
use super::test_call_ipc::ScriptedPort;
use super::test_harness::poll_ready;
use super::{
    RunIpcConsumerContractFn, RunIpcProducerContractFn, call_ipc, run_ipc_consumer_contract,
    run_ipc_producer_contract,
};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CALL-TYPES-TOTAL-ORDER
/// Contract: IpcCallParams, IpcContractRunnerParams, IpcProducerContractReport, and IpcConsumerContractReport derive deterministic total Ord with single-field tie-breaking across every declared field, and function-pointer aliases match real and mock entrypoints.
/// Arrange: equal clones and single-field tie-breaking chains covering every declared field of IpcCallParams, IpcContractRunnerParams, IpcProducerContractReport, and IpcConsumerContractReport, plus CallIpcFn / RunIpcProducerContractFn / RunIpcConsumerContractFn bindings.
/// Act: compare equal clones and adjacent tie-break pairs via PartialEq/Ord, insert each chain out of order into BTreeSet, and invoke standalone function mocks through their function-pointer aliases.
/// Assert: equal pairs satisfy assert_eq!/Ordering::Equal, differing pairs satisfy assert_ne!/strict ascending order across every declared field, BTreeSet iteration preserves exact canonical order, and every mock resolves through its exact function-pointer type.
#[test]
fn call_params_and_contract_records_preserve_canonical_total_order_and_fn_aliases()
-> Result<(), String> {
    // Arrange — IpcCallParams (identifier, port_params)
    let low_port_params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                request_deadline_millis: Some(1_000),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let high_port_params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                request_deadline_millis: Some(2_000),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let call_p0 = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::UnixSocket),
        port_params: Some(low_port_params.clone()),
    });
    let call_p0_eq = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::UnixSocket),
        port_params: Some(low_port_params.clone()),
    });
    let call_p1_port_tie = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::UnixSocket),
        port_params: Some(high_port_params),
    });
    let call_p2_ident_tie = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::NamedPipe),
        port_params: Some(low_port_params),
    });

    // Arrange — IpcContractRunnerParams (declaration, seed, sample_count_per_form)
    let unix_decl = build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        ..Default::default()
    });
    let pipe_decl = build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        ..Default::default()
    });
    let runner_0 = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(unix_decl.clone()),
        seed: Some(1),
        sample_count_per_form: Some(1),
    });
    let runner_0_eq = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(unix_decl.clone()),
        seed: Some(1),
        sample_count_per_form: Some(1),
    });
    let runner_1_count_tie = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(unix_decl.clone()),
        seed: Some(1),
        sample_count_per_form: Some(2),
    });
    let runner_2_seed_tie = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(unix_decl),
        seed: Some(2),
        sample_count_per_form: Some(1),
    });
    let runner_3_decl_tie = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(pipe_decl),
        seed: Some(1),
        sample_count_per_form: Some(1),
    });

    // Arrange — IpcProducerContractReport (member_id, verified_combinations, verified_samples)
    let prod_0 = build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        verified_combinations: Some(1),
        verified_samples: Some(4),
    });
    let prod_0_eq = build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        verified_combinations: Some(1),
        verified_samples: Some(4),
    });
    let prod_1_samples_tie =
        build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_combinations: Some(1),
            verified_samples: Some(5),
        });
    let prod_2_combos_tie =
        build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_combinations: Some(2),
            verified_samples: Some(1),
        });
    let prod_3_member_tie =
        build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
            member_id: Some(IpcIdentifier::NamedPipe),
            verified_combinations: Some(1),
            verified_samples: Some(1),
        });

    // Arrange — IpcConsumerContractReport (member_id, verified_accepted_cases, verified_unaccepted_descriptor_refusals, verified_bound_checks, verified_value_refusals_with_recovery)
    let cons_0 = build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        verified_accepted_cases: Some(1),
        verified_unaccepted_descriptor_refusals: Some(1),
        verified_bound_checks: Some(1),
        verified_value_refusals_with_recovery: Some(1),
    });
    let cons_0_eq = build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        verified_accepted_cases: Some(1),
        verified_unaccepted_descriptor_refusals: Some(1),
        verified_bound_checks: Some(1),
        verified_value_refusals_with_recovery: Some(1),
    });
    let cons_1_recovery_tie =
        build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_accepted_cases: Some(1),
            verified_unaccepted_descriptor_refusals: Some(1),
            verified_bound_checks: Some(1),
            verified_value_refusals_with_recovery: Some(2),
        });
    let cons_2_bounds_tie =
        build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_accepted_cases: Some(1),
            verified_unaccepted_descriptor_refusals: Some(1),
            verified_bound_checks: Some(2),
            verified_value_refusals_with_recovery: Some(1),
        });
    let cons_3_unaccepted_tie =
        build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_accepted_cases: Some(1),
            verified_unaccepted_descriptor_refusals: Some(2),
            verified_bound_checks: Some(1),
            verified_value_refusals_with_recovery: Some(1),
        });
    let cons_4_accepted_tie =
        build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            verified_accepted_cases: Some(2),
            verified_unaccepted_descriptor_refusals: Some(1),
            verified_bound_checks: Some(1),
            verified_value_refusals_with_recovery: Some(1),
        });
    let cons_5_member_tie =
        build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
            member_id: Some(IpcIdentifier::NamedPipe),
            verified_accepted_cases: Some(1),
            verified_unaccepted_descriptor_refusals: Some(1),
            verified_bound_checks: Some(1),
            verified_value_refusals_with_recovery: Some(1),
        });

    let real_call: CallIpcFn = call_ipc;
    let fake_call: CallIpcFn = mock_call_ipc;
    let real_prod: RunIpcProducerContractFn = run_ipc_producer_contract;
    let fake_prod: RunIpcProducerContractFn = mock_run_ipc_producer_contract;
    let real_cons: RunIpcConsumerContractFn = run_ipc_consumer_contract;
    let fake_cons: RunIpcConsumerContractFn = mock_run_ipc_consumer_contract;
    let _ = (real_call, real_prod, real_cons);

    // Act
    let ordered_call_params: Vec<IpcCallParams> = BTreeSet::from([
        call_p2_ident_tie.clone(),
        call_p1_port_tie.clone(),
        call_p0.clone(),
    ])
    .into_iter()
    .collect();
    let ordered_runner = BTreeSet::from([
        runner_3_decl_tie.clone(),
        runner_2_seed_tie.clone(),
        runner_1_count_tie.clone(),
        runner_0.clone(),
    ])
    .into_iter()
    .collect::<Vec<_>>();
    let ordered_prod = BTreeSet::from([
        prod_3_member_tie,
        prod_2_combos_tie,
        prod_1_samples_tie,
        prod_0,
    ])
    .into_iter()
    .collect::<Vec<_>>();
    let ordered_cons = BTreeSet::from([
        cons_5_member_tie,
        cons_4_accepted_tie,
        cons_3_unaccepted_tie,
        cons_2_bounds_tie,
        cons_1_recovery_tie,
        cons_0,
    ])
    .into_iter()
    .collect::<Vec<_>>();

    let empty_deps = build_ipc_call_deps(IpcCallDepsOverrides::default());
    let mock_call_out = poll_ready(fake_call(
        &empty_deps,
        call_p0.clone(),
        build_ipc_call_payload(IpcCallPayloadOverrides::default()),
    ))?;
    let mock_prod_out = poll_ready(fake_prod(
        &empty_deps,
        runner_0.clone(),
        build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default()),
    ))?;
    let mock_cons_out = poll_ready(fake_cons(
        &empty_deps,
        runner_0.clone(),
        build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default()),
    ))?;

    // Assert — IpcCallParams equality and every declared field tie-break
    assert_eq!(call_p0, call_p0_eq);
    assert_eq!(call_p0.cmp(&call_p0_eq), Ordering::Equal);
    assert_ne!(call_p0, call_p1_port_tie);
    assert_ne!(call_p1_port_tie, call_p2_ident_tie);
    assert!(call_p0 < call_p1_port_tie);
    assert!(call_p1_port_tie < call_p2_ident_tie);
    assert_eq!(
        ordered_call_params,
        vec![call_p0, call_p1_port_tie, call_p2_ident_tie]
    );

    // Assert — IpcContractRunnerParams equality and every declared field tie-break
    assert_eq!(runner_0, runner_0_eq);
    assert_eq!(runner_0.cmp(&runner_0_eq), Ordering::Equal);
    assert_ne!(runner_0, runner_1_count_tie);
    assert_ne!(runner_1_count_tie, runner_2_seed_tie);
    assert_ne!(runner_2_seed_tie, runner_3_decl_tie);
    assert!(runner_0 < runner_1_count_tie);
    assert!(runner_1_count_tie < runner_2_seed_tie);
    assert!(runner_2_seed_tie < runner_3_decl_tie);
    assert_eq!(
        ordered_runner,
        vec![
            runner_0,
            runner_1_count_tie,
            runner_2_seed_tie,
            runner_3_decl_tie
        ]
    );

    // Assert — IpcProducerContractReport equality and every declared field tie-break
    assert_eq!(prod_0, prod_0_eq);
    assert_eq!(prod_0.cmp(&prod_0_eq), Ordering::Equal);
    assert_ne!(prod_0, prod_1_samples_tie);
    assert_ne!(prod_1_samples_tie, prod_2_combos_tie);
    assert_ne!(prod_2_combos_tie, prod_3_member_tie);
    assert!(prod_0 < prod_1_samples_tie);
    assert!(prod_1_samples_tie < prod_2_combos_tie);
    assert!(prod_2_combos_tie < prod_3_member_tie);
    assert_eq!(
        ordered_prod,
        vec![
            prod_0,
            prod_1_samples_tie,
            prod_2_combos_tie,
            prod_3_member_tie
        ]
    );

    // Assert — IpcConsumerContractReport equality and every declared field tie-break
    assert_eq!(cons_0, cons_0_eq);
    assert_eq!(cons_0.cmp(&cons_0_eq), Ordering::Equal);
    assert_ne!(cons_0, cons_1_recovery_tie);
    assert_ne!(cons_1_recovery_tie, cons_2_bounds_tie);
    assert_ne!(cons_2_bounds_tie, cons_3_unaccepted_tie);
    assert_ne!(cons_3_unaccepted_tie, cons_4_accepted_tie);
    assert_ne!(cons_4_accepted_tie, cons_5_member_tie);
    assert!(cons_0 < cons_1_recovery_tie);
    assert!(cons_1_recovery_tie < cons_2_bounds_tie);
    assert!(cons_2_bounds_tie < cons_3_unaccepted_tie);
    assert!(cons_3_unaccepted_tie < cons_4_accepted_tie);
    assert!(cons_4_accepted_tie < cons_5_member_tie);
    assert_eq!(
        ordered_cons,
        vec![
            cons_0,
            cons_1_recovery_tie,
            cons_2_bounds_tie,
            cons_3_unaccepted_tie,
            cons_4_accepted_tie,
            cons_5_member_tie,
        ]
    );

    assert_eq!(
        mock_call_out,
        Ok(build_ipc_output(IpcOutputOverrides::default()))
    );
    assert_eq!(
        mock_prod_out,
        Ok(build_ipc_producer_contract_report(
            IpcProducerContractReportOverrides::default()
        ))
    );
    assert_eq!(
        mock_cons_out,
        Ok(build_ipc_consumer_contract_report(
            IpcConsumerContractReportOverrides::default()
        ))
    );
    Ok(())
} // call_params_and_contract_records_preserve_canonical_total_order_and_fn_aliases

/// Covers: XA-01@v2, BRANCH-CALL-DEPS-DEBUG-MEMBER-KEYS
/// Contract: IpcCallDeps::fmt renders registered IpcIdentifier keys in ascending BTreeMap order for zero, one, and multiple members without requiring Debug on dyn IIpcPort.
/// Arrange: empty IpcCallDeps, single-member NamedPipe IpcCallDeps, and two-member IpcCallDeps with NamedPipe inserted ahead of UnixSocket.
/// Act: format all three IpcCallDeps values through std::fmt::Debug.
/// Assert: output matches exact ascending member_ids lists for zero, one, and two registered handles.
#[test]
fn call_deps_debug_renders_registered_member_keys_in_ascending_order() {
    // Arrange
    let port: SharedIpcPort = Arc::new(ScriptedPort::returning(Ok(build_ipc_output(
        IpcOutputOverrides::default(),
    ))));
    let empty_deps = build_ipc_call_deps(IpcCallDepsOverrides::default());
    let single_deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IpcIdentifier::NamedPipe,
            Arc::clone(&port),
        )])),
    });
    let both_deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([
            (IpcIdentifier::NamedPipe, Arc::clone(&port)),
            (IpcIdentifier::UnixSocket, port),
        ])),
    });

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let single_debug = format!("{single_deps:?}");
    let both_debug = format!("{both_deps:?}");

    // Assert
    assert_eq!(empty_debug, "IpcCallDeps { member_ids: [] }");
    assert_eq!(single_debug, "IpcCallDeps { member_ids: [NamedPipe] }");
    assert_eq!(
        both_debug,
        "IpcCallDeps { member_ids: [UnixSocket, NamedPipe] }"
    );
} // call_deps_debug_renders_registered_member_keys_in_ascending_order

/// Covers: XA-01@v2, XA-09@v2, BRANCH-CALL-PAYLOAD-INTO-PORT-PAYLOAD-AND-DEBUG
/// Contract: IpcCallPayload renders form-descriptor-only Debug text free of raw token and nonce bytes and converts by move into IpcPortPayload preserving every field and test equality.
/// Arrange: two identical IpcCallPayload instances carrying identifiable ASCII VerificationSecret token bytes and PresenceConfirmationNonce bytes.
/// Act: compare via PartialEq, format via Debug, and consume one payload via into_port_payload().
/// Assert: PartialEq holds, Debug omits raw token and nonce substrings, and IpcPortPayload preserves key, fingerprint, observed_at_unix_millis, and move-only input intact.
#[test]
fn call_payload_into_port_payload_and_debug_preserve_custody_without_leaking_secrets() {
    // Arrange
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: token_form,
        allows_local_presence_escalation: true,
    };
    let payload_a = build_ipc_call_payload(IpcCallPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(principal_form),
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            authority_tier: Some(
                                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                            ),
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                            principal: None,
                            auth_token: Some(Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(token_form),
                                    secret_bytes: Some(
                                        b"CANARY_SECRET_TOKEN_MATERIAL_32B".to_vec(),
                                    ),
                                },
                            ))),
                        },
                    )),
                },
            )),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                        nonce_bytes: Some(b"CANARY_PRESENCE_NONCE_MATERIAL32".to_vec()),
                        ..Default::default()
                    })),
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload_b = build_ipc_call_payload(IpcCallPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(principal_form),
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            authority_tier: Some(
                                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                            ),
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                            principal: None,
                            auth_token: Some(Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(token_form),
                                    secret_bytes: Some(
                                        b"CANARY_SECRET_TOKEN_MATERIAL_32B".to_vec(),
                                    ),
                                },
                            ))),
                        },
                    )),
                },
            )),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                        nonce_bytes: Some(b"CANARY_PRESENCE_NONCE_MATERIAL32".to_vec()),
                        ..Default::default()
                    })),
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let expected_key = payload_a.idempotency_key;
    let expected_fp = payload_a.input_fingerprint;
    let expected_ts = payload_a.observed_at_unix_millis;

    // Act
    let equal = payload_a == payload_b;
    let debug_text = format!("{payload_a:?}");
    let port_payload = payload_a.into_port_payload();

    // Assert
    assert!(equal);
    assert!(!debug_text.contains("CANARY_SECRET_TOKEN_MATERIAL"));
    assert!(!debug_text.contains("CANARY_PRESENCE_NONCE_MATERIAL"));
    assert_eq!(port_payload.idempotency_key, expected_key);
    assert_eq!(port_payload.input_fingerprint, expected_fp);
    assert_eq!(port_payload.observed_at_unix_millis, expected_ts);
    assert_eq!(port_payload.input, payload_b.input);
} // call_payload_into_port_payload_and_debug_preserve_custody_without_leaking_secrets
