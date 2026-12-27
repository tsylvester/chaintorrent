//! Contract runner tests exercising `run_lifecycle_producer_contract`, `run_lifecycle_consumer_contract`, and `run_lifecycle_port_contract` (all 10 checks + all 8 fault modes + `reconcile_lifecycle`) over `SystemdLifecycleAdapter`.

use std::sync::Arc;

use lifecycle_port::declaration::LifecycleIdentifier;
use lifecycle_port::port_substitute::{
    LifecyclePortContractParamsOverrides, build_lifecycle_port_contract_deps,
    build_lifecycle_port_contract_params, build_lifecycle_port_contract_payload,
    run_lifecycle_port_contract,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::interface::SYSTEMD_ADAPTER_TRACING_TARGET;
use super::test_fixture::SystemdAdapterContractSubjectFactory;

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-ACCEPTANCE-REFUSAL, BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSAL, BRANCH-INVOKE-RECEIPT-DECODE-OR-RELATION-REFUSAL, BRANCH-INVOKE-INSPECT-LOCK-OR-SERVICE-SUCCESS, BRANCH-INVOKE-STORE-SETTLED-REPLAY-OUTPUT, BRANCH-INVOKE-STORE-PRE-CUSTODY-REFUSAL-OR-FAILURE, BRANCH-INVOKE-LOCK-MUTATION-CONFLICT-OR-FAILURE, BRANCH-INVOKE-LOCK-MUTATION-SETTLED, BRANCH-INVOKE-SERVICE-MUTATION-PREREQUISITE-OR-SUPERVISOR-FAILURE, BRANCH-INVOKE-SERVICE-MUTATION-AND-SAGA-SETTLED
/// Contract: SystemdLifecycleAdapter satisfies run_lifecycle_producer_contract, run_lifecycle_consumer_contract, all ten LifecyclePortContractCheck checks, all eight LifecyclePortContractFaultMode postures, and all five reconcile_lifecycle paths while emitting secret-free spans and outcome events with zero duration fields.
/// Arrange: SystemdAdapterContractSubjectFactory wired to FilesystemPortSubstitute and IdempotencyStorePortSubstitute, cases_per_form = 1, require_fault_injection = true, and telemetry_capture::capture::arm targeting SYSTEMD_ADAPTER_TRACING_TARGET.
/// Act: await run_lifecycle_port_contract(&deps, params, payload).
/// Assert: resolves to Ok(report) with member == LifecycleIdentifier::Systemd, verified_check_count == 10, verified_case_count > 0, and captured telemetry contains invoke, filesystem, and idempotency_store spans plus ok/err outcome events with zero measured durations.
#[test]
fn systemd_adapter_passes_full_ten_check_lifecycle_port_contract_suite() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread tokio test runtime")
        .block_on(async {
            // Arrange
            let deps = build_lifecycle_port_contract_deps(
                Arc::new(SystemdAdapterContractSubjectFactory),
                Default::default(),
            );
            let params =
                build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
                    cases_per_form: Some(1),
                    require_fault_injection: Some(true),
                    ..Default::default()
                });
            let payload = build_lifecycle_port_contract_payload(Default::default());

            let guard = arm(ArmCaptureParams {
                targets: vec![SYSTEMD_ADAPTER_TRACING_TARGET.to_owned()],
                max_records: 50_000,
            });

            // Act
            let report = run_lifecycle_port_contract(&deps, params, payload)
                .await
                .expect("SystemdLifecycleAdapter must pass all 10 lifecycle port-contract checks");

            let captured = guard.finish();

            // Assert
            assert_eq!(report.member, LifecycleIdentifier::Systemd);
            assert_eq!(report.verified_check_count, 10);
            assert!(report.verified_case_count > 0);
            assert!(
                captured
                    .spans
                    .iter()
                    .any(|s| s.name == "systemd_lifecycle_invoke")
            );
            assert!(
                captured
                    .spans
                    .iter()
                    .any(|s| s.name == "systemd_lifecycle_filesystem_call")
            );
            assert!(
                captured
                    .spans
                    .iter()
                    .any(|s| s.name == "systemd_lifecycle_idempotency_store_call")
            );
            assert!(
                captured
                    .events
                    .iter()
                    .any(|e| e.field("outcome") == Some("ok"))
            );
            assert!(
                captured
                    .events
                    .iter()
                    .any(|e| e.field("outcome") == Some("err"))
            );
            for event in &captured.events {
                for k in event.fields.keys() {
                    assert!(!k.contains("duration") && !k.contains("elapsed"));
                }
            }
        });
}
