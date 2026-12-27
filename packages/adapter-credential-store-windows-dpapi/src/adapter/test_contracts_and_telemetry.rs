//! Reusable producer, consumer, and port contract runner tests plus `telemetry_capture::capture` instrumentation proofs for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::call::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreCallDeps,
    CredentialStoreConsumerContractParams, CredentialStoreConsumerContractPayload,
    CredentialStoreMemberHandle, CredentialStoreProducerContractParams,
    CredentialStoreProducerContractPayload, PreSeededActiveSlotsMap,
    run_credential_store_consumer_contract, run_credential_store_producer_contract,
};
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload, ICredentialStorePort,
};
use credential_store_port::port_substitute::{
    CredentialStorePortContractCheck, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    run_credential_store_port_contract,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;

use super::dpapi_backend::DpapiTestFault;
use super::interface::{
    WINDOWS_DPAPI_ADAPTER_TRACING_TARGET, WINDOWS_DPAPI_SPAN_INSPECT_SLOT,
    WINDOWS_DPAPI_SPAN_INVOKE,
};
use super::mock::{
    WindowsDpapiAdapterConstructorParamsOverrides, WindowsDpapiContractSubjectFactory,
    build_windows_dpapi_credential_store_adapter,
};

type ContractAndTelemetryTestReturn = Result<(), Box<dyn std::error::Error>>;

fn run_paused_async<F>(fut: F) -> ContractAndTelemetryTestReturn
where
    F: Future<Output = ContractAndTelemetryTestReturn>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    runtime.block_on(fut)
}

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, BRANCH-INVOKE-IRREVERSIBLE-STORE-AND-ROTATE-PROVISIONAL, BRANCH-INVOKE-IRREVERSIBLE-FINALIZE-COMPENSATE-RETIRE, BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS
/// Contract: WindowsDpapiCredentialStoreAdapter passes the reusable credential-store-port producer contract runner across all supported operations and wrapping-key widths.
/// Arrange: a WindowsDpapiCredentialStoreAdapter registered under WINDOWS_DPAPI_IDENTIFIER in CredentialStoreCallDeps.
/// Act: execute run_credential_store_producer_contract with sample_count_per_form = 2 and a deterministic seed.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn windows_dpapi_adapter_passes_producer_contract_runner() -> ContractAndTelemetryTestReturn {
    run_paused_async(async {
        // Arrange
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides::default(),
        );
        let declaration = adapter.effective_declaration();
        let handle: CredentialStoreMemberHandle = Arc::new(adapter);
        let call_deps = CredentialStoreCallDeps {
            members: BTreeMap::from([(WINDOWS_DPAPI_IDENTIFIER, handle)]),
        };

        // Act
        let report = run_credential_store_producer_contract(
            &call_deps,
            CredentialStoreProducerContractParams {
                declaration,
                sample_count_per_form: 2_u32,
            },
            CredentialStoreProducerContractPayload {
                deterministic_seed: [0x42_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
                pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            },
        )
        .await?;

        // Assert
        assert!(report.cases_verified > 0_u32);
        Ok(())
    })
}

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-OR-PRINCIPAL-REFUSED, BRANCH-INVOKE-RESUME-BY-KEY-NON-IRREVERSIBLE-REFUSED
/// Contract: WindowsDpapiCredentialStoreAdapter passes the reusable credential-store-port consumer contract runner verifying accepted inputs, resumes, and fail-closed refusals with single-use recovery.
/// Arrange: a WindowsDpapiCredentialStoreAdapter registered under WINDOWS_DPAPI_IDENTIFIER in CredentialStoreCallDeps.
/// Act: execute run_credential_store_consumer_contract with sample_count_per_form = 2 and a deterministic seed.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn windows_dpapi_adapter_passes_consumer_contract_runner() -> ContractAndTelemetryTestReturn {
    run_paused_async(async {
        // Arrange
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides::default(),
        );
        let declaration = adapter.effective_declaration();
        let handle: CredentialStoreMemberHandle = Arc::new(adapter);
        let call_deps = CredentialStoreCallDeps {
            members: BTreeMap::from([(WINDOWS_DPAPI_IDENTIFIER, handle)]),
        };

        // Act
        let report = run_credential_store_consumer_contract(
            &call_deps,
            CredentialStoreConsumerContractParams {
                declaration,
                sample_count_per_form: 2_u32,
            },
            CredentialStoreConsumerContractPayload {
                deterministic_seed: [0x53_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
                pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            },
        )
        .await?;

        // Assert
        assert!(report.cases_verified > 0_u32);
        Ok(())
    })
}

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, BRANCH-INVOKE-IRREVERSIBLE-LEASE-REPLAY-OR-STORE-REFUSAL, BRANCH-INVOKE-IRREVERSIBLE-BACKEND-OR-SETTLEMENT-FAILURE, BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED
/// Contract: WindowsDpapiContractSubjectFactory passes all eight stateful checks of run_credential_store_port_contract including reconciliation, fencing escalation, and holder-scope confinement.
/// Arrange: WindowsDpapiContractSubjectFactory::with_default_two_principals wrapped in CredentialStorePortContractRunnerDeps.
/// Act: execute run_credential_store_port_contract with sample_count_per_form = 1 and initial_unix_millis = 1_700_000_000_000.
/// Assert: returns Ok with member_identifier == WindowsDpapi, verified_check_count == 8, and cases_verified > 0.
#[test]
fn windows_dpapi_subject_factory_passes_full_port_contract_runner() -> ContractAndTelemetryTestReturn
{
    run_paused_async(async {
        // Arrange
        let factory = WindowsDpapiContractSubjectFactory::with_default_two_principals();
        let deps = CredentialStorePortContractRunnerDeps {
            subject_factory: Arc::new(factory),
        };

        // Act
        let report = run_credential_store_port_contract(
            &deps,
            CredentialStorePortContractRunnerParams {
                sample_count_per_form: 1_u32,
                initial_unix_millis: 1_700_000_000_000_u64,
            },
            CredentialStorePortContractRunnerPayload {
                deterministic_seed: [0x64_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
            },
        )
        .await?;

        // Assert
        assert_eq!(report.member_identifier, WINDOWS_DPAPI_IDENTIFIER);
        assert_eq!(
            usize::from(report.verified_check_count),
            CredentialStorePortContractCheck::ALL.len()
        );
        assert!(report.cases_verified > 0_u32);
        Ok(())
    })
}

/// Covers: RO-04, RO-05@v2, CR-07, BRANCH-INVOKE-IRREVERSIBLE-STORE-AND-ROTATE-PROVISIONAL, BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED, BRANCH-INSPECT-SLOT-BACKEND-FAILURE
/// Contract: WindowsDpapiCredentialStoreAdapter emits WINDOWS_DPAPI_SPAN_INVOKE and WINDOWS_DPAPI_SPAN_INSPECT_SLOT spans on WINDOWS_DPAPI_ADAPTER_TRACING_TARGET with secret-free fields, outcome events, retry/deadline setting names, and zero measured durations.
/// Arrange: an armed telemetry_capture::capture guard targeting WINDOWS_DPAPI_ADAPTER_TRACING_TARGET, an adapter with a distinctive secret marker, a transient retry fault followed by success, and a deadline fault.
/// Act: execute StoreWrappingKey (with 1 transient retry before succeeding), inspect_slot (success), and inspect_slot (HangPastDeadline), then finish the capture guard.
/// Assert: captured spans include invoke and inspect_slot with member_identifier == "windows_dpapi", retry and deadline events name max_retry_attempts and call_deadline_millis, and no field contains duration_* or the secret marker.
#[test]
fn telemetry_capture_verifies_spans_outcomes_retries_deadlines_and_zero_durations()
-> ContractAndTelemetryTestReturn {
    run_paused_async(async {
        // Arrange
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides::default(),
        );
        let principal = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .cloned()
            .ok_or("missing principal")?;
        let slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
            bytes: [0x7A_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
        })?;
        let secret_marker = b"TOP_SECRET_DPAPI_TELEMETRY_KEY01";
        let key = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            material: SingleUseMaterial::Secret(SecretWrapper::try_new(
                SecretWrapperConstructorParams {
                    form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                    secret_bytes: secret_marker.to_vec(),
                },
            )?),
        })?;
        let stage_key =
            ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
                scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
                correlation_id: [0x8A_u8; CORRELATION_ID_BYTE_LENGTH],
                stage_identity_digest: [0x8B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(5_000_u64),
            })?;
        let plan = CredentialStoreStagePlanParams::try_new(
            CredentialStoreStagePlanParamsConstructorParams {
                holder_principal: principal.clone(),
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    saga_wiring_present: true,
                },
                admits_crash_repetition: false,
            },
        )?;

        let guard = arm(ArmCaptureParams {
            targets: vec![WINDOWS_DPAPI_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 128_usize,
        });

        // Act
        adapter.inject_dpapi_fault_for_test(DpapiTestFault::TransientUnavailableOnce);
        let _store_ok = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(key),
                        },
                    )),
                },
            )
            .await?;
        let _inspect_ok = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: stage_key,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await?;
        adapter.inject_dpapi_fault_for_test(DpapiTestFault::HangPastDeadline);
        let _inspect_deadline = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal,
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: stage_key,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await;
        let captured = guard.finish();

        // Assert
        assert!(captured.spans.iter().any(|s| {
            s.name == WINDOWS_DPAPI_SPAN_INVOKE
                && s.target == WINDOWS_DPAPI_ADAPTER_TRACING_TARGET
                && s.field("member_identifier") == Some("windows_dpapi")
        }));
        assert!(captured.spans.iter().any(|s| {
            s.name == WINDOWS_DPAPI_SPAN_INSPECT_SLOT
                && s.target == WINDOWS_DPAPI_ADAPTER_TRACING_TARGET
                && s.field("member_identifier") == Some("windows_dpapi")
        }));
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("max_retry_attempts"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("call_deadline_millis"))
        );
        for span in &captured.spans {
            for (k, v) in &span.fields {
                assert!(!k.contains("duration"));
                assert!(!v.contains("TOP_SECRET_DPAPI_TELEMETRY_KEY01"));
            }
        }
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert!(!k.contains("duration"));
                assert!(!v.contains("TOP_SECRET_DPAPI_TELEMETRY_KEY01"));
            }
        }
        Ok(())
    })
}
