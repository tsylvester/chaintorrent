//! Unit tests for [`super`] `ICredentialStorePort::invoke` and `inspect_slot` lifecycle, replay, and fault branches.

use std::future::Future;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStoreOutput, CredentialStorePortParams,
    CredentialStorePortPayload, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotObservation, ICredentialStorePort,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};

use crate::error::{WindowsDpapiBackendFailureKind, WindowsDpapiError};
use crate::settings::{
    DpapiEntropyScope, WindowsDpapiSettingsOverrides, build_windows_dpapi_settings,
};

use super::interface::WindowsDpapiCredentialStoreAdapter;
use super::mock::{
    WindowsDpapiAdapterConstructorParamsOverrides, build_windows_dpapi_credential_store_adapter,
};

type LifecycleTestReturn = Result<(), Box<dyn std::error::Error>>;

fn run_paused_async<F>(fut: F) -> LifecycleTestReturn
where
    F: Future<Output = LifecycleTestReturn>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    runtime.block_on(fut)
}

fn make_slot(fill: u8) -> Result<WrappingKeySlotId, Box<dyn std::error::Error>> {
    Ok(WrappingKeySlotId::try_new(
        WrappingKeySlotIdConstructorParams {
            bytes: [fill; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
        },
    )?)
}

fn make_stage_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    fill: u8,
) -> Result<ExecutionStageIdempotencyKey, Box<dyn std::error::Error>> {
    Ok(ExecutionStageIdempotencyKey::try_new(
        ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id: [fill; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [fill.wrapping_add(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(1_000_u64),
        },
    )?)
}

fn make_single_use_key(
    width: WrappingKeyWidthClass,
    fill: u8,
) -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: vec![fill; width.declared_byte_length()],
    })?;
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: width.single_use_form_descriptor(),
            material: SingleUseMaterial::Secret(secret),
        },
    )?)
}

fn make_plan(
    principal: PrincipalId,
    scope: ExecutionIdempotencyScopeKind,
    operation_input: CredentialStoreOperationPlanInput,
) -> Result<CredentialStoreStagePlanParams, Box<dyn std::error::Error>> {
    Ok(CredentialStoreStagePlanParams::try_new(
        CredentialStoreStagePlanParamsConstructorParams {
            holder_principal: principal,
            execution_scope: scope,
            operation_input,
            admits_crash_repetition: false,
        },
    )?)
}

async fn invoke_fresh(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    plan: CredentialStoreStagePlanParams,
    key_fill: u8,
    principal: PrincipalId,
    wrapping_key: Option<SingleUseWrapper>,
) -> Result<CredentialStoreOutput, Box<dyn std::error::Error>> {
    let scope = plan.execution_scope();
    Ok(adapter
        .invoke(
            CredentialStorePortParams {
                stage_plan_params: plan,
            },
            CredentialStorePortPayload {
                idempotency_key: make_stage_key(scope, key_fill)?,
                lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: principal,
                        single_use_wrapping_key: wrapping_key,
                    },
                )),
            },
        )
        .await?)
}

/// Covers: IW-04, CR-07, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-OR-PRINCIPAL-REFUSED
/// Contract: invoke refuses unauthorized or mismatched holder principals ahead of DPAPI or idempotency-store calls and returns unconsumed SingleUseWrapper by move.
/// Arrange: a WindowsDpapiCredentialStoreAdapter, a Fresh StoreWrappingKey payload carrying a mismatched unauthorized PrincipalId and a 256-bit SingleUseWrapper.
/// Act: invoke ICredentialStorePort::invoke.
/// Assert: returns Err with ValueRefusal, downcastable WindowsDpapiError (HolderPrincipalUnauthorized), and exact unconsumed wrapping key bytes recovered by move.
#[test]
fn invoke_refuses_mismatched_principal_and_recovers_single_use_key() -> LifecycleTestReturn {
    run_paused_async(async {
        // Arrange
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides::default(),
        );
        let authorized = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .cloned()
            .ok_or("missing authorized principal")?;
        let mismatch_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0xEE_u8; 20],
            })),
        });
        let plan = make_plan(
            authorized,
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: make_slot(0x11_u8)?,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        )?;

        // Act
        let err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x01_u8,
                    )?,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: mismatch_principal,
                            single_use_wrapping_key: Some(make_single_use_key(
                                WrappingKeyWidthClass::Bits256,
                                0xA5_u8,
                            )?),
                        },
                    )),
                },
            )
            .await
            .err()
            .ok_or("expected mismatched principal refusal")?;

        // Assert
        assert_eq!(err.disposition(), CredentialStoreDisposition::ValueRefusal);
        let dpapi_err = err
            .member_source_as::<WindowsDpapiError>()
            .ok_or("expected WindowsDpapiError source")?;
        assert_eq!(
            dpapi_err.backend_detail().map(|d| d.failure_kind),
            Some(WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized)
        );
        let unconsumed = err.into_unconsumed_inputs();
        assert_eq!(
            unconsumed
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(vec![0xA5_u8; 32].as_slice())
        );
        Ok(())
    })
}

/// Covers: XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-RESUME-BY-KEY-NON-IRREVERSIBLE-REFUSED
/// Contract: invoke refuses ResumeByKey on non-irreversible read-only LoadWrappingKey with ValueRefusal and KeyPayloadMismatch.
/// Arrange: a WindowsDpapiCredentialStoreAdapter and a LoadWrappingKey invocation carrying ResumeByKey.
/// Act: invoke ICredentialStorePort::invoke.
/// Assert: returns Err(CredentialStoreError) with ValueRefusal, KeyPayloadMismatch, and empty unconsumed inputs.
#[test]
fn invoke_refuses_resume_by_key_on_load_wrapping_key() -> LifecycleTestReturn {
    run_paused_async(async {
        // Arrange
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides::default(),
        );
        let authorized = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .cloned()
            .ok_or("missing authorized principal")?;
        let plan = make_plan(
            authorized,
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: make_slot(0x12_u8)?,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
        )?;

        // Act
        let err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x02_u8,
                    )?,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .err()
            .ok_or("expected ResumeByKey refusal on LoadWrappingKey")?;

        // Assert
        assert_eq!(err.disposition(), CredentialStoreDisposition::ValueRefusal);
        assert_eq!(
            err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
        );
        assert!(!err.has_unconsumed_inputs());
        Ok(())
    })
}

/// Covers: IW-04, CR-07, XA-03@v2, RO-04, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-STORE-AND-ROTATE-PROVISIONAL, BRANCH-INVOKE-IRREVERSIBLE-FINALIZE-COMPENSATE-RETIRE, BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS, BRANCH-INVOKE-IRREVERSIBLE-LEASE-REPLAY-OR-STORE-REFUSAL, BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED
/// Contract: full lifecycle Store -> Finalize -> Load -> Rotate -> Finalize -> Retire plus Compensate and ResumeByKey settled replay preserve distinct slots, round-trip zeroized SecretWrapper bytes, and expose non-secret inspect_slot observations.
/// Arrange: a WindowsDpapiCredentialStoreAdapter configured with HolderNamespaceSlotAndPrincipalProfile entropy scope and three distinct WrappingKeySlotId values.
/// Act: inspect absent slot, store+finalize+load slot A, replay store A by key, rotate A->B, finalize B, retire A, and store+compensate slot C.
/// Assert: every receipt state matches Provisional/Active/Retired/CompensatedRemoved, loaded bytes match stored bytes, replay returns identical fencing token, and inspect_slot observes Absent/Retired without secrets.
#[test]
fn full_dpapi_lifecycle_store_finalize_load_rotate_retire_compensate_and_replay()
-> LifecycleTestReturn {
    run_paused_async(async {
        // Arrange
        let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides {
            entropy_scope: Some(DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile),
            ..WindowsDpapiSettingsOverrides::default()
        });
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides {
                settings: Some(settings),
                ..WindowsDpapiAdapterConstructorParamsOverrides::default()
            },
        );
        let principal = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .cloned()
            .ok_or("missing principal")?;
        let slot_a = make_slot(0x21_u8)?;
        let slot_b = make_slot(0x22_u8)?;
        let slot_c = make_slot(0x23_u8)?;

        // Act
        let absent_inspection = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot_a,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x10_u8,
                    )?,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await?;
        let store_a_plan = make_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_a,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        )?;
        let store_a_out = invoke_fresh(
            &adapter,
            store_a_plan.clone(),
            0x11_u8,
            principal.clone(),
            Some(make_single_use_key(
                WrappingKeyWidthClass::Bits256,
                0x77_u8,
            )?),
        )
        .await?;
        let replay_a_out = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_a_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x11_u8,
                    )?,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await?;
        let finalize_a_out = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaFinalizer,
                CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: slot_a,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
            )?,
            0x12_u8,
            principal.clone(),
            None,
        )
        .await?;
        let load_a_out = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::LoadWrappingKey {
                    target_slot_id: slot_a,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
            )?,
            0x13_u8,
            principal.clone(),
            None,
        )
        .await?;
        let rotate_out = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::RotateWrappingKey {
                    prior_active_slot_id: slot_a,
                    target_slot_id: slot_b,
                    expected_width: WrappingKeyWidthClass::Bits512,
                    saga_wiring_present: true,
                },
            )?,
            0x14_u8,
            principal.clone(),
            Some(make_single_use_key(
                WrappingKeyWidthClass::Bits512,
                0x88_u8,
            )?),
        )
        .await?;
        let _finalize_b = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaFinalizer,
                CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: slot_b,
                    expected_width: WrappingKeyWidthClass::Bits512,
                },
            )?,
            0x15_u8,
            principal.clone(),
            None,
        )
        .await?;
        let retire_a = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaFinalizer,
                CredentialStoreOperationPlanInput::RetireWrappingKey {
                    retired_slot_id: slot_a,
                    active_replacement_slot_id: slot_b,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
            )?,
            0x16_u8,
            principal.clone(),
            None,
        )
        .await?;
        let _store_c = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: slot_c,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    saga_wiring_present: true,
                },
            )?,
            0x17_u8,
            principal.clone(),
            Some(make_single_use_key(
                WrappingKeyWidthClass::Bits256,
                0x99_u8,
            )?),
        )
        .await?;
        let compensate_c = invoke_fresh(
            &adapter,
            make_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaCompensation,
                CredentialStoreOperationPlanInput::CompensateWrappingKey {
                    target_slot_id: slot_c,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
            )?,
            0x18_u8,
            principal.clone(),
            None,
        )
        .await?;
        let retired_inspect = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal,
                    target_slot_id: slot_a,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x19_u8,
                    )?,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await?;

        // Assert
        assert_eq!(
            absent_inspection.observation(),
            CredentialStoreSlotObservation::Absent
        );
        assert_eq!(
            store_a_out.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Provisional
        );
        assert_eq!(
            replay_a_out.slot_receipt().settled_fencing_token(),
            store_a_out.slot_receipt().settled_fencing_token()
        );
        assert_eq!(
            finalize_a_out.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Active
        );
        assert_eq!(
            load_a_out
                .loaded_wrapping_key()
                .map(SecretWrapper::expose_secret_bytes),
            Some(vec![0x77_u8; 32].as_slice())
        );
        assert_eq!(
            rotate_out.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Provisional
        );
        assert_eq!(
            retire_a.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Retired
        );
        assert_eq!(
            compensate_c.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::CompensatedRemoved
        );
        assert!(matches!(
            retired_inspect.observation(),
            CredentialStoreSlotObservation::Occupied(obs)
                if obs.lifecycle_state == WrappingKeySlotLifecycleState::Retired
        ));
        Ok(())
    })
}
