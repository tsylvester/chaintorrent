//! Unit tests for [`super`] backend fault handling, deadline exhaustion, and `IdempotencyStoreError` source-chain preservation.

use std::collections::BTreeMap;
use std::error::Error;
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
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload, ICredentialStorePort,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};

use crate::error::{WindowsDpapiBackendFailureKind, WindowsDpapiError};

use super::dpapi_backend::DpapiTestFault;
use super::mock::{
    WindowsDpapiAdapterConstructorParamsOverrides, build_windows_dpapi_credential_store_adapter,
};

type FaultTestReturn = Result<(), Box<dyn std::error::Error>>;

fn run_paused_async<F>(fut: F) -> FaultTestReturn
where
    F: Future<Output = FaultTestReturn>,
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

/// Covers: IW-04, CR-07, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-LOAD-WRAPPING-KEY-REFUSAL-OR-FAILURE, BRANCH-INVOKE-IRREVERSIBLE-BACKEND-OR-SETTLEMENT-FAILURE, BRANCH-INSPECT-SLOT-UNAUTHORIZED-OR-INVALID-PRINCIPAL, BRANCH-INSPECT-SLOT-BACKEND-FAILURE
/// Contract: LoadWrappingKey, irreversible operations, and inspect_slot refuse absent/unauthorized/deadline/store failures via WindowsDpapiError while preserving inner IdempotencyStoreError on Error::source().
/// Arrange: an adapter with a missing slot, an unauthorized inspect_slot principal, an injected HangPastDeadline fault, and a store substitute transitioned to StorageUnavailablePreCustody.
/// Act: invoke LoadWrappingKey on absent slot, inspect_slot on unauthorized principal, inspect_slot under HangPastDeadline, and StoreWrappingKey under StorageUnavailablePreCustody.
/// Assert: each returns the expected CredentialStoreDisposition, WindowsDpapiBackendFailureKind, unconsumed key recovery, and inner IdempotencyStoreError via Error::source().
#[test]
fn backend_faults_and_store_errors_map_to_windows_dpapi_error_with_source_chain() -> FaultTestReturn
{
    run_paused_async(async {
        // Arrange
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
        );
        let store_snap = store_sub.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload,
        );
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: store_snap.declaration,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let adapter = build_windows_dpapi_credential_store_adapter(
            WindowsDpapiAdapterConstructorParamsOverrides {
                idempotency_store_deps: Some(store_deps),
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
        let unauthorized = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0xDD_u8; 20],
            })),
        });
        let slot = make_slot(0x31_u8)?;

        // Act
        let load_missing_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: make_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: slot,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    )?,
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x30_u8,
                    )?,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await
            .err()
            .ok_or("expected SlotNotFound")?;

        let unauth_inspect_err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: unauthorized,
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x31_u8,
                    )?,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await
            .err()
            .ok_or("expected unauthorized inspect_slot refusal")?;

        adapter.inject_dpapi_fault_for_test(DpapiTestFault::HangPastDeadline);
        let inspect_deadline_err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x32_u8,
                    )?,
                    fencing_token: FencingToken::initial(),
                },
            )
            .await
            .err()
            .ok_or("expected DeadlineExceeded on inspect_slot")?;

        let _ = store_sub.transition_service_state(
            TransitionSubstituteStateParams {
                target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
            },
            TransitionSubstituteStatePayload,
        );
        let store_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: make_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::StoreWrappingKey {
                            target_slot_id: slot,
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    )?,
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x33_u8,
                    )?,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(make_single_use_key(
                                WrappingKeyWidthClass::Bits256,
                                0x55_u8,
                            )?),
                        },
                    )),
                },
            )
            .await
            .err()
            .ok_or("expected propagated IdempotencyStoreError")?;

        // Assert
        assert_eq!(
            load_missing_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            load_missing_err
                .member_source_as::<WindowsDpapiError>()
                .and_then(WindowsDpapiError::backend_detail)
                .map(|d| d.failure_kind),
            Some(WindowsDpapiBackendFailureKind::SlotNotFound)
        );
        assert_eq!(
            unauth_inspect_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            unauth_inspect_err
                .member_source_as::<WindowsDpapiError>()
                .and_then(WindowsDpapiError::backend_detail)
                .map(|d| d.failure_kind),
            Some(WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized)
        );
        assert_eq!(
            inspect_deadline_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            inspect_deadline_err
                .member_source_as::<WindowsDpapiError>()
                .and_then(WindowsDpapiError::backend_detail)
                .map(|d| d.failure_kind),
            Some(WindowsDpapiBackendFailureKind::DeadlineExceeded)
        );
        assert_eq!(
            store_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        let dpapi_store_err = store_err
            .member_source_as::<WindowsDpapiError>()
            .ok_or("expected WindowsDpapiError wrapping IdempotencyStoreError")?;
        assert!(
            dpapi_store_err
                .source()
                .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
                .is_some()
        );
        let recovered = store_err.into_unconsumed_inputs();
        assert_eq!(
            recovered
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(vec![0x55_u8; 32].as_slice())
        );
        Ok(())
    })
}
