//! Implementation of [`call_storage`], the sole `storage-port` family call entrypoint.

use crate::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload,
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageTransactionInputForms, accept_storage_forms,
};
use crate::declaration::{StorageInputSlot, StorageStageOperationPlan};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams,
    ScopedStorageFailureContextParams, StorageError, StorageFailureContext,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use crate::port::{
    StorageCallFuture, StorageInput, StorageInvocationEnvelope, StoragePayload, StoragePortParams,
};

use super::deps::{project_call_failure_scope, project_resume_by_key_plan};
use super::interface::{StorageCallDeps, StorageCallParams};

/// Sole `storage-port` family call entrypoint resolving `params.identifier` in `deps`, evaluating on-receipt
/// `accept_storage_forms` ahead of port dispatch and single-use wrapper consumption, and returning
/// [`crate::port::StorageOutput`] or [`StorageError`] directly.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// // Contract: call_storage refuses unselected StorageIdentifier registrations before touching any port and recovers attached single-use inputs by move.
/// // Arrange: empty StorageCallDeps and a Fresh(Checkpoint) PrepareMigration payload carrying a SingleUseStorageCheckpointTicket.
/// // Act: poll call_storage against the empty registry and extract unconsumed_single_use_inputs from the returned StorageError.
/// // Assert: returns Err with ValueRefusal and UnselectedIdentifier { Redb }, recovering the 1 SingleUseStorageCheckpointTicket intact.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use storage_port::call::{
///     StorageCallDeps, StorageCallDepsConstructorParams, StorageCallParams, call_storage,
/// };
/// use storage_port::declaration::{
///     DecodeSingleUseStorageCheckpointTicketParams, STORAGE_BYTES64_WIDTH,
///     STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
///     SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParams,
///     StorageCheckpointForm, StorageCheckpointInvocationInputs,
///     StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
///     StorageCheckpointRequestView, StorageIdentifier, StoragePlanParams,
///     StoragePlanParamsConstructorParams, StorageRootIdentifier, StorageSchemaVersion,
///     StorageStageOperationPlan, StorageTableSchemaForm,
/// };
/// use storage_port::error::{
///     CheckpointTicketUnconsumedInputParams, PreCustodyRefusalStorageErrorParams,
///     ScopedStorageFailureContextParams, StorageError, StorageFailureContext,
///     StorageFailureScope, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
///     StorageSingleUseInput, StorageUnconsumedInputs,
/// };
/// use storage_port::port::{StorageInput, StorageInvocationEnvelope, StoragePayload};
/// use boundary_wrappers::idempotency_primitives::{
///     CompositeInputFingerprintParams, InputFingerprint,
/// };
/// use std::collections::BTreeSet;
///
/// // Arrange
/// let empty_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///     members: Vec::new(),
/// })?;
/// let cp_form = StorageCheckpointForm::PrepareMigration {
///     store_root: StorageRootIdentifier::JobStore,
///     source_version: StorageSchemaVersion::V1,
///     target_version: StorageSchemaVersion::V1,
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::from_components(CompositeInputFingerprintParams {
///     digest_key: &[0x33_u8; 32],
///     customization: b"chaintorrent.storage-port.doctest.v1",
///     public_input_bytes: b"prepare-job-store-migration",
///     secret_digests: &[],
/// })?;
/// let request = StorageCheckpointRequestProduct::try_new(
///     StorageCheckpointRequestConstructorParams {
///         form: cp_form,
///         view: StorageCheckpointRequestView {
///             idempotency_key,
///             fencing_token: None,
///             input_fingerprint,
///             checkpoint_id_bytes64: [0x44_u8; STORAGE_BYTES64_WIDTH],
///             requested_at_unix_millis: 1_700_000_000_000,
///             table_schemas: BTreeSet::from([StorageTableSchemaForm::Jobs {
///                 schema_version: StorageSchemaVersion::V1,
///             }]),
///         },
///     },
/// )?;
/// let ticket_view = SingleUseCheckpointTicketView {
///     presence_nonce: [0x55_u8; STORAGE_PRESENCE_NONCE_BYTES],
///     migration_target_commitment: [0x66_u8; STORAGE_BYTES64_WIDTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// };
/// let ticket = SingleUseStorageCheckpointTicket::try_new(
///     SingleUseStorageCheckpointTicketConstructorParams {
///         checkpoint_form: cp_form,
///         view: ticket_view,
///     },
/// )?;
/// let expected_ticket = SingleUseStorageCheckpointTicket::try_new(
///     SingleUseStorageCheckpointTicketConstructorParams {
///         checkpoint_form: cp_form,
///         view: ticket_view,
///     },
/// )?;
/// let expected_error =
///     StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
///         disposition: StoragePreCustodyDisposition::ValueRefusal,
///         detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
///             identifier: StorageIdentifier::Redb,
///         },
///         context: Some(StorageFailureContext::from_scope(
///             ScopedStorageFailureContextParams {
///                 scope: StorageFailureScope::Checkpoint(cp_form),
///                 stage_idempotency_key: Some(idempotency_key),
///                 fencing_token: None,
///             },
///         )),
///         unconsumed_single_use_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
///             CheckpointTicketUnconsumedInputParams {
///                 migration_ticket: Some(expected_ticket),
///             },
///         ),
///     });
/// let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Checkpoint {
///         target_store_root: StorageRootIdentifier::JobStore,
///         operation_kind: cp_form.operation_kind(),
///         source_or_active_version: StorageSchemaVersion::V1,
///         target_version: StorageSchemaVersion::V1,
///     },
/// })?;
/// let payload = StoragePayload {
///     idempotency_key,
///     fencing_token: None,
///     input_fingerprint: Some(input_fingerprint),
///     envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
///         StorageCheckpointInvocationInputs {
///             request,
///             migration_ticket: Some(ticket),
///         },
///     )),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fut = call_storage(
///     &empty_deps,
///     StorageCallParams {
///         identifier: StorageIdentifier::Redb,
///         plan_params,
///     },
///     payload,
/// );
/// let Poll::Ready(result) = fut.as_mut().poll(&mut cx) else {
///     return Err("ready refusal future must resolve immediately".into());
/// };
///
/// // Assert
/// let err = result.expect_err("unselected Redb member must refuse dispatch");
/// assert_eq!(err, expected_error);
/// let mut recovered = err.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered.len(), 1);
/// let Some(StorageSingleUseInput::CheckpointTicket(recovered_ticket)) = recovered.pop() else {
///     return Err("expected recovered SingleUseStorageCheckpointTicket".into());
/// };
/// assert_eq!(
///     recovered_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
///         accepted_form: cp_form,
///     })?,
///     ticket_view
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn call_storage<'a>(
    deps: &'a StorageCallDeps,
    params: StorageCallParams,
    payload: StoragePayload,
) -> StorageCallFuture<'a> {
    let failure_scope = project_call_failure_scope(params.plan_params, &payload.envelope);

    Box::pin(async move {
        let Some(member) = deps.member(params.identifier) else {
            let idempotency_key = payload.idempotency_key;
            let fencing_token = payload.fencing_token;
            let unconsumed_single_use_inputs = payload.envelope.into_unconsumed_inputs();
            let context = StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
                scope: failure_scope,
                stage_idempotency_key: Some(idempotency_key),
                fencing_token,
            });
            return Err(StorageError::from_pre_custody_refusal(
                PreCustodyRefusalStorageErrorParams {
                    disposition: StoragePreCustodyDisposition::ValueRefusal,
                    detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    context: Some(context),
                    unconsumed_single_use_inputs,
                },
            ));
        };

        let validated_payload = match payload.envelope {
            StorageInvocationEnvelope::Fresh(input) => {
                let (input_forms, primary_request_slot) = match &input {
                    StorageInput::Transaction(tx_inputs) => {
                        let tx_form = tx_inputs.request().form();
                        let table_schema_form = match params.plan_params.operation_plan() {
                            StorageStageOperationPlan::Transaction {
                                expected_table_schema,
                                ..
                            } => expected_table_schema,
                            StorageStageOperationPlan::Checkpoint { .. } => tx_form.table_schema(),
                        };
                        (
                            StorageInputForms::Transaction(StorageTransactionInputForms {
                                table_schema_form,
                                transaction_request_form: tx_form,
                                expected_budget_domain: None,
                                expected_commitment_scheme: None,
                                expected_locator_kind: None,
                                expected_principal_id_form: None,
                                expected_entitlement_id_form: None,
                                idempotency_scope: Some(payload.idempotency_key.scope_kind()),
                            }),
                            StorageInputSlot::TransactionRequestSlot,
                        )
                    }
                    StorageInput::Checkpoint(cp_inputs) => {
                        let cp_form = cp_inputs.request.form();
                        let migration_ticket_form =
                            cp_inputs.migration_ticket.as_ref().map(|ticket| {
                                StorageMigrationTicketSlotForm {
                                    ticket_checkpoint_form: ticket.checkpoint_form(),
                                    single_use_form: ticket.single_use_form_descriptor(),
                                }
                            });
                        (
                            StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                                checkpoint_request_form: cp_form,
                                migration_ticket_form,
                                idempotency_scope: Some(payload.idempotency_key.scope_kind()),
                            }),
                            StorageInputSlot::CheckpointRequestSlot,
                        )
                    }
                };

                if let Err(refusal) = accept_storage_forms(
                    &StorageAcceptanceDeps,
                    StorageAcceptanceParams {
                        plan_params: params.plan_params,
                    },
                    StorageAcceptancePayload {
                        declaration: &member.declaration,
                        input_forms,
                    },
                ) {
                    let expected_slot = refusal.refused_slot.unwrap_or(primary_request_slot);
                    let unconsumed_single_use_inputs = input.into_unconsumed_inputs();
                    let context =
                        StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
                            scope: failure_scope,
                            stage_idempotency_key: Some(payload.idempotency_key),
                            fencing_token: payload.fencing_token,
                        });
                    return Err(StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition: StoragePreCustodyDisposition::ValueRefusal,
                            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            context: Some(context),
                            unconsumed_single_use_inputs,
                        },
                    ));
                }

                StoragePayload {
                    idempotency_key: payload.idempotency_key,
                    fencing_token: payload.fencing_token,
                    input_fingerprint: payload.input_fingerprint,
                    envelope: StorageInvocationEnvelope::Fresh(input),
                }
            }
            StorageInvocationEnvelope::ResumeByKey => {
                let projection = project_resume_by_key_plan(
                    params.plan_params,
                    payload.idempotency_key.scope_kind(),
                );
                let maybe_refused_slot = match accept_storage_forms(
                    &StorageAcceptanceDeps,
                    StorageAcceptanceParams {
                        plan_params: params.plan_params,
                    },
                    StorageAcceptancePayload {
                        declaration: &member.declaration,
                        input_forms: projection.input_forms,
                    },
                ) {
                    Err(refusal) => {
                        Some(refusal.refused_slot.unwrap_or(projection.primary_plan_slot))
                    }
                    Ok(_) => {
                        if !member.declaration.performs_irreversible_effect()
                            || !projection.mutates_state
                        {
                            Some(projection.primary_plan_slot)
                        } else {
                            None
                        }
                    }
                };

                if let Some(expected_slot) = maybe_refused_slot {
                    let context =
                        StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
                            scope: projection.failure_scope,
                            stage_idempotency_key: Some(payload.idempotency_key),
                            fencing_token: payload.fencing_token,
                        });
                    return Err(StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition: StoragePreCustodyDisposition::ValueRefusal,
                            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            context: Some(context),
                            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                EmptyStorageUnconsumedInputsParams,
                            ),
                        },
                    ));
                }

                StoragePayload {
                    idempotency_key: payload.idempotency_key,
                    fencing_token: payload.fencing_token,
                    input_fingerprint: payload.input_fingerprint,
                    envelope: StorageInvocationEnvelope::ResumeByKey,
                }
            }
        };

        member
            .port
            .invoke(
                StoragePortParams {
                    plan_params: params.plan_params,
                },
                validated_payload,
            )
            .await
    })
}
