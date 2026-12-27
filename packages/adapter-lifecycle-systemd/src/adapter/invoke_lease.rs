//! Pre-effect durable lease acquisition (`Fresh`) and key reclamation (`ResumeByKey`) helpers for [`super::invoke_mutate`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use idempotency_store_port::declaration::SingleUseCustodyValue;
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductReceiptParams, LifecycleDeclarationError,
    LifecycleExpectedCommandRelation, LifecycleFamilyInput, LifecycleFamilyOutput,
    LifecycleOperationKind,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorVerifiedParams,
};

use super::codecs::{decode_staged_command_product, encode_staged_command_view};
use super::fs_ops::{fs_read_optional, fs_remove_entry, fs_write_atomic, staged_command_rel_path};
use super::interface::SystemdLifecycleAdapter;
use super::invoke_mutate::{ActiveLease, build_mutation_context, commit_fresh_authorization};
use super::store_helpers::{
    build_custody_slots_for_acquire, build_dedup_identity, build_input_fingerprint_record,
    decode_replayed_outcome, map_store_error, reconstruct_authorization_from_wrapper,
};
use super::store_ops::{AcquireStoreInputs, call_store_acquire_lease, call_store_resume_by_key};

pub(super) async fn acquire_fresh_lease(
    adapter: &SystemdLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    now_start: u64,
    accepted_forms: &LifecycleAcceptedForms,
    input: LifecycleFamilyInput,
) -> Result<Result<LifecycleFamilyOutput, Box<ActiveLease>>, Box<LifecycleError>> {
    let pre_ctx =
        |unit| build_mutation_context(operation, idempotency_key, None, accepted_forms, unit);

    let cmd_view = match input
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: accepted_forms.accepted_command_form,
        }) {
        Ok(view) => view,
        Err(decl_err) => {
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        context: pre_ctx(None),
                        cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                        unconsumed_authorization: input.authorization,
                    },
                })
                .into_lifecycle_error(),
            ));
        }
    };
    let unit_name = cmd_view.service_unit_id().clone();

    if let (LifecycleAuthorizationSlotForm::Required(auth_form), Some(auth)) = (
        accepted_forms.accepted_authorization_slot,
        input.authorization.as_ref(),
    ) && let Err(decl_err) = auth.decode_receipt(LifecycleAuthorizationReceiptParams {
        accepted_form: auth_form,
        expected_command: Some(LifecycleExpectedCommandRelation {
            command: &input.command,
            accepted_command_form: accepted_forms.accepted_command_form,
        }),
    }) {
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    context: pre_ctx(Some(unit_name)),
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                    unconsumed_authorization: input.authorization,
                },
            })
            .into_lifecycle_error(),
        ));
    }

    let LifecycleFamilyInput {
        command,
        authorization,
    } = input;

    let (input_fingerprint_record, fingerprint_slots) =
        match build_input_fingerprint_record(adapter, &command, authorization.as_ref()) {
            Ok(pair) => pair,
            Err(decl_err) => {
                return Err(Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PreCustody {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            context: pre_ctx(Some(unit_name)),
                            cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                            unconsumed_authorization: authorization,
                        },
                    })
                    .into_lifecycle_error(),
                ));
            }
        };
    let deduplication_identity = match build_dedup_identity(adapter, &cmd_view) {
        Ok(dedup) => dedup,
        Err(decl_err) => {
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        context: pre_ctx(Some(unit_name)),
                        cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                        unconsumed_authorization: authorization,
                    },
                })
                .into_lifecycle_error(),
            ));
        }
    };
    let (custody_slots, custody_slot_forms) =
        match build_custody_slots_for_acquire(authorization.as_ref()) {
            Ok(pair) => pair,
            Err(decl_err) => {
                return Err(Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PreCustody {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            context: pre_ctx(Some(unit_name)),
                            cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                            unconsumed_authorization: authorization,
                        },
                    })
                    .into_lifecycle_error(),
                ));
            }
        };

    let composite_fingerprint = input_fingerprint_record.composite_fingerprint();
    let decision = match call_store_acquire_lease(
        adapter,
        AcquireStoreInputs {
            stage_key: idempotency_key.into_stage_idempotency_key(),
            call_started_at_unix_millis: now_start,
            input_fingerprint: input_fingerprint_record,
            fingerprint_slots,
            custody_slots,
            custody_slot_forms,
            deduplication_identity: deduplication_identity.clone(),
        },
    )
    .await
    {
        Ok(decision) => decision,
        Err(store_err) => {
            return Err(map_store_error(
                store_err,
                pre_ctx(Some(unit_name)),
                accepted_forms.accepted_authorization_slot,
                authorization,
            ));
        }
    };

    match decision {
        StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
            let outcome = decode_replayed_outcome(
                &settled_replay,
                accepted_forms.computed_outcome_form,
                pre_ctx(Some(unit_name.clone())),
            )?;
            commit_fresh_authorization(authorization, pre_ctx(Some(unit_name)))?;
            Ok(Ok(LifecycleFamilyOutput { outcome }))
        }
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            let staged_bytes = encode_staged_command_view(&cmd_view);
            let rel = staged_command_rel_path(idempotency_key);
            let _ =
                fs_remove_entry(adapter, idempotency_key, grant.active_fencing_token, &rel).await;
            let _ = fs_write_atomic(
                adapter,
                idempotency_key,
                grant.active_fencing_token,
                &rel,
                staged_bytes.to_vec(),
                false,
            )
            .await;
            Ok(Err(Box::new(ActiveLease {
                active_fencing_token: grant.active_fencing_token,
                input_fingerprint: composite_fingerprint,
                deduplication_identity: Some(deduplication_identity),
                cmd_view,
                fresh_authorization: authorization,
                is_fresh: true,
            })))
        }
    }
}

pub(super) async fn resume_lease_by_key(
    adapter: &SystemdLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    now_start: u64,
    accepted_forms: &LifecycleAcceptedForms,
) -> Result<Result<LifecycleFamilyOutput, Box<ActiveLease>>, Box<LifecycleError>> {
    let pre_ctx = || build_mutation_context(operation, idempotency_key, None, accepted_forms, None);

    let decision =
        match call_store_resume_by_key(adapter, idempotency_key, now_start, accepted_forms).await {
            Ok(decision) => decision,
            Err(store_err) => {
                return Err(map_store_error(
                    store_err,
                    pre_ctx(),
                    accepted_forms.accepted_authorization_slot,
                    None,
                ));
            }
        };

    match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let outcome = decode_replayed_outcome(
                &settled_replay,
                accepted_forms.computed_outcome_form,
                pre_ctx(),
            )?;
            Ok(Ok(LifecycleFamilyOutput { outcome }))
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let raw_cmd = fs_read_optional(
                adapter,
                idempotency_key,
                &staged_command_rel_path(idempotency_key),
            )
            .await
            .map_err(|fs_err| {
                Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PostCustody {
                            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            context: build_mutation_context(
                                operation,
                                idempotency_key,
                                Some(resumed.active_fencing_token),
                                accepted_forms,
                                None,
                            ),
                            cause: SystemdLifecycleErrorCause::Filesystem(fs_err),
                        },
                    })
                    .into_lifecycle_error(),
                )
            })?;

            let decl_refusal = |decl_err| {
                Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PreCustody {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            context: pre_ctx(),
                            cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                            unconsumed_authorization: None,
                        },
                    })
                    .into_lifecycle_error(),
                )
            };

            let cmd_bytes = raw_cmd
                .ok_or_else(|| decl_refusal(LifecycleDeclarationError::EmptyProductEncoding))?;
            let command = decode_staged_command_product(&cmd_bytes)
                .ok_or_else(|| decl_refusal(LifecycleDeclarationError::EmptyProductEncoding))?;
            let cmd_view = command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(decl_refusal)?;

            if let LifecycleAuthorizationSlotForm::Required(auth_form) =
                accepted_forms.accepted_authorization_slot
            {
                let slot = resumed
                    .in_flight_custody_slots
                    .first()
                    .ok_or_else(|| decl_refusal(LifecycleDeclarationError::EmptyProductEncoding))?;
                let SingleUseCustodyValue::RawWrapper(wrapper) = slot.borrow_value() else {
                    return Err(decl_refusal(
                        LifecycleDeclarationError::EmptyProductEncoding,
                    ));
                };
                let reconstructed = reconstruct_authorization_from_wrapper(auth_form, wrapper)
                    .map_err(decl_refusal)?;
                reconstructed
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: auth_form,
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command: &command,
                            accepted_command_form: accepted_forms.accepted_command_form,
                        }),
                    })
                    .map_err(decl_refusal)?;
            }

            Ok(Err(Box::new(ActiveLease {
                active_fencing_token: resumed.active_fencing_token,
                input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
                deduplication_identity: resumed.recorded_deduplication,
                cmd_view,
                fresh_authorization: None,
                is_fresh: false,
            })))
        }
    }
}
