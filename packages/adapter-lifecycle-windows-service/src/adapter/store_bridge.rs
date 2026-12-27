//! Durable `idempotency-store-port/call` fingerprint/custody assembly, replay decoding, and store-error mapping helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::SettledStageReplay;
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationReceiptParams,
    LifecycleAuthorizationSlotForm, LifecycleAuthorizationView, LifecycleCommandProduct,
    LifecycleCommandView, LifecycleDeclarationError, LifecycleEncodingVersion,
    LifecycleOperationKind, LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProduct, LifecycleProductKeyedDigestParams,
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_UNIT_NAME_BYTES,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use protocol_products::deployment_identity::{PrincipalIdReceiptParams, PrincipalIdView};
use subtle::ConstantTimeEq;

use crate::error::{
    WindowsServiceErrorCause, WindowsServiceLifecycleError,
    WindowsServiceLifecycleErrorConstructorParams, WindowsServiceLifecycleErrorSpec,
    WindowsServiceLifecycleErrorVerifiedParams, map_idempotency_store_disposition,
};
use crate::settings::WindowsServiceSettingsField;

use super::interface::{
    WINDOWS_SERVICE_DEDUP_LABEL_PREFIX, WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
    WindowsServiceLifecycleAdapter,
};

pub(super) struct ExpectedOutputSlotAndForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn expected_output_slot_and_form() -> ExpectedOutputSlotAndForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_declaration,
        });
    ExpectedOutputSlotAndForm {
        slot_declaration,
        outcome_form,
    }
}

pub(super) fn build_dedup_identity(
    adapter: &WindowsServiceLifecycleAdapter,
    cmd_view: &LifecycleCommandView,
) -> Result<ServiceDeduplicationIdentity, LifecycleDeclarationError> {
    let form = cmd_view.form_descriptor();
    let derived_unit_name = format!(
        "{}.{}",
        adapter.settings.service_name_prefix().as_str(),
        cmd_view.service_unit_id().as_str()
    );
    let resource_label = format!(
        "{WINDOWS_SERVICE_DEDUP_LABEL_PREFIX}:{}:{}:{derived_unit_name}",
        form.lock_scope().name(),
        form.target_kind().name(),
    );
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
    )
    .map_err(|_| LifecycleDeclarationError::InvalidUnitName {
        byte_length: cmd_view.service_unit_id().as_str().len(),
    })
}

pub(super) fn build_input_fingerprint_record(
    adapter: &WindowsServiceLifecycleAdapter,
    command: &LifecycleCommandProduct,
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> Result<(InputFingerprintRecord, Vec<InputFingerprintSlotForm>), LifecycleDeclarationError> {
    let digest_params = LifecycleProductKeyedDigestParams {
        secret: &adapter.fingerprint_secret,
        digest_key: adapter.fingerprint_digest_key.expose_secret_bytes(),
        context: adapter.fingerprint_context.0.as_slice(),
    };
    let cmd_digest = command.keyed_digest(digest_params)?;
    let cmd_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    };
    let cmd_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: cmd_slot_form,
        slot_digest: cmd_digest,
    })
    .map_err(|_| LifecycleDeclarationError::EmptyProductEncoding)?;

    match authorization {
        None => {
            let composite_fingerprint = command.input_fingerprint(digest_params)?;
            let record =
                InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
                    composite_fingerprint,
                    slot: cmd_slot,
                });
            Ok((record, vec![cmd_slot_form]))
        }
        Some(auth) => {
            let auth_digest = auth.keyed_digest(digest_params)?;
            let auth_slot_form = InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: auth.single_use_form_descriptor(),
            };
            let auth_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
                slot_index: 1_u16,
                slot_form: auth_slot_form,
                slot_digest: auth_digest,
            })
            .map_err(|_| LifecycleDeclarationError::EmptyProductEncoding)?;
            let composite_fingerprint =
                InputFingerprint::from_components(CompositeInputFingerprintParams {
                    digest_key: adapter.fingerprint_digest_key.expose_secret_bytes(),
                    customization: LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
                    public_input_bytes: adapter.fingerprint_context.0.as_slice(),
                    secret_digests: &[cmd_digest, auth_digest],
                })
                .map_err(LifecycleDeclarationError::IdempotencyPrimitive)?;
            let record = InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
                composite_fingerprint,
                slots: vec![cmd_slot, auth_slot],
            })
            .map_err(|_| LifecycleDeclarationError::EmptyProductEncoding)?;
            Ok((record, vec![cmd_slot_form, auth_slot_form]))
        }
    }
}

fn encode_authorization_v1_bytes(
    form_descriptor: LifecycleAuthorizationFormDescriptor,
    view: &LifecycleAuthorizationView,
) -> Result<Vec<u8>, LifecycleDeclarationError> {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    if view.confirmation_nonce == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES] {
        return Err(LifecycleDeclarationError::ZeroConfirmationNonce);
    }
    if view.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(LifecycleDeclarationError::ZeroTimestamp);
    }
    let mut out = Vec::with_capacity(form_descriptor.encoded_byte_length());
    out.push(LifecycleEncodingVersion::V1.wire_code());
    out.push(form_descriptor.authorization_kind.wire_code());
    out.push(form_descriptor.privilege_scope.wire_code());
    out.push(form_descriptor.lock_scope.wire_code());
    out.push(form_descriptor.principal_id_form.wire_code());

    let raw_unit = view.service_unit_id.as_bytes();
    let unit_len_u8 =
        u8::try_from(raw_unit.len()).map_err(|_| LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw_unit.len(),
        })?;
    out.push(unit_len_u8);
    let mut padded_unit = [0_u8; MAX_LIFECYCLE_UNIT_NAME_BYTES];
    let Some((active_unit, _)) = padded_unit.split_at_mut_checked(raw_unit.len()) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw_unit.len(),
        });
    };
    active_unit.copy_from_slice(raw_unit);
    out.extend_from_slice(&padded_unit);

    let principal_view = view
        .owner_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form_descriptor.principal_id_form,
        })
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    match principal_view {
        PrincipalIdView::EvmBytes20(v) => out.extend_from_slice(&v.bytes),
        PrincipalIdView::ProtocolBytes64(v) => out.extend_from_slice(&v.bytes),
    }

    out.extend_from_slice(&view.confirmation_nonce);
    out.extend_from_slice(&view.minimum_fencing_token.sequence().to_be_bytes());
    out.extend_from_slice(&view.issued_at_unix_millis.to_be_bytes());
    Ok(out)
}

pub(super) fn build_custody_slots_for_acquire(
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> Result<(Vec<SingleUseCustodySlot>, Vec<SingleUseCustodySlotForm>), LifecycleDeclarationError> {
    let Some(auth) = authorization else {
        return Ok((Vec::new(), Vec::new()));
    };
    let auth_form = auth.form_descriptor();
    let auth_view = auth.decode_receipt(LifecycleAuthorizationReceiptParams {
        accepted_form: auth_form,
        expected_command: None,
    })?;
    let encoded_bytes = encode_authorization_v1_bytes(auth_form, &auth_view)?;
    let single_use_form = auth.single_use_form_descriptor();
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Public(encoded_bytes),
    })
    .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
    let slot_form = SingleUseCustodySlotForm::RawWrapper(single_use_form);
    let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0_u16,
        slot_form,
        value: SingleUseCustodyValue::RawWrapper(wrapper),
    })
    .map_err(|_| LifecycleDeclarationError::EmptyProductEncoding)?;
    Ok((vec![slot], vec![slot_form]))
}

pub(super) fn reconstruct_authorization_from_wrapper(
    auth_form: LifecycleAuthorizationFormDescriptor,
    wrapper: &SingleUseWrapper,
    staged_view: Option<&LifecycleAuthorizationView>,
) -> Result<SingleUseLifecycleAuthorizationProduct, LifecycleDeclarationError> {
    let view = staged_view.ok_or(LifecycleDeclarationError::EmptyProductEncoding)?;
    let expected_bytes = encode_authorization_v1_bytes(auth_form, view)?;
    let wrapper_bytes = wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: auth_form.single_use_form_descriptor(),
        })
        .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
    if !bool::from(wrapper_bytes.ct_eq(expected_bytes.as_slice())) {
        return Err(LifecycleDeclarationError::EmptyProductEncoding);
    }
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: auth_form,
            view: view.clone(),
        },
    )
}

pub(super) fn reconstruct_authorization_from_recovered_inputs(
    auth_slot: LifecycleAuthorizationSlotForm,
    recovered: &RecoveredSingleUseInputs,
    staged_view: Option<&LifecycleAuthorizationView>,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    let LifecycleAuthorizationSlotForm::Required(auth_form) = auth_slot else {
        return None;
    };
    let first = recovered.raw_wrappers.first()?;
    reconstruct_authorization_from_wrapper(auth_form, &first.wrapper, staged_view).ok()
}

pub(super) fn map_store_error(
    operation: LifecycleOperationKind,
    store_error: IdempotencyStoreError,
    mut fresh_unconsumed_auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    let split = store_error.split_unconsumed_single_use_inputs();
    let err = split.error_without_inputs;
    if let Some(detail) = err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                        unconsumed_authorization: fresh_unconsumed_auth.take(),
                    },
                });
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                        unconsumed_authorization: fresh_unconsumed_auth.take(),
                    },
                });
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record) => {
                let envelope = observed_record.record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(outcome) =
                    envelope.into_narrowing()
                {
                    return LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::ReplayedFailure {
                            disposition: LifecycleDisposition::ValueRefusal,
                            outcome,
                        },
                    });
                }
            }
            IdempotencyStoreRefusalDetail::LeaseLapsed(_) => {
                tracing::warn!(
                    target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
                    setting = WindowsServiceSettingsField::LockLeaseTtlMillis.name(),
                    operation = operation.name(),
                    "lifecycle.windows_service.lease_lapsed"
                );
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    let disposition = map_idempotency_store_disposition(err.disposition());
    let unconsumed_for_err = if disposition.admits_single_use_recovery() {
        fresh_unconsumed_auth.take()
    } else {
        None
    };
    match WindowsServiceLifecycleError::try_new(WindowsServiceLifecycleErrorConstructorParams {
        operation,
        disposition,
        cause: WindowsServiceErrorCause::IdempotencyStore(Box::new(err)),
        unconsumed_authorization: unconsumed_for_err,
    }) {
        Ok(member_err) => member_err.into_lifecycle_error(),
        Err(construction_err) => {
            let parts = construction_err.into_parts();
            let WindowsServiceErrorCause::IdempotencyStore(source) = parts.cause else {
                unreachable!("cause was constructed as IdempotencyStore");
            };
            WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                spec: WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore { operation, source },
            })
            .into_lifecycle_error()
        }
    }
}

pub(super) fn decode_replayed_outcome(
    settled_replay: &SettledStageReplay,
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let slot = match settled_replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => match slots.as_slice() {
            [first] if first.slot_index() == 0_u16 => first,
            _ => {
                return Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PostCustodyRefusal {
                            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: LifecycleReceiptSlot::Outcome,
                            },
                        },
                    },
                )));
            }
        },
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PostCustodyRefusal {
                        disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Outcome,
                        },
                    },
                },
            )));
        }
    };
    LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
        slot,
        accepted_form: computed_outcome_form,
    })
    .map_err(|_| {
        Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PostCustodyRefusal {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: LifecycleReceiptSlot::Outcome,
                },
            },
        }))
    })
}
