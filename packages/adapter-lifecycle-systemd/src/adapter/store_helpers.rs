//! Durable `idempotency-store-port` fingerprint/custody assembly, 13-byte observed-fact encoding, replay decoding, and store-error mapping helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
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
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
    RecoveredSingleUseInputs,
};
use idempotency_store_port::port::SettledStageReplay;
use lifecycle_port::declaration::{
    LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm, LifecycleCommandProduct,
    LifecycleCommandView, LifecycleDeclarationError, LifecycleEncodingVersion,
    LifecycleOperationKind, LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProduct, LifecycleProductKeyedDigestParams, LifecycleTargetKind,
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleVerifiedPreCustodyRefusalDetail,
};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorSpec, SystemdLifecycleErrorVerifiedParams,
    map_idempotency_store_disposition,
};

use super::interface::{
    SYSTEMD_ADAPTER_TRACING_TARGET, SYSTEMD_DEDUP_LABEL_PREFIX, SYSTEMD_OBSERVED_FACT_BYTE_LENGTH,
    SystemdLifecycleAdapter,
};
use super::store_codec::{decode_authorization_v1, encode_authorization_v1};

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

/// Encodes the fixed 13-byte non-secret big-endian observed-settlement fact frame (`XA-03@v2`).
pub(super) fn encode_observed_fact_bytes(
    operation: LifecycleOperationKind,
    target_kind: LifecycleTargetKind,
    status_or_reg_wire: u8,
    runtime_or_zero_wire: u8,
    fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SYSTEMD_OBSERVED_FACT_BYTE_LENGTH);
    bytes.push(LifecycleEncodingVersion::V1.wire_code());
    bytes.push(operation.wire_code());
    bytes.push(target_kind.wire_code());
    bytes.push(status_or_reg_wire);
    bytes.push(runtime_or_zero_wire);
    bytes.extend_from_slice(&fencing_token.sequence().to_be_bytes());
    bytes
}

pub(super) fn build_dedup_identity(
    adapter: &SystemdLifecycleAdapter,
    cmd_view: &LifecycleCommandView,
) -> Result<ServiceDeduplicationIdentity, LifecycleDeclarationError> {
    let form = cmd_view.form_descriptor();
    let resource_label = format!(
        "{SYSTEMD_DEDUP_LABEL_PREFIX}:{}:{}:{}:{}:{}",
        adapter.settings.unit_namespace().as_str(),
        form.privilege_scope().name(),
        form.lock_scope().name(),
        form.target_kind().name(),
        cmd_view.service_unit_id().as_str(),
    );
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
    )
    .map_err(|_| LifecycleDeclarationError::InvalidUnitName {
        byte_length: cmd_view.service_unit_id().as_str().len(),
    })
}

pub(super) fn build_input_fingerprint_record(
    adapter: &SystemdLifecycleAdapter,
    command: &LifecycleCommandProduct,
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> Result<(InputFingerprintRecord, Vec<InputFingerprintSlotForm>), LifecycleDeclarationError> {
    let digest_params = LifecycleProductKeyedDigestParams {
        secret: &adapter.fingerprint_secret,
        digest_key: adapter.fingerprint_digest_key.expose_secret_bytes(),
        context: adapter.fingerprint_context.as_slice(),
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
                    public_input_bytes: adapter.fingerprint_context.as_slice(),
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
    let encoded = encode_authorization_v1(auth_form, &auth_view)?;
    let single_use_form = auth.single_use_form_descriptor();
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Public(encoded),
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
) -> Result<SingleUseLifecycleAuthorizationProduct, LifecycleDeclarationError> {
    let bytes = wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: auth_form.single_use_form_descriptor(),
        })
        .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
    let view = decode_authorization_v1(auth_form, bytes)?;
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: auth_form,
            view,
        },
    )
}

pub(super) fn reconstruct_authorization_from_recovered_inputs(
    auth_slot: LifecycleAuthorizationSlotForm,
    recovered: &RecoveredSingleUseInputs,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    let LifecycleAuthorizationSlotForm::Required(auth_form) = auth_slot else {
        return None;
    };
    let first = recovered.raw_wrappers.first()?;
    reconstruct_authorization_from_wrapper(auth_form, &first.wrapper).ok()
}

pub(super) fn decode_replayed_outcome(
    settled_replay: &SettledStageReplay,
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
    context: SystemdLifecycleErrorContext,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let slot = match settled_replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => match slots.as_slice() {
            [first] if first.slot_index() == 0_u16 => first,
            _ => {
                return Err(Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PostCustody {
                            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                            context,
                            cause: SystemdLifecycleErrorCause::Declaration(Box::new(
                                LifecycleDeclarationError::EmptyProductEncoding,
                            )),
                        },
                    })
                    .into_lifecycle_error(),
                ));
            }
        },
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PostCustody {
                        disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                        context,
                        cause: SystemdLifecycleErrorCause::Declaration(Box::new(
                            LifecycleDeclarationError::EmptyProductEncoding,
                        )),
                    },
                })
                .into_lifecycle_error(),
            ));
        }
    };
    LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
        slot,
        accepted_form: computed_outcome_form,
    })
    .map_err(|decl_err| {
        Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                    context,
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                },
            })
            .into_lifecycle_error(),
        )
    })
}

pub(super) fn map_store_error(
    store_error: IdempotencyStoreError,
    context: SystemdLifecycleErrorContext,
    auth_slot: LifecycleAuthorizationSlotForm,
    fresh_unconsumed_auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    if store_error.refusal_kind() == Some(IdempotencyStoreRefusalKind::LeaseLapsed) {
        tracing::warn!(
            target: SYSTEMD_ADAPTER_TRACING_TARGET,
            setting = "lock_lease_ttl_millis",
            operation = context.operation().name(),
            "systemd lifecycle idempotency store lease lapsed",
        );
    }
    let split = store_error.split_unconsumed_single_use_inputs();
    let recovered_auth = fresh_unconsumed_auth.or_else(|| {
        reconstruct_authorization_from_recovered_inputs(auth_slot, &split.recovered_inputs)
    });
    let err = split.error_without_inputs;
    if let Some(detail) = err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                        unconsumed_authorization: recovered_auth,
                    },
                }));
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                        unconsumed_authorization: recovered_auth,
                    },
                }));
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record) => {
                let envelope = observed_record.record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(outcome) =
                    envelope.into_narrowing()
                {
                    return Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::ReplayedFailure {
                            disposition: LifecycleDisposition::ValueRefusal,
                            outcome,
                        },
                    }));
                }
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    let mapped_disposition = map_idempotency_store_disposition(err.disposition());
    let cause = SystemdLifecycleErrorCause::IdempotencyStore(Box::new(err));
    let lifecycle_err = match mapped_disposition.into_narrowing() {
        LifecycleDispositionNarrowing::PreCustody(pre_disposition) => {
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition: pre_disposition,
                    context,
                    cause,
                    unconsumed_authorization: recovered_auth,
                },
            })
            .into_lifecycle_error()
        }
        LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) => {
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: post_disposition,
                    context,
                    cause,
                },
            })
            .into_lifecycle_error()
        }
    };
    Box::new(lifecycle_err)
}
