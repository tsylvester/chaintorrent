//! Durable `idempotency-store-port` fingerprint/custody assembly, replay decoding, and store-error mapping helpers for [`super::LifecyclePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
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
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
    RecoveredSingleUseInputs,
};
use idempotency_store_port::port::SettledStageReplay;

use crate::declaration::{
    LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationSlotForm, LifecycleCommandProduct, LifecycleCommandView,
    LifecycleDeclarationError, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct, LifecycleProductKeyedDigestParams,
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, SingleUseLifecycleAuthorizationProduct,
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::reconcile::LifecycleFingerprintCheck;

use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_identifiers_and_errors::LIFECYCLE_SUBSTITUTE_DEDUP_PREFIX;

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
    cmd_view: &LifecycleCommandView,
) -> Result<ServiceDeduplicationIdentity, LifecycleDeclarationError> {
    let form = cmd_view.form_descriptor();
    let resource_label = format!(
        "{LIFECYCLE_SUBSTITUTE_DEDUP_PREFIX}:{}:{}:{}:{}:{}",
        form.host_platform().name(),
        form.privilege_scope().name(),
        form.lock_scope().name(),
        form.target_kind().name(),
        cmd_view.service_unit_id().as_str()
    );
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
    )
    .map_err(|_| LifecycleDeclarationError::InvalidUnitName {
        byte_length: cmd_view.service_unit_id().as_str().len(),
    })
}

pub(super) fn build_input_fingerprint_record(
    fingerprint_check: &LifecycleFingerprintCheck,
    command: &LifecycleCommandProduct,
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> Result<(InputFingerprintRecord, Vec<InputFingerprintSlotForm>), LifecycleDeclarationError> {
    let digest_params = LifecycleProductKeyedDigestParams {
        secret: &fingerprint_check.secret,
        digest_key: fingerprint_check.digest_key.expose_secret_bytes(),
        context: fingerprint_check.context.as_slice(),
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
                    digest_key: fingerprint_check.digest_key.expose_secret_bytes(),
                    customization: LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
                    public_input_bytes: fingerprint_check.context.as_slice(),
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
    let single_use_form = auth.single_use_form_descriptor();
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Public(auth.encoded_bytes().to_vec()),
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
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        auth_form,
        wrapper.form_descriptor(),
        wrapper.expose_secret_bytes(),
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

pub(super) fn map_store_error(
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
    let disposition = err.disposition();
    let member_source = Box::new(LifecycleSubstituteMemberError::IdempotencyStore(Box::new(
        err,
    )));
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => {
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    member_source,
                    unconsumed_authorization: fresh_unconsumed_auth,
                },
            })
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    member_source,
                    unconsumed_authorization: fresh_unconsumed_auth,
                },
            })
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyMemberSource {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                    member_source,
                },
            })
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyMemberSource {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    member_source,
                },
            })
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
                        spec: LifecycleErrorSpec::PostCustodyMemberSource {
                            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                            member_source: Box::new(
                                LifecycleSubstituteMemberError::ProductReceipt {
                                    slot: LifecycleReceiptSlot::Outcome,
                                    source: LifecycleDeclarationError::EmptyProductEncoding,
                                },
                            ),
                        },
                    },
                )));
            }
        },
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PostCustodyMemberSource {
                        disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                        member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                            slot: LifecycleReceiptSlot::Outcome,
                            source: LifecycleDeclarationError::EmptyProductEncoding,
                        }),
                    },
                },
            )));
        }
    };
    LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
        slot,
        accepted_form: computed_outcome_form,
    })
    .map_err(|source| {
        Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Outcome,
                    source,
                }),
            },
        }))
    })
}
