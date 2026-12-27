//! Holder-scoped `idempotency-store-port/acceptance` setup verification, fingerprint/custody assembly, replay decoding, and store-error mapping for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, FencingTokenConstructorParams,
    IdempotencyScopeKind, InputFingerprint, SettlementOutcomeNarrowing, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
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
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleCommandView,
    LifecycleDeclarationError, LifecycleEncodingVersion, LifecycleLockScope,
    LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct,
    LifecyclePrivilegeScope, LifecycleProductKeyedDigestParams, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_UNIT_NAME_BYTES, MIN_LIFECYCLE_UNIT_NAME_BYTES,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use crate::error::{
    FromIdempotencyStoreErrorParams, LaunchdErrorContext, LaunchdLifecycleError,
    LaunchdLifecycleErrorCause, LaunchdLifecycleErrorSpec, LaunchdLifecycleErrorVerifiedParams,
    LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdLocalFailureNewParams,
    LaunchdSupervisorPhase,
};
use crate::settings::LaunchdLifecycleSettings;

use super::interface::{
    LAUNCHD_DEDUP_LABEL_PREFIX, LaunchdAdapterFingerprintConfig, LaunchdAdapterSetupError,
    LaunchdIdempotencyStoreCollaborator,
};
use super::plist_and_lock::compose_launchd_label;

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

pub(super) fn verify_idempotency_store_setup(
    store: &LaunchdIdempotencyStoreCollaborator,
) -> Result<(), LaunchdAdapterSetupError> {
    let identifier = store.call_params.identifier;
    let Some(member) = store.deps.members.get(&identifier) else {
        return Err(LaunchdAdapterSetupError::UnregisteredIdempotencyStoreMember { identifier });
    };
    if member.declaration.identifier() != identifier {
        return Err(LaunchdAdapterSetupError::UnregisteredIdempotencyStoreMember { identifier });
    }
    let expected = expected_output_slot_and_form();
    let required_slots = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
            }],
            custody_slots: Vec::new(),
            deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
            expected_outcome_form: expected.outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: expected.outcome_form.clone(),
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: expected.outcome_form,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 1_u16,
        },
    ];
    let acceptance_params = IdempotencyStoreAcceptanceParams {
        declaration: member.declaration.clone(),
        plan_params: store.call_params.plan_params.clone(),
    };
    for operation_slots in required_slots {
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            acceptance_params.clone(),
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(LaunchdAdapterSetupError::StoreComposition)?;
    }
    Ok(())
}

pub(super) fn build_dedup_identity(
    settings: &LaunchdLifecycleSettings,
    cmd_view: &LifecycleCommandView,
) -> Result<ServiceDeduplicationIdentity, LaunchdLocalFailureDetail> {
    let form = cmd_view.form_descriptor();
    let label = compose_launchd_label(settings, cmd_view.service_unit_id());
    let resource_label = format!(
        "{LAUNCHD_DEDUP_LABEL_PREFIX}:{}:{}:{}:{label}",
        form.privilege_scope().name(),
        form.lock_scope().name(),
        form.target_kind().name(),
    );
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
    )
    .map_err(|_| {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind: LaunchdLocalFailureKind::PlistSerialization,
            phase: LaunchdSupervisorPhase::CustodyLease,
            exit_code: None,
        })
    })
}

pub(super) fn build_input_fingerprint_record(
    fingerprint_config: &LaunchdAdapterFingerprintConfig,
    command: &LifecycleCommandProduct,
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> Result<(InputFingerprintRecord, Vec<InputFingerprintSlotForm>), LifecycleDeclarationError> {
    let digest_params = LifecycleProductKeyedDigestParams {
        secret: &fingerprint_config.secret,
        digest_key: fingerprint_config.digest_key.expose_secret_bytes(),
        context: fingerprint_config.context.as_slice(),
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
                    digest_key: fingerprint_config.digest_key.expose_secret_bytes(),
                    customization: LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
                    public_input_bytes: fingerprint_config.context.as_slice(),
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

fn encode_authorization_custody_bytes(
    form_descriptor: LifecycleAuthorizationFormDescriptor,
    view: &LifecycleAuthorizationView,
) -> Result<Vec<u8>, LifecycleDeclarationError> {
    let mut out = Vec::with_capacity(form_descriptor.encoded_byte_length());
    out.push(LifecycleEncodingVersion::V1.wire_code());
    out.push(form_descriptor.authorization_kind.wire_code());
    out.push(form_descriptor.privilege_scope.wire_code());
    out.push(form_descriptor.lock_scope.wire_code());
    out.push(form_descriptor.principal_id_form.wire_code());
    let unit_raw = view.service_unit_id.as_bytes();
    let unit_len =
        u8::try_from(unit_raw.len()).map_err(|_| LifecycleDeclarationError::InvalidUnitName {
            byte_length: unit_raw.len(),
        })?;
    out.push(unit_len);
    let mut padded = [0_u8; MAX_LIFECYCLE_UNIT_NAME_BYTES];
    let Some((active, _)) = padded.split_at_mut_checked(unit_raw.len()) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: unit_raw.len(),
        });
    };
    active.copy_from_slice(unit_raw);
    out.extend_from_slice(&padded);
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

fn take_fixed<const N: usize>(
    remaining: &mut &[u8],
    expected_bytes: usize,
    actual_bytes: usize,
) -> Result<[u8; N], LifecycleDeclarationError> {
    let Some((head, rest)) = remaining.split_at_checked(N) else {
        return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes,
            actual_bytes,
        });
    };
    *remaining = rest;
    <[u8; N]>::try_from(head).map_err(|_| LifecycleDeclarationError::InvalidEncodedFrameLength {
        expected_bytes,
        actual_bytes,
    })
}

fn decode_authorization_custody_bytes(
    accepted_form: LifecycleAuthorizationFormDescriptor,
    encoding: &[u8],
) -> Result<LifecycleAuthorizationView, LifecycleDeclarationError> {
    let expected_bytes = accepted_form.encoded_byte_length();
    let actual_bytes = encoding.len();
    let Some(&version_byte) = encoding.first() else {
        return Err(LifecycleDeclarationError::EmptyProductEncoding);
    };
    if LifecycleEncodingVersion::try_from_wire_code(version_byte).is_err() {
        return Err(LifecycleDeclarationError::UnsupportedEncodingVersion {
            wire_code: version_byte,
        });
    }
    if actual_bytes != expected_bytes {
        return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes,
            actual_bytes,
        });
    }
    let mut rem = encoding;
    let header = take_fixed::<6>(&mut rem, expected_bytes, actual_bytes)?;
    let authorization_kind = LifecycleAuthorizationKind::try_from_wire_code(header[1])?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(header[2])?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(header[3])?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(header[4])
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    let decoded_form = LifecycleAuthorizationFormDescriptor {
        authorization_kind,
        privilege_scope,
        lock_scope,
        principal_id_form,
    };
    if decoded_form != accepted_form {
        return Err(LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: accepted_form,
            actual_form: decoded_form,
        });
    }
    let name_len = usize::from(header[5]);
    let name_slot =
        take_fixed::<MAX_LIFECYCLE_UNIT_NAME_BYTES>(&mut rem, expected_bytes, actual_bytes)?;
    if !(MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES).contains(&name_len) {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: name_len,
        });
    }
    let Some((active, padding)) = name_slot.split_at_checked(name_len) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: name_len,
        });
    };
    if padding.iter().any(|&b| b != 0_u8) {
        return Err(LifecycleDeclarationError::NonCanonicalUnitNamePadding);
    }
    let name_text =
        std::str::from_utf8(active).map_err(|_| LifecycleDeclarationError::InvalidUnitName {
            byte_length: name_len,
        })?;
    let service_unit_id = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: name_text.to_owned(),
    })?;
    let owner_principal = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let bytes =
                take_fixed::<EVM_PRINCIPAL_ID_BYTES>(&mut rem, expected_bytes, actual_bytes)?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: principal_id_form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
            })
            .map_err(LifecycleDeclarationError::DeploymentIdentity)?
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes =
                take_fixed::<BYTES64_IDENTIFIER_BYTES>(&mut rem, expected_bytes, actual_bytes)?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: principal_id_form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .map_err(LifecycleDeclarationError::DeploymentIdentity)?
        }
    };
    let confirmation_nonce =
        take_fixed::<LIFECYCLE_CONFIRMATION_NONCE_BYTES>(&mut rem, expected_bytes, actual_bytes)?;
    let sequence = u64::from_be_bytes(take_fixed::<8>(&mut rem, expected_bytes, actual_bytes)?);
    let minimum_fencing_token = FencingToken::try_new(FencingTokenConstructorParams { sequence })
        .map_err(LifecycleDeclarationError::IdempotencyPrimitive)?;
    let issued_at_unix_millis =
        u64::from_be_bytes(take_fixed::<8>(&mut rem, expected_bytes, actual_bytes)?);
    Ok(LifecycleAuthorizationView {
        authorization_kind,
        privilege_scope,
        lock_scope,
        owner_principal,
        service_unit_id,
        confirmation_nonce,
        minimum_fencing_token,
        issued_at_unix_millis,
    })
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
    let custody_bytes = encode_authorization_custody_bytes(auth_form, &auth_view)?;
    let single_use_form = auth.single_use_form_descriptor();
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Public(custody_bytes),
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

fn reconstruct_authorization_from_wrapper(
    auth_form: LifecycleAuthorizationFormDescriptor,
    wrapper: &SingleUseWrapper,
) -> Result<SingleUseLifecycleAuthorizationProduct, LifecycleDeclarationError> {
    let bytes = wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: auth_form.single_use_form_descriptor(),
        })
        .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
    let view = decode_authorization_custody_bytes(auth_form, bytes)?;
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: auth_form,
            view,
        },
    )
}

pub(super) fn decode_settled_replay(
    replay: &SettledStageReplay,
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    match replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => {
            let Some(slot) = slots.first() else {
                return Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: LifecycleReceiptSlot::Outcome,
                            },
                            unconsumed_authorization: None,
                        },
                    },
                )));
            };
            LifecycleOutcomeProduct::decode_from_outcome_slot(
                LifecycleOutcomeDecodeFromSlotParams {
                    accepted_form: computed_outcome_form,
                    slot,
                },
            )
            .map_err(|_| {
                Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Outcome,
                        },
                        unconsumed_authorization: None,
                    },
                }))
            })
        }
        SettlementOutcomePayload::ObservedSettlement(_) => {
            if let SettlementOutcomeNarrowing::ObservedSettlement(outcome) =
                replay.outcome_record.envelope().clone().into_narrowing()
            {
                Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::ReplayedFailure {
                            disposition: LifecycleDisposition::ValueRefusal,
                            outcome,
                        },
                    },
                )))
            } else {
                Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: LifecycleReceiptSlot::Outcome,
                            },
                            unconsumed_authorization: None,
                        },
                    },
                )))
            }
        }
    }
}

pub(super) fn map_store_error_to_lifecycle_error(
    store_error: IdempotencyStoreError,
    context: LaunchdErrorContext,
    mut fresh_unconsumed_auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    let split = store_error.split_unconsumed_single_use_inputs();
    let err = split.error_without_inputs;
    if let Some(detail) = err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                        unconsumed_authorization: fresh_unconsumed_auth.take(),
                    },
                }));
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                        unconsumed_authorization: fresh_unconsumed_auth.take(),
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
    let auth_for_lift = if err.disposition().permits_single_use_recovery() {
        fresh_unconsumed_auth
    } else {
        None
    };
    Box::new(
        match LaunchdLifecycleError::try_from_idempotency_store_error(
            FromIdempotencyStoreErrorParams {
                context: context.clone(),
                error: err,
                unconsumed_authorization: auth_for_lift,
            },
        ) {
            Ok(launchd_err) => launchd_err.into_lifecycle_error(),
            Err(_) => LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
                spec: LaunchdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context,
                    cause: LaunchdLifecycleErrorCause::Local(LaunchdLocalFailureDetail::new(
                        LaunchdLocalFailureNewParams {
                            kind: LaunchdLocalFailureKind::SupervisorInvocation,
                            phase: LaunchdSupervisorPhase::CustodyLease,
                            exit_code: None,
                        },
                    )),
                },
            })
            .into_lifecycle_error(),
        },
    )
}
