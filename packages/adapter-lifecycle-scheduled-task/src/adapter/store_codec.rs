//! Deduplication identity, keyed input-fingerprint, and `V1` single-use authorization custody codec helpers for [`super::store`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, FencingTokenConstructorParams, InputFingerprint,
    MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleCommandView,
    LifecycleDeclarationError, LifecycleEncodingVersion, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleProductKeyedDigestParams, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_UNIT_NAME_BYTES, MIN_LIFECYCLE_UNIT_NAME_BYTES,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use super::interface::{SCHEDULED_TASK_DEDUP_PREFIX, ScheduledTaskLifecycleAdapter};

pub(super) fn build_dedup_identity(
    cmd_view: &LifecycleCommandView,
) -> Result<ServiceDeduplicationIdentity, LifecycleDeclarationError> {
    let form = cmd_view.form_descriptor();
    let resource_label = format!(
        "{SCHEDULED_TASK_DEDUP_PREFIX}:{}:{}:{}:{}:{}",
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
    adapter: &ScheduledTaskLifecycleAdapter,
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

fn encode_authorization_v1(
    form: LifecycleAuthorizationFormDescriptor,
    view: &LifecycleAuthorizationView,
) -> Result<Vec<u8>, LifecycleDeclarationError> {
    let actual_form = view.form_descriptor();
    if form != actual_form {
        return Err(LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: form,
            actual_form,
        });
    }
    if view.confirmation_nonce == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES] {
        return Err(LifecycleDeclarationError::ZeroConfirmationNonce);
    }
    if view.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(LifecycleDeclarationError::ZeroTimestamp);
    }
    let raw_unit = view.service_unit_id.as_bytes();
    let unit_len =
        u8::try_from(raw_unit.len()).map_err(|_| LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw_unit.len(),
        })?;
    let mut padded_unit = [0_u8; MAX_LIFECYCLE_UNIT_NAME_BYTES];
    let Some((active, _)) = padded_unit.split_at_mut_checked(raw_unit.len()) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw_unit.len(),
        });
    };
    active.copy_from_slice(raw_unit);
    let principal_view = view
        .owner_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form.principal_id_form,
        })
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    let mut out = Vec::with_capacity(form.encoded_byte_length());
    out.extend_from_slice(&[
        LifecycleEncodingVersion::V1.wire_code(),
        form.authorization_kind.wire_code(),
        form.privilege_scope.wire_code(),
        form.lock_scope.wire_code(),
        form.principal_id_form.wire_code(),
        unit_len,
    ]);
    out.extend_from_slice(&padded_unit);
    match principal_view {
        PrincipalIdView::EvmBytes20(v) => out.extend_from_slice(&v.bytes),
        PrincipalIdView::ProtocolBytes64(v) => out.extend_from_slice(&v.bytes),
    }
    out.extend_from_slice(&view.confirmation_nonce);
    out.extend_from_slice(&view.minimum_fencing_token.sequence().to_be_bytes());
    out.extend_from_slice(&view.issued_at_unix_millis.to_be_bytes());
    Ok(out)
}

fn take_array<const N: usize>(
    cursor: &mut &[u8],
    expected_bytes: usize,
    actual_bytes: usize,
) -> Result<[u8; N], LifecycleDeclarationError> {
    let Some((head, rest)) = cursor.split_at_checked(N) else {
        return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes,
            actual_bytes,
        });
    };
    *cursor = rest;
    <[u8; N]>::try_from(head).map_err(|_| LifecycleDeclarationError::InvalidEncodedFrameLength {
        expected_bytes,
        actual_bytes,
    })
}

fn decode_authorization_v1(
    accepted_form: LifecycleAuthorizationFormDescriptor,
    encoding: &[u8],
) -> Result<LifecycleAuthorizationView, LifecycleDeclarationError> {
    let expected_len = accepted_form.encoded_byte_length();
    let Some(&version_byte) = encoding.first() else {
        return Err(LifecycleDeclarationError::EmptyProductEncoding);
    };
    if LifecycleEncodingVersion::try_from_wire_code(version_byte).is_err() {
        return Err(LifecycleDeclarationError::UnsupportedEncodingVersion {
            wire_code: version_byte,
        });
    }
    if encoding.len() != expected_len {
        return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes: expected_len,
            actual_bytes: encoding.len(),
        });
    }
    let mut cursor = encoding;
    let actual_len = encoding.len();
    let [
        _,
        auth_code,
        priv_code,
        lock_code,
        principal_code,
        unit_len_u8,
    ] = take_array::<6>(&mut cursor, expected_len, actual_len)?;
    let authorization_kind = LifecycleAuthorizationKind::try_from_wire_code(auth_code)?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(priv_code)?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(lock_code)?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(principal_code)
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
    let unit_slot =
        take_array::<MAX_LIFECYCLE_UNIT_NAME_BYTES>(&mut cursor, expected_len, actual_len)?;
    let unit_len = usize::from(unit_len_u8);
    if !(MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES).contains(&unit_len) {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: unit_len,
        });
    }
    let Some((active_unit, padding)) = unit_slot.split_at_checked(unit_len) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: unit_len,
        });
    };
    if padding.iter().any(|&b| b != 0_u8) {
        return Err(LifecycleDeclarationError::NonCanonicalUnitNamePadding);
    }
    let unit_text = std::str::from_utf8(active_unit).map_err(|_| {
        LifecycleDeclarationError::InvalidUnitName {
            byte_length: unit_len,
        }
    })?;
    let service_unit_id = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: unit_text.to_owned(),
    })?;
    let principal_view = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: take_array::<EVM_PRINCIPAL_ID_BYTES>(&mut cursor, expected_len, actual_len)?,
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: take_array::<BYTES64_IDENTIFIER_BYTES>(
                    &mut cursor,
                    expected_len,
                    actual_len,
                )?,
            })
        }
    };
    let owner_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: principal_id_form,
        view: principal_view,
    })
    .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    let confirmation_nonce =
        take_array::<LIFECYCLE_CONFIRMATION_NONCE_BYTES>(&mut cursor, expected_len, actual_len)?;
    if confirmation_nonce == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES] {
        return Err(LifecycleDeclarationError::ZeroConfirmationNonce);
    }
    let seq = u64::from_be_bytes(take_array::<8>(&mut cursor, expected_len, actual_len)?);
    let minimum_fencing_token =
        FencingToken::try_new(FencingTokenConstructorParams { sequence: seq })
            .map_err(LifecycleDeclarationError::IdempotencyPrimitive)?;
    let issued_at_unix_millis =
        u64::from_be_bytes(take_array::<8>(&mut cursor, expected_len, actual_len)?);
    if issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(LifecycleDeclarationError::ZeroTimestamp);
    }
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
    let view = auth.decode_receipt(LifecycleAuthorizationReceiptParams {
        accepted_form: auth_form,
        expected_command: None,
    })?;
    let encoded = encode_authorization_v1(auth_form, &view)?;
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
