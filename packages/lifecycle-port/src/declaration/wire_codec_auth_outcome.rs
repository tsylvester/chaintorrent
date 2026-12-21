//! Private canonical `V1` fixed-width wire framing encoders and decoders for authorization and outcome products in [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind};

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleDeclarationDomain,
    LifecycleEncodingVersion, LifecycleHostPlatform, LifecycleLockScope, LifecycleLockStatus,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleTargetKind, MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleOutcomeFormDescriptor,
};
use super::interface_products::{
    LifecycleAuthorizationView, LifecycleLockOutcomeView, LifecycleOutcomeView,
    LifecycleServiceOutcomeView,
};
use super::wire_codec::{
    WireCursor, check_version_header, decode_plaintext_public_root_bytes,
    encode_plaintext_public_root_product, push_principal, push_suite, push_unit_name,
};

pub(super) fn encode_authorization_v1(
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
    push_unit_name(&mut out, &view.service_unit_id)?;
    push_principal(
        &mut out,
        &view.owner_principal,
        form_descriptor.principal_id_form,
    )?;
    out.extend_from_slice(&view.confirmation_nonce);
    out.extend_from_slice(&view.minimum_fencing_token.sequence().to_be_bytes());
    out.extend_from_slice(&view.issued_at_unix_millis.to_be_bytes());
    Ok(out)
}

pub(super) fn decode_authorization_v1(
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
    let mut cursor = WireCursor::new(encoding, expected_len);
    let _version = cursor.read_u8()?;
    let authorization_kind = LifecycleAuthorizationKind::try_from_wire_code(cursor.read_u8()?)?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(cursor.read_u8()?)?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(cursor.read_u8()?)?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(cursor.read_u8()?)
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
    let service_unit_id = cursor.read_unit_name()?;
    let owner_principal = cursor.read_principal(principal_id_form)?;
    let confirmation_nonce = cursor.read_array::<LIFECYCLE_CONFIRMATION_NONCE_BYTES>()?;
    if confirmation_nonce == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES] {
        return Err(LifecycleDeclarationError::ZeroConfirmationNonce);
    }
    let minimum_fencing_token = cursor.read_fencing_token()?;
    let issued_at_unix_millis = cursor.read_u64_be()?;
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

pub(super) fn encode_outcome_v1(
    form_descriptor: LifecycleOutcomeFormDescriptor,
    view: &LifecycleOutcomeView,
) -> Result<Vec<u8>, LifecycleDeclarationError> {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(LifecycleDeclarationError::OutcomeFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    let mut out = Vec::with_capacity(form_descriptor.encoded_byte_length());
    out.push(LifecycleEncodingVersion::V1.wire_code());

    match (form_descriptor, view) {
        (
            LifecycleOutcomeFormDescriptor::LockOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                provisional,
            },
            LifecycleOutcomeView::LockOutcome(lock_view),
        ) => {
            if lock_view.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleDeclarationError::ZeroTimestamp);
            }
            out.push(LifecycleTargetKind::SingleInstanceLock.wire_code());
            out.push(host_platform.wire_code());
            out.push(privilege_scope.wire_code());
            out.push(lock_scope.wire_code());
            out.push(principal_id_form.wire_code());
            out.push(u8::from(provisional));
            out.push(lock_view.lock_status.wire_code());
            push_unit_name(&mut out, &lock_view.service_unit_id)?;
            push_principal(&mut out, &lock_view.owner_principal, principal_id_form)?;
            out.extend_from_slice(&lock_view.fencing_token.sequence().to_be_bytes());
            out.extend_from_slice(&lock_view.observed_at_unix_millis.to_be_bytes());
        }
        (
            LifecycleOutcomeFormDescriptor::ServiceOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                suite_id_form,
                binary_root_codec,
                provisional,
            },
            LifecycleOutcomeView::ServiceOutcome(svc_view),
        ) => {
            if svc_view.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleDeclarationError::ZeroTimestamp);
            }
            let root_bytes = match (
                svc_view.registration_state,
                &svc_view.active_binary_commitment,
            ) {
                (LifecycleServiceRegistrationState::NotInstalled, None) => {
                    [0_u8; MERKLE_ROOT_BYTE_LENGTH]
                }
                (LifecycleServiceRegistrationState::NotInstalled, Some(_)) => {
                    return Err(
                        LifecycleDeclarationError::NotInstalledServiceCarriesBinaryCommitment,
                    );
                }
                (
                    registration_state @ (LifecycleServiceRegistrationState::InstalledDisabled
                    | LifecycleServiceRegistrationState::InstalledEnabled
                    | LifecycleServiceRegistrationState::ProvisionalPendingFinalize),
                    None,
                ) => {
                    return Err(
                        LifecycleDeclarationError::InstalledServiceMissingBinaryCommitment {
                            registration_state,
                        },
                    );
                }
                (
                    LifecycleServiceRegistrationState::InstalledDisabled
                    | LifecycleServiceRegistrationState::InstalledEnabled
                    | LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
                    Some(binary_commitment),
                ) => decode_plaintext_public_root_bytes(binary_commitment, binary_root_codec)?,
            };
            out.push(LifecycleTargetKind::DaemonService.wire_code());
            out.push(host_platform.wire_code());
            out.push(privilege_scope.wire_code());
            out.push(lock_scope.wire_code());
            out.push(principal_id_form.wire_code());
            out.push(suite_id_form.wire_code());
            out.push(binary_root_codec.wire_code());
            out.push(u8::from(provisional));
            out.push(svc_view.registration_state.wire_code());
            out.push(svc_view.runtime_state.wire_code());
            out.push(svc_view.restart_policy.wire_code());
            push_unit_name(&mut out, &svc_view.service_unit_id)?;
            push_principal(&mut out, &svc_view.owner_principal, principal_id_form)?;
            push_suite(&mut out, &svc_view.compatibility_suite_id, suite_id_form)?;
            out.extend_from_slice(&root_bytes);
            out.extend_from_slice(&svc_view.fencing_token.sequence().to_be_bytes());
            out.extend_from_slice(&svc_view.observed_at_unix_millis.to_be_bytes());
        }
        (
            LifecycleOutcomeFormDescriptor::LockOutcome { .. },
            LifecycleOutcomeView::ServiceOutcome(_),
        )
        | (
            LifecycleOutcomeFormDescriptor::ServiceOutcome { .. },
            LifecycleOutcomeView::LockOutcome(_),
        ) => {
            return Err(LifecycleDeclarationError::OutcomeFormMismatch {
                expected_form: form_descriptor,
                actual_form,
            });
        }
    }
    Ok(out)
}

pub(super) fn decode_outcome_v1(
    accepted_form: LifecycleOutcomeFormDescriptor,
    encoding: &[u8],
) -> Result<LifecycleOutcomeView, LifecycleDeclarationError> {
    let expected_len = accepted_form.encoded_byte_length();
    check_version_header(encoding, MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES, expected_len)?;
    let mut cursor = WireCursor::new(encoding, expected_len);
    let _version = cursor.read_u8()?;
    let target_kind = LifecycleTargetKind::try_from_wire_code(cursor.read_u8()?)?;
    let host_platform = LifecycleHostPlatform::try_from_wire_code(cursor.read_u8()?)?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(cursor.read_u8()?)?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(cursor.read_u8()?)?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;

    match accepted_form {
        LifecycleOutcomeFormDescriptor::LockOutcome { .. } => {
            if target_kind != LifecycleTargetKind::SingleInstanceLock {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::TargetKind,
                    wire_code: target_kind.wire_code(),
                });
            }
            let provisional = cursor.read_bool()?;
            let decoded_form = LifecycleOutcomeFormDescriptor::LockOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                provisional,
            };
            if decoded_form != accepted_form {
                return Err(LifecycleDeclarationError::OutcomeFormMismatch {
                    expected_form: accepted_form,
                    actual_form: decoded_form,
                });
            }
            let lock_status = LifecycleLockStatus::try_from_wire_code(cursor.read_u8()?)?;
            let service_unit_id = cursor.read_unit_name()?;
            let owner_principal = cursor.read_principal(principal_id_form)?;
            let fencing_token = cursor.read_fencing_token()?;
            let observed_at_unix_millis = cursor.read_u64_be()?;
            if observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleDeclarationError::ZeroTimestamp);
            }
            Ok(LifecycleOutcomeView::LockOutcome(
                LifecycleLockOutcomeView {
                    host_platform,
                    privilege_scope,
                    lock_scope,
                    provisional,
                    owner_principal,
                    service_unit_id,
                    lock_status,
                    fencing_token,
                    observed_at_unix_millis,
                },
            ))
        }
        LifecycleOutcomeFormDescriptor::ServiceOutcome { .. } => {
            if target_kind != LifecycleTargetKind::DaemonService {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::TargetKind,
                    wire_code: target_kind.wire_code(),
                });
            }
            let suite_id_form =
                CompatibilitySuiteIdFormDescriptor::try_from_wire_code(cursor.read_u8()?)
                    .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
            let binary_root_codec = MerkleCodecKind::try_from_wire_code(cursor.read_u8()?)
                .map_err(LifecycleDeclarationError::MerkleCommitment)?;
            let provisional = cursor.read_bool()?;
            let decoded_form = LifecycleOutcomeFormDescriptor::ServiceOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                suite_id_form,
                binary_root_codec,
                provisional,
            };
            if decoded_form != accepted_form {
                return Err(LifecycleDeclarationError::OutcomeFormMismatch {
                    expected_form: accepted_form,
                    actual_form: decoded_form,
                });
            }
            let registration_state =
                LifecycleServiceRegistrationState::try_from_wire_code(cursor.read_u8()?)?;
            let runtime_state =
                LifecycleServiceRuntimeState::try_from_wire_code(cursor.read_u8()?)?;
            let restart_policy = LifecycleRestartPolicy::try_from_wire_code(cursor.read_u8()?)?;
            let service_unit_id = cursor.read_unit_name()?;
            let owner_principal = cursor.read_principal(principal_id_form)?;
            let compatibility_suite_id = cursor.read_suite(suite_id_form)?;
            let root_bytes = cursor.read_array::<MERKLE_ROOT_BYTE_LENGTH>()?;
            let active_binary_commitment = match registration_state {
                LifecycleServiceRegistrationState::NotInstalled => {
                    if root_bytes != [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                        return Err(
                            LifecycleDeclarationError::NotInstalledServiceCarriesBinaryCommitment,
                        );
                    }
                    None
                }
                LifecycleServiceRegistrationState::InstalledDisabled
                | LifecycleServiceRegistrationState::InstalledEnabled
                | LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                    if root_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                        return Err(
                            LifecycleDeclarationError::InstalledServiceMissingBinaryCommitment {
                                registration_state,
                            },
                        );
                    }
                    Some(encode_plaintext_public_root_product(
                        root_bytes,
                        binary_root_codec,
                    )?)
                }
            };
            let fencing_token = cursor.read_fencing_token()?;
            let observed_at_unix_millis = cursor.read_u64_be()?;
            if observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleDeclarationError::ZeroTimestamp);
            }
            Ok(LifecycleOutcomeView::ServiceOutcome(
                LifecycleServiceOutcomeView {
                    host_platform,
                    privilege_scope,
                    lock_scope,
                    provisional,
                    owner_principal,
                    service_unit_id,
                    compatibility_suite_id,
                    binary_root_codec,
                    registration_state,
                    runtime_state,
                    restart_policy,
                    active_binary_commitment,
                    fencing_token,
                    observed_at_unix_millis,
                },
            ))
        }
    }
}
