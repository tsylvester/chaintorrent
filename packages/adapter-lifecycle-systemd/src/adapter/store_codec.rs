//! Private canonical `V1` fixed-width byte framing for [`SingleUseLifecycleAuthorizationProduct`](lifecycle_port::declaration::SingleUseLifecycleAuthorizationProduct) durable store custody in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationKind, LifecycleAuthorizationView, LifecycleDeclarationError,
    LifecycleEncodingVersion, LifecycleLockScope, LifecyclePrivilegeScope, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_UNIT_NAME_BYTES,
    MIN_LIFECYCLE_UNIT_NAME_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

struct AuthWireCursor<'a> {
    remaining: &'a [u8],
    expected_total: usize,
    actual_total: usize,
}

impl<'a> AuthWireCursor<'a> {
    fn new(slice: &'a [u8], expected_total: usize) -> Self {
        Self {
            remaining: slice,
            expected_total,
            actual_total: slice.len(),
        }
    }

    fn read_u8(&mut self) -> Result<u8, LifecycleDeclarationError> {
        let Some((&byte, rest)) = self.remaining.split_first() else {
            return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            });
        };
        self.remaining = rest;
        Ok(byte)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], LifecycleDeclarationError> {
        let Some((head, rest)) = self.remaining.split_at_checked(N) else {
            return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            });
        };
        self.remaining = rest;
        <[u8; N]>::try_from(head).map_err(|_| {
            LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            }
        })
    }

    fn read_u64_be(&mut self) -> Result<u64, LifecycleDeclarationError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    fn read_unit_name(&mut self) -> Result<LifecycleUnitName, LifecycleDeclarationError> {
        let name_len = usize::from(self.read_u8()?);
        let slot = self.read_array::<MAX_LIFECYCLE_UNIT_NAME_BYTES>()?;
        if !(MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES).contains(&name_len) {
            return Err(LifecycleDeclarationError::InvalidUnitName {
                byte_length: name_len,
            });
        }
        let Some((active, padding)) = slot.split_at_checked(name_len) else {
            return Err(LifecycleDeclarationError::InvalidUnitName {
                byte_length: name_len,
            });
        };
        if padding.iter().any(|&b| b != 0_u8) {
            return Err(LifecycleDeclarationError::NonCanonicalUnitNamePadding);
        }
        let text = std::str::from_utf8(active).map_err(|_| {
            LifecycleDeclarationError::InvalidUnitName {
                byte_length: name_len,
            }
        })?;
        LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
            name: text.to_owned(),
        })
    }

    fn read_principal(
        &mut self,
        form: PrincipalIdFormDescriptor,
    ) -> Result<PrincipalId, LifecycleDeclarationError> {
        match form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                let bytes = self.read_array::<EVM_PRINCIPAL_ID_BYTES>()?;
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: form,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
                })
                .map_err(LifecycleDeclarationError::DeploymentIdentity)
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                let bytes = self.read_array::<BYTES64_IDENTIFIER_BYTES>()?;
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: form,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
                })
                .map_err(LifecycleDeclarationError::DeploymentIdentity)
            }
        }
    }

    fn read_fencing_token(&mut self) -> Result<FencingToken, LifecycleDeclarationError> {
        let sequence = self.read_u64_be()?;
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .map_err(LifecycleDeclarationError::IdempotencyPrimitive)
    }
}

fn push_unit_name(
    out: &mut Vec<u8>,
    unit_name: &LifecycleUnitName,
) -> Result<(), LifecycleDeclarationError> {
    let raw = unit_name.as_bytes();
    let len_u8 =
        u8::try_from(raw.len()).map_err(|_| LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw.len(),
        })?;
    out.push(len_u8);
    let mut padded = [0_u8; MAX_LIFECYCLE_UNIT_NAME_BYTES];
    let Some((active, _)) = padded.split_at_mut_checked(raw.len()) else {
        return Err(LifecycleDeclarationError::InvalidUnitName {
            byte_length: raw.len(),
        });
    };
    active.copy_from_slice(raw);
    out.extend_from_slice(&padded);
    Ok(())
}

fn push_principal(
    out: &mut Vec<u8>,
    principal: &PrincipalId,
    form: PrincipalIdFormDescriptor,
) -> Result<(), LifecycleDeclarationError> {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form,
        })
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    match view {
        PrincipalIdView::EvmBytes20(v) => out.extend_from_slice(&v.bytes),
        PrincipalIdView::ProtocolBytes64(v) => out.extend_from_slice(&v.bytes),
    }
    Ok(())
}

/// Encodes a validated [`LifecycleAuthorizationView`] into canonical `V1` fixed-width bytes matching [`lifecycle_port::declaration`].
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

/// Decodes canonical `V1` fixed-width authorization bytes into a validated [`LifecycleAuthorizationView`].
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
    let mut cursor = AuthWireCursor::new(encoding, expected_len);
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
