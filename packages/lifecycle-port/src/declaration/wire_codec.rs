//! Private canonical `V1` fixed-width wire cursor and command framing helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, FencingTokenConstructorParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRoot, MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use super::interface::{
    LifecycleDeclarationDomain, LifecycleEncodingVersion, LifecycleHostPlatform,
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    LifecycleTargetKind, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MAX_LIFECYCLE_UNIT_NAME_BYTES, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_UNIT_NAME_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleCommandFormDescriptor, LifecycleUnitName, LifecycleUnitNameConstructorParams,
};
use super::interface_products::{
    LifecycleCommandView, LifecycleLockCommandView, LifecycleServiceCommandView,
};

pub(super) struct WireCursor<'a> {
    remaining: &'a [u8],
    expected_total: usize,
    actual_total: usize,
}

impl<'a> WireCursor<'a> {
    pub(super) fn new(slice: &'a [u8], expected_total: usize) -> Self {
        Self {
            remaining: slice,
            expected_total,
            actual_total: slice.len(),
        }
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, LifecycleDeclarationError> {
        let Some((&byte, rest)) = self.remaining.split_first() else {
            return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            });
        };
        self.remaining = rest;
        Ok(byte)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], LifecycleDeclarationError> {
        let Some((head, rest)) = self.remaining.split_at_checked(len) else {
            return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            });
        };
        self.remaining = rest;
        Ok(head)
    }

    pub(super) fn read_array<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], LifecycleDeclarationError> {
        let slice = self.read_slice(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| {
            LifecycleDeclarationError::InvalidEncodedFrameLength {
                expected_bytes: self.expected_total,
                actual_bytes: self.actual_total,
            }
        })
    }

    pub(super) fn read_u64_be(&mut self) -> Result<u64, LifecycleDeclarationError> {
        let bytes = self.read_array::<8>()?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(super) fn read_bool(&mut self) -> Result<bool, LifecycleDeclarationError> {
        match self.read_u8()? {
            0_u8 => Ok(false),
            1_u8 => Ok(true),
            byte => Err(LifecycleDeclarationError::NonCanonicalBooleanByte { byte }),
        }
    }

    pub(super) fn read_unit_name(
        &mut self,
    ) -> Result<LifecycleUnitName, LifecycleDeclarationError> {
        let len_u8 = self.read_u8()?;
        let name_len = usize::from(len_u8);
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

    pub(super) fn read_principal(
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

    pub(super) fn read_suite(
        &mut self,
        form: CompatibilitySuiteIdFormDescriptor,
    ) -> Result<CompatibilitySuiteId, LifecycleDeclarationError> {
        let bytes = self.read_array::<BYTES64_IDENTIFIER_BYTES>()?;
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: form,
            view: CompatibilitySuiteIdView { bytes },
        })
        .map_err(LifecycleDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_fencing_token(&mut self) -> Result<FencingToken, LifecycleDeclarationError> {
        let sequence = self.read_u64_be()?;
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .map_err(LifecycleDeclarationError::IdempotencyPrimitive)
    }
}

pub(super) fn push_unit_name(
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

pub(super) fn push_principal(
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

pub(super) fn push_suite(
    out: &mut Vec<u8>,
    suite: &CompatibilitySuiteId,
    form: CompatibilitySuiteIdFormDescriptor,
) -> Result<(), LifecycleDeclarationError> {
    let view = suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: form,
        })
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
    out.extend_from_slice(&view.bytes);
    Ok(())
}

pub(super) fn decode_plaintext_public_root_bytes(
    product: &MerkleRootProduct,
    expected_codec: MerkleCodecKind,
) -> Result<[u8; MERKLE_ROOT_BYTE_LENGTH], LifecycleDeclarationError> {
    let actual_form = product.form();
    match actual_form {
        MerkleRootForm::PlaintextPublic { codec_kind } if codec_kind == expected_codec => {}
        other @ (MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. }) => {
            return Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                actual_form: other,
            });
        }
    }
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic {
                codec_kind: expected_codec,
            },
        })
        .map_err(LifecycleDeclarationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => Ok(root.to_bytes()),
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm { actual_form })
        }
    }
}

pub(super) fn encode_plaintext_public_root_product(
    bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, LifecycleDeclarationError> {
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes,
    })
    .map_err(LifecycleDeclarationError::MerkleCommitment)?;
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic { root },
    })
    .map_err(LifecycleDeclarationError::MerkleCommitment)
}

pub(super) fn check_version_header(
    encoding: &[u8],
    max_bytes: usize,
    expected_bytes: usize,
) -> Result<(), LifecycleDeclarationError> {
    if encoding.is_empty() {
        return Err(LifecycleDeclarationError::EmptyProductEncoding);
    }
    if encoding.len() > max_bytes {
        return Err(LifecycleDeclarationError::EncodedFrameExceedsMaximum {
            actual_bytes: encoding.len(),
            max_bytes,
        });
    }
    let Some(&version_byte) = encoding.first() else {
        return Err(LifecycleDeclarationError::EmptyProductEncoding);
    };
    if LifecycleEncodingVersion::try_from_wire_code(version_byte).is_err() {
        return Err(LifecycleDeclarationError::UnsupportedEncodingVersion {
            wire_code: version_byte,
        });
    }
    if encoding.len() != expected_bytes {
        return Err(LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes,
            actual_bytes: encoding.len(),
        });
    }
    Ok(())
}

pub(super) fn encode_command_v1(
    form_descriptor: LifecycleCommandFormDescriptor,
    view: &LifecycleCommandView,
) -> Result<Vec<u8>, LifecycleDeclarationError> {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(LifecycleDeclarationError::CommandFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    let expected_len = form_descriptor.encoded_byte_length();
    let mut out = Vec::with_capacity(expected_len);
    out.push(LifecycleEncodingVersion::V1.wire_code());

    match (form_descriptor, view) {
        (
            LifecycleCommandFormDescriptor::SingleInstanceLock {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
            },
            LifecycleCommandView::SingleInstanceLock(lock_view),
        ) => {
            if lock_view.operation.target_kind() != LifecycleTargetKind::SingleInstanceLock {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::OperationKind,
                    wire_code: lock_view.operation.wire_code(),
                });
            }
            if !(MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS)
                .contains(&lock_view.lease_ttl_millis)
            {
                return Err(LifecycleDeclarationError::LeaseTtlOutOfBounds {
                    lease_ttl_millis: lock_view.lease_ttl_millis,
                });
            }
            out.push(lock_view.operation.wire_code());
            out.push(host_platform.wire_code());
            out.push(privilege_scope.wire_code());
            out.push(lock_scope.wire_code());
            out.push(principal_id_form.wire_code());
            push_unit_name(&mut out, &lock_view.service_unit_id)?;
            push_principal(&mut out, &lock_view.owner_principal, principal_id_form)?;
            out.extend_from_slice(&lock_view.fencing_token.sequence().to_be_bytes());
            out.extend_from_slice(&lock_view.lease_ttl_millis.to_be_bytes());
        }
        (
            LifecycleCommandFormDescriptor::DaemonService {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                suite_id_form,
                binary_root_codec,
            },
            LifecycleCommandView::DaemonService(svc_view),
        ) => {
            if svc_view.operation.target_kind() != LifecycleTargetKind::DaemonService {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::OperationKind,
                    wire_code: svc_view.operation.wire_code(),
                });
            }
            let root_bytes =
                decode_plaintext_public_root_bytes(&svc_view.binary_commitment, binary_root_codec)?;
            if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
                .contains(&svc_view.operation_deadline_millis)
            {
                return Err(LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                    operation_deadline_millis: svc_view.operation_deadline_millis,
                });
            }
            out.push(svc_view.operation.wire_code());
            out.push(host_platform.wire_code());
            out.push(privilege_scope.wire_code());
            out.push(lock_scope.wire_code());
            out.push(principal_id_form.wire_code());
            out.push(suite_id_form.wire_code());
            out.push(binary_root_codec.wire_code());
            out.push(svc_view.restart_policy.wire_code());
            out.push(u8::from(svc_view.enable_on_boot));
            push_unit_name(&mut out, &svc_view.service_unit_id)?;
            push_principal(&mut out, &svc_view.owner_principal, principal_id_form)?;
            push_suite(&mut out, &svc_view.compatibility_suite_id, suite_id_form)?;
            out.extend_from_slice(&root_bytes);
            out.extend_from_slice(&svc_view.fencing_token.sequence().to_be_bytes());
            out.extend_from_slice(&svc_view.operation_deadline_millis.to_be_bytes());
        }
        (
            LifecycleCommandFormDescriptor::SingleInstanceLock { .. },
            LifecycleCommandView::DaemonService(_),
        )
        | (
            LifecycleCommandFormDescriptor::DaemonService { .. },
            LifecycleCommandView::SingleInstanceLock(_),
        ) => {
            return Err(LifecycleDeclarationError::CommandFormMismatch {
                expected_form: form_descriptor,
                actual_form,
            });
        }
    }
    Ok(out)
}

pub(super) fn decode_command_v1(
    accepted_form: LifecycleCommandFormDescriptor,
    encoding: &[u8],
) -> Result<LifecycleCommandView, LifecycleDeclarationError> {
    let expected_len = accepted_form.encoded_byte_length();
    check_version_header(encoding, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, expected_len)?;
    let mut cursor = WireCursor::new(encoding, expected_len);
    let _version = cursor.read_u8()?;
    let operation = LifecycleOperationKind::try_from_wire_code(cursor.read_u8()?)?;
    let host_platform = LifecycleHostPlatform::try_from_wire_code(cursor.read_u8()?)?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(cursor.read_u8()?)?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(cursor.read_u8()?)?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(LifecycleDeclarationError::DeploymentIdentity)?;

    match accepted_form {
        LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => {
            if operation.target_kind() != LifecycleTargetKind::SingleInstanceLock {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::OperationKind,
                    wire_code: operation.wire_code(),
                });
            }
            let decoded_form = LifecycleCommandFormDescriptor::SingleInstanceLock {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
            };
            if decoded_form != accepted_form {
                return Err(LifecycleDeclarationError::CommandFormMismatch {
                    expected_form: accepted_form,
                    actual_form: decoded_form,
                });
            }
            let service_unit_id = cursor.read_unit_name()?;
            let owner_principal = cursor.read_principal(principal_id_form)?;
            let fencing_token = cursor.read_fencing_token()?;
            let lease_ttl_millis = cursor.read_u64_be()?;
            if !(MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS)
                .contains(&lease_ttl_millis)
            {
                return Err(LifecycleDeclarationError::LeaseTtlOutOfBounds { lease_ttl_millis });
            }
            Ok(LifecycleCommandView::SingleInstanceLock(
                LifecycleLockCommandView {
                    operation,
                    host_platform,
                    privilege_scope,
                    lock_scope,
                    owner_principal,
                    service_unit_id,
                    fencing_token,
                    lease_ttl_millis,
                },
            ))
        }
        LifecycleCommandFormDescriptor::DaemonService { .. } => {
            if operation.target_kind() != LifecycleTargetKind::DaemonService {
                return Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: LifecycleDeclarationDomain::OperationKind,
                    wire_code: operation.wire_code(),
                });
            }
            let suite_id_form =
                CompatibilitySuiteIdFormDescriptor::try_from_wire_code(cursor.read_u8()?)
                    .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
            let binary_root_codec = MerkleCodecKind::try_from_wire_code(cursor.read_u8()?)
                .map_err(LifecycleDeclarationError::MerkleCommitment)?;
            let decoded_form = LifecycleCommandFormDescriptor::DaemonService {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                suite_id_form,
                binary_root_codec,
            };
            if decoded_form != accepted_form {
                return Err(LifecycleDeclarationError::CommandFormMismatch {
                    expected_form: accepted_form,
                    actual_form: decoded_form,
                });
            }
            let restart_policy = LifecycleRestartPolicy::try_from_wire_code(cursor.read_u8()?)?;
            let enable_on_boot = cursor.read_bool()?;
            let service_unit_id = cursor.read_unit_name()?;
            let owner_principal = cursor.read_principal(principal_id_form)?;
            let compatibility_suite_id = cursor.read_suite(suite_id_form)?;
            let root_bytes = cursor.read_array::<MERKLE_ROOT_BYTE_LENGTH>()?;
            let binary_commitment =
                encode_plaintext_public_root_product(root_bytes, binary_root_codec)?;
            let fencing_token = cursor.read_fencing_token()?;
            let operation_deadline_millis = cursor.read_u64_be()?;
            if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
                .contains(&operation_deadline_millis)
            {
                return Err(LifecycleDeclarationError::OperationDeadlineOutOfBounds {
                    operation_deadline_millis,
                });
            }
            Ok(LifecycleCommandView::DaemonService(
                LifecycleServiceCommandView {
                    operation,
                    host_platform,
                    privilege_scope,
                    lock_scope,
                    owner_principal,
                    service_unit_id,
                    compatibility_suite_id,
                    binary_commitment,
                    restart_policy,
                    enable_on_boot,
                    fencing_token,
                    operation_deadline_millis,
                },
            ))
        }
    }
}
