//! Deterministic `V1` big-endian binary cursor, [`super::AtRestContextView::form_descriptor`], and [`super::AtRestAssociatedDataContext`] encoder, receipt decoder, `AAD` transcript framer, and `KMAC256` fingerprinter.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentView, InitialPqKeyCommitmentView, ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
    RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};

use super::interface::{
    AtRestCipherDeclarationError, AtRestContextFormDescriptor, AtRestContextView,
    DeviceCustodyRole, InternalAdmissionReturn, InternalFixedBytesReturn,
    InternalHandshakeCommitmentReturn, InternalPqCommitmentReturn, InternalPrincipalIdReturn,
    InternalSliceReturn, InternalU8Return, InternalU16Return, InternalU32Return, InternalU64Return,
    InternalUnitReturn,
};

pub(super) struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(super) fn read_slice(&mut self, len: usize) -> InternalSliceReturn<'a> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(AtRestCipherDeclarationError::TruncatedEncoding {
                expected_min_bytes: end,
                actual_bytes: self.bytes.len(),
            });
        };
        self.offset = end;
        Ok(slice)
    }

    pub(super) fn read_fixed<const N: usize>(&mut self) -> InternalFixedBytesReturn<N> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(super) fn read_u8(&mut self) -> InternalU8Return {
        let [b] = self.read_fixed::<1>()?;
        Ok(b)
    }

    pub(super) fn read_u16_be(&mut self) -> InternalU16Return {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    pub(super) fn read_u32_be(&mut self) -> InternalU32Return {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    pub(super) fn read_u64_be(&mut self) -> InternalU64Return {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }

    pub(super) fn finish_empty(self) -> InternalUnitReturn {
        if self.offset != self.bytes.len() {
            return Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
                expected_bytes: self.offset,
                actual_bytes: self.bytes.len(),
            });
        }
        Ok(())
    }
}

pub(super) fn push_principal_bytes(
    out: &mut Vec<u8>,
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalUnitReturn {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
    match view {
        PrincipalIdView::EvmBytes20(evm) => out.extend_from_slice(&evm.bytes),
        PrincipalIdView::ProtocolBytes64(pq) => out.extend_from_slice(&pq.bytes),
    }
    Ok(())
}

pub(super) fn read_principal(
    cursor: &mut ByteCursor<'_>,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalPrincipalIdReturn {
    let view = match expected_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: cursor.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?,
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::DeploymentIdentity)
}

pub(super) fn push_pq_commitment(
    out: &mut Vec<u8>,
    pq: &PqKeyCommitment,
) -> InternalAdmissionReturn<PqKeyCommitmentView> {
    let form = pq.form_descriptor();
    let view = pq
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: form,
        })
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    out.push(form.wire_code());
    match &view {
        PqKeyCommitmentView::InitialAnchor(init) => {
            out.extend_from_slice(&init.scheme_id.wire_code().to_be_bytes());
            out.extend_from_slice(&init.commitment);
        }
        PqKeyCommitmentView::RotationGuarded(rot) => {
            out.extend_from_slice(&rot.scheme_id.wire_code().to_be_bytes());
            out.extend_from_slice(&rot.previous_commitment);
            out.extend_from_slice(&rot.new_commitment);
            out.extend_from_slice(&rot.explicit_rotation_nonce.to_be_bytes());
            out.extend_from_slice(&rot.authorizing_mldsa87_public_key);
            out.extend_from_slice(&rot.mldsa87_self_signature);
        }
    }
    Ok(view)
}

pub(super) fn read_pq_commitment(cursor: &mut ByteCursor<'_>) -> InternalPqCommitmentReturn {
    let form = PqKeyCommitmentFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    let view = match form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
            PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id,
                commitment: cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
            })
        }
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let previous_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let new_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let explicit_rotation_nonce = cursor.read_u64_be()?;
            let authorizing_mldsa87_public_key =
                cursor.read_slice(ML_DSA_87_PUBLIC_KEY_BYTES)?.to_vec();
            let mldsa87_self_signature = cursor.read_slice(ML_DSA_87_SIGNATURE_BYTES)?.to_vec();
            PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
                scheme_id,
                previous_commitment,
                new_commitment,
                explicit_rotation_nonce,
                authorizing_mldsa87_public_key,
                mldsa87_self_signature,
            })
        }
    };
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::KeyCommitment)
}

pub(super) fn push_handshake_commitment(
    out: &mut Vec<u8>,
    hs: &HandshakeKeyCommitment,
) -> InternalAdmissionReturn<HandshakeKeyCommitmentView> {
    let form = hs.form_descriptor();
    let view = hs
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: form,
        })
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    out.push(form.wire_code());
    out.extend_from_slice(&view.scheme_id.wire_code().to_be_bytes());
    out.extend_from_slice(&view.commitment);
    Ok(view)
}

pub(super) fn read_handshake_commitment(
    cursor: &mut ByteCursor<'_>,
) -> InternalHandshakeCommitmentReturn {
    let form = HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
        .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
    let commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: form,
        view: HandshakeKeyCommitmentView {
            scheme_id,
            commitment,
        },
    })
    .map_err(AtRestCipherDeclarationError::KeyCommitment)
}

pub(super) fn push_idempotency_key_and_fence(
    out: &mut Vec<u8>,
    key: &StageIdempotencyKey,
    fence: FencingToken,
) -> InternalUnitReturn {
    let _ = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: key.scope_kind(),
        correlation_id: *key.correlation_id(),
        stage_identity_digest: *key.stage_identity_digest(),
        issued_at_unix_millis: key.issued_at_unix_millis(),
    })
    .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
    let _ = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: fence.sequence(),
    })
    .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
    out.push(key.scope_kind().tag());
    out.extend_from_slice(key.correlation_id());
    out.extend_from_slice(key.stage_identity_digest());
    out.extend_from_slice(&key.issued_at_unix_millis().to_be_bytes());
    out.extend_from_slice(&fence.sequence().to_be_bytes());
    Ok(())
}

pub(super) fn read_idempotency_key(
    cursor: &mut ByteCursor<'_>,
) -> InternalAdmissionReturn<StageIdempotencyKey> {
    let scope_kind = IdempotencyScopeKind::from_tag(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
    let correlation_id = cursor.read_fixed::<CORRELATION_ID_BYTE_LENGTH>()?;
    let stage_identity_digest = cursor.read_fixed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>()?;
    let issued_at_unix_millis = cursor.read_u64_be()?;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)
}

pub(super) fn read_fencing_token(
    cursor: &mut ByteCursor<'_>,
) -> InternalAdmissionReturn<FencingToken> {
    FencingToken::try_new(FencingTokenConstructorParams {
        sequence: cursor.read_u64_be()?,
    })
    .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)
}

impl AtRestContextView {
    /// Projects the closed [`AtRestContextFormDescriptor`] matching this view variant.
    #[must_use]
    pub fn form_descriptor(&self) -> AtRestContextFormDescriptor {
        match self {
            Self::HolderKeyring(v) => match (v.device_role, v.holder_principal.form_descriptor()) {
                (DeviceCustodyRole::Root, PrincipalIdFormDescriptor::EvmBytes20) => {
                    AtRestContextFormDescriptor::HolderKeyringRootEvm
                }
                (DeviceCustodyRole::Root, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                    AtRestContextFormDescriptor::HolderKeyringRootPq
                }
                (DeviceCustodyRole::Reader, PrincipalIdFormDescriptor::EvmBytes20) => {
                    AtRestContextFormDescriptor::HolderKeyringReaderEvm
                }
                (DeviceCustodyRole::Reader, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                    AtRestContextFormDescriptor::HolderKeyringReaderPq
                }
            },
            Self::InFlightLease(v) => match v.holder_principal.form_descriptor() {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    AtRestContextFormDescriptor::InFlightLeaseEvm
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    AtRestContextFormDescriptor::InFlightLeasePq
                }
            },
            Self::SettledOutcomeSlot(v) => {
                match (
                    v.custody_mode.is_single_use(),
                    v.holder_principal.form_descriptor(),
                ) {
                    (false, PrincipalIdFormDescriptor::EvmBytes20) => {
                        AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm
                    }
                    (false, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                        AtRestContextFormDescriptor::SettledOutcomeMultiUsePq
                    }
                    (true, PrincipalIdFormDescriptor::EvmBytes20) => {
                        AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm
                    }
                    (true, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                        AtRestContextFormDescriptor::SettledOutcomeSingleUsePq
                    }
                }
            }
            Self::PairwiseReaderSync(v) => {
                match (v.pairwise_algebra, v.holder_principal.form_descriptor()) {
                    (
                        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
                        PrincipalIdFormDescriptor::EvmBytes20,
                    ) => AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderEvm,
                    (
                        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
                        PrincipalIdFormDescriptor::ProtocolBytes64,
                    ) => AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
                    (
                        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                        | EnvelopeAlgebraIdentifier::ModuleLweCat5
                        | EnvelopeAlgebraIdentifier::ElGamalBls12_381
                        | EnvelopeAlgebraIdentifier::ElGamalBn254
                        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                        | EnvelopeAlgebraIdentifier::ModuleLweCat3,
                        PrincipalIdFormDescriptor::EvmBytes20,
                    ) => AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
                    (
                        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                        | EnvelopeAlgebraIdentifier::ModuleLweCat5
                        | EnvelopeAlgebraIdentifier::ElGamalBls12_381
                        | EnvelopeAlgebraIdentifier::ElGamalBn254
                        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                        | EnvelopeAlgebraIdentifier::ModuleLweCat3,
                        PrincipalIdFormDescriptor::ProtocolBytes64,
                    ) => AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq,
                }
            }
        }
    }
}
