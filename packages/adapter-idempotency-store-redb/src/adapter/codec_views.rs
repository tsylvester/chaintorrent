//! Deterministic binary primitive, descriptor, fingerprint, deduplication, and public protocol-view framing helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, SingleUseCustodySlotForm,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::error::RedbStorageFailureKind;

use super::interface::CANONICAL_STAGE_KEY_BYTES;

pub(super) struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(super) fn take_slice(&mut self, len: usize) -> Result<&'a [u8], RedbStorageFailureKind> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(RedbStorageFailureKind::RecordFraming);
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(RedbStorageFailureKind::RecordFraming);
        };
        self.offset = end;
        Ok(slice)
    }

    pub(super) fn take_u8(&mut self) -> Result<u8, RedbStorageFailureKind> {
        self.take_slice(1)?
            .first()
            .copied()
            .ok_or(RedbStorageFailureKind::RecordFraming)
    }

    pub(super) fn take_u16(&mut self) -> Result<u16, RedbStorageFailureKind> {
        Ok(u16::from_be_bytes(self.take_fixed::<2>()?))
    }

    pub(super) fn take_u32(&mut self) -> Result<u32, RedbStorageFailureKind> {
        Ok(u32::from_be_bytes(self.take_fixed::<4>()?))
    }

    pub(super) fn take_u64(&mut self) -> Result<u64, RedbStorageFailureKind> {
        Ok(u64::from_be_bytes(self.take_fixed::<8>()?))
    }

    pub(super) fn take_usize(&mut self) -> Result<usize, RedbStorageFailureKind> {
        usize::try_from(self.take_u64()?).map_err(|_| RedbStorageFailureKind::RecordFraming)
    }

    pub(super) fn take_fixed<const N: usize>(&mut self) -> Result<[u8; N], RedbStorageFailureKind> {
        let slice = self.take_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(super) fn take_vec(&mut self) -> Result<Vec<u8>, RedbStorageFailureKind> {
        let len =
            usize::try_from(self.take_u32()?).map_err(|_| RedbStorageFailureKind::RecordFraming)?;
        Ok(self.take_slice(len)?.to_vec())
    }

    pub(super) fn take_string(&mut self) -> Result<String, RedbStorageFailureKind> {
        let bytes = self.take_vec()?;
        String::from_utf8(bytes).map_err(|_| RedbStorageFailureKind::RecordFraming)
    }

    pub(super) const fn finish(&self) -> Result<(), RedbStorageFailureKind> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(RedbStorageFailureKind::RecordFraming)
        }
    }
}

pub(super) fn push_len_prefixed(
    buf: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), RedbStorageFailureKind> {
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    buf.extend_from_slice(&len_u32.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn push_usize(buf: &mut Vec<u8>, val: usize) -> Result<(), RedbStorageFailureKind> {
    let val_u64 = u64::try_from(val).map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    buf.extend_from_slice(&val_u64.to_be_bytes());
    Ok(())
}

/// Encodes `StageIdempotencyKey` into its canonical 105-byte big-endian B-tree sort key matching `Ord`.
pub(super) fn encode_stage_key_bytes(key: StageIdempotencyKey) -> [u8; CANONICAL_STAGE_KEY_BYTES] {
    let mut out = [0_u8; CANONICAL_STAGE_KEY_BYTES];
    out[0] = key.scope_kind().tag();
    out[1..33].copy_from_slice(key.correlation_id());
    out[33..97].copy_from_slice(key.stage_identity_digest());
    out[97..105].copy_from_slice(&key.issued_at_unix_millis().to_be_bytes());
    out
}

/// Decodes a canonical 105-byte big-endian `StageIdempotencyKey` slice.
pub(super) fn decode_stage_key_bytes(
    bytes: &[u8],
) -> Result<StageIdempotencyKey, RedbStorageFailureKind> {
    let mut cursor = ByteCursor::new(bytes);
    let key = decode_stage_key_from_cursor(&mut cursor)?;
    cursor.finish()?;
    Ok(key)
}

pub(super) fn decode_stage_key_from_cursor(
    cursor: &mut ByteCursor<'_>,
) -> Result<StageIdempotencyKey, RedbStorageFailureKind> {
    let scope_kind = IdempotencyScopeKind::from_tag(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let correlation_id = cursor.take_fixed::<CORRELATION_ID_BYTE_LENGTH>()?;
    let stage_identity_digest = cursor.take_fixed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>()?;
    let issued_at_unix_millis = cursor.take_u64()?;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

pub(super) fn encode_secret_form(
    buf: &mut Vec<u8>,
    form: SecretFormDescriptor,
) -> Result<(), RedbStorageFailureKind> {
    buf.push(form.material_kind().tag());
    push_usize(buf, form.declared_byte_length())
}

pub(super) fn decode_secret_form(
    cursor: &mut ByteCursor<'_>,
) -> Result<SecretFormDescriptor, RedbStorageFailureKind> {
    let tag = cursor.take_u8()?;
    let kind = SecretMaterialKind::ALL
        .into_iter()
        .find(|candidate| candidate.tag() == tag)
        .ok_or(RedbStorageFailureKind::RecordFraming)?;
    let declared_byte_length = cursor.take_usize()?;
    Ok(match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    })
}

pub(super) fn encode_single_use_form(
    buf: &mut Vec<u8>,
    form: SingleUseFormDescriptor,
) -> Result<(), RedbStorageFailureKind> {
    match form {
        SingleUseFormDescriptor::Unscoped { secret_form } => {
            buf.push(1_u8);
            encode_secret_form(buf, secret_form)
        }
        SingleUseFormDescriptor::AssetScoped { secret_form } => {
            buf.push(2_u8);
            encode_secret_form(buf, secret_form)
        }
        SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            buf.push(3_u8);
            encode_secret_form(buf, secret_form)
        }
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        } => {
            buf.push(4_u8);
            buf.push(material_kind.tag());
            push_usize(buf, declared_byte_length)
        }
    }
}

pub(super) fn decode_single_use_form(
    cursor: &mut ByteCursor<'_>,
) -> Result<SingleUseFormDescriptor, RedbStorageFailureKind> {
    match cursor.take_u8()? {
        1_u8 => Ok(SingleUseFormDescriptor::Unscoped {
            secret_form: decode_secret_form(cursor)?,
        }),
        2_u8 => Ok(SingleUseFormDescriptor::AssetScoped {
            secret_form: decode_secret_form(cursor)?,
        }),
        3_u8 => Ok(SingleUseFormDescriptor::EntitlementScoped {
            secret_form: decode_secret_form(cursor)?,
        }),
        4_u8 => {
            let tag = cursor.take_u8()?;
            let material_kind = PublicSingleUseMaterialKind::ALL
                .into_iter()
                .find(|candidate| candidate.tag() == tag)
                .ok_or(RedbStorageFailureKind::RecordFraming)?;
            let declared_byte_length = cursor.take_usize()?;
            Ok(SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            })
        }
        _ => Err(RedbStorageFailureKind::RecordFraming),
    }
}

pub(super) fn encode_custody_slot_form(
    buf: &mut Vec<u8>,
    form: SingleUseCustodySlotForm,
) -> Result<(), RedbStorageFailureKind> {
    match form {
        SingleUseCustodySlotForm::RawWrapper(su) => {
            buf.push(1_u8);
            encode_single_use_form(buf, su)
        }
        SingleUseCustodySlotForm::DeploymentAllocation(df) => {
            buf.push(2_u8);
            buf.push(df.wire_code());
            Ok(())
        }
        SingleUseCustodySlotForm::IssuanceSecret(isf) => {
            buf.push(3_u8);
            buf.push(isf.wire_code());
            Ok(())
        }
        SingleUseCustodySlotForm::SignedIntent(sif) => {
            buf.push(4_u8);
            buf.push(sif.wire_code());
            Ok(())
        }
        SingleUseCustodySlotForm::ClaimVoucher(cvf) => {
            buf.push(5_u8);
            buf.push(cvf.wire_code());
            Ok(())
        }
    }
}

pub(super) fn decode_custody_slot_form(
    cursor: &mut ByteCursor<'_>,
) -> Result<SingleUseCustodySlotForm, RedbStorageFailureKind> {
    match cursor.take_u8()? {
        1_u8 => Ok(SingleUseCustodySlotForm::RawWrapper(
            decode_single_use_form(cursor)?,
        )),
        2_u8 => Ok(SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        )),
        3_u8 => Ok(SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        )),
        4_u8 => Ok(SingleUseCustodySlotForm::SignedIntent(
            SignedIntentFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        )),
        5_u8 => Ok(SingleUseCustodySlotForm::ClaimVoucher(
            ClaimVoucherFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        )),
        _ => Err(RedbStorageFailureKind::RecordFraming),
    }
}

pub(super) fn encode_fingerprint_record(
    buf: &mut Vec<u8>,
    record: &InputFingerprintRecord,
) -> Result<(), RedbStorageFailureKind> {
    buf.extend_from_slice(&record.composite_fingerprint().keyed_digest().bytes);
    let count =
        u16::try_from(record.slots().len()).map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    buf.extend_from_slice(&count.to_be_bytes());
    for slot in record.slots() {
        buf.extend_from_slice(&slot.slot_index().to_be_bytes());
        match slot.slot_form() {
            InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes,
            } => {
                buf.push(1_u8);
                push_usize(buf, declared_max_encoded_bytes)?;
            }
            InputFingerprintSlotForm::SecretWrapperDigest { secret_form } => {
                buf.push(2_u8);
                encode_secret_form(buf, secret_form)?;
            }
            InputFingerprintSlotForm::SingleUseWrapperDigest { single_use_form } => {
                buf.push(3_u8);
                encode_single_use_form(buf, single_use_form)?;
            }
        }
        buf.extend_from_slice(&slot.slot_digest().bytes);
    }
    Ok(())
}

pub(super) fn decode_fingerprint_record(
    cursor: &mut ByteCursor<'_>,
) -> Result<InputFingerprintRecord, RedbStorageFailureKind> {
    let composite = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: cursor.take_fixed::<KEYED_DIGEST_BYTE_LENGTH>()?,
        },
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let count = usize::from(cursor.take_u16()?);
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let slot_index = cursor.take_u16()?;
        let slot_form = match cursor.take_u8()? {
            1_u8 => InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: cursor.take_usize()?,
            },
            2_u8 => InputFingerprintSlotForm::SecretWrapperDigest {
                secret_form: decode_secret_form(cursor)?,
            },
            3_u8 => InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: decode_single_use_form(cursor)?,
            },
            _ => return Err(RedbStorageFailureKind::RecordFraming),
        };
        let slot_digest = KeyedDigest {
            bytes: cursor.take_fixed::<KEYED_DIGEST_BYTE_LENGTH>()?,
        };
        slots.push(
            InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
                slot_index,
                slot_form,
                slot_digest,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        );
    }
    InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint: composite,
        slots,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

pub(super) fn encode_output_slot_decl(
    buf: &mut Vec<u8>,
    decl: OutcomeOutputSlotDeclaration,
) -> Result<(), RedbStorageFailureKind> {
    buf.extend_from_slice(&decl.slot_index().to_be_bytes());
    buf.push(decl.custody_mode().tag());
    match decl.single_use_custody_form() {
        None => {
            buf.push(0_u8);
            Ok(())
        }
        Some(form) => {
            buf.push(1_u8);
            encode_custody_slot_form(buf, form)
        }
    }
}

pub(super) fn decode_output_slot_decl(
    cursor: &mut ByteCursor<'_>,
) -> Result<OutcomeOutputSlotDeclaration, RedbStorageFailureKind> {
    let slot_index = cursor.take_u16()?;
    let custody_mode = OutputSlotCustodyMode::from_tag(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let single_use_custody_form = match cursor.take_u8()? {
        0_u8 => None,
        1_u8 => Some(decode_custody_slot_form(cursor)?),
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
        slot_index,
        custody_mode,
        single_use_custody_form,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

pub(super) fn encode_outcome_record_form(
    buf: &mut Vec<u8>,
    form: &IdempotencyOutcomeRecordForm,
) -> Result<(), RedbStorageFailureKind> {
    buf.push(form.minimum_record_version().tag());
    match form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            buf.push(1_u8);
            let count = u16::try_from(output_slots.len())
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            buf.extend_from_slice(&count.to_be_bytes());
            for decl in output_slots {
                encode_output_slot_decl(buf, *decl)?;
            }
            Ok(())
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
            buf.push(2_u8);
            match allowed_fact_kind {
                None => buf.push(0_u8),
                Some(kind) => {
                    buf.push(1_u8);
                    buf.push(kind.tag());
                }
            }
            Ok(())
        }
    }
}

pub(super) fn decode_outcome_record_form(
    cursor: &mut ByteCursor<'_>,
) -> Result<IdempotencyOutcomeRecordForm, RedbStorageFailureKind> {
    let minimum_record_version = SettlementOutcomeRecordVersion::from_tag(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let arm_form = match cursor.take_u8()? {
        1_u8 => {
            let count = usize::from(cursor.take_u16()?);
            let mut output_slots = Vec::with_capacity(count);
            for _ in 0..count {
                output_slots.push(decode_output_slot_decl(cursor)?);
            }
            IdempotencyOutcomeArmForm::OutputProducts { output_slots }
        }
        2_u8 => {
            let allowed_fact_kind = match cursor.take_u8()? {
                0_u8 => None,
                1_u8 => Some(
                    ObservedSettlementFactKind::from_tag(cursor.take_u8()?)
                        .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
                ),
                _ => return Err(RedbStorageFailureKind::RecordFraming),
            };
            IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind }
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version,
        arm_form,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}
