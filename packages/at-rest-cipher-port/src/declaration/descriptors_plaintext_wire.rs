//! Fixed `10`-byte canonical wire framing (`encode_wire_bytes`, `decode_wire_bytes`) and context-policy admission (`validate_for_context_form`) for [`super::AtRestPlaintextFormDescriptor`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::descriptors_plaintext::{
    admit_public_single_use_tag, admit_secret_material_tag, admit_single_use_payload_tag,
    admit_single_use_scope_tag, secret_form_from_kind,
};
use super::interface::{
    AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestCipherDeclarationError, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestPlaintextFormAdmissionReturn, AtRestPlaintextFormDescriptor,
    AtRestPlaintextFormWireReturn, AtRestPlaintextTargetKind, InternalAdmissionReturn,
    InternalUnitReturn, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
};

fn require_zero_reserved(bytes: &[u8]) -> InternalUnitReturn {
    for &b in bytes {
        if b != 0_u8 {
            return Err(
                AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { reason_byte: b },
            );
        }
    }
    Ok(())
}

fn parse_bool_flag(flag: u8) -> InternalAdmissionReturn<bool> {
    match flag {
        0_u8 => Ok(false),
        1_u8 => Ok(true),
        2_u8..=u8::MAX => {
            Err(AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { reason_byte: flag })
        }
    }
}

fn require_exact_flag(flag: u8, expected: bool) -> InternalUnitReturn {
    let actual = parse_bool_flag(flag)?;
    if actual != expected {
        return Err(
            AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { reason_byte: flag },
        );
    }
    Ok(())
}

fn decode_single_use_sub_form(
    payload_tag: u8,
    scope_tag: u8,
    material_tag: u8,
    declared_byte_length: usize,
) -> InternalAdmissionReturn<SingleUseFormDescriptor> {
    let payload_kind = admit_single_use_payload_tag(payload_tag)?;
    let scope = admit_single_use_scope_tag(scope_tag)?;
    match payload_kind {
        SingleUsePayloadKind::Secret => {
            let mat = admit_secret_material_tag(material_tag)?;
            let secret_form = secret_form_from_kind(mat, declared_byte_length);
            Ok(match scope {
                SingleUseScope::Unscoped => SingleUseFormDescriptor::Unscoped { secret_form },
                SingleUseScope::AssetScope => SingleUseFormDescriptor::AssetScoped { secret_form },
                SingleUseScope::EntitlementScope => {
                    SingleUseFormDescriptor::EntitlementScoped { secret_form }
                }
            })
        }
        SingleUsePayloadKind::Public => {
            if scope != SingleUseScope::Unscoped {
                return Err(
                    AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire {
                        reason_byte: scope_tag,
                    },
                );
            }
            let material_kind = admit_public_single_use_tag(material_tag)?;
            Ok(SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            })
        }
    }
}

impl AtRestPlaintextFormDescriptor {
    /// Encodes this descriptor into its canonical `10`-byte wire frame `[target_kind, sub_tags.., u32be(declared_len), single_use_flag]`.
    pub fn encode_wire_bytes(self) -> AtRestPlaintextFormWireReturn {
        let bounds = self.declared_plaintext_byte_bounds()?;
        let len_u32 = u32::try_from(bounds.max_bytes)
            .map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let len_be = len_u32.to_be_bytes();
        let single_use_flag = u8::from(self.is_single_use());
        let (b1, b2, b3) = match self {
            Self::SecretBuffer { secret_form } => (secret_form.material_kind().tag(), 0_u8, 0_u8),
            Self::SingleUseBuffer { single_use_form } => {
                let mat_tag = match single_use_form {
                    SingleUseFormDescriptor::Unscoped { secret_form }
                    | SingleUseFormDescriptor::AssetScoped { secret_form }
                    | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                        secret_form.material_kind().tag()
                    }
                    SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => {
                        material_kind.tag()
                    }
                };
                (
                    single_use_form.payload_kind().tag(),
                    single_use_form.scope().tag(),
                    mat_tag,
                )
            }
            Self::EnvelopeSecretKey { key_form } => (key_form.wire_code(), 0_u8, 0_u8),
            Self::IssuanceSecret { issuance_form } => (issuance_form.wire_code(), 0_u8, 0_u8),
            Self::AllocatedDeploymentId { deployment_form } => {
                (deployment_form.wire_code(), 0_u8, 0_u8)
            }
            Self::SignedIntent { intent_form } => (intent_form.wire_code(), 0_u8, 0_u8),
            Self::ClaimVoucher { voucher_form } => (voucher_form.wire_code(), 0_u8, 0_u8),
            Self::DecryptedCredential {
                credential_form, ..
            } => (credential_form.wire_code(), 0_u8, 0_u8),
            Self::ReissueWitness { witness_form } => (witness_form.wire_code(), 0_u8, 0_u8),
            Self::EncapsulatedKey {
                encapsulated_key_form,
                ..
            } => (encapsulated_key_form.wire_code(), 0_u8, 0_u8),
            Self::PieceGroupKey {
                piece_group_key_form,
                ..
            } => (piece_group_key_form.wire_code(), 0_u8, 0_u8),
            Self::WrapCoins { wrap_coins_form } => (wrap_coins_form.wire_code(), 0_u8, 0_u8),
        };
        Ok([
            self.target_kind().wire_code(),
            b1,
            b2,
            b3,
            0_u8,
            len_be[0],
            len_be[1],
            len_be[2],
            len_be[3],
            single_use_flag,
        ])
    }

    /// Decodes and validates a `10`-byte canonical [`AtRestPlaintextFormDescriptor`] wire frame.
    pub fn decode_wire_bytes(
        wire_bytes: [u8; AT_REST_PLAINTEXT_FORM_WIRE_BYTES],
    ) -> AtRestPlaintextFormAdmissionReturn {
        let target = AtRestPlaintextTargetKind::try_from_wire_code(wire_bytes[0])?;
        if wire_bytes[4] != 0_u8 {
            return Err(
                AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire {
                    reason_byte: wire_bytes[4],
                },
            );
        }
        let declared_len = usize::try_from(u32::from_be_bytes([
            wire_bytes[5],
            wire_bytes[6],
            wire_bytes[7],
            wire_bytes[8],
        ]))
        .map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let flag = wire_bytes[9];

        let decoded = match target {
            AtRestPlaintextTargetKind::SecretBuffer => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, false)?;
                let kind = admit_secret_material_tag(wire_bytes[1])?;
                Self::SecretBuffer {
                    secret_form: secret_form_from_kind(kind, declared_len),
                }
            }
            AtRestPlaintextTargetKind::SingleUseBuffer => {
                require_exact_flag(flag, true)?;
                Self::SingleUseBuffer {
                    single_use_form: decode_single_use_sub_form(
                        wire_bytes[1],
                        wire_bytes[2],
                        wire_bytes[3],
                        declared_len,
                    )?,
                }
            }
            AtRestPlaintextTargetKind::EnvelopeSecretKey => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, false)?;
                let key_form = EnvelopeSecretKeyFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
                Self::EnvelopeSecretKey { key_form }
            }
            AtRestPlaintextTargetKind::IssuanceSecret => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let issuance_form = IssuanceSecretFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::CredentialForms)?;
                Self::IssuanceSecret { issuance_form }
            }
            AtRestPlaintextTargetKind::AllocatedDeploymentId => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let deployment_form = DeploymentIdFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
                Self::AllocatedDeploymentId { deployment_form }
            }
            AtRestPlaintextTargetKind::SignedIntent => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let intent_form = SignedIntentFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
                Self::SignedIntent { intent_form }
            }
            AtRestPlaintextTargetKind::ClaimVoucher => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let voucher_form = ClaimVoucherFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
                Self::ClaimVoucher { voucher_form }
            }
            AtRestPlaintextTargetKind::DecryptedCredential => {
                require_zero_reserved(&wire_bytes[2..5])?;
                let single_use = parse_bool_flag(flag)?;
                let credential_form =
                    CredentialProductFormDescriptor::try_from_wire_code(wire_bytes[1])
                        .map_err(AtRestCipherDeclarationError::CredentialForms)?;
                Self::DecryptedCredential {
                    credential_form,
                    single_use,
                }
            }
            AtRestPlaintextTargetKind::ReissueWitness => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let witness_form = ReissueWitnessFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::CredentialForms)?;
                Self::ReissueWitness { witness_form }
            }
            AtRestPlaintextTargetKind::EncapsulatedKey => {
                require_zero_reserved(&wire_bytes[2..5])?;
                let single_use = parse_bool_flag(flag)?;
                let encapsulated_key_form =
                    EncapsulatedKeyFormDescriptor::try_from_wire_code(wire_bytes[1])
                        .map_err(AtRestCipherDeclarationError::CapsuleAndKeyForms)?;
                Self::EncapsulatedKey {
                    encapsulated_key_form,
                    single_use,
                }
            }
            AtRestPlaintextTargetKind::PieceGroupKey => {
                require_zero_reserved(&wire_bytes[2..5])?;
                let single_use = parse_bool_flag(flag)?;
                let piece_group_key_form =
                    PieceGroupKeyFormDescriptor::try_from_wire_code(wire_bytes[1])
                        .map_err(AtRestCipherDeclarationError::CapsuleAndKeyForms)?;
                Self::PieceGroupKey {
                    piece_group_key_form,
                    single_use,
                }
            }
            AtRestPlaintextTargetKind::WrapCoins => {
                require_zero_reserved(&wire_bytes[2..5])?;
                require_exact_flag(flag, true)?;
                let wrap_coins_form = WrapCoinsFormDescriptor::try_from_wire_code(wire_bytes[1])
                    .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
                Self::WrapCoins { wrap_coins_form }
            }
        };

        let bounds = decoded.declared_plaintext_byte_bounds()?;
        if declared_len != bounds.max_bytes {
            if declared_len == 0 {
                return Err(AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength);
            }
            return Err(
                AtRestCipherDeclarationError::PlaintextLengthExceedsMaximum {
                    actual_bytes: declared_len,
                    max_bytes: bounds.max_bytes,
                },
            );
        }
        Ok(decoded)
    }

    /// Enforces `MemoryOnly` prohibition, `Reader` keyring role isolation, per-purpose multiplicity, and `Q17g` pairwise bounds (`CR-07`, `IW-05`).
    pub fn validate_for_context_form(
        self,
        context_form: AtRestContextFormDescriptor,
    ) -> AtRestPlaintextFormAdmissionReturn {
        let bounds = self.declared_plaintext_byte_bounds()?;
        if self.secret_custody_class() == Some(SecretCustodyClass::MemoryOnly) {
            return Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind: self.target_kind(),
                    material_kind: self.secret_material_kind(),
                },
            );
        }
        match context_form.purpose() {
            AtRestCustodyPurpose::HolderKeyring => {
                if let (Some(role), Some(material_kind)) =
                    (context_form.device_role(), self.secret_material_kind())
                    && !role.admits_secret_material_in_keyring(material_kind)
                {
                    return Err(
                        AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                            device_role: role,
                            material_kind,
                        },
                    );
                }
                match self {
                    Self::SecretBuffer { .. }
                    | Self::EnvelopeSecretKey { .. }
                    | Self::IssuanceSecret { .. } => Ok(self),
                    Self::SingleUseBuffer { .. }
                    | Self::AllocatedDeploymentId { .. }
                    | Self::SignedIntent { .. }
                    | Self::ClaimVoucher { .. }
                    | Self::DecryptedCredential { .. }
                    | Self::ReissueWitness { .. }
                    | Self::EncapsulatedKey { .. }
                    | Self::PieceGroupKey { .. }
                    | Self::WrapCoins { .. } => Err(
                        AtRestCipherDeclarationError::PlaintextTargetIncompatibleWithPurpose {
                            target_kind: self.target_kind(),
                            purpose: AtRestCustodyPurpose::HolderKeyring,
                        },
                    ),
                }
            }
            AtRestCustodyPurpose::InFlightLease => {
                if !self.is_single_use() {
                    return Err(
                        AtRestCipherDeclarationError::MultiUsePlaintextRefusedForSingleUseCustody {
                            target_kind: self.target_kind(),
                            purpose: AtRestCustodyPurpose::InFlightLease,
                        },
                    );
                }
                Ok(self)
            }
            AtRestCustodyPurpose::SettledOutcomeSlot => match context_form.outcome_custody_mode() {
                Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce) => {
                    if !self.is_single_use() {
                        return Err(
                            AtRestCipherDeclarationError::MultiUsePlaintextRefusedForSingleUseCustody {
                                target_kind: self.target_kind(),
                                purpose: AtRestCustodyPurpose::SettledOutcomeSlot,
                            },
                        );
                    }
                    Ok(self)
                }
                Some(
                    OutputSlotCustodyMode::EncryptedMultiUse
                    | OutputSlotCustodyMode::PublicMultiUse
                    | OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                )
                | None => {
                    if self.is_single_use() {
                        return Err(
                            AtRestCipherDeclarationError::SingleUsePlaintextRefusedForMultiUseSlot {
                                target_kind: self.target_kind(),
                            },
                        );
                    }
                    Ok(self)
                }
            },
            AtRestCustodyPurpose::PairwiseReaderSync => match self {
                Self::EnvelopeSecretKey { .. } => {
                    if bounds.min_bytes < MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
                        || bounds.max_bytes > MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
                    {
                        return Err(
                            AtRestCipherDeclarationError::PairwiseSyncPlaintextLengthOutOfBounds {
                                min_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                                max_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                                actual_min_bytes: bounds.min_bytes,
                                actual_max_bytes: bounds.max_bytes,
                            },
                        );
                    }
                    Ok(self)
                }
                Self::SecretBuffer { secret_form }
                    if secret_form.material_kind()
                        == SecretMaterialKind::RecipientEnvelopeSecret =>
                {
                    if bounds.min_bytes < MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
                        || bounds.max_bytes > MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
                    {
                        return Err(
                            AtRestCipherDeclarationError::PairwiseSyncPlaintextLengthOutOfBounds {
                                min_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                                max_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                                actual_min_bytes: bounds.min_bytes,
                                actual_max_bytes: bounds.max_bytes,
                            },
                        );
                    }
                    Ok(self)
                }
                Self::SecretBuffer { .. }
                | Self::SingleUseBuffer { .. }
                | Self::IssuanceSecret { .. }
                | Self::AllocatedDeploymentId { .. }
                | Self::SignedIntent { .. }
                | Self::ClaimVoucher { .. }
                | Self::DecryptedCredential { .. }
                | Self::ReissueWitness { .. }
                | Self::EncapsulatedKey { .. }
                | Self::PieceGroupKey { .. }
                | Self::WrapCoins { .. } => Err(
                    AtRestCipherDeclarationError::PairwiseSyncRefusesNonEnvelopeSecret {
                        target_kind: self.target_kind(),
                        material_kind: self.secret_material_kind(),
                    },
                ),
            },
        }
    }
}
