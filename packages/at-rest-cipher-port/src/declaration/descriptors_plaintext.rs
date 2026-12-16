//! Closed [`super::AtRestPlaintextFormDescriptor`] projections, exact framed byte bounds, `10`-byte canonical wire serialization, and context-policy validation (`CR-07`, `IW-05`).

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_TAG_BYTES, EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface::{
    AtRestCipherDeclarationError, AtRestCipherDomain, AtRestPlaintextByteBoundsReturn,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, InternalAdmissionReturn,
    MAX_AT_REST_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES, PlaintextByteBounds,
};

pub(super) const fn secret_form_from_kind(
    kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match kind {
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
    }
}

pub(super) fn admit_secret_material_tag(tag: u8) -> InternalAdmissionReturn<SecretMaterialKind> {
    for kind in SecretMaterialKind::ALL {
        if kind.tag() == tag {
            return Ok(kind);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownWireCode {
        domain: AtRestCipherDomain::PlaintextTargetKind,
        wire_code: tag,
    })
}

pub(super) fn admit_single_use_payload_tag(
    tag: u8,
) -> InternalAdmissionReturn<SingleUsePayloadKind> {
    for kind in SingleUsePayloadKind::ALL {
        if kind.tag() == tag {
            return Ok(kind);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownWireCode {
        domain: AtRestCipherDomain::PlaintextTargetKind,
        wire_code: tag,
    })
}

pub(super) fn admit_single_use_scope_tag(tag: u8) -> InternalAdmissionReturn<SingleUseScope> {
    for scope in SingleUseScope::ALL {
        if scope.tag() == tag {
            return Ok(scope);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownWireCode {
        domain: AtRestCipherDomain::PlaintextTargetKind,
        wire_code: tag,
    })
}

pub(super) fn admit_public_single_use_tag(
    tag: u8,
) -> InternalAdmissionReturn<PublicSingleUseMaterialKind> {
    for kind in PublicSingleUseMaterialKind::ALL {
        if kind.tag() == tag {
            return Ok(kind);
        }
    }
    Err(AtRestCipherDeclarationError::UnknownWireCode {
        domain: AtRestCipherDomain::PlaintextTargetKind,
        wire_code: tag,
    })
}

fn validate_declared_buffer_length(len: usize) -> AtRestPlaintextByteBoundsReturn {
    if len < MIN_AT_REST_PLAINTEXT_BYTES {
        return Err(AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength);
    }
    if len > MAX_AT_REST_PLAINTEXT_BYTES {
        return Err(
            AtRestCipherDeclarationError::PlaintextLengthExceedsMaximum {
                actual_bytes: len,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            },
        );
    }
    Ok(PlaintextByteBounds {
        min_bytes: len,
        max_bytes: len,
    })
}

const fn exact_bounds(width: usize) -> PlaintextByteBounds {
    PlaintextByteBounds {
        min_bytes: width,
        max_bytes: width,
    }
}

impl AtRestPlaintextFormDescriptor {
    /// Projects the closed [`AtRestPlaintextTargetKind`].
    #[must_use]
    pub const fn target_kind(self) -> AtRestPlaintextTargetKind {
        match self {
            Self::SecretBuffer { .. } => AtRestPlaintextTargetKind::SecretBuffer,
            Self::SingleUseBuffer { .. } => AtRestPlaintextTargetKind::SingleUseBuffer,
            Self::EnvelopeSecretKey { .. } => AtRestPlaintextTargetKind::EnvelopeSecretKey,
            Self::IssuanceSecret { .. } => AtRestPlaintextTargetKind::IssuanceSecret,
            Self::AllocatedDeploymentId { .. } => AtRestPlaintextTargetKind::AllocatedDeploymentId,
            Self::SignedIntent { .. } => AtRestPlaintextTargetKind::SignedIntent,
            Self::ClaimVoucher { .. } => AtRestPlaintextTargetKind::ClaimVoucher,
            Self::DecryptedCredential { .. } => AtRestPlaintextTargetKind::DecryptedCredential,
            Self::ReissueWitness { .. } => AtRestPlaintextTargetKind::ReissueWitness,
            Self::EncapsulatedKey { .. } => AtRestPlaintextTargetKind::EncapsulatedKey,
            Self::PieceGroupKey { .. } => AtRestPlaintextTargetKind::PieceGroupKey,
            Self::WrapCoins { .. } => AtRestPlaintextTargetKind::WrapCoins,
        }
    }

    /// Reports whether this plaintext form carries move-only single-use custody semantics.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::SecretBuffer { .. } | Self::EnvelopeSecretKey { .. } => false,
            Self::SingleUseBuffer { .. }
            | Self::IssuanceSecret { .. }
            | Self::AllocatedDeploymentId { .. }
            | Self::SignedIntent { .. }
            | Self::ClaimVoucher { .. }
            | Self::ReissueWitness { .. }
            | Self::WrapCoins { .. } => true,
            Self::DecryptedCredential { single_use, .. }
            | Self::EncapsulatedKey { single_use, .. }
            | Self::PieceGroupKey { single_use, .. } => single_use,
        }
    }

    /// Projects the underlying [`SecretMaterialKind`], or `None` for non-secret public single-use forms.
    #[must_use]
    pub fn secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::SecretBuffer { secret_form } => Some(secret_form.material_kind()),
            Self::SingleUseBuffer { single_use_form } => single_use_form.material_kind(),
            Self::EnvelopeSecretKey { key_form } => Some(key_form.secret_material_kind()),
            Self::IssuanceSecret { .. } => Some(SecretMaterialKind::IssuanceSecret),
            Self::AllocatedDeploymentId { .. }
            | Self::SignedIntent { .. }
            | Self::ClaimVoucher { .. } => None,
            Self::DecryptedCredential { .. } => Some(SecretMaterialKind::DecryptedCredential),
            Self::ReissueWitness { .. } => Some(SecretMaterialKind::ProtocolWitness),
            Self::EncapsulatedKey { .. } => Some(SecretMaterialKind::DerivedKeyMaterial),
            Self::PieceGroupKey { .. } => Some(SecretMaterialKind::PieceGroupKey),
            Self::WrapCoins { wrap_coins_form } => match wrap_coins_form {
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
                | WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                    Some(SecretMaterialKind::EphemeralPairingSecret)
                }
                WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
                | WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal
                | WrapCoinsFormDescriptor::AlternativeDDualEntitlement
                | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => {
                    Some(SecretMaterialKind::ProtocolWitness)
                }
            },
        }
    }

    /// Projects the [`SecretCustodyClass`], or `None` for non-secret public single-use forms (`CR-07`, `IW-05`).
    #[must_use]
    pub fn secret_custody_class(self) -> Option<SecretCustodyClass> {
        match self {
            Self::SecretBuffer { secret_form } => Some(secret_form.custody_class()),
            Self::SingleUseBuffer { single_use_form } => single_use_form.custody_class(),
            Self::EnvelopeSecretKey { key_form } => Some(key_form.custody_class()),
            Self::IssuanceSecret { .. } => Some(SecretCustodyClass::CustodyProtected),
            Self::AllocatedDeploymentId { .. }
            | Self::SignedIntent { .. }
            | Self::ClaimVoucher { .. } => None,
            Self::DecryptedCredential { .. }
            | Self::ReissueWitness { .. }
            | Self::EncapsulatedKey { .. }
            | Self::PieceGroupKey { .. }
            | Self::WrapCoins { .. } => Some(SecretCustodyClass::MemoryOnly),
        }
    }

    /// Computes exact `[min_bytes, max_bytes]` staged custody plaintext bounds from this descriptor alone.
    pub fn declared_plaintext_byte_bounds(self) -> AtRestPlaintextByteBoundsReturn {
        match self {
            Self::SecretBuffer { secret_form } => {
                validate_declared_buffer_length(secret_form.declared_byte_length())
            }
            Self::SingleUseBuffer { single_use_form } => {
                validate_declared_buffer_length(single_use_form.declared_byte_length())
            }
            Self::AllocatedDeploymentId { deployment_form } => match deployment_form {
                DeploymentIdFormDescriptor::CanonicalBytes64 => {
                    Ok(exact_bounds(BYTES64_IDENTIFIER_BYTES))
                }
            },
            Self::EnvelopeSecretKey { key_form } => Ok(match key_form {
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
                | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => PlaintextByteBounds {
                    min_bytes: 325,
                    max_bytes: 24_645,
                },
                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
                | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => exact_bounds(129),
                EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => PlaintextByteBounds {
                    min_bytes: 389,
                    max_bytes: 24_709,
                },
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => exact_bounds(3_236),
                EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
                    exact_bounds(3_284)
                }
            }),
            Self::IssuanceSecret { issuance_form } => Ok(match issuance_form {
                IssuanceSecretFormDescriptor::C12MpCat5Asset
                | IssuanceSecretFormDescriptor::C12MpCat3Asset => PlaintextByteBounds {
                    min_bytes: 1_093,
                    max_bytes: 262_213,
                },
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => exact_bounds(97),
                IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => PlaintextByteBounds {
                    min_bytes: 1_125,
                    max_bytes: 262_245,
                },
            }),
            Self::SignedIntent { intent_form } => Ok(match intent_form {
                SignedIntentFormDescriptor::EvmEip712 => PlaintextByteBounds {
                    min_bytes: 269,
                    max_bytes: 1_577_799,
                },
                SignedIntentFormDescriptor::PqNativeMlDsa87 => PlaintextByteBounds {
                    min_bytes: 4_916,
                    max_bytes: 1_577_779,
                },
            }),
            Self::ClaimVoucher { voucher_form } => Ok(match voucher_form {
                ClaimVoucherFormDescriptor::BaseDualSigned => PlaintextByteBounds {
                    min_bytes: 5_222,
                    max_bytes: 5_262,
                },
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => exact_bounds(5_112),
            }),
            Self::DecryptedCredential {
                credential_form, ..
            } => Ok(match credential_form {
                CredentialProductFormDescriptor::C12MpCat5Asset
                | CredentialProductFormDescriptor::C12MpCat3Asset => PlaintextByteBounds {
                    min_bytes: 4_165,
                    max_bytes: 131_141,
                },
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
                | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => {
                    exact_bounds(449)
                }
                CredentialProductFormDescriptor::BonehBoyenBn254Asset
                | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => exact_bounds(257),
                CredentialProductFormDescriptor::AlternativeDDualEntitlement => {
                    PlaintextByteBounds {
                        min_bytes: 4_549,
                        max_bytes: 131_525,
                    }
                }
            }),
            Self::ReissueWitness { witness_form } => Ok(match witness_form {
                ReissueWitnessFormDescriptor::C12MpCat5AssetMint
                | ReissueWitnessFormDescriptor::C12MpCat3AssetMint => PlaintextByteBounds {
                    min_bytes: 4_165,
                    max_bytes: 131_141,
                },
                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
                | ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => PlaintextByteBounds {
                    min_bytes: 4_425,
                    max_bytes: 135_241,
                },
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
                | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
                | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
                | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => exact_bounds(129),
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
                | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
                | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
                | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
                    exact_bounds(97)
                }
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
                    PlaintextByteBounds {
                        min_bytes: 4_229,
                        max_bytes: 131_205,
                    }
                }
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
                    PlaintextByteBounds {
                        min_bytes: 4_457,
                        max_bytes: 135_273,
                    }
                }
            }),
            Self::EncapsulatedKey {
                encapsulated_key_form,
                ..
            } => Ok(match encapsulated_key_form {
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                | EncapsulatedKeyFormDescriptor::C12MpCat3Asset
                | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => exact_bounds(129),
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement => {
                    exact_bounds(641)
                }
                EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => exact_bounds(449),
            }),
            Self::PieceGroupKey {
                piece_group_key_form,
                ..
            } => match piece_group_key_form {
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
                | PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo => Ok(exact_bounds(106)),
            },
            Self::WrapCoins { wrap_coins_form } => Ok(match wrap_coins_form {
                WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
                | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => PlaintextByteBounds {
                    min_bytes: 325,
                    max_bytes: 65_605,
                },
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
                | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => exact_bounds(129),
                WrapCoinsFormDescriptor::AlternativeDDualEntitlement => PlaintextByteBounds {
                    min_bytes: 389,
                    max_bytes: 65_669,
                },
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => exact_bounds(97),
                WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => exact_bounds(145),
            }),
        }
    }

    /// Computes `[min_bytes, max_bytes]` `ciphertext || tag` bounds via checked `checked_add(AES_256_GCM_TAG_BYTES)`.
    pub fn declared_ciphertext_and_tag_byte_bounds(self) -> AtRestPlaintextByteBoundsReturn {
        let pt = self.declared_plaintext_byte_bounds()?;
        let min_bytes = pt
            .min_bytes
            .checked_add(AES_256_GCM_TAG_BYTES)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let max_bytes = pt
            .max_bytes
            .checked_add(AES_256_GCM_TAG_BYTES)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        Ok(PlaintextByteBounds {
            min_bytes,
            max_bytes,
        })
    }
}
