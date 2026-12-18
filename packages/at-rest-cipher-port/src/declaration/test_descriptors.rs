//! Unit tests for `AtRestPlaintextFormDescriptor`, `AtRestCiphertextFormDescriptor`, and `AtRestErasureReceiptFormDescriptor`.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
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

use super::{
    AES_256_GCM_TAG_BYTES, AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestCipherDeclarationError,
    AtRestCipherDomain, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestCiphertextFormKind, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptFormKind,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, BYTES64_IDENTIFIER_BYTES,
    DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, PlaintextByteBounds,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PLAINTEXT-FORM-PROJECTIONS
/// Contract: AtRestPlaintextFormDescriptor projects target_kind, is_single_use, secret_material_kind, and secret_custody_class across all twelve variants without inspecting runtime payloads.
/// Arrange: representative variants across custody-protected, public single-use, and always-memory-only plaintext form descriptors.
/// Act: query target_kind, is_single_use, secret_material_kind, and secret_custody_class on each descriptor.
/// Assert: wrapper variants delegate to inner descriptors, IssuanceSecret classifies as single-use CustodyProtected IssuanceSecret, public single-use products return None custody class, and all five memory-only product descriptors return Some(MemoryOnly).
#[test]
fn plaintext_form_descriptors_project_target_multiplicity_and_custody_classes() {
    // Arrange
    let secret_buf = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
    };
    let public_su = AtRestPlaintextFormDescriptor::SingleUseBuffer {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        },
    };
    let dk_pair = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
    };
    let issuance = AtRestPlaintextFormDescriptor::IssuanceSecret {
        issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
    };
    let deploy = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let intent = AtRestPlaintextFormDescriptor::SignedIntent {
        intent_form: SignedIntentFormDescriptor::EvmEip712,
    };
    let voucher = AtRestPlaintextFormDescriptor::ClaimVoucher {
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
    };
    let cred = AtRestPlaintextFormDescriptor::DecryptedCredential {
        credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        single_use: true,
    };
    let witness = AtRestPlaintextFormDescriptor::ReissueWitness {
        witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
    };
    let enc_key = AtRestPlaintextFormDescriptor::EncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        single_use: false,
    };
    let piece_key = AtRestPlaintextFormDescriptor::PieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        single_use: false,
    };
    let coins = AtRestPlaintextFormDescriptor::WrapCoins {
        wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
    };

    // Act
    let secret_proj = (
        secret_buf.target_kind(),
        secret_buf.is_single_use(),
        secret_buf.secret_material_kind(),
        secret_buf.secret_custody_class(),
    );
    let issuance_proj = (
        issuance.target_kind(),
        issuance.is_single_use(),
        issuance.secret_material_kind(),
        issuance.secret_custody_class(),
    );

    // Assert
    assert_eq!(
        secret_proj,
        (
            AtRestPlaintextTargetKind::SecretBuffer,
            false,
            Some(SecretMaterialKind::HolderSeed),
            Some(SecretCustodyClass::CustodyProtected),
        )
    );
    assert_eq!(
        issuance_proj,
        (
            AtRestPlaintextTargetKind::IssuanceSecret,
            true,
            Some(SecretMaterialKind::IssuanceSecret),
            Some(SecretCustodyClass::CustodyProtected),
        )
    );
    macro_rules! assert_public_su_proj {
        ($desc:expr, $target:ident) => {
            assert_eq!($desc.target_kind(), AtRestPlaintextTargetKind::$target);
            assert!($desc.is_single_use());
            assert_eq!($desc.secret_material_kind(), None);
            assert_eq!($desc.secret_custody_class(), None);
        };
    }
    macro_rules! assert_mem_only_proj {
        ($desc:expr, $target:ident, $su:expr, $mat:ident) => {
            assert_eq!($desc.target_kind(), AtRestPlaintextTargetKind::$target);
            assert_eq!($desc.is_single_use(), $su);
            assert_eq!($desc.secret_material_kind(), Some(SecretMaterialKind::$mat));
            assert_eq!(
                $desc.secret_custody_class(),
                Some(SecretCustodyClass::MemoryOnly)
            );
        };
    }
    assert_public_su_proj!(public_su, SingleUseBuffer);
    assert_public_su_proj!(deploy, AllocatedDeploymentId);
    assert_public_su_proj!(intent, SignedIntent);
    assert_public_su_proj!(voucher, ClaimVoucher);
    assert_mem_only_proj!(dk_pair, EnvelopeSecretKey, false, EphemeralPairingSecret);
    assert_mem_only_proj!(cred, DecryptedCredential, true, DecryptedCredential);
    assert_mem_only_proj!(witness, ReissueWitness, true, ProtocolWitness);
    assert_mem_only_proj!(enc_key, EncapsulatedKey, false, DerivedKeyMaterial);
    assert_mem_only_proj!(piece_key, PieceGroupKey, false, PieceGroupKey);
    assert_mem_only_proj!(coins, WrapCoins, true, EphemeralPairingSecret);
} // plaintext_form_descriptors_project_target_multiplicity_and_custody_classes

/// Covers: CR-07@v2, BRANCH-PLAINTEXT-FORM-BOUNDS-INVALID, BRANCH-PLAINTEXT-FORM-BOUNDS-VALID
/// Contract: declared_plaintext_byte_bounds refuses 0 and >8 MiB declared lengths, computes exact [len, len] or framed product bounds on valid descriptors, and declared_ciphertext_and_tag_byte_bounds adds 16 tag bytes via checked_add.
/// Arrange: zero-length SecretBuffer, oversized SingleUseBuffer, valid 32-byte SecretBuffer, AllocatedDeploymentId, and SignedIntent descriptors.
/// Act: evaluate declared_plaintext_byte_bounds and declared_ciphertext_and_tag_byte_bounds.
/// Assert: zero returns Err(ZeroDeclaredPlaintextLength), >8 MiB returns Err(PlaintextLengthExceedsMaximum), AllocatedDeploymentId equals 64..=64 (80..=80 with tag), and SignedIntent has positive framed bounds.
#[test]
fn plaintext_form_bounds_reject_zero_and_oversized_and_add_tag_bytes() {
    // Arrange
    let zero_secret = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 0,
        },
    };
    let over_max = MAX_AT_REST_PLAINTEXT_BYTES.saturating_add(1);
    let oversized_su = AtRestPlaintextFormDescriptor::SingleUseBuffer {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: over_max,
        },
    };
    let secret_32 = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let deploy = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let intent = AtRestPlaintextFormDescriptor::SignedIntent {
        intent_form: SignedIntentFormDescriptor::EvmEip712,
    };

    // Act
    let zero_res = zero_secret.declared_plaintext_byte_bounds();
    let over_res = oversized_su.declared_plaintext_byte_bounds();
    let secret_32_pt = secret_32.declared_plaintext_byte_bounds();
    let secret_32_ct = secret_32.declared_ciphertext_and_tag_byte_bounds();
    let deploy_pt = deploy.declared_plaintext_byte_bounds();
    let deploy_ct = deploy.declared_ciphertext_and_tag_byte_bounds();
    let intent_pt = intent.declared_plaintext_byte_bounds();

    // Assert
    assert_eq!(
        zero_res,
        Err(AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength)
    );
    assert_eq!(
        over_res,
        Err(
            AtRestCipherDeclarationError::PlaintextLengthExceedsMaximum {
                actual_bytes: over_max,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        secret_32_pt,
        Ok(PlaintextByteBounds {
            min_bytes: 32,
            max_bytes: 32,
        })
    );
    assert_eq!(
        secret_32_ct,
        Ok(PlaintextByteBounds {
            min_bytes: 32 + AES_256_GCM_TAG_BYTES,
            max_bytes: 32 + AES_256_GCM_TAG_BYTES,
        })
    );
    assert_eq!(
        deploy_pt,
        Ok(PlaintextByteBounds {
            min_bytes: BYTES64_IDENTIFIER_BYTES,
            max_bytes: BYTES64_IDENTIFIER_BYTES,
        })
    );
    assert_eq!(
        deploy_ct,
        Ok(PlaintextByteBounds {
            min_bytes: BYTES64_IDENTIFIER_BYTES + AES_256_GCM_TAG_BYTES,
            max_bytes: BYTES64_IDENTIFIER_BYTES + AES_256_GCM_TAG_BYTES,
        })
    );
    assert!(
        intent_pt.is_ok_and(|b| b.min_bytes >= 1 && b.max_bytes <= MAX_AT_REST_PLAINTEXT_BYTES)
    );
} // plaintext_form_bounds_reject_zero_and_oversized_and_add_tag_bytes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PLAINTEXT-FORM-WIRE-ROUND-TRIP, BRANCH-PLAINTEXT-FORM-WIRE-INVALID
/// Contract: encode_wire_bytes and decode_wire_bytes round-trip every valid AtRestPlaintextFormDescriptor in 10 canonical bytes and fail closed on unknown tags, non-zero reserved bytes, invalid single_use_flag, or out-of-bounds lengths.
/// Arrange: all twelve AtRestPlaintextTargetKind descriptor variants plus mutated 10-byte wire frames.
/// Act: encode and decode valid frames, then decode frames with unknown target code, non-zero reserved byte, single_use_flag > 1, and zero length.
/// Assert: all valid descriptors round-trip identically and every corrupted 10-byte frame returns Err.
#[test]
fn plaintext_form_wire_bytes_round_trip_and_reject_non_canonical_frames() {
    // Arrange
    let samples = [
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        AtRestPlaintextFormDescriptor::SingleUseBuffer {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 48,
                },
            },
        },
        AtRestPlaintextFormDescriptor::SingleUseBuffer {
            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 128,
            },
        },
        AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
            key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
        },
        AtRestPlaintextFormDescriptor::IssuanceSecret {
            issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        },
        AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        AtRestPlaintextFormDescriptor::SignedIntent {
            intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        },
        AtRestPlaintextFormDescriptor::ClaimVoucher {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        },
        AtRestPlaintextFormDescriptor::DecryptedCredential {
            credential_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            single_use: true,
        },
        AtRestPlaintextFormDescriptor::ReissueWitness {
            witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
        },
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            single_use: true,
        },
        AtRestPlaintextFormDescriptor::WrapCoins {
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
    ];
    let base_wire = samples[0]
        .encode_wire_bytes()
        .expect("32-byte WrappingKey encodes to 10 wire bytes");
    let mut bad_target = base_wire;
    bad_target[0] = 0_u8;
    let mut bad_reserved = base_wire;
    bad_reserved[4] = 1_u8;
    let mut bad_flag = base_wire;
    bad_flag[9] = 2_u8;
    let mut zero_len = base_wire;
    zero_len[5..9].fill(0_u8);

    // Act
    let bad_target_res = AtRestPlaintextFormDescriptor::decode_wire_bytes(bad_target);
    let bad_reserved_res = AtRestPlaintextFormDescriptor::decode_wire_bytes(bad_reserved);
    let bad_flag_res = AtRestPlaintextFormDescriptor::decode_wire_bytes(bad_flag);
    let zero_len_res = AtRestPlaintextFormDescriptor::decode_wire_bytes(zero_len);

    // Assert
    assert_eq!(base_wire.len(), AT_REST_PLAINTEXT_FORM_WIRE_BYTES);
    for descriptor in samples {
        let encoded = descriptor
            .encode_wire_bytes()
            .expect("valid descriptor encodes");
        let decoded = AtRestPlaintextFormDescriptor::decode_wire_bytes(encoded);
        assert_eq!(decoded, Ok(descriptor));
    }
    assert_eq!(
        bad_target_res,
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain: AtRestCipherDomain::PlaintextTargetKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_reserved_res,
        Err(AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { reason_byte: 1_u8 })
    );
    assert_eq!(
        bad_flag_res,
        Err(AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { reason_byte: 2_u8 })
    );
    assert_eq!(
        zero_len_res,
        Err(AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength)
    );
} // plaintext_form_wire_bytes_round_trip_and_reject_non_canonical_frames

/// Covers: CR-07@v2, IW-05@v2, BRANCH-VALIDATE-PLAINTEXT-REFUSES-MEMORY-ONLY, BRANCH-VALIDATE-PLAINTEXT-KEYRING-ROLE-FORBIDDEN, BRANCH-VALIDATE-PLAINTEXT-PURPOSE-OR-MULTIPLICITY-MISMATCH, BRANCH-VALIDATE-PLAINTEXT-ADMITTED
/// Contract: validate_for_context_form refuses all MemoryOnly descriptors across every purpose, forbids Root-confined secrets on Reader keyrings, enforces single-use/multi-use multiplicity and Q17g envelope_secrets-only bounds, and admits valid pairings.
/// Arrange: MemoryOnly DecryptedCredential and pairwise dk_pair, HolderSeed and IssuanceSecret against HolderKeyringReaderEvm, multiplicity/pairwise mismatches, and admitted Root/Lease/Settled/Pairwise pairings.
/// Act: evaluate validate_for_context_form across each (plaintext_form, context_form) combination.
/// Assert: exact typed refusal variants match every policy rule and admitted pairings return Ok(descriptor).
#[test]
fn validate_plaintext_for_context_enforces_memory_only_role_multiplicity_and_pairwise_bounds() {
    // Arrange
    let mem_cred = AtRestPlaintextFormDescriptor::DecryptedCredential {
        credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        single_use: false,
    };
    let pairwise_dk = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
    };
    let holder_seed = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
    };
    let issuance = AtRestPlaintextFormDescriptor::IssuanceSecret {
        issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
    };
    let deploy = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let env_secret_small = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1,
        },
    };
    let env_secret_valid = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
        },
    };

    // Act
    let mem_err =
        mem_cred.validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let dk_err = pairwise_dk
        .validate_for_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm);
    let reader_seed_err =
        holder_seed.validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringReaderEvm);
    let reader_issuance_err =
        issuance.validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringReaderPq);
    let keyring_deploy_err =
        deploy.validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let lease_multi_err =
        holder_seed.validate_for_context_form(AtRestContextFormDescriptor::InFlightLeaseEvm);
    let settled_multi_su_err =
        deploy.validate_for_context_form(AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm);
    let pairwise_seed_err = holder_seed
        .validate_for_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm);
    let pairwise_len_err = env_secret_small
        .validate_for_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm);
    let root_seed_ok =
        holder_seed.validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringRootPq);
    let lease_deploy_ok =
        deploy.validate_for_context_form(AtRestContextFormDescriptor::InFlightLeasePq);
    let pairwise_env_ok = env_secret_valid
        .validate_for_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq);

    // Assert
    assert_eq!(
        mem_err,
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
                material_kind: Some(SecretMaterialKind::DecryptedCredential),
            }
        )
    );
    assert_eq!(
        dk_err,
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::EnvelopeSecretKey,
                material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
            }
        )
    );
    assert_eq!(
        reader_seed_err,
        Err(
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind: SecretMaterialKind::HolderSeed,
            }
        )
    );
    assert_eq!(
        reader_issuance_err,
        Err(
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind: SecretMaterialKind::IssuanceSecret,
            }
        )
    );
    assert_eq!(
        keyring_deploy_err,
        Err(
            AtRestCipherDeclarationError::PlaintextTargetIncompatibleWithPurpose {
                target_kind: AtRestPlaintextTargetKind::AllocatedDeploymentId,
                purpose: AtRestCustodyPurpose::HolderKeyring,
            }
        )
    );
    assert_eq!(
        lease_multi_err,
        Err(
            AtRestCipherDeclarationError::MultiUsePlaintextRefusedForSingleUseCustody {
                target_kind: AtRestPlaintextTargetKind::SecretBuffer,
                purpose: AtRestCustodyPurpose::InFlightLease,
            }
        )
    );
    assert_eq!(
        settled_multi_su_err,
        Err(
            AtRestCipherDeclarationError::SingleUsePlaintextRefusedForMultiUseSlot {
                target_kind: AtRestPlaintextTargetKind::AllocatedDeploymentId,
            }
        )
    );
    assert_eq!(
        pairwise_seed_err,
        Err(
            AtRestCipherDeclarationError::PairwiseSyncRefusesNonEnvelopeSecret {
                target_kind: AtRestPlaintextTargetKind::SecretBuffer,
                material_kind: Some(SecretMaterialKind::HolderSeed),
            }
        )
    );
    assert_eq!(
        pairwise_len_err,
        Err(
            AtRestCipherDeclarationError::PairwiseSyncPlaintextLengthOutOfBounds {
                min_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                max_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                actual_min_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1,
                actual_max_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1,
            }
        )
    );
    assert_eq!(root_seed_ok, Ok(holder_seed));
    assert_eq!(lease_deploy_ok, Ok(deploy));
    assert_eq!(pairwise_env_ok, Ok(env_secret_valid));
} // validate_plaintext_for_context_enforces_memory_only_role_multiplicity_and_pairwise_bounds

/// Covers: CR-07@v2, IW-05@v2, BRANCH-CIPHERTEXT-AND-ERASURE-FORM-VALID, BRANCH-CIPHERTEXT-AND-ERASURE-FORM-MISMATCH
/// Contract: AtRestCiphertextFormDescriptor and AtRestErasureReceiptFormDescriptor resolve/validate purpose-aligned descriptors, narrow PairwiseEnvelopeSyncPayload bounds within 32..=262_144, and refuse outer-variant purpose mismatches.
/// Arrange: valid PairwiseEnvelopeSyncPayload and HolderKeyring erasure descriptors alongside mismatched outer variants carrying InFlightLeaseEvm.
/// Act: invoke resolve, validate, projections, and ciphertext_and_tag_byte_bounds on valid and mismatched descriptors.
/// Assert: valid descriptors project exact form_kind, suite, purpose, context_form, and narrowed pairwise bounds, while mismatched variants return Err(InvalidContextPurposeForVariant).
#[test]
fn ciphertext_and_erasure_form_descriptors_resolve_validate_and_reject_purpose_mismatch() {
    // Arrange
    let suite = AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag;
    let pairwise_ctx = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let pairwise_pt = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
        },
    };
    let mismatched_ct = AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        plaintext_form: pairwise_pt,
    };
    let mismatched_er = AtRestErasureReceiptFormDescriptor::HolderKeyring {
        suite,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
    };

    // Act
    let resolved_ct = AtRestCiphertextFormDescriptor::resolve(suite, pairwise_ctx, pairwise_pt)
        .expect("valid pairwise ciphertext form resolves");
    let ct_bounds = resolved_ct.ciphertext_and_tag_byte_bounds();
    let resolved_er = AtRestErasureReceiptFormDescriptor::resolve(suite, pairwise_ctx);
    let er_valid = resolved_er.validate();
    let ct_mismatch = mismatched_ct.validate();
    let er_mismatch = mismatched_er.validate();

    // Assert
    assert_eq!(
        resolved_ct.form_kind(),
        AtRestCiphertextFormKind::PairwiseEnvelopeSyncPayload
    );
    assert_eq!(resolved_ct.suite(), suite);
    assert_eq!(
        resolved_ct.purpose(),
        AtRestCustodyPurpose::PairwiseReaderSync
    );
    assert_eq!(resolved_ct.context_form(), pairwise_ctx);
    assert_eq!(resolved_ct.plaintext_form(), pairwise_pt);
    assert_eq!(
        ct_bounds,
        Ok(PlaintextByteBounds {
            min_bytes: MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
            max_bytes: MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
        })
    );
    assert!(ct_bounds.is_ok_and(|b| b.max_bytes <= MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES));
    assert_eq!(
        resolved_er.form_kind(),
        AtRestErasureReceiptFormKind::PairwiseReaderSync
    );
    assert_eq!(resolved_er.suite(), suite);
    assert_eq!(
        resolved_er.purpose(),
        AtRestCustodyPurpose::PairwiseReaderSync
    );
    assert_eq!(resolved_er.context_form(), pairwise_ctx);
    assert_eq!(er_valid, Ok(resolved_er));
    assert_eq!(
        ct_mismatch,
        Err(
            AtRestCipherDeclarationError::InvalidContextPurposeForVariant {
                expected_purpose: AtRestCustodyPurpose::HolderKeyring,
                actual_purpose: AtRestCustodyPurpose::InFlightLease,
            }
        )
    );
    assert_eq!(
        er_mismatch,
        Err(
            AtRestCipherDeclarationError::InvalidContextPurposeForVariant {
                expected_purpose: AtRestCustodyPurpose::HolderKeyring,
                actual_purpose: AtRestCustodyPurpose::InFlightLease,
            }
        )
    );
} // ciphertext_and_erasure_form_descriptors_resolve_validate_and_reject_purpose_mismatch
