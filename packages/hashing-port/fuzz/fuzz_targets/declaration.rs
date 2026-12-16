//! Coverage-guided `libfuzzer-sys` fuzz target for `hashing_port::declaration` untrusted boundary intakes and product
//! receipt decoders (`CR-02`, `CR-11`, `PR-02`).

#![no_main]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor,
};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingByteInputParams, DecodeHashingBytes64DigestParams,
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingSecretInputParams,
    DecodeHashingSecretXofOutputParams, DecodeHashingSingleUseInputParams,
    DecodeHashingSliceRangeParams, DecodeHashingVerifiedBytesParams, DecodeHashingXofOutputParams,
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingCrossSlotRelation,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams, HashingCustomizationMode, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingEncodingVersion, HashingIdentifier,
    HashingMemberDeclaration, HashingMemberDeclarationConstructorParams, HashingOperationKind,
    HashingSecretInputForm, HashingSecretInputProduct, HashingSecretInputProductConstructorParams,
    HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecurityTier, HashingSingleUseInputForm,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingXofOutputForm, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParams, arb_hashing_byte_input_product,
    arb_hashing_bytes64_digest_product, arb_hashing_custody_audit_outcome_product,
    arb_hashing_secret_input_product, arb_hashing_secret_xof_output_product,
    arb_hashing_single_use_input_product, arb_hashing_slice_range_product,
    arb_hashing_verified_bytes_product, arb_hashing_xof_output_product,
    arb_malformed_hashing_byte_input_product, arb_malformed_hashing_bytes64_digest_product,
    arb_malformed_hashing_custody_audit_outcome_product,
    arb_malformed_hashing_secret_input_product, arb_malformed_hashing_secret_xof_output_product,
    arb_malformed_hashing_single_use_input_product, arb_malformed_hashing_slice_range_product,
    arb_malformed_hashing_verified_bytes_product, arb_malformed_hashing_xof_output_product,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x68_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_u16_le(data: &[u8], offset: usize) -> usize {
    let mut buf = [0_u8; 2];
    if let Some(slice) = data.get(offset..) {
        let take = slice.len().min(2);
        buf[..take].copy_from_slice(&slice[..take]);
    }
    usize::from(u16::from_le_bytes(buf))
}

fn exercise_boundary_admissions_and_declarations(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(id) = HashingIdentifier::try_from_wire_code(byte) {
            assert_eq!(id.wire_code(), byte);
        }
        if let Ok(tier) = HashingSecurityTier::try_from_wire_code(byte) {
            assert_eq!(tier.wire_code(), byte);
        }
        if let Ok(mode) = HashingCustomizationMode::try_from_wire_code(byte) {
            assert_eq!(mode.wire_code(), byte);
        }
        if let Ok(role) = HashingByteInputRole::try_from_wire_code(byte) {
            assert_eq!(role.wire_code(), byte);
        }
        if let Ok(op) = HashingOperationKind::try_from_wire_code(byte) {
            assert_eq!(op.wire_code(), byte);
        }
        if let Ok(version) = HashingEncodingVersion::try_from_wire_tag(byte) {
            assert_eq!(version.wire_tag(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(id) = HashingIdentifier::try_from_name(text) {
            assert_eq!(id.name(), text);
        }
        if let Ok(tier) = HashingSecurityTier::try_from_name(text) {
            assert_eq!(tier.name(), text);
        }
        if let Ok(mode) = HashingCustomizationMode::try_from_name(text) {
            assert_eq!(mode.name(), text);
        }
        if let Ok(role) = HashingByteInputRole::try_from_name(text) {
            assert_eq!(role.name(), text);
        }
        if let Ok(op) = HashingOperationKind::try_from_name(text) {
            assert_eq!(op.name(), text);
        }
    }

    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let b2 = data.get(2).copied().unwrap_or(0);
    let mode = select_from_slice(
        &HashingCustomizationMode::ALL,
        b0,
        HashingCustomizationMode::Uncustomized,
    );
    let tag_slice = data.get(3..).unwrap_or(&[]);
    let tag_take = tag_slice.len().min(300);
    if let Ok(domain_tag) = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: mode,
        tag_bytes: tag_slice[..tag_take].to_vec(),
    }) {
        assert_eq!(domain_tag.customization_mode(), mode);
        assert_eq!(domain_tag.as_bytes(), &tag_slice[..tag_take]);
    }

    let identifier = select_from_slice(&HashingIdentifier::ALL, b0, HashingIdentifier::CtMerkle);
    let scheme_id = select_from_slice(
        &CommitmentSchemeId::ALL,
        b1,
        CommitmentSchemeId::CtMerkle512_4kV1,
    );
    let security_tier = select_from_slice(
        &HashingSecurityTier::ALL,
        b2,
        HashingSecurityTier::PostQuantumCategory5,
    );
    let mut object_roles = BTreeSet::new();
    for (i, role) in MerkleObjectRole::ALL.into_iter().enumerate() {
        if (b0 >> i) & 1 == 1 {
            object_roles.insert(role);
        }
    }
    let mut disclosure_modes = BTreeSet::new();
    for (i, dmode) in PlaintextRootDisclosureMode::ALL.into_iter().enumerate() {
        if (b1 >> i) & 1 == 1 {
            disclosure_modes.insert(dmode);
        }
    }
    let _ = HashingMemberDeclaration::try_new(HashingMemberDeclarationConstructorParams {
        identifier,
        commitment_scheme_id: scheme_id,
        security_tier,
        accepted_object_roles: object_roles,
        accepted_disclosure_modes: disclosure_modes,
        accepted_codec_kinds: if b2 & 1 == 1 {
            BTreeSet::from(MerkleCodecKind::ALL)
        } else {
            BTreeSet::new()
        },
        accepted_byte_input_roles: BTreeSet::from(HashingByteInputRole::ALL),
        accepted_customization_modes: BTreeSet::from(HashingCustomizationMode::ALL),
        cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
        max_public_input_bytes: read_u16_le(data, 2),
        max_secret_input_bytes: read_u16_le(data, 4),
        max_single_use_input_bytes: read_u16_le(data, 6),
        max_verified_slice_bytes: read_u16_le(data, 8),
        max_domain_tag_bytes: usize::from(b2),
        max_xof_output_bytes: read_u16_le(data, 10),
        max_secret_xof_output_bytes: read_u16_le(data, 12),
    });
}

fn exercise_seeded_product_decoders(data: &[u8], seed: &[u8; 32]) {
    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let b2 = data.get(2).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    let byte_form = HashingByteInputForm {
        input_role: select_from_slice(
            &HashingByteInputRole::ALL,
            b0,
            HashingByteInputRole::AsServedPlaintext,
        ),
        max_payload_bytes: 4_096,
    };
    if let Ok(tree) = arb_malformed_hashing_byte_input_product(byte_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingByteInputParams {
                    accepted_form: byte_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_byte_input_product(byte_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingByteInputParams {
            accepted_form: byte_form,
        }) {
            assert_eq!(
                HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                    form: byte_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let secret_form = HashingSecretInputForm {
        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: usize::from(b1).checked_rem(64).unwrap_or(0).max(1),
        },
    };
    if let Ok(tree) = arb_malformed_hashing_secret_input_product(secret_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingSecretInputParams {
                    accepted_form: secret_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_secret_input_product(secret_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingSecretInputParams {
            accepted_form: secret_form,
        }) {
            assert_eq!(
                HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                    form: secret_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let single_use_form = HashingSingleUseInputForm {
        single_use_form: if b2 & 1 == 0 {
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 16,
                },
            }
        } else {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            }
        },
    };
    if let Ok(tree) =
        arb_malformed_hashing_single_use_input_product(single_use_form).new_tree(&mut runner)
    {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(DecodeHashingSingleUseInputParams {
                    accepted_form: single_use_form,
                })
                .is_err()
        );
        assert!(
            malformed
                .into_unconsumed_single_use_wrapper()
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .is_ok()
        );
    }
    if let Ok(tree) = arb_hashing_single_use_input_product(single_use_form).new_tree(&mut runner) {
        let valid = tree.current();
        assert!(
            valid
                .decode_receipt(DecodeHashingSingleUseInputParams {
                    accepted_form: single_use_form,
                })
                .is_ok()
        );
        assert!(valid.commit_for_output_emission().is_ok());
    }

    let slice_form = HashingSliceRangeForm {
        max_slice_bytes: 4_096,
    };
    if let Ok(tree) = arb_malformed_hashing_slice_range_product(slice_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingSliceRangeParams {
                    accepted_form: slice_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_slice_range_product(slice_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingSliceRangeParams {
            accepted_form: slice_form,
        }) {
            assert_eq!(
                HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                    form: slice_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let scheme_id = select_from_slice(
        &CommitmentSchemeId::ALL,
        b0,
        CommitmentSchemeId::CtMerkle512_4kV1,
    );
    let verified_forms = [
        HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::PlaintextKeyed {
            scheme_id,
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::Ciphertext {
            scheme_id,
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::Sidecar {
            scheme_id,
            max_slice_bytes: 4_096,
        },
    ];
    let verified_form = select_from_slice(&verified_forms, b1, verified_forms[0]);
    if let Ok(tree) =
        arb_malformed_hashing_verified_bytes_product(verified_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingVerifiedBytesParams {
                    accepted_form: verified_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_verified_bytes_product(verified_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_form,
        }) {
            assert_eq!(
                HashingVerifiedBytesProduct::try_new(
                    HashingVerifiedBytesProductConstructorParams {
                        form: verified_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }

    let custody_form = HashingCustodyAuditOutcomeForm { scheme_id };
    if let Ok(tree) =
        arb_malformed_hashing_custody_audit_outcome_product(custody_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
                    accepted_form: custody_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_custody_audit_outcome_product(custody_form).new_tree(&mut runner)
    {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
            accepted_form: custody_form,
        }) {
            assert_eq!(
                HashingCustodyAuditOutcomeProduct::try_new(
                    HashingCustodyAuditOutcomeProductConstructorParams {
                        form: custody_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }

    let security_tier = select_from_slice(
        &HashingSecurityTier::ALL,
        b0,
        HashingSecurityTier::PostQuantumCategory5,
    );
    let customization_mode = select_from_slice(
        &HashingCustomizationMode::ALL,
        b2,
        HashingCustomizationMode::DomainSeparated,
    );
    let digest_form = HashingBytes64DigestForm {
        security_tier,
        customization_mode,
    };
    if let Ok(tree) =
        arb_malformed_hashing_bytes64_digest_product(digest_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingBytes64DigestParams {
                    accepted_form: digest_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_bytes64_digest_product(digest_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: digest_form,
        }) {
            assert_eq!(
                HashingBytes64DigestProduct::try_new(
                    HashingBytes64DigestProductConstructorParams {
                        form: digest_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }

    let xof_form = HashingXofOutputForm {
        security_tier,
        customization_mode,
        output_byte_length: 64,
    };
    if let Ok(tree) = arb_malformed_hashing_xof_output_product(xof_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingXofOutputParams {
                    accepted_form: xof_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_xof_output_product(xof_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingXofOutputParams {
            accepted_form: xof_form,
        }) {
            assert_eq!(
                HashingXofOutputProduct::try_new(HashingXofOutputProductConstructorParams {
                    form: xof_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let secret_xof_form = HashingSecretXofOutputForm {
        security_tier,
        customization_mode,
        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
        },
    };
    if let Ok(tree) =
        arb_malformed_hashing_secret_xof_output_product(secret_xof_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeHashingSecretXofOutputParams {
                    accepted_form: secret_xof_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_hashing_secret_xof_output_product(secret_xof_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: secret_xof_form,
        }) {
            assert_eq!(
                HashingSecretXofOutputProduct::try_new(
                    HashingSecretXofOutputProductConstructorParams {
                        form: secret_xof_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_admissions_and_declarations(data);
    exercise_seeded_product_decoders(data, &seed);
});
