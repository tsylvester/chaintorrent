//! Unit tests proving `DigestBytes64` and `ExpandXof` across `FIPS 202` `SHAKE256` and `NIST SP 800-185` `cSHAKE256`
//! known-answer vectors, `PublicBytes`/`SecretMaterial`/`SingleUseMaterial` sources, optional `public_prefix`
//! concatenation, and single-use commit ordering for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, DecodeHashingSecretXofOutputParams,
    DecodeHashingXofOutputParams, HashingByteInputRole, HashingCustomizationMode,
    HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingOutput, HashingSecretInputForm,
    HashingSecretInputProduct, HashingSecretInputProductConstructorParams, HashingSecretInputView,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputTarget,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
};

use super::build_ct_merkle_hashing_concrete;
use super::test::{make_byte_input, make_secret_single_use, make_single_use_product, test_key};

const FIPS_202_SHAKE256_EMPTY_64: [u8; 64] = [
    0x46, 0xB9, 0xDD, 0x2B, 0x0B, 0xA8, 0x8D, 0x13, 0x23, 0x3B, 0x3F, 0xEB, 0x74, 0x3E, 0xEB, 0x24,
    0x3F, 0xCD, 0x52, 0xEA, 0x62, 0xB8, 0x1B, 0x82, 0xB5, 0x0C, 0x27, 0x64, 0x6E, 0xD5, 0x76, 0x2F,
    0xD7, 0x5D, 0xC4, 0xDD, 0xD8, 0xC0, 0xF2, 0x00, 0xCB, 0x05, 0x01, 0x9D, 0x67, 0xB5, 0x92, 0xF6,
    0xFC, 0x82, 0x1C, 0x49, 0x47, 0x9A, 0xB4, 0x86, 0x40, 0x29, 0x2E, 0xAC, 0xB3, 0xB7, 0xC4, 0xBE,
];

const SP_800_185_CSHAKE256_SAMPLE_1_64: [u8; 64] = [
    0xD0, 0x08, 0x82, 0x8E, 0x2B, 0x80, 0xAC, 0x9D, 0x22, 0x18, 0xFF, 0xEE, 0x1D, 0x07, 0x0C, 0x48,
    0xB8, 0xE4, 0xC8, 0x7B, 0xFF, 0x32, 0xC9, 0x69, 0x9D, 0x5B, 0x68, 0x96, 0xEE, 0xE0, 0xED, 0xD1,
    0x64, 0x02, 0x0E, 0x2B, 0xE0, 0x56, 0x08, 0x58, 0xD9, 0xC0, 0x0C, 0x03, 0x7E, 0x34, 0xA9, 0x69,
    0x37, 0xC5, 0x61, 0xA7, 0x4C, 0x41, 0x2B, 0xB4, 0xC7, 0x46, 0x46, 0x95, 0x27, 0x28, 0x1C, 0x8C,
];

/// Covers: CR-11, BRANCH-DIGEST-BYTES64-PUBLIC-OR-SECRET-SUCCESS@v2, BRANCH-EXPAND-XOF-PUBLIC-OR-SECRET-SUCCESS@v2
/// Contract: DigestBytes64 and ExpandXof reproduce FIPS 202 SHAKE256 and NIST SP 800-185 cSHAKE256 known-answer vectors identically across PublicBytes, SecretMaterial, and optional public_prefix concatenation with prefix consistency.
/// Arrange: CtMerkleHashingConcrete, empty SHAKE256 input, SP 800-185 Sample #1 ("Email Signature", [0x00, 0x01] || [0x02, 0x03]) as both public_prefix + PublicBytes and public_prefix + SecretMaterial.
/// Act: invoke DigestBytes64 and ExpandXof (96B) across all four combinations.
/// Assert: SHAKE256 equals FIPS_202_SHAKE256_EMPTY_64, cSHAKE256 (public and secret with prefix) equals SP_800_185_CSHAKE256_SAMPLE_1_64, and every 96-byte ExpandXof stream starts with its corresponding 64-byte digest.
#[test]
fn digest_and_xof_match_nist_cavp_vectors_for_public_and_secret_with_prefix() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid uncustomized");
    let email_sig = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: b"Email Signature".to_vec(),
    })
    .expect("valid cSHAKE tag");

    // Act & Assert — 1. FIPS 202 SHAKE256("")
    let empty_input = make_byte_input(HashingByteInputRole::DomainMessage, 64, Vec::new());
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(shake_digest),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: uncustomized.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(empty_input.clone()),
                }),
            },
        )
        .expect("SHAKE256 digest must succeed")
    else {
        panic!("expected PublicDigest");
    };
    let shake_bytes = shake_digest
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: shake_digest.form(),
        })
        .expect("decode SHAKE256 digest")
        .view
        .digest_bytes;
    assert_eq!(shake_bytes, FIPS_202_SHAKE256_EMPTY_64);

    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::PublicStream(shake_xof),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: uncustomized,
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 96,
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(empty_input),
                }),
            },
        )
        .expect("SHAKE256 XOF must succeed")
    else {
        panic!("expected PublicStream");
    };
    let shake_xof_bytes = shake_xof
        .decode_receipt(DecodeHashingXofOutputParams {
            accepted_form: shake_xof.form(),
        })
        .expect("decode SHAKE256 XOF")
        .view
        .output_bytes;
    assert_eq!(shake_xof_bytes.len(), 96);
    assert_eq!(&shake_xof_bytes[..64], &FIPS_202_SHAKE256_EMPTY_64);

    // 2. SP 800-185 cSHAKE256 Sample #1 split as prefix [0x00, 0x01] || public [0x02, 0x03] and prefix [0x00, 0x01] || secret [0x02, 0x03]
    let prefix = make_byte_input(HashingByteInputRole::DomainMessage, 16, vec![0x00, 0x01]);
    let public_suffix = make_byte_input(HashingByteInputRole::DomainMessage, 16, vec![0x02, 0x03]);
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(cshake_pub_digest),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::PublicBytes(public_suffix.clone()),
                }),
            },
        )
        .expect("public cSHAKE256 digest with prefix must succeed")
    else {
        panic!("expected PublicDigest");
    };
    let pub_digest_bytes = cshake_pub_digest
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: cshake_pub_digest.form(),
        })
        .expect("decode public cSHAKE256 digest")
        .view
        .digest_bytes;
    assert_eq!(pub_digest_bytes, SP_800_185_CSHAKE256_SAMPLE_1_64);

    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::PublicStream(cshake_pub_xof),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 96,
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::PublicBytes(public_suffix),
                }),
            },
        )
        .expect("public cSHAKE256 XOF with prefix must succeed")
    else {
        panic!("expected PublicStream");
    };
    let pub_xof_bytes = cshake_pub_xof
        .decode_receipt(DecodeHashingXofOutputParams {
            accepted_form: cshake_pub_xof.form(),
        })
        .expect("decode public cSHAKE256 XOF")
        .view
        .output_bytes;
    assert_eq!(pub_xof_bytes.len(), 96);
    assert_eq!(&pub_xof_bytes[..64], &SP_800_185_CSHAKE256_SAMPLE_1_64);

    let secret_in_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 2,
    };
    let secret_prod =
        HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
            form: HashingSecretInputForm {
                secret_form: secret_in_form,
            },
            view: HashingSecretInputView {
                secret_bytes: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_in_form),
                    secret_bytes: Some(vec![0x02, 0x03]),
                }),
            },
        })
        .expect("valid secret input product");

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::SecretDigest(cshake_sec_digest),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::SecretMaterial(secret_prod.clone()),
                }),
            },
        )
        .expect("secret cSHAKE256 digest with prefix must succeed")
    else {
        panic!("expected SecretDigest");
    };
    let sec_digest_bytes = cshake_sec_digest
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: cshake_sec_digest.form(),
        })
        .expect("decode secret digest")
        .view
        .output_secret;
    assert_eq!(
        sec_digest_bytes.expose_secret_bytes(),
        &SP_800_185_CSHAKE256_SAMPLE_1_64
    );

    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::SecretStream(cshake_sec_xof),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig,
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 96,
                        },
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(prefix),
                    source: HashingDigestSourceInput::SecretMaterial(secret_prod),
                }),
            },
        )
        .expect("secret cSHAKE256 XOF with prefix must succeed")
    else {
        panic!("expected SecretStream");
    };
    let sec_xof_bytes = cshake_sec_xof
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: cshake_sec_xof.form(),
        })
        .expect("decode secret XOF")
        .view
        .output_secret;
    assert_eq!(sec_xof_bytes.expose_secret_bytes().len(), 96);
    assert_eq!(
        &sec_xof_bytes.expose_secret_bytes()[..64],
        &SP_800_185_CSHAKE256_SAMPLE_1_64
    );
} // digest_and_xof_match_nist_cavp_vectors_for_public_and_secret_with_prefix

/// Covers: CR-11, BRANCH-DIGEST-BYTES64-SINGLE-USE-COMMIT-SUCCESS@v2, BRANCH-EXPAND-XOF-SINGLE-USE-COMMIT-SUCCESS@v2
/// Contract: DigestBytes64 and ExpandXof admit both Public and Secret SingleUseMaterial sources with optional public_prefix, emit exact NIST SP 800-185 cSHAKE256 outputs, and commit single-use custody once upon emission.
/// Arrange: PublicUnscoped and Unscoped Secret SingleUseWrapper instances carrying [0x02, 0x03] paired with prefix [0x00, 0x01] under "Email Signature".
/// Act: invoke DigestBytes64 and ExpandXof (80B) on both Public and Secret SingleUseMaterial sources.
/// Assert: all four outputs match SP_800_185_CSHAKE256_SAMPLE_1_64 on their leading 64 bytes and 80-byte XOF streams match bit-for-bit across Public and Secret single-use custody.
#[test]
fn digest_and_xof_commit_public_and_secret_single_use_sources_accurately() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let email_sig = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: b"Email Signature".to_vec(),
    })
    .expect("valid cSHAKE tag");
    let prefix = make_byte_input(HashingByteInputRole::DomainMessage, 16, vec![0x00, 0x01]);
    let make_public_su = || {
        let form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 2,
        };
        make_single_use_product(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                material: Some(SingleUseMaterial::Public(vec![0x02, 0x03])),
            },
        ))
    };

    // Act
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(pub_su_digest),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_public_su()),
                }),
            },
        )
        .expect("public single-use digest must succeed")
    else {
        panic!("expected PublicDigest");
    };
    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::PublicStream(pub_su_xof),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 80,
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_public_su()),
                }),
            },
        )
        .expect("public single-use XOF must succeed")
    else {
        panic!("expected PublicStream");
    };
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::SecretDigest(sec_su_digest),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(prefix.clone()),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_single_use_product(
                        make_secret_single_use(vec![0x02, 0x03]),
                    )),
                }),
            },
        )
        .expect("secret single-use digest must succeed")
    else {
        panic!("expected SecretDigest");
    };
    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::SecretStream(sec_su_xof),
    } = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: email_sig,
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 80,
                        },
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(prefix),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_single_use_product(
                        make_secret_single_use(vec![0x02, 0x03]),
                    )),
                }),
            },
        )
        .expect("secret single-use XOF must succeed")
    else {
        panic!("expected SecretStream");
    };

    // Assert
    let pub_d = pub_su_digest
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: pub_su_digest.form(),
        })
        .expect("decode pub_su_digest")
        .view
        .digest_bytes;
    let pub_x = pub_su_xof
        .decode_receipt(DecodeHashingXofOutputParams {
            accepted_form: pub_su_xof.form(),
        })
        .expect("decode pub_su_xof")
        .view
        .output_bytes;
    let sec_d = sec_su_digest
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: sec_su_digest.form(),
        })
        .expect("decode sec_su_digest")
        .view
        .output_secret;
    let sec_x = sec_su_xof
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: sec_su_xof.form(),
        })
        .expect("decode sec_su_xof")
        .view
        .output_secret;
    assert_eq!(pub_d, SP_800_185_CSHAKE256_SAMPLE_1_64);
    assert_eq!(
        sec_d.expose_secret_bytes(),
        &SP_800_185_CSHAKE256_SAMPLE_1_64
    );
    assert_eq!(&pub_x[..64], &SP_800_185_CSHAKE256_SAMPLE_1_64);
    assert_eq!(sec_x.expose_secret_bytes(), pub_x.as_slice());
} // digest_and_xof_commit_public_and_secret_single_use_sources_accurately
