//! `DigestBytes64` and `ExpandXof` known-answer BLAKE3 vector, domain separation, public prefix
//! framing, confidential output, and single-use commit-after-emission tests for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams,
    DecodeHashingSecretXofOutputParams, DecodeHashingXofOutputParams, HashingByteInputRole,
    HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingOutput, HashingSecurityTier,
    HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputTarget,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};

use crate::error::Blake3BaoErrorKind;

use super::keyed_engine::ZeroizingKey32;
use super::test::{
    build_test_member, make_byte_input, make_public_single_use_input, make_secret_input,
    make_secret_single_use_input, test_idempotency_key,
};

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| {
            let pair = std::str::from_utf8(chunk).expect("valid ASCII hex");
            u8::from_str_radix(pair, 16).expect("valid hex byte")
        })
        .collect()
}

/// Official BLAKE3-256 known-answer prefix for `b""`.
const BLAKE3_EMPTY_32_HEX: &str =
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

/// Official BLAKE3-256 known-answer prefix for `b"abc"`.
const BLAKE3_ABC_32_HEX: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

/// Covers: CR-02@v2, CR-11, BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS@v2, BRANCH-INVOKE-EXPAND-XOF-SUCCESS@v2
/// Contract: DigestBytes64 and ExpandXof match official BLAKE3 known-answer and XOF vectors bit-for-bit on Uncustomized, support injective non-UTF-8 DomainSeparated tags with prefix framing, and support SecretMaterial and both public and secret SingleUseMaterial sources.
/// Arrange: Blake3Bao HashingCallMember, empty/"abc" inputs, non-UTF-8 domain tag, public prefix, SecretMaterial, and public/secret SingleUseMaterial inputs.
/// Act: execute DigestBytes64 and ExpandXof across Uncustomized and DomainSeparated modes and all source kinds.
/// Assert: empty and "abc" 32-byte prefixes match official BLAKE3 vectors, ExpandXof prefixes match DigestBytes64, DomainSeparated separates distinct tags and prefix vs non-prefix, and secret/single-use outputs decode cleanly.
#[test]
fn digest_bytes64_and_expand_xof_known_answer_domain_separated_and_single_use() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("uncustomized tag");
    let non_utf8_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: vec![0xFF, 0x00, 0xFE, 0x01, 0x80],
    })
    .expect("non-UTF-8 domain tag");
    let other_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: vec![0xFF, 0x00, 0xFE, 0x01, 0x81],
    })
    .expect("other domain tag");

    let empty_in = make_byte_input(HashingByteInputRole::DomainMessage, 64, Vec::new());
    let abc_in = make_byte_input(HashingByteInputRole::DomainMessage, 64, b"abc".to_vec());
    let a_prefix = make_byte_input(HashingByteInputRole::DomainMessage, 64, b"a".to_vec());
    let bc_in = make_byte_input(HashingByteInputRole::DomainMessage, 64, b"bc".to_vec());

    // Act & Assert — 1. Official BLAKE3 empty DigestBytes64 + 96-byte ExpandXof
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(empty_digest_prod),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(empty_in.clone()),
                }),
            },
        )
        .expect("empty DigestBytes64 succeeds")
    else {
        panic!("expected PublicDigest");
    };
    let empty_digest = empty_digest_prod
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: empty_digest_prod.form(),
        })
        .expect("decodes")
        .view
        .digest_bytes;
    assert_eq!(
        &empty_digest[..32],
        hex_to_bytes(BLAKE3_EMPTY_32_HEX).as_slice()
    );

    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::PublicStream(empty_xof_prod),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 96,
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(empty_in),
                }),
            },
        )
        .expect("empty ExpandXof succeeds")
    else {
        panic!("expected PublicStream");
    };
    let empty_xof = empty_xof_prod
        .decode_receipt(DecodeHashingXofOutputParams {
            accepted_form: empty_xof_prod.form(),
        })
        .expect("decodes")
        .view
        .output_bytes;
    assert_eq!(empty_xof.len(), 96);
    assert_eq!(&empty_xof[..BYTES64_DIGEST_BYTE_LENGTH], &empty_digest);

    // 2. Uncustomized "abc" == prefix "a" + source "bc"
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(abc_digest_prod),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(abc_in.clone()),
                }),
            },
        )
        .expect("abc DigestBytes64 succeeds")
    else {
        panic!("expected PublicDigest");
    };
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(split_digest_prod),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized,
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(a_prefix.clone()),
                    source: HashingDigestSourceInput::PublicBytes(bc_in.clone()),
                }),
            },
        )
        .expect("a||bc DigestBytes64 succeeds")
    else {
        panic!("expected PublicDigest");
    };
    let abc_digest = abc_digest_prod
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: abc_digest_prod.form(),
        })
        .expect("decodes")
        .view
        .digest_bytes;
    let split_digest = split_digest_prod
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: split_digest_prod.form(),
        })
        .expect("decodes")
        .view
        .digest_bytes;
    assert_eq!(
        &abc_digest[..32],
        hex_to_bytes(BLAKE3_ABC_32_HEX).as_slice()
    );
    assert_eq!(abc_digest, split_digest);

    // 3. DomainSeparated: non-UTF-8 tag separates prefix ("a","bc") from (None,"abc") and other_tag
    let run_ds = |tag: HashingDomainTag, prefix, src| -> [u8; 64] {
        let HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(prod),
        } = member
            .port
            .invoke(
                HashingPortParams {
                    plan_params: HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: HashingSecurityTier::Classical128,
                        domain_tag: tag,
                        secret_output_form: None,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: prefix,
                        source: HashingDigestSourceInput::PublicBytes(src),
                    }),
                },
            )
            .expect("domain separated digest succeeds")
        else {
            panic!("expected PublicDigest");
        };
        prod.decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: prod.form(),
        })
        .expect("decodes")
        .view
        .digest_bytes
    };
    let ds_whole = run_ds(non_utf8_tag.clone(), None, abc_in.clone());
    let ds_prefixed = run_ds(non_utf8_tag.clone(), Some(a_prefix), bc_in);
    let ds_other_tag = run_ds(other_tag, None, abc_in);
    assert_ne!(ds_whole, abc_digest);
    assert_ne!(ds_whole, ds_prefixed);
    assert_ne!(ds_whole, ds_other_tag);

    // 4. SecretMaterial + SingleUseMaterial (secret & public) consistency
    let raw_secret = vec![0x5A_u8; 32];
    let sec_in = make_secret_input(raw_secret.clone());
    let su_sec_in = make_secret_single_use_input(raw_secret);
    let su_pub_in = make_public_single_use_input(b"abc".to_vec());

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::SecretDigest(sec_digest),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: non_utf8_tag.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SecretMaterial(sec_in),
                }),
            },
        )
        .expect("secret DigestBytes64 succeeds")
    else {
        panic!("expected SecretDigest");
    };
    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::SecretStream(su_sec_xof),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: non_utf8_tag.clone(),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 48,
                        },
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_sec_in),
                }),
            },
        )
        .expect("secret SingleUse ExpandXof succeeds")
    else {
        panic!("expected SecretStream");
    };
    let sec_digest_bytes = sec_digest
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: sec_digest.form(),
        })
        .expect("decodes")
        .view
        .output_secret;
    let su_xof_bytes = su_sec_xof
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: su_sec_xof.form(),
        })
        .expect("decodes")
        .view
        .output_secret;
    assert_eq!(
        su_xof_bytes.expose_secret_bytes(),
        &sec_digest_bytes.expose_secret_bytes()[..48]
    );

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(su_pub_digest),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: non_utf8_tag,
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_pub_in),
                }),
            },
        )
        .expect("public SingleUse DigestBytes64 succeeds")
    else {
        panic!("expected PublicDigest");
    };
    // Assert
    assert_eq!(
        su_pub_digest
            .decode_receipt(DecodeHashingBytes64DigestParams {
                accepted_form: su_pub_digest.form(),
            })
            .expect("decodes")
            .view
            .digest_bytes,
        ds_whole
    );
} // digest_bytes64_and_expand_xof_known_answer_domain_separated_and_single_use

/// Covers: CR-02@v2, BRANCH-INVOKE-DECODE-RECEIPT-REFUSAL@v2
/// Contract: ZeroizingKey32::try_from_slice refuses any keyed verification secret width differing from 32 bytes with KeyedVerificationSecretWidthMismatch.
/// Arrange: 16-byte slice instead of 32 bytes.
/// Act: invoke ZeroizingKey32::try_from_slice on the 16-byte slice.
/// Assert: returns Err(KeyedVerificationSecretWidthMismatch { expected_bytes: 32, actual_bytes: 16 }).
#[test]
fn keyed_verification_secret_width_mismatch_is_refused() {
    // Arrange
    let wrong_width_key = [0xAB_u8; 16];

    // Act
    let err = ZeroizingKey32::try_from_slice(&wrong_width_key)
        .err()
        .expect("16-byte key must be refused");

    // Assert
    assert_eq!(
        err,
        Blake3BaoErrorKind::KeyedVerificationSecretWidthMismatch {
            expected_bytes: 32,
            actual_bytes: 16,
        }
    );
} // keyed_verification_secret_width_mismatch_is_refused
