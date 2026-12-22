//! Unit tests covering `SponsorshipEnvelope` encoding, receipt decoding, and unsigned preimage framing (`LC07`, `RO-01`, `X33`).

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    BASE_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES, MAX_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES,
    MAX_SPONSOR_UNITS, MIN_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES, MIN_SPONSOR_UNITS,
    PQ_SPONSORSHIP_ENVELOPE_ENCODED_BYTES, PQ_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES,
    SPONSORSHIP_ENVELOPE_DOMAIN_TAG, SponsorshipEnvelope, SponsorshipEnvelopeFormDescriptor,
    SubmissionDeclarationError,
};
use super::mock::{
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeReceiptParamsOverrides,
    SponsorshipEnvelopeViewOverrides, build_sponsorship_envelope,
    build_sponsorship_envelope_constructor_params, build_sponsorship_envelope_receipt_params,
    build_sponsorship_envelope_view, default_evm_principal, default_pq_principal,
};

/// Covers: LC07, RO-01, X33, BRANCH-SPONSORSHIP-NAMESPACE-OR-PRINCIPAL-MISMATCH, BRANCH-SPONSORSHIP-UNITS-EXPIRY-OR-DIGEST-INVALID, BRANCH-SPONSORSHIP-SIGNER-OR-SIGNATURE-INVALID
/// Contract: SponsorshipEnvelope::try_new refuses cross-namespace chain IDs, mismatched principals, sponsor==beneficiary, zero digest, out-of-bounds units, zero expiry, disallowed schemes on Chain_PQ, zero key commitment, out-of-bounds signature length, and zero signature bytes.
/// Arrange: direct builder cases covering each invalid Base and Chain_PQ SponsorshipEnvelope refusal condition.
/// Act: invoke SponsorshipEnvelope::try_new on each case.
/// Assert: every case returns its exact expected SubmissionDeclarationError variant.
#[test]
fn sponsorship_envelope_try_new_refuses_all_invalid_invariants() {
    // Arrange
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let same_evm = default_evm_principal(0xA1);
    let cases = [
        (
            "wrong_namespace",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            chain_id: Some(pq_chain.clone()),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorshipNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "wrong_principal_form",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            sponsor_principal: Some(default_pq_principal(0xAA)),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "sponsor_matches_beneficiary",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            sponsor_principal: Some(same_evm.clone()),
                            beneficiary_principal: Some(same_evm),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorMatchesBeneficiary,
        ),
        (
            "zero_unsigned_digest",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            unsigned_intent_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroUnsignedIntentCommitment,
        ),
        (
            "zero_sponsor_units",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            max_sponsor_units: Some(0),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_SPONSOR_UNITS,
                max_units: MAX_SPONSOR_UNITS,
            },
        ),
        (
            "zero_expiry",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            valid_until_unix_seconds: Some(0),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroExpiryTimestamp,
        ),
        (
            "disallowed_pq_scheme",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            chain_id: Some(pq_chain.clone()),
                            sponsor_scheme: Some(SignatureSchemeId::Secp256k1),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorSchemeDisallowed {
                form_descriptor: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                scheme_id: SignatureSchemeId::Secp256k1,
            },
        ),
        (
            "zero_key_commitment",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            sponsor_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroSponsorKeyCommitment,
        ),
        (
            "short_pq_signature",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            chain_id: Some(pq_chain),
                            sponsor_signature: Some(vec![0x11_u8; 10]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorSignatureLengthOutOfBounds {
                scheme_id: SignatureSchemeId::MlDsa87,
                min_bytes: ML_DSA_87_SIGNATURE_BYTES,
                max_bytes: ML_DSA_87_SIGNATURE_BYTES,
                actual_bytes: 10,
            },
        ),
        (
            "all_zero_signature",
            build_sponsorship_envelope_constructor_params(
                SponsorshipEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                    view: Some(build_sponsorship_envelope_view(
                        SponsorshipEnvelopeViewOverrides {
                            sponsor_signature: Some(vec![0_u8; 65]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroSponsorSignatureBytes {
                scheme_id: SignatureSchemeId::Secp256k1,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(name, params, expected)| (name, SponsorshipEnvelope::try_new(params), expected))
        .collect();

    // Assert
    for (name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
} // sponsorship_envelope_try_new_refuses_all_invalid_invariants

/// Covers: LC07, RO-01, X33, BRANCH-SPONSORSHIP-ENCODE-VALID, BRANCH-SPONSORSHIP-DECODE-VALID, BRANCH-SPONSORSHIP-DECODE-FORM-OR-WIRE-REFUSED, BRANCH-SPONSORSHIP-UNSIGNED-FRAME
/// Contract: SponsorshipEnvelope encodes within declared V1 byte bounds, round-trips via decode_receipt, fails closed on form/wire corruption, frames signature-invariant unsigned preimages of exact 166B (Base) / 254B (Chain_PQ) length, and refuses to frame invalid unsigned fields.
/// Arrange: valid Base and Chain_PQ SponsorshipEnvelopes with their constructor views, a zero-digest view, and form-mismatched, empty, bad-version, truncated, and trailing-byte corrupted instances.
/// Act: decode both valid envelopes, encode unsigned frames before and after mutating signature bytes and from the zero-digest view, and decode corrupted instances.
/// Assert: both decodes equal their constructor views, Base fits 275..=4_942B, PQ equals 4_926B, unsigned frames start with SPONSORSHIP_ENVELOPE_DOMAIN_TAG at 166B/254B and stay identical across Base and Chain_PQ signature mutations, the zero-digest view is refused with ZeroUnsignedIntentCommitment, and every corrupted decode returns its exact typed error.
#[test]
fn sponsorship_envelope_roundtrips_unsigned_frame_and_rejects_corrupt_wire() {
    // Arrange
    let base_overrides = SponsorshipEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
        view: None,
    };
    let pq_overrides = SponsorshipEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
        view: None,
    };
    let base_view = build_sponsorship_envelope_constructor_params(base_overrides.clone()).view;
    let pq_view = build_sponsorship_envelope_constructor_params(pq_overrides.clone()).view;
    let base_env = build_sponsorship_envelope(base_overrides);
    let pq_env = build_sponsorship_envelope(pq_overrides);
    let mut trailing_bytes = base_env.encoding.clone();
    trailing_bytes.push(0xEE);
    let mut truncated_bytes = base_env.encoding.clone();
    truncated_bytes.pop();

    // Act
    let base_decoded = base_env
        .decode_receipt(build_sponsorship_envelope_receipt_params(
            SponsorshipEnvelopeReceiptParamsOverrides {
                accepted_form: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
            },
        ))
        .expect("base decode");
    let pq_decoded = pq_env
        .decode_receipt(build_sponsorship_envelope_receipt_params(
            SponsorshipEnvelopeReceiptParamsOverrides {
                accepted_form: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
            },
        ))
        .expect("pq decode");
    let base_unsigned_a = base_decoded
        .encode_unsigned_envelope_frame(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
        .expect("base unsigned a");
    let mutated_base = build_sponsorship_envelope_view(SponsorshipEnvelopeViewOverrides {
        sponsor_signature: Some(vec![0xAB_u8; 64]),
        sponsor_key_commitment: Some([0xCD_u8; BYTES64_IDENTIFIER_BYTES]),
        ..Default::default()
    });
    let base_unsigned_b = mutated_base
        .encode_unsigned_envelope_frame(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
        .expect("base unsigned b");
    let pq_unsigned = pq_decoded
        .encode_unsigned_envelope_frame(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
        .expect("pq unsigned");
    let mutated_pq = build_sponsorship_envelope_view(SponsorshipEnvelopeViewOverrides {
        chain_id: Some(pq_view.chain_id.clone()),
        sponsor_signature: Some(vec![0xAB_u8; ML_DSA_87_SIGNATURE_BYTES]),
        sponsor_key_commitment: Some([0xCD_u8; BYTES64_IDENTIFIER_BYTES]),
        ..Default::default()
    });
    let pq_unsigned_b = mutated_pq
        .encode_unsigned_envelope_frame(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
        .expect("pq unsigned b");
    let zero_digest_frame = build_sponsorship_envelope_view(SponsorshipEnvelopeViewOverrides {
        unsigned_intent_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        ..Default::default()
    })
    .encode_unsigned_envelope_frame(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);

    let form_mismatch = base_env.decode_receipt(build_sponsorship_envelope_receipt_params(
        SponsorshipEnvelopeReceiptParamsOverrides {
            accepted_form: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
        },
    ));
    let empty_corrupt = SponsorshipEnvelope {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        encoding: Vec::new(),
    }
    .decode_receipt(build_sponsorship_envelope_receipt_params(
        SponsorshipEnvelopeReceiptParamsOverrides::default(),
    ));
    let bad_ver = SponsorshipEnvelope {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        encoding: vec![2_u8, 1_u8],
    }
    .decode_receipt(build_sponsorship_envelope_receipt_params(
        SponsorshipEnvelopeReceiptParamsOverrides::default(),
    ));
    let trailing_corrupt = SponsorshipEnvelope {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        encoding: trailing_bytes,
    }
    .decode_receipt(build_sponsorship_envelope_receipt_params(
        SponsorshipEnvelopeReceiptParamsOverrides::default(),
    ));
    let truncated_corrupt = SponsorshipEnvelope {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        encoding: truncated_bytes,
    }
    .decode_receipt(build_sponsorship_envelope_receipt_params(
        SponsorshipEnvelopeReceiptParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(base_decoded, base_view);
    assert_eq!(pq_decoded, pq_view);
    assert!(
        (MIN_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES..=MAX_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES)
            .contains(&base_env.encoding.len())
    );
    assert_eq!(pq_env.encoding.len(), PQ_SPONSORSHIP_ENVELOPE_ENCODED_BYTES);
    assert_eq!(
        base_unsigned_a.len(),
        BASE_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES
    );
    assert_eq!(
        pq_unsigned.len(),
        PQ_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES
    );
    assert!(base_unsigned_a.starts_with(SPONSORSHIP_ENVELOPE_DOMAIN_TAG));
    assert!(pq_unsigned.starts_with(SPONSORSHIP_ENVELOPE_DOMAIN_TAG));
    assert_eq!(base_unsigned_a, base_unsigned_b);
    assert_eq!(pq_unsigned, pq_unsigned_b);
    assert_eq!(
        zero_digest_frame,
        Err(SubmissionDeclarationError::ZeroUnsignedIntentCommitment)
    );
    assert_eq!(
        truncated_corrupt,
        Err(SubmissionDeclarationError::TruncatedCanonicalFrame {
            expected_min_bytes: base_env.encoding.len(),
            actual_bytes: base_env.encoding.len() - 1,
        })
    );
    assert_eq!(
        form_mismatch,
        Err(SubmissionDeclarationError::SponsorshipFormMismatch {
            expected_form: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            actual_form: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        })
    );
    assert_eq!(
        empty_corrupt,
        Err(SubmissionDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        bad_ver,
        Err(SubmissionDeclarationError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        trailing_corrupt,
        Err(SubmissionDeclarationError::TrailingCanonicalBytes {
            consumed_bytes: base_env.encoding.len(),
            actual_bytes: base_env.encoding.len() + 1,
        })
    );
} // sponsorship_envelope_roundtrips_unsigned_frame_and_rejects_corrupt_wire
