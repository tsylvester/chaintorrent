//! Unit tests for [`DidAnchorRecordProduct`] encoding, receipt decoding, form descriptor reading, and keyed digests.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    PqKeyCommitmentReceiptParamsOverrides, build_did_document_anchor,
    build_pq_key_commitment_receipt_params,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, MAX_DID_ANCHOR_RECORD_ENCODED_BYTES,
    MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::DidAnchorRecordProduct;
use super::mock::{
    DidAnchorRecordConstructorParamsOverrides, DidAnchorRecordReceiptParamsOverrides,
    DidAnchorRecordViewOverrides, build_did_anchor_record_constructor_params,
    build_did_anchor_record_product, build_did_anchor_record_receipt_params,
    build_did_anchor_record_view, default_principal_for_form,
};

/// Covers: IW-03, S42, BRANCH-DID-RECORD-ENCODE-FORM-OR-ENVELOPE-REFUSAL
/// Contract: DidAnchorRecordProduct::try_new refuses mismatched chain forms, principal form, DID anchor form, zero on_chain_jcs_digest, and Q17g pairwise envelope algebras.
/// Arrange: five invalid DidAnchorRecordConstructorParams violating each pre-decode invariant.
/// Act: call DidAnchorRecordProduct::try_new on each input.
/// Assert: each returns its exact expected IdentityDeclarationError variant.
#[test]
fn did_anchor_record_try_new_refuses_form_digest_and_envelope_violations() {
    // Arrange
    let wrong_chain =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                ..Default::default()
            })),
        });
    let wrong_principal =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                principal_id: Some(default_principal_for_form(
                    PrincipalIdFormDescriptor::EvmBytes20,
                )),
                ..Default::default()
            })),
        });
    let wrong_did_form =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                did_document_anchor: Some(build_did_document_anchor(
                    DidDocumentAnchorConstructorParamsOverrides {
                        form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
                        view: None,
                    },
                )),
                ..Default::default()
            })),
        });
    let zero_digest =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                on_chain_jcs_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            })),
        });
    let pairwise_env =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                envelope_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                ),
                ..Default::default()
            })),
        });

    // Act
    let r_chain = DidAnchorRecordProduct::try_new(wrong_chain);
    let r_principal = DidAnchorRecordProduct::try_new(wrong_principal);
    let r_did_form = DidAnchorRecordProduct::try_new(wrong_did_form);
    let r_zero_digest = DidAnchorRecordProduct::try_new(zero_digest);
    let r_pairwise = DidAnchorRecordProduct::try_new(pairwise_env);

    // Assert
    assert_eq!(
        r_chain,
        Err(IdentityDeclarationError::ChainFormsMismatch {
            expected_chain: SuiteChainFormsIdentifier::ChainPq,
            actual_chain: SuiteChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(
        r_principal,
        Err(IdentityDeclarationError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        r_did_form,
        Err(IdentityDeclarationError::DidDocumentAnchorFormMismatch {
            expected_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            actual_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        })
    );
    assert_eq!(
        r_zero_digest,
        Err(IdentityDeclarationError::ZeroOnChainJcsDigest)
    );
    assert_eq!(
        r_pairwise,
        Err(
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            }
        )
    );
} // did_anchor_record_try_new_refuses_form_digest_and_envelope_violations

/// Covers: IW-03, S42, BRANCH-DID-RECORD-ENCODE-UPSTREAM-OR-DIGEST-MISMATCH-REFUSAL
/// Contract: DidAnchorRecordProduct::try_new refuses mismatched on_chain_jcs_digest vs did_document_anchor's jcs_anchor_digest and propagates upstream decode_receipt errors.
/// Arrange: one params with mismatched non-zero on_chain_jcs_digest and one with a malformed PqKeyCommitment.
/// Act: invoke DidAnchorRecordProduct::try_new on both inputs.
/// Assert: mismatched digest returns DidAnchorDigestMismatch and malformed PQ anchor returns exact KeyCommitment(expected_pq_err).
#[test]
fn did_anchor_record_try_new_refuses_digest_mismatch_and_upstream_errors() -> Result<(), String> {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    use protocol_products::key_commitment::{
        PqKeyCommitmentFormDescriptor, arb_malformed_pq_key_commitment,
    };

    let mismatch =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                on_chain_jcs_digest: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            })),
        });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x37_u8; 32]),
    );
    let bad_pq =
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
            .new_tree(&mut runner)
            .map_err(|reason| format!("malformed pq generator failed: {reason}"))?
            .current();
    let Err(expected_pq_err) = bad_pq.decode_receipt(build_pq_key_commitment_receipt_params(
        PqKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(bad_pq.form_descriptor()),
        },
    )) else {
        return Err("malformed pq anchor unexpectedly decoded cleanly".to_owned());
    };
    let upstream_err =
        build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
            form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            view: Some(build_did_anchor_record_view(DidAnchorRecordViewOverrides {
                pq_anchor_commitment: Some(bad_pq),
                ..Default::default()
            })),
        });

    // Act
    let r_mismatch = DidAnchorRecordProduct::try_new(mismatch);
    let r_upstream = DidAnchorRecordProduct::try_new(upstream_err);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(IdentityDeclarationError::DidAnchorDigestMismatch)
    );
    assert_eq!(
        r_upstream,
        Err(IdentityDeclarationError::KeyCommitment(expected_pq_err))
    );
    Ok(())
} // did_anchor_record_try_new_refuses_digest_mismatch_and_upstream_errors

/// Covers: IW-03, S42, BRANCH-DID-RECORD-ENCODE-VALID, BRANCH-DID-RECORD-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ, BRANCH-PRODUCT-KEYED-DIGEST-VALID, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX
/// Contract: DidAnchorRecordProduct round-trips all six closed form descriptors (OnChainDigest, Rfc9964Akp, Multikey across Evm and ChainPq), exposes form_descriptor, and computes bounded deterministic keyed_digest.
/// Arrange: valid constructor params across all six DidAnchorRecordFormDescriptor variants and a SecretWrapper.
/// Act: encode, inspect form_descriptor, decode, re-encode, and invoke keyed_digest with valid and oversized contexts.
/// Assert: every form round-trips deterministically within MAX_DID_ANCHOR_RECORD_ENCODED_BYTES and keyed_digest validates bounds and produces deterministic 64-byte output.
#[test]
fn did_anchor_record_round_trips_all_six_forms_and_computes_keyed_digest()
-> Result<(), IdentityDeclarationError> {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let product =
        build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides::default());
    let digest_params = build_product_keyed_digest_params(
        &secret,
        b"valid-digest-key",
        b"did-anchor-context",
        ProductKeyedDigestParamsOverrides,
    );
    let oversized_ctx = vec![0x33_u8; MAX_IDENTITY_DIGEST_CONTEXT_BYTES.saturating_add(1)];
    let oversized_params = build_product_keyed_digest_params(
        &secret,
        b"key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    );

    // Act
    let mut round_trips = Vec::new();
    for &form in &DidAnchorRecordFormDescriptor::ALL {
        let params =
            build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        let expected_view = params.view.clone();
        let encoded = DidAnchorRecordProduct::try_new(params)?;
        let decoded = encoded.decode_receipt(build_did_anchor_record_receipt_params(
            DidAnchorRecordReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))?;
        let reencoded = DidAnchorRecordProduct::try_new(
            build_did_anchor_record_constructor_params(DidAnchorRecordConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(decoded.clone()),
            }),
        )?;
        round_trips.push((form, expected_view, encoded, decoded, reencoded));
    }
    let d1 = product.keyed_digest(digest_params)?;
    let d2 = product.keyed_digest(digest_params)?;
    let r_oversized = product.keyed_digest(oversized_params);

    // Assert
    for (form, expected_view, encoded, decoded, reencoded) in round_trips {
        assert_eq!(encoded.form_descriptor(), form);
        assert!(encoded.encoding.len() <= MAX_DID_ANCHOR_RECORD_ENCODED_BYTES);
        assert_eq!(decoded, expected_view);
        assert_eq!(reencoded, encoded);
    }
    assert_eq!(d1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d1, d2);
    assert_eq!(
        r_oversized,
        Err(IdentityDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_IDENTITY_DIGEST_CONTEXT_BYTES.saturating_add(1),
            max_bytes: MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
        })
    );
    Ok(())
} // did_anchor_record_round_trips_all_six_forms_and_computes_keyed_digest

/// Covers: IW-03, S42, BRANCH-DID-RECORD-DECODE-FORM-OR-VERSION-REFUSAL, BRANCH-DID-RECORD-DECODE-FRAME-OR-INVARIANT-REFUSAL
/// Contract: DidAnchorRecordProduct::decode_receipt refuses mismatched accepted form, empty/oversized/bad-version frames, truncated frames, trailing bytes, and corrupted Q17g pairwise envelope form wire code.
/// Arrange: valid DidAnchorRecordProduct mutated into each malformed wire state.
/// Act: invoke decode_receipt on each malformed product.
/// Assert: each returns its exact expected IdentityDeclarationError refusal.
#[test]
fn did_anchor_record_decode_receipt_refuses_corrupt_frames_and_invariants() {
    // Arrange
    let valid = build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides {
        form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
        view: None,
    });
    let accepted = build_did_anchor_record_receipt_params(DidAnchorRecordReceiptParamsOverrides {
        accepted_form: Some(valid.form_descriptor),
    });
    let wrong_accepted =
        build_did_anchor_record_receipt_params(DidAnchorRecordReceiptParamsOverrides {
            accepted_form: Some(DidAnchorRecordFormDescriptor::BaseEvmMultikey),
        });
    let empty = DidAnchorRecordProduct {
        form_descriptor: valid.form_descriptor,
        encoding: Vec::new(),
    };
    let oversized = DidAnchorRecordProduct {
        form_descriptor: valid.form_descriptor,
        encoding: vec![1_u8; MAX_DID_ANCHOR_RECORD_ENCODED_BYTES.saturating_add(1)],
    };
    let mut bad_ver = valid.clone();
    bad_ver.encoding[0] = 9_u8;
    let mut truncated = valid.clone();
    truncated.encoding.truncate(6);
    let mut trailing = valid.clone();
    trailing.encoding.push(0x55_u8);
    let mut bad_env = valid.clone();
    if let Some(last) = bad_env.encoding.last_mut() {
        *last = EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.wire_code();
    }

    // Act
    let r_wrong_form = valid.decode_receipt(wrong_accepted);
    let r_empty = empty.decode_receipt(accepted);
    let r_oversized = oversized.decode_receipt(accepted);
    let r_bad_ver = bad_ver.decode_receipt(accepted);
    let r_truncated = truncated.decode_receipt(accepted);
    let r_trailing = trailing.decode_receipt(accepted);
    let r_bad_env = bad_env.decode_receipt(accepted);

    // Assert
    assert_eq!(
        r_wrong_form,
        Err(IdentityDeclarationError::DidAnchorRecordFormMismatch {
            expected_form: DidAnchorRecordFormDescriptor::BaseEvmMultikey,
            actual_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        })
    );
    assert_eq!(r_empty, Err(IdentityDeclarationError::EmptyProductEncoding));
    assert_eq!(
        r_oversized,
        Err(IdentityDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: MAX_DID_ANCHOR_RECORD_ENCODED_BYTES.saturating_add(1),
            max_bytes: MAX_DID_ANCHOR_RECORD_ENCODED_BYTES,
        })
    );
    assert_eq!(
        r_bad_ver,
        Err(IdentityDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        r_truncated,
        Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: 8,
            actual_bytes: 6,
        })
    );
    assert_eq!(
        r_trailing,
        Err(IdentityDeclarationError::TrailingProductEncodingBytes {
            expected_bytes: valid.encoding.len(),
            actual_bytes: valid.encoding.len().saturating_add(1),
        })
    );
    assert_eq!(
        r_bad_env,
        Err(
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        )
    );
} // did_anchor_record_decode_receipt_refuses_corrupt_frames_and_invariants
