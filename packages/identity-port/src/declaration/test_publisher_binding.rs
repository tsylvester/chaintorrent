//! Unit tests for [`PublisherAuthorityBindingProduct`] encoding, receipt decoding, form descriptor reading, and keyed digests.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor, PrincipalIdReceiptParamsOverrides,
    ProductKeyedDigestParamsOverrides, build_principal_id_receipt_params,
    build_product_keyed_digest_params,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParamsOverrides, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides, SignatureSchemeId,
    build_did_document_anchor_receipt_params, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use super::interface::{
    IdentityCapabilityLayer, IdentityDeclarationDomain, MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
    MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES, PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::PublisherAuthorityBindingProduct;
use super::mock::{
    PublisherAuthorityBindingConstructorParamsOverrides,
    PublisherAuthorityBindingReceiptParamsOverrides, PublisherAuthorityBindingViewOverrides,
    build_publisher_authority_binding_constructor_params,
    build_publisher_authority_binding_product, build_publisher_authority_binding_receipt_params,
    build_publisher_authority_binding_view, default_principal_for_form,
};

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ENCODE-POSTURE-OR-CHAIN-REFUSAL
/// Contract: PublisherAuthorityBindingProduct::try_new refuses mismatched authority posture, chain forms, or principal form ahead of serialization.
/// Arrange: three invalid PublisherAuthorityBindingConstructorParams violating posture, chain forms, and principal width respectively.
/// Act: call PublisherAuthorityBindingProduct::try_new on each invalid input.
/// Assert: returns exact AuthorityPostureMismatch, ChainFormsMismatch, and PrincipalFormMismatch errors.
#[test]
fn publisher_binding_try_new_refuses_posture_chain_and_principal_mismatches() {
    // Arrange
    let wrong_posture = build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    ..Default::default()
                },
            )),
        },
    );
    let wrong_chain = build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )),
        },
    );
    let wrong_principal = build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    principal_id: Some(default_principal_for_form(
                        PrincipalIdFormDescriptor::EvmBytes20,
                    )),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let r_posture = PublisherAuthorityBindingProduct::try_new(wrong_posture);
    let r_chain = PublisherAuthorityBindingProduct::try_new(wrong_chain);
    let r_principal = PublisherAuthorityBindingProduct::try_new(wrong_principal);

    // Assert
    assert_eq!(
        r_posture,
        Err(IdentityDeclarationError::AuthorityPostureMismatch {
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        })
    );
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
} // publisher_binding_try_new_refuses_posture_chain_and_principal_mismatches

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ENCODE-HANDSHAKE-OR-ENVELOPE-REFUSAL
/// Contract: PublisherAuthorityBindingProduct::try_new refuses AnySchemeSigner, LaunchStageHandshake on ChainPq*, Q17g pairwise envelope forms, mismatched envelope/PoP algebras, all-zero envelope key digest, and empty capability layers.
/// Arrange: six invalid PublisherAuthorityBindingConstructorParams targeting each handshake/envelope/layer refusal.
/// Act: call PublisherAuthorityBindingProduct::try_new on all six inputs.
/// Assert: each call returns its exact expected IdentityDeclarationError variant.
#[test]
fn publisher_binding_try_new_refuses_handshake_envelope_digest_and_layer_violations() {
    // Arrange
    let any_scheme =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                },
            )),
        });
    let launch_stage =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                },
            )),
        });
    let cases = [
        (
            PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                handshake_key_commitment: Some(any_scheme),
                ..Default::default()
            },
            IdentityDeclarationError::DisallowedHandshakeFormForChain {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
        ),
        (
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                handshake_key_commitment: Some(launch_stage),
                ..Default::default()
            },
            IdentityDeclarationError::DisallowedHandshakeFormForChain {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                envelope_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                ),
                pop_statement_form: Some(
                    PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                ),
                ..Default::default()
            },
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                envelope_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                ),
                pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
                ..Default::default()
            },
            IdentityDeclarationError::EnvelopeAndPopAlgebraMismatch {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                pop_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            },
        ),
        (
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                envelope_public_key_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
            IdentityDeclarationError::ZeroEnvelopePublicKeyDigest,
        ),
        (
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            PublisherAuthorityBindingViewOverrides {
                capability_layers: Some(BTreeSet::new()),
                ..Default::default()
            },
            IdentityDeclarationError::EmptyCapabilityLayerSet,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(form, view_overrides, expected)| {
            let params = build_publisher_authority_binding_constructor_params(
                PublisherAuthorityBindingConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(build_publisher_authority_binding_view(view_overrides)),
                },
            );
            (PublisherAuthorityBindingProduct::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // publisher_binding_try_new_refuses_handshake_envelope_digest_and_layer_violations

/// Covers: IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ENCODE-UPSTREAM-DECODE-REFUSAL
/// Contract: PublisherAuthorityBindingProduct::try_new propagates upstream DeploymentIdentityError or KeyCommitmentError fail-closed when an embedded product fails decode_receipt.
/// Arrange: one PublisherAuthorityBindingConstructorParams with a malformed PrincipalId from arb_malformed_principal_id and one with a malformed DidDocumentAnchor from arb_malformed_did_document_anchor.
/// Act: invoke PublisherAuthorityBindingProduct::try_new on both inputs.
/// Assert: the first returns exact Err(IdentityDeclarationError::DeploymentIdentity(expected_principal_err)) and the second returns exact Err(IdentityDeclarationError::KeyCommitment(expected_did_err)).
#[test]
fn publisher_binding_try_new_propagates_upstream_decode_refusals() -> Result<(), String> {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    use protocol_products::deployment_identity::arb_malformed_principal_id;
    use protocol_products::key_commitment::{
        DidDocumentAnchorFormDescriptor, arb_malformed_did_document_anchor,
    };

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x19_u8; 32]),
    );
    let bad_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::ProtocolBytes64)
        .new_tree(&mut runner)
        .map_err(|reason| format!("malformed principal generator failed: {reason}"))?
        .current();
    let Err(expected_principal_err) = bad_principal.decode_receipt(
        build_principal_id_receipt_params(PrincipalIdReceiptParamsOverrides {
            accepted_form: Some(bad_principal.form_descriptor()),
        }),
    ) else {
        return Err("malformed principal unexpectedly decoded cleanly".to_owned());
    };
    let matching_form = match bad_principal.form_descriptor() {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher
        }
    };
    let params_bad_principal = build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(matching_form),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    chain_forms: Some(matching_form.chain_forms()),
                    principal_id: Some(bad_principal),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_did =
        arb_malformed_did_document_anchor(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile)
            .new_tree(&mut runner)
            .map_err(|reason| format!("malformed did anchor generator failed: {reason}"))?
            .current();
    let Err(expected_did_err) = bad_did.decode_receipt(build_did_document_anchor_receipt_params(
        DidDocumentAnchorReceiptParamsOverrides {
            accepted_form: Some(bad_did.form_descriptor()),
        },
    )) else {
        return Err("malformed did anchor unexpectedly decoded cleanly".to_owned());
    };
    let params_bad_did = build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    did_document_anchor: Some(bad_did),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let r_principal = PublisherAuthorityBindingProduct::try_new(params_bad_principal);
    let r_did = PublisherAuthorityBindingProduct::try_new(params_bad_did);

    // Assert
    assert_eq!(
        r_principal,
        Err(IdentityDeclarationError::DeploymentIdentity(
            expected_principal_err
        ))
    );
    assert_eq!(
        r_did,
        Err(IdentityDeclarationError::KeyCommitment(expected_did_err))
    );
    Ok(())
} // publisher_binding_try_new_propagates_upstream_decode_refusals

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ENCODE-VALID, BRANCH-PUBLISHER-BINDING-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ
/// Contract: PublisherAuthorityBindingProduct encodes deterministically across all four closed form descriptors and round-trips through decode_receipt.
/// Arrange: valid constructor params for every PublisherAuthorityBindingFormDescriptor variant plus LaunchStageHandshake on BaseEvmIdentityBinding.
/// Act: encode via try_new, read form_descriptor(), decode via decode_receipt, and re-encode.
/// Assert: form_descriptor matches, decoded view equals input view, and re-encoded bytes are identical and within ceiling.
#[test]
fn publisher_binding_round_trips_all_four_form_descriptors() -> Result<(), IdentityDeclarationError>
{
    // Arrange
    let launch_stage =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                },
            )),
        });
    let mut cases: Vec<_> = PublisherAuthorityBindingFormDescriptor::ALL
        .iter()
        .map(|&form| {
            build_publisher_authority_binding_constructor_params(
                PublisherAuthorityBindingConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )
        })
        .collect();
    cases.push(build_publisher_authority_binding_constructor_params(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding),
            view: Some(build_publisher_authority_binding_view(
                PublisherAuthorityBindingViewOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    handshake_key_commitment: Some(launch_stage),
                    ..Default::default()
                },
            )),
        },
    ));

    // Act
    let mut round_trips = Vec::new();
    for params in cases {
        let form = params.form_descriptor;
        let expected_view = params.view.clone();
        let product = PublisherAuthorityBindingProduct::try_new(params)?;
        let decoded = product.decode_receipt(build_publisher_authority_binding_receipt_params(
            PublisherAuthorityBindingReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))?;
        let reencoded = PublisherAuthorityBindingProduct::try_new(
            build_publisher_authority_binding_constructor_params(
                PublisherAuthorityBindingConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(decoded.clone()),
                },
            ),
        )?;
        round_trips.push((form, expected_view, product, decoded, reencoded));
    }

    // Assert
    for (form, expected_view, product, decoded, reencoded) in round_trips {
        assert_eq!(product.form_descriptor(), form);
        assert!(product.encoding.len() <= MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES);
        assert_eq!(decoded, expected_view);
        assert_eq!(reencoded, product);
    }
    Ok(())
} // publisher_binding_round_trips_all_four_form_descriptors

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-DECODE-FORM-OR-VERSION-REFUSAL, BRANCH-PUBLISHER-BINDING-DECODE-FRAME-OR-INVARIANT-REFUSAL
/// Contract: PublisherAuthorityBindingProduct::decode_receipt refuses form mismatch, empty/oversized/bad-version frames, truncated frames, trailing bytes, duplicate/unsorted capability layers, and unknown nested wire codes.
/// Arrange: valid PublisherAuthorityBindingProduct mutated into each malformed wire state.
/// Act: invoke decode_receipt on each malformed product.
/// Assert: each returns its exact expected IdentityDeclarationError refusal.
#[test]
fn publisher_binding_decode_receipt_refuses_corrupt_frames_and_invariants() {
    // Arrange
    let valid = build_publisher_authority_binding_product(
        PublisherAuthorityBindingConstructorParamsOverrides {
            form_descriptor: Some(
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ),
            view: None,
        },
    );
    let accepted = build_publisher_authority_binding_receipt_params(
        PublisherAuthorityBindingReceiptParamsOverrides {
            accepted_form: Some(valid.form_descriptor),
        },
    );
    let wrong_accepted = build_publisher_authority_binding_receipt_params(
        PublisherAuthorityBindingReceiptParamsOverrides {
            accepted_form: Some(PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding),
        },
    );
    let empty = PublisherAuthorityBindingProduct {
        form_descriptor: valid.form_descriptor,
        encoding: Vec::new(),
    };
    let oversized = PublisherAuthorityBindingProduct {
        form_descriptor: valid.form_descriptor,
        encoding: vec![1_u8; MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES.saturating_add(1)],
    };
    let mut bad_ver = valid.clone();
    bad_ver.encoding[0] = 7_u8;
    let mut truncated = valid.clone();
    truncated.encoding.truncate(4);
    let mut trailing = valid.clone();
    trailing.encoding.push(0xAA_u8);
    let mut duplicate_layers = valid.clone();
    let len = duplicate_layers.encoding.len();
    duplicate_layers.encoding[len.saturating_sub(2)] =
        IdentityCapabilityLayer::PrincipalAccount.wire_code();
    let mut bad_inner_form = valid.clone();
    bad_inner_form.encoding[1] = 0xFE_u8;

    let cases = [
        (
            valid.clone(),
            wrong_accepted,
            IdentityDeclarationError::PublisherAuthorityBindingFormMismatch {
                expected_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
                actual_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            },
        ),
        (
            empty,
            accepted,
            IdentityDeclarationError::EmptyProductEncoding,
        ),
        (
            oversized,
            accepted,
            IdentityDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES.saturating_add(1),
                max_bytes: MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES,
            },
        ),
        (
            bad_ver,
            accepted,
            IdentityDeclarationError::UnsupportedEncodingVersion { wire_code: 7_u8 },
        ),
        (
            truncated,
            accepted,
            IdentityDeclarationError::TruncatedProductEncoding {
                expected_min_bytes: 5,
                actual_bytes: 4,
            },
        ),
        (
            trailing,
            accepted,
            IdentityDeclarationError::TrailingProductEncodingBytes {
                expected_bytes: valid.encoding.len(),
                actual_bytes: valid.encoding.len().saturating_add(1),
            },
        ),
        (
            duplicate_layers,
            accepted,
            IdentityDeclarationError::DuplicateOrUnsortedCapabilityLayers,
        ),
        (
            bad_inner_form,
            accepted,
            IdentityDeclarationError::UnknownWireCode {
                domain: IdentityDeclarationDomain::PublisherAuthorityBindingForm,
                wire_code: 0xFE_u8,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(product, receipt_params, expected)| {
            (product.decode_receipt(receipt_params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // publisher_binding_decode_receipt_refuses_corrupt_frames_and_invariants

/// Covers: PC-01, S42, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW-OR-SECRET-ERROR, BRANCH-PRODUCT-KEYED-DIGEST-VALID
/// Contract: keyed_digest refuses contexts exceeding MAX_IDENTITY_DIGEST_CONTEXT_BYTES, propagates SecretWrapperError on empty digest keys, and emits deterministic domain-separated 64-byte KMAC256 digests.
/// Arrange: valid PublisherAuthorityBindingProduct, valid SecretWrapper, oversized context, and empty digest key.
/// Act: invoke keyed_digest with oversized context, empty digest key, valid context twice, and distinct context once.
/// Assert: oversized context fails with DigestContextExceedsMaximum, empty key fails with SecretWrapper(EmptyDigestKey), valid calls are deterministic and context-sensitive.
#[test]
fn publisher_binding_keyed_digest_validates_bounds_and_computes_deterministic_tag()
-> Result<(), IdentityDeclarationError> {
    // Arrange
    let product = build_publisher_authority_binding_product(
        PublisherAuthorityBindingConstructorParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_ctx = vec![0x11_u8; MAX_IDENTITY_DIGEST_CONTEXT_BYTES.saturating_add(1)];
    let oversized_params = build_product_keyed_digest_params(
        &secret,
        b"valid-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let empty_key_params =
        build_product_keyed_digest_params(&secret, b"", b"ctx", ProductKeyedDigestParamsOverrides);
    let params_a = build_product_keyed_digest_params(
        &secret,
        b"valid-digest-key",
        b"ctx-a",
        ProductKeyedDigestParamsOverrides,
    );
    let params_b = build_product_keyed_digest_params(
        &secret,
        b"valid-digest-key",
        b"ctx-b",
        ProductKeyedDigestParamsOverrides,
    );

    // Act
    let r_oversized = product.keyed_digest(oversized_params);
    let r_empty_key = product.keyed_digest(empty_key_params);
    let d1 = product.keyed_digest(params_a)?;
    let d2 = product.keyed_digest(params_a)?;
    let d3 = product.keyed_digest(params_b)?;

    // Assert
    assert_eq!(
        r_oversized,
        Err(IdentityDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_IDENTITY_DIGEST_CONTEXT_BYTES.saturating_add(1),
            max_bytes: MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        r_empty_key,
        Err(IdentityDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(d1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    Ok(())
} // publisher_binding_keyed_digest_validates_bounds_and_computes_deterministic_tag
