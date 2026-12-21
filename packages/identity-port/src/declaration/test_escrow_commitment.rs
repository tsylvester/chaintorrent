//! Unit tests for [`EscrowIdentityCommitmentProduct`] encoding, receipt decoding, form descriptor reading, and keyed digests.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, MAX_ATTESTED_STATEMENT_BYTES,
    SignedUpstreamAttestationViewOverrides, build_signed_upstream_attestation_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdReceiptParamsOverrides,
    ParameterSetDigestReceiptParamsOverrides, ProductKeyedDigestParamsOverrides,
    build_deployment_id_receipt_params, build_parameter_set_digest_receipt_params,
    build_product_keyed_digest_params,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    EscrowIdentityCommitmentFormDescriptor, MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
    MAX_IDENTITY_DIGEST_CONTEXT_BYTES, MAX_SOURCE_PROVENANCE_BYTES,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::EscrowIdentityCommitmentProduct;
use super::mock::{
    DEFAULT_ASSET_ROOT_BYTE, EscrowIdentityCommitmentConstructorParamsOverrides,
    EscrowIdentityCommitmentReceiptParamsOverrides, EscrowIdentityCommitmentViewOverrides,
    build_escrow_identity_commitment_constructor_params, build_escrow_identity_commitment_product,
    build_escrow_identity_commitment_receipt_params, build_escrow_identity_commitment_view,
};

/// Covers: PC-02, S42, BRANCH-ESCROW-ENCODE-POSTURE-OR-ROOT-OR-PROVENANCE-REFUSAL
/// Contract: EscrowIdentityCommitmentProduct::try_new refuses ExplicitPublisher posture, zero asset_root, empty/oversized/untrimmed/control-character source_provenance.
/// Arrange: six invalid EscrowIdentityCommitmentConstructorParams targeting each posture/root/provenance invariant.
/// Act: invoke EscrowIdentityCommitmentProduct::try_new on each input.
/// Assert: each call returns its exact expected IdentityDeclarationError variant.
#[test]
fn escrow_try_new_refuses_posture_root_and_provenance_violations() {
    // Arrange
    let cases = [
        (
            EscrowIdentityCommitmentViewOverrides {
                authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                ..Default::default()
            },
            IdentityDeclarationError::AuthorityPostureMismatch {
                expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
        ),
        (
            EscrowIdentityCommitmentViewOverrides {
                asset_root: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
            IdentityDeclarationError::ZeroAssetRoot,
        ),
        (
            EscrowIdentityCommitmentViewOverrides {
                source_provenance: Some(String::new()),
                ..Default::default()
            },
            IdentityDeclarationError::EmptySourceProvenance,
        ),
        (
            EscrowIdentityCommitmentViewOverrides {
                source_provenance: Some("x".repeat(MAX_SOURCE_PROVENANCE_BYTES.saturating_add(1))),
                ..Default::default()
            },
            IdentityDeclarationError::SourceProvenanceExceedsMaximum {
                actual_bytes: MAX_SOURCE_PROVENANCE_BYTES.saturating_add(1),
                max_bytes: MAX_SOURCE_PROVENANCE_BYTES,
            },
        ),
        (
            EscrowIdentityCommitmentViewOverrides {
                source_provenance: Some(" registry:pkg@1.0 ".to_owned()),
                ..Default::default()
            },
            IdentityDeclarationError::InvalidSourceProvenanceCharacter,
        ),
        (
            EscrowIdentityCommitmentViewOverrides {
                source_provenance: Some("registry:pkg\n1.0".to_owned()),
                ..Default::default()
            },
            IdentityDeclarationError::InvalidSourceProvenanceCharacter,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(view_overrides, expected)| {
            let params = build_escrow_identity_commitment_constructor_params(
                EscrowIdentityCommitmentConstructorParamsOverrides {
                    view: Some(build_escrow_identity_commitment_view(view_overrides)),
                    ..Default::default()
                },
            );
            (EscrowIdentityCommitmentProduct::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // escrow_try_new_refuses_posture_root_and_provenance_violations

/// Covers: PC-02, S42, BRANCH-ESCROW-ENCODE-ATTESTATION-OR-LINEAGE-REFUSAL
/// Contract: EscrowIdentityCommitmentProduct::try_new refuses invalid signed upstream attestations and invalid superseded_dead_root presence/zero/equality invariants.
/// Arrange: eight invalid EscrowIdentityCommitmentConstructorParams covering zero source_key_id, empty statement, bad signature width, zero signature, missing dead root, unexpected dead root, zero dead root, and dead root equal to asset_root.
/// Act: invoke EscrowIdentityCommitmentProduct::try_new on all eight inputs.
/// Assert: each returns its exact expected IdentityDeclarationError variant.
#[test]
fn escrow_try_new_refuses_attestation_and_dead_root_lineage_violations() {
    // Arrange
    let cases = [
        (
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            EscrowIdentityCommitmentViewOverrides {
                upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                    build_signed_upstream_attestation_view(
                        SignedUpstreamAttestationViewOverrides {
                            source_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
            IdentityDeclarationError::InvalidUpstreamAttestationSourceKeyId,
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            EscrowIdentityCommitmentViewOverrides {
                upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                    build_signed_upstream_attestation_view(
                        SignedUpstreamAttestationViewOverrides {
                            attested_statement_bytes: Some(Vec::new()),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
            IdentityDeclarationError::InvalidUpstreamAttestationStatement {
                actual_bytes: 0,
                max_bytes: MAX_ATTESTED_STATEMENT_BYTES,
            },
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            EscrowIdentityCommitmentViewOverrides {
                upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                    build_signed_upstream_attestation_view(
                        SignedUpstreamAttestationViewOverrides {
                            attestation_scheme: Some(SignatureSchemeId::MlDsa87),
                            signature_bytes: Some(vec![2_u8; 64]),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
            IdentityDeclarationError::InvalidUpstreamAttestationSignatureLength {
                scheme_id: SignatureSchemeId::MlDsa87,
                actual_bytes: 64,
            },
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            EscrowIdentityCommitmentViewOverrides {
                upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                    build_signed_upstream_attestation_view(
                        SignedUpstreamAttestationViewOverrides {
                            attestation_scheme: Some(SignatureSchemeId::MlDsa87),
                            signature_bytes: Some(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
            IdentityDeclarationError::ZeroUpstreamAttestationSignature,
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            EscrowIdentityCommitmentViewOverrides {
                superseded_dead_root: Some(None),
                ..Default::default()
            },
            IdentityDeclarationError::MissingSupersededDeadRoot,
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            EscrowIdentityCommitmentViewOverrides {
                superseded_dead_root: Some(Some([0x77_u8; BYTES64_IDENTIFIER_BYTES])),
                ..Default::default()
            },
            IdentityDeclarationError::UnexpectedSupersededDeadRoot,
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            EscrowIdentityCommitmentViewOverrides {
                superseded_dead_root: Some(Some([0_u8; BYTES64_IDENTIFIER_BYTES])),
                ..Default::default()
            },
            IdentityDeclarationError::ZeroSupersededDeadRoot,
        ),
        (
            EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            EscrowIdentityCommitmentViewOverrides {
                asset_root: Some([DEFAULT_ASSET_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES]),
                superseded_dead_root: Some(Some(
                    [DEFAULT_ASSET_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES],
                )),
                ..Default::default()
            },
            IdentityDeclarationError::SupersededDeadRootMatchesAssetRoot,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(form, view_overrides, expected)| {
            let params = build_escrow_identity_commitment_constructor_params(
                EscrowIdentityCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(build_escrow_identity_commitment_view(view_overrides)),
                },
            );
            (EscrowIdentityCommitmentProduct::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // escrow_try_new_refuses_attestation_and_dead_root_lineage_violations

/// Covers: PC-02, S42, BRANCH-ESCROW-ENCODE-UPSTREAM-DECODE-REFUSAL
/// Contract: EscrowIdentityCommitmentProduct::try_new propagates DeploymentIdentityError fail-closed when deployment_id or escrow_parameter_set fails decode_receipt.
/// Arrange: two EscrowIdentityCommitmentConstructorParams with malformed DeploymentId and ParameterSetDigest respectively.
/// Act: invoke EscrowIdentityCommitmentProduct::try_new on both inputs.
/// Assert: both return exact Err(IdentityDeclarationError::DeploymentIdentity(expected_err)).
#[test]
fn escrow_try_new_propagates_upstream_decode_refusals() -> Result<(), String> {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    use protocol_products::deployment_identity::{
        DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
        arb_malformed_parameter_set_digest,
    };

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x28_u8; 32]),
    );
    let bad_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .map_err(|reason| format!("malformed deployment_id generator failed: {reason}"))?
        .current();
    let Err(expected_dep_err) = bad_dep.decode_receipt(build_deployment_id_receipt_params(
        DeploymentIdReceiptParamsOverrides::default(),
    )) else {
        return Err("malformed deployment_id unexpectedly decoded cleanly".to_owned());
    };
    let bad_param =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .map_err(|reason| format!("malformed parameter_set_digest generator failed: {reason}"))?
            .current();
    let Err(expected_param_err) =
        bad_param.decode_receipt(build_parameter_set_digest_receipt_params(
            ParameterSetDigestReceiptParamsOverrides::default(),
        ))
    else {
        return Err("malformed parameter_set_digest unexpectedly decoded cleanly".to_owned());
    };
    let p_dep = build_escrow_identity_commitment_constructor_params(
        EscrowIdentityCommitmentConstructorParamsOverrides {
            view: Some(build_escrow_identity_commitment_view(
                EscrowIdentityCommitmentViewOverrides {
                    deployment_id: Some(bad_dep),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let p_param = build_escrow_identity_commitment_constructor_params(
        EscrowIdentityCommitmentConstructorParamsOverrides {
            view: Some(build_escrow_identity_commitment_view(
                EscrowIdentityCommitmentViewOverrides {
                    escrow_parameter_set: Some(bad_param),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let r_dep = EscrowIdentityCommitmentProduct::try_new(p_dep);
    let r_param = EscrowIdentityCommitmentProduct::try_new(p_param);

    // Assert
    assert_eq!(
        r_dep,
        Err(IdentityDeclarationError::DeploymentIdentity(
            expected_dep_err
        ))
    );
    assert_eq!(
        r_param,
        Err(IdentityDeclarationError::DeploymentIdentity(
            expected_param_err
        ))
    );
    Ok(())
} // escrow_try_new_propagates_upstream_decode_refusals

/// Covers: PC-02, S42, BRANCH-ESCROW-ENCODE-VALID, BRANCH-ESCROW-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ, BRANCH-PRODUCT-KEYED-DIGEST-VALID, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX
/// Contract: EscrowIdentityCommitmentProduct round-trips all three closed form descriptors (with RecordedAbsence and SignedSourceStatement), exposes form_descriptor, and computes bounded deterministic keyed_digest.
/// Arrange: valid constructor params across all three EscrowIdentityCommitmentFormDescriptor variants plus a signed attestation case and SecretWrapper.
/// Act: encode, read form_descriptor, decode, re-encode, and compute keyed_digest with valid and oversized contexts.
/// Assert: round-trip views and re-encoded bytes match identically, keyed_digest is deterministic 64-byte output, and oversized context fails with DigestContextExceedsMaximum.
#[test]
fn escrow_round_trips_all_forms_and_computes_keyed_digest() -> Result<(), IdentityDeclarationError>
{
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let signed_product = build_escrow_identity_commitment_product(
        EscrowIdentityCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            ),
            view: Some(build_escrow_identity_commitment_view(
                EscrowIdentityCommitmentViewOverrides {
                    upstream_attestation: Some(
                        HashCardUpstreamAttestationView::SignedSourceStatement(
                            build_signed_upstream_attestation_view(
                                SignedUpstreamAttestationViewOverrides {
                                    attestation_scheme: Some(SignatureSchemeId::Ed25519),
                                    ..Default::default()
                                },
                            ),
                        ),
                    ),
                    superseded_dead_root: Some(Some([0x88_u8; BYTES64_IDENTIFIER_BYTES])),
                    ..Default::default()
                },
            )),
        },
    );
    let digest_params = build_product_keyed_digest_params(
        &secret,
        b"valid-digest-key",
        b"escrow-context",
        ProductKeyedDigestParamsOverrides,
    );
    let oversized_ctx = vec![0x22_u8; MAX_IDENTITY_DIGEST_CONTEXT_BYTES.saturating_add(1)];
    let oversized_params = build_product_keyed_digest_params(
        &secret,
        b"key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    );

    // Act
    let mut round_trips = Vec::new();
    for &form in &EscrowIdentityCommitmentFormDescriptor::ALL {
        let params = build_escrow_identity_commitment_constructor_params(
            EscrowIdentityCommitmentConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product = EscrowIdentityCommitmentProduct::try_new(params)?;
        let decoded = product.decode_receipt(build_escrow_identity_commitment_receipt_params(
            EscrowIdentityCommitmentReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ))?;
        let reencoded = EscrowIdentityCommitmentProduct::try_new(
            build_escrow_identity_commitment_constructor_params(
                EscrowIdentityCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(decoded.clone()),
                },
            ),
        )?;
        round_trips.push((form, expected_view, product, decoded, reencoded));
    }
    let decoded_signed =
        signed_product.decode_receipt(build_escrow_identity_commitment_receipt_params(
            EscrowIdentityCommitmentReceiptParamsOverrides {
                accepted_form: Some(
                    EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
                ),
            },
        ))?;
    let d1 = signed_product.keyed_digest(digest_params)?;
    let d2 = signed_product.keyed_digest(digest_params)?;
    let r_oversized = signed_product.keyed_digest(oversized_params);

    // Assert
    for (form, expected_view, product, decoded, reencoded) in round_trips {
        assert_eq!(product.form_descriptor(), form);
        assert!(product.encoding.len() <= MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES);
        assert_eq!(decoded, expected_view);
        assert_eq!(reencoded, product);
    }
    assert_eq!(
        decoded_signed.superseded_dead_root,
        Some([0x88_u8; BYTES64_IDENTIFIER_BYTES])
    );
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
} // escrow_round_trips_all_forms_and_computes_keyed_digest

/// Covers: PC-02, S42, BRANCH-ESCROW-DECODE-FORM-OR-VERSION-REFUSAL, BRANCH-ESCROW-DECODE-FRAME-OR-INVARIANT-REFUSAL
/// Contract: EscrowIdentityCommitmentProduct::decode_receipt refuses mismatched accepted form, empty/oversized/bad-version frames, truncated frames, invalid UTF-8 provenance, and trailing bytes.
/// Arrange: valid EscrowIdentityCommitmentProduct mutated into each malformed wire state.
/// Act: invoke decode_receipt on each malformed product.
/// Assert: each returns its exact expected IdentityDeclarationError refusal.
#[test]
fn escrow_decode_receipt_refuses_corrupt_frames_and_utf8_violations() {
    // Arrange
    let valid = build_escrow_identity_commitment_product(
        EscrowIdentityCommitmentConstructorParamsOverrides::default(),
    );
    let accepted = build_escrow_identity_commitment_receipt_params(
        EscrowIdentityCommitmentReceiptParamsOverrides {
            accepted_form: Some(valid.form_descriptor),
        },
    );
    let wrong_accepted = build_escrow_identity_commitment_receipt_params(
        EscrowIdentityCommitmentReceiptParamsOverrides {
            accepted_form: Some(EscrowIdentityCommitmentFormDescriptor::CoexistingEscrowDeployment),
        },
    );
    let empty = EscrowIdentityCommitmentProduct {
        form_descriptor: valid.form_descriptor,
        encoding: Vec::new(),
    };
    let oversized = EscrowIdentityCommitmentProduct {
        form_descriptor: valid.form_descriptor,
        encoding: vec![1_u8; MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES.saturating_add(1)],
    };
    let mut bad_ver = valid.clone();
    bad_ver.encoding[0] = 0_u8;
    let mut truncated = valid.clone();
    truncated.encoding.truncate(10);
    let mut bad_utf8 = valid.clone();
    bad_utf8.encoding[200] = 0xFF_u8;
    let mut trailing = valid.clone();
    trailing.encoding.push(0x99_u8);

    let cases = [
        (
            valid.clone(),
            wrong_accepted,
            IdentityDeclarationError::EscrowIdentityCommitmentFormMismatch {
                expected_form: EscrowIdentityCommitmentFormDescriptor::CoexistingEscrowDeployment,
                actual_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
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
                actual_bytes: MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES.saturating_add(1),
                max_bytes: MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
            },
        ),
        (
            bad_ver,
            accepted,
            IdentityDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 },
        ),
        (
            truncated,
            accepted,
            IdentityDeclarationError::TruncatedProductEncoding {
                expected_min_bytes: 68,
                actual_bytes: 10,
            },
        ),
        (
            bad_utf8,
            accepted,
            IdentityDeclarationError::InvalidSourceProvenanceUtf8,
        ),
        (
            trailing,
            accepted,
            IdentityDeclarationError::TrailingProductEncodingBytes {
                expected_bytes: valid.encoding.len(),
                actual_bytes: valid.encoding.len().saturating_add(1),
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
} // escrow_decode_receipt_refuses_corrupt_frames_and_utf8_violations
