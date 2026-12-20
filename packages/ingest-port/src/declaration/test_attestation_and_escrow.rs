//! Unit tests covering [`ReleaseAttestationProduct`], [`AttestationVerificationQueryView::evaluate_attestation`], [`EscrowProvenanceProduct`], and [`EscrowProvenanceInputView::bind_escrow_provenance`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use package_host_port::declaration::{
    CanonicalTarballUrlConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageNamespaceIdentifier, SignedAliasStatementConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_canonical_tarball_url, build_package_alias_key,
    build_package_integrity_digest, build_package_name, build_signed_alias_statement,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    CandidateUpstreamAttestation, EscrowAuthorityPosture, EscrowProvenanceFormDescriptor,
    EscrowProvenanceProduct, EscrowProvenanceView, IngestAttestationSchemePolicy,
    IngestDeclarationError, IngestIdentifier, MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
    MIN_ECDSA_SIGNATURE_BYTES, ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationView, UpstreamReleaseAttestation,
};
use super::mock::{
    AttestationVerificationQueryViewOverrides, DecodeEscrowProvenanceParamsOverrides,
    DecodeReleaseAttestationParamsOverrides, EscrowProvenanceInputViewOverrides,
    EscrowProvenanceProductConstructorParamsOverrides, EvaluateAttestationParamsOverrides,
    PublishedSourceKeyConstructorParamsOverrides,
    ReleaseAttestationProductConstructorParamsOverrides, ValidatedReleaseAttestationViewOverrides,
    build_attestation_verification_query_view, build_bind_escrow_provenance_params,
    build_decode_escrow_provenance_params, build_decode_release_attestation_params,
    build_escrow_provenance_input_view, build_escrow_provenance_product,
    build_escrow_provenance_product_constructor_params, build_escrow_provenance_record_view,
    build_evaluate_attestation_params, build_ingest_input_form_bundle,
    build_ingest_output_form_bundle, build_published_source_key, build_release_attestation_product,
    build_release_attestation_product_constructor_params, build_validated_release_attestation_view,
};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL, BRANCH-ATTESTATION-PRODUCT-ENCODE-VALID, BRANCH-ATTESTATION-PRODUCT-DECODE-REFUSAL, BRANCH-ATTESTATION-PRODUCT-DECODE-VALID
/// Contract: ReleaseAttestationProduct enforces CtMerkle512_4kV1, SourceKey map consistency, scheme policy, signature length, preimage canonicality, and verifying_key_commitment agreement, round-trips valid products, and refuses corrupted encodings.
/// Arrange: valid VerificationQuery and ValidatedAttestation products plus policy/key/commitment/wire corruptions.
/// Act: invoke ReleaseAttestationProduct::try_new and decode_receipt across valid and invalid cases.
/// Assert: valid products round-trip identically and every violation returns its exact refusal variant.
#[test]
fn release_attestation_product_enforces_invariants_and_roundtrips() {
    // Arrange
    let query_view = build_attestation_verification_query_view(Default::default());
    let query_product =
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            view: Some(ReleaseAttestationView::VerificationQuery(
                query_view.clone(),
            )),
            ..Default::default()
        });
    let query_form = query_product.form_descriptor();
    let validated_form = build_ingest_output_form_bundle(Default::default()).validated_attestation;
    let validated_view = build_validated_release_attestation_view(Default::default());

    let mut mismatched_map = BTreeMap::new();
    let key = build_published_source_key(Default::default());
    mismatched_map.insert([0xEE_u8; BYTES64_IDENTIFIER_BYTES], key);

    let wrong_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::EcdsaP256),
                    commitment: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });

    // Act
    let validated_product =
        ReleaseAttestationProduct::try_new(build_release_attestation_product_constructor_params(
            ReleaseAttestationProductConstructorParamsOverrides {
                form_descriptor: Some(validated_form),
                view: Some(ReleaseAttestationView::ValidatedAttestation(
                    validated_view.clone(),
                )),
            },
        ))
        .expect("valid ValidatedAttestation encodes");
    let decode_query_params =
        build_decode_release_attestation_params(DecodeReleaseAttestationParamsOverrides {
            accepted_form: Some(query_form),
        });
    let decode_validated_params =
        build_decode_release_attestation_params(DecodeReleaseAttestationParamsOverrides {
            accepted_form: Some(validated_form),
        });
    let decoded_query = query_product.decode_receipt(decode_query_params);
    let decoded_validated = validated_product.decode_receipt(decode_validated_params);

    // Assert
    assert_eq!(
        decoded_query,
        Ok(ReleaseAttestationView::VerificationQuery(query_view))
    );
    assert_eq!(
        decoded_validated,
        Ok(ReleaseAttestationView::ValidatedAttestation(
            validated_view.clone()
        ))
    );
    let bad_scheme_att_form = ReleaseAttestationFormDescriptor::ValidatedAttestation {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
    };
    let mismatched_query_view = ReleaseAttestationView::VerificationQuery(
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            published_source_keys: Some(mismatched_map),
            ..Default::default()
        }),
    );
    let absence_with_key_view = ReleaseAttestationView::ValidatedAttestation(
        build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
            attestation: Some(UpstreamReleaseAttestation::RecordedAbsence),
            verifying_key_commitment: Some(Some(wrong_commitment.clone())),
            ..Default::default()
        }),
    );
    let missing_key_view = ReleaseAttestationView::ValidatedAttestation(
        build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
            verifying_key_commitment: Some(None),
            ..Default::default()
        }),
    );
    let wrong_key_view = ReleaseAttestationView::ValidatedAttestation(
        build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
            verifying_key_commitment: Some(Some(wrong_commitment)),
            ..Default::default()
        }),
    );
    let encode_refusals = [
        (
            "BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL: non-CtMerkle512 scheme",
            bad_scheme_att_form,
            ReleaseAttestationView::ValidatedAttestation(validated_view),
            IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL: SourceKey map ID mismatch",
            query_form,
            mismatched_query_view,
            IngestDeclarationError::SourceKeyMapIdMismatch,
        ),
        (
            "BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL: RecordedAbsence carries key commitment",
            validated_form,
            absence_with_key_view,
            IngestDeclarationError::RecordedAbsenceCarriesKeyCommitment,
        ),
        (
            "BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL: VerifiedSignature missing key commitment",
            validated_form,
            missing_key_view,
            IngestDeclarationError::VerifiedSignatureMissingKeyCommitment,
        ),
        (
            "BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL: verifying key commitment mismatch",
            validated_form,
            wrong_key_view,
            IngestDeclarationError::VerifyingKeyCommitmentMismatch,
        ),
    ];
    for (case_name, form, view, expected_err) in encode_refusals {
        let ctor_params = build_release_attestation_product_constructor_params(
            ReleaseAttestationProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            },
        );
        assert_eq!(
            ReleaseAttestationProduct::try_new(ctor_params),
            Err(expected_err),
            "{case_name}"
        );
    }
    assert_eq!(
        validated_product.decode_receipt(decode_query_params),
        Err(IngestDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        ReleaseAttestationProduct {
            form_descriptor: validated_form,
            canonical_bytes: vec![0_u8, 2_u8],
        }
        .decode_receipt(decode_validated_params),
        Err(IngestDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
} // release_attestation_product_enforces_invariants_and_roundtrips

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-EVALUATE-ATTESTATION-QUERY-METADATA-REFUSAL, BRANCH-EVALUATE-ATTESTATION-RECORDED-ABSENCE, BRANCH-EVALUATE-ATTESTATION-ALIAS-OR-DIGEST-MISMATCH-REFUSAL, BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL, BRANCH-EVALUATE-ATTESTATION-FORGED-SIGNATURE-REFUSAL, BRANCH-EVALUATE-ATTESTATION-VERIFIED-SIGNATURE-SUCCESS
/// Contract: evaluate_attestation enforces metadata/key-table checks, records absent signatures explicitly, refuses alias/integrity mismatches, disallowed schemes, bad signature lengths, unknown/scheme-mismatched/inactive/revoked keys, and forged signatures, and seals verified signatures with HandshakeKeyCommitment.
/// Arrange: valid verification query mutated to trigger every refusal branch plus Absent and verified Signed paths.
/// Act: invoke evaluate_attestation for each case.
/// Assert: exact refusal variants, RecordedAbsence outcome, and VerifiedSignature outcome with matching verifying_key_commitment.
#[test]
fn evaluate_attestation_enforces_every_verification_and_refusal_branch() {
    // Arrange
    let params = build_evaluate_attestation_params(Default::default());
    let expected_signed =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            source_key_id: Some([0x3C_u8; BYTES64_IDENTIFIER_BYTES]),
            signature_bytes: Some(vec![0x7A_u8; MIN_ECDSA_SIGNATURE_BYTES]),
            ..Default::default()
        });
    let expected_verifying_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::EcdsaP256),
                    commitment: Some([0x3C_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let base_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: expected_signed.clone(),
                signature_verified_by_cryptography: true,
            }),
            ..Default::default()
        });
    let other_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
            name: Some("different-pkg".to_owned()),
        })),
        ..Default::default()
    });
    let other_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0x88_u8; 64]),
            ..Default::default()
        });

    // Act
    let verified_product = base_query
        .evaluate_attestation(params)
        .expect("verified signature succeeds");
    let absent_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Absent),
            ..Default::default()
        });
    let absent_product = absent_query
        .evaluate_attestation(params)
        .expect("absent signature records RecordedAbsence");

    let decode_validated_params =
        build_decode_release_attestation_params(DecodeReleaseAttestationParamsOverrides {
            accepted_form: Some(verified_product.form_descriptor()),
        });

    // Assert
    assert_eq!(
        verified_product.decode_receipt(decode_validated_params),
        Ok(ReleaseAttestationView::ValidatedAttestation(
            build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
                attestation: Some(UpstreamReleaseAttestation::VerifiedSignature {
                    scheme_id: SignatureSchemeId::EcdsaP256,
                    signed_statement: expected_signed,
                }),
                verifying_key_commitment: Some(Some(expected_verifying_commitment)),
                ..Default::default()
            }),
        ))
    );
    assert_eq!(
        absent_product.decode_receipt(decode_validated_params),
        Ok(ReleaseAttestationView::ValidatedAttestation(
            build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
                attestation: Some(UpstreamReleaseAttestation::RecordedAbsence),
                verifying_key_commitment: Some(None),
                ..Default::default()
            }),
        ))
    );

    let mut p384_keys = BTreeMap::new();
    let p384_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        ..Default::default()
    });
    p384_keys.insert(*p384_key.key_id(), p384_key);
    let mut revoked_keys = BTreeMap::new();
    let revoked_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        active_from_unix_millis: Some(1_000),
        revoked_at_unix_millis: Some(Some(2_000)),
        ..Default::default()
    });
    revoked_keys.insert(*revoked_key.key_id(), revoked_key);
    let sig_64 = vec![0x7E_u8; MIN_ECDSA_SIGNATURE_BYTES];
    let default_signed =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            signature_bytes: Some(sig_64.clone()),
            ..Default::default()
        });
    let short_signed =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            signature_bytes: Some(vec![0x7E_u8; 32]),
            ..Default::default()
        });
    let alias_mismatch_signed =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            covered_alias: Some(other_alias.clone()),
            signature_bytes: Some(sig_64.clone()),
            ..Default::default()
        });
    let digest_mismatch_signed =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            covered_integrity: Some(other_integrity),
            signature_bytes: Some(sig_64),
            ..Default::default()
        });

    let p384_cand = CandidateUpstreamAttestation::Signed {
        scheme_id: SignatureSchemeId::EcdsaP384,
        signed_statement: default_signed.clone(),
        signature_verified_by_cryptography: true,
    };
    let short_cand = CandidateUpstreamAttestation::Signed {
        scheme_id: SignatureSchemeId::EcdsaP256,
        signed_statement: short_signed,
        signature_verified_by_cryptography: true,
    };
    let alias_cand = CandidateUpstreamAttestation::Signed {
        scheme_id: SignatureSchemeId::EcdsaP256,
        signed_statement: alias_mismatch_signed,
        signature_verified_by_cryptography: true,
    };
    let digest_cand = CandidateUpstreamAttestation::Signed {
        scheme_id: SignatureSchemeId::EcdsaP256,
        signed_statement: digest_mismatch_signed,
        signature_verified_by_cryptography: true,
    };
    let forged_cand = CandidateUpstreamAttestation::Signed {
        scheme_id: SignatureSchemeId::EcdsaP256,
        signed_statement: default_signed,
        signature_verified_by_cryptography: false,
    };
    let p384_policy_params =
        build_evaluate_attestation_params(EvaluateAttestationParamsOverrides {
            scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
            ..Default::default()
        });

    let refusal_cases = [
        (
            "BRANCH-EVALUATE-ATTESTATION-QUERY-METADATA-REFUSAL: zero timestamp",
            AttestationVerificationQueryViewOverrides {
                observed_at_unix_millis: Some(0),
                ..Default::default()
            },
            params,
            IngestDeclarationError::ZeroObservationTimestamp,
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL: disallowed P-384 scheme",
            AttestationVerificationQueryViewOverrides {
                candidate_attestation: Some(p384_cand),
                ..Default::default()
            },
            params,
            IngestDeclarationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::EcdsaP384,
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL: sub-floor signature length",
            AttestationVerificationQueryViewOverrides {
                candidate_attestation: Some(short_cand),
                ..Default::default()
            },
            params,
            IngestDeclarationError::InvalidAttestationSignatureLength {
                actual_bytes: 32,
                min_bytes: MIN_ECDSA_SIGNATURE_BYTES,
                max_bytes: MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-ALIAS-OR-DIGEST-MISMATCH-REFUSAL: alias mismatch",
            AttestationVerificationQueryViewOverrides {
                candidate_attestation: Some(alias_cand),
                ..Default::default()
            },
            params,
            IngestDeclarationError::AttestationAliasMismatch {
                expected_alias: base_query.alias_key.clone(),
                covered_alias: other_alias,
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-ALIAS-OR-DIGEST-MISMATCH-REFUSAL: integrity mismatch",
            AttestationVerificationQueryViewOverrides {
                candidate_attestation: Some(digest_cand),
                ..Default::default()
            },
            params,
            IngestDeclarationError::AttestationIntegrityMismatch,
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL: unknown SourceKey",
            AttestationVerificationQueryViewOverrides {
                published_source_keys: Some(BTreeMap::new()),
                ..Default::default()
            },
            params,
            IngestDeclarationError::UnknownPublishedSourceKey {
                source_key_id: [0x3C_u8; BYTES64_IDENTIFIER_BYTES],
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL: SourceKey scheme mismatch",
            AttestationVerificationQueryViewOverrides {
                published_source_keys: Some(p384_keys),
                ..Default::default()
            },
            p384_policy_params,
            IngestDeclarationError::SourceKeySchemeMismatch {
                expected_scheme: SignatureSchemeId::EcdsaP384,
                actual_scheme: SignatureSchemeId::EcdsaP256,
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL: revoked SourceKey",
            AttestationVerificationQueryViewOverrides {
                observed_at_unix_millis: Some(2_000),
                published_source_keys: Some(revoked_keys),
                ..Default::default()
            },
            params,
            IngestDeclarationError::InactiveOrRevokedSourceKey {
                observed_at_unix_millis: 2_000,
                active_from_unix_millis: 1_000,
                revoked_at_unix_millis: Some(2_000),
            },
        ),
        (
            "BRANCH-EVALUATE-ATTESTATION-FORGED-SIGNATURE-REFUSAL: cryptographic rejection",
            AttestationVerificationQueryViewOverrides {
                candidate_attestation: Some(forged_cand),
                ..Default::default()
            },
            params,
            IngestDeclarationError::ForgedOrInvalidAttestationSignature,
        ),
    ];
    for (case_name, query_overrides, eval_params, expected_err) in refusal_cases {
        let query = build_attestation_verification_query_view(query_overrides);
        assert_eq!(
            query.evaluate_attestation(eval_params),
            Err(expected_err),
            "{case_name}"
        );
    }
} // evaluate_attestation_enforces_every_verification_and_refusal_branch

/// Covers: PC-02, FF-01, BRANCH-ESCROW-PROVENANCE-ENCODE-VALIDATION-REFUSAL, BRANCH-ESCROW-PROVENANCE-ENCODE-VALID, BRANCH-ESCROW-PROVENANCE-DECODE-REFUSAL, BRANCH-ESCROW-PROVENANCE-DECODE-VALID, BRANCH-BIND-ESCROW-PROVENANCE-REFUSAL, BRANCH-BIND-ESCROW-PROVENANCE-SUCCESS
/// Contract: EscrowProvenanceProduct and bind_escrow_provenance enforce DeploymentId/ParameterSetDigest conformance, canonical URL matching, dead-root bounds and non-self-poisoning, and zero-maintainer-commitment encoding/decoding.
/// Arrange: valid BindingInput and EscrowRecord views plus mismatched URL, live-root-as-dead, wrong scheme, and corrupt frame fixtures.
/// Act: invoke EscrowProvenanceProduct::try_new, decode_receipt, and bind_escrow_provenance.
/// Assert: exact refusal variants and exact round-trip/binding equality with deterministic dead-root ordering.
#[test]
fn escrow_provenance_product_and_binding_enforce_pc02_invariants() {
    // Arrange
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xDD_u8; 64]),
    });
    let live_root = build_ct_merkle_512_root(Default::default());
    let input_view = build_escrow_provenance_input_view(EscrowProvenanceInputViewOverrides {
        superseded_dead_roots: Some(BTreeSet::from([dead_root])),
        ..Default::default()
    });
    let bind_params = build_bind_escrow_provenance_params(Default::default());
    let input_form = build_ingest_input_form_bundle(Default::default()).escrow_binding;
    let record_form = build_ingest_output_form_bundle(Default::default()).escrow_record;
    let wrong_url = build_canonical_tarball_url(CanonicalTarballUrlConstructorParamsOverrides {
        url: Some("https://registry.npmjs.org/other-pkg/-/other-pkg-2.0.0.tgz".to_owned()),
    });
    let bad_scheme_form = EscrowProvenanceFormDescriptor::EscrowRecord {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
    };

    // Act
    let decode_input_params =
        build_decode_escrow_provenance_params(DecodeEscrowProvenanceParamsOverrides {
            accepted_form: Some(input_form),
        });
    let decode_record_params =
        build_decode_escrow_provenance_params(DecodeEscrowProvenanceParamsOverrides {
            accepted_form: Some(record_form),
        });
    let input_product =
        EscrowProvenanceProduct::try_new(build_escrow_provenance_product_constructor_params(
            EscrowProvenanceProductConstructorParamsOverrides {
                form_descriptor: Some(input_form),
                view: Some(EscrowProvenanceView::BindingInput(input_view.clone())),
            },
        ))
        .expect("valid BindingInput encodes");
    let bound_record = input_view
        .bind_escrow_provenance(bind_params)
        .expect("valid BindingInput binds into EscrowRecord");
    let decoded_input = input_product.decode_receipt(decode_input_params);
    let decoded_record = bound_record.decode_receipt(decode_record_params);

    // Assert
    assert_eq!(
        decoded_input,
        Ok(EscrowProvenanceView::BindingInput(input_view))
    );
    assert_eq!(
        decoded_record,
        Ok(EscrowProvenanceView::EscrowRecord(
            build_escrow_provenance_record_view(super::mock::EscrowProvenanceRecordViewOverrides {
                asset_root: Some(live_root),
                superseded_dead_roots: Some(BTreeSet::from([dead_root])),
                ..Default::default()
            }),
        ))
    );
    for (case_name, overrides, expected_err) in [
        (
            "BRANCH-BIND-ESCROW-PROVENANCE-REFUSAL: mismatched canonical URL",
            EscrowProvenanceInputViewOverrides {
                canonical_tarball_url: Some(wrong_url),
                ..Default::default()
            },
            IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias,
        ),
        (
            "BRANCH-BIND-ESCROW-PROVENANCE-REFUSAL: live root listed as dead",
            EscrowProvenanceInputViewOverrides {
                superseded_dead_roots: Some(BTreeSet::from([live_root])),
                ..Default::default()
            },
            IngestDeclarationError::LiveAssetRootListedAsDead {
                asset_root: live_root,
            },
        ),
    ] {
        assert_eq!(
            build_escrow_provenance_input_view(overrides).bind_escrow_provenance(bind_params),
            Err(expected_err),
            "{case_name}"
        );
    }
    assert_eq!(
        EscrowProvenanceProduct::try_new(build_escrow_provenance_product_constructor_params(
            EscrowProvenanceProductConstructorParamsOverrides {
                form_descriptor: Some(bad_scheme_form),
                view: Some(EscrowProvenanceView::EscrowRecord(
                    build_escrow_provenance_record_view(Default::default())
                )),
            }
        )),
        Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    let default_record = build_escrow_provenance_product(Default::default());
    assert_eq!(
        default_record.decode_receipt(decode_input_params),
        Err(IngestDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        EscrowProvenanceProduct {
            form_descriptor: record_form,
            canonical_bytes: Vec::new(),
        }
        .decode_receipt(decode_record_params),
        Err(IngestDeclarationError::EmptyProductEncoding)
    );
} // escrow_provenance_product_and_binding_enforce_pc02_invariants
