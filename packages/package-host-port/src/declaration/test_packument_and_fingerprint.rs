//! Unit tests covering [`PortablePackumentProduct`], [`PackumentSynthesisInputView::synthesize_portable_packument`], and product fingerprinting for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasStatementRecord, CanonicalTarballUrl, DistTagsTrustClass, LoopbackRegistryFormDescriptor,
    MAX_PACKUMENT_DIST_TAGS, MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, MetadataStorePolicy,
    PackageHostAuthorityScope, PackageHostDeclarationError, PackageHostEncodingVersion,
    PackageNamespaceIdentifier, PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentView, UpstreamRegistryAvailability,
};
use super::mock::{
    AssembledPackumentViewOverrides, CanonicalRegistryHostConstructorParamsOverrides,
    CanonicalTarballUrlFromAliasParamsOverrides,
    ClientEvidenceAliasProductConstructorParamsOverrides, DecodePortablePackumentParamsOverrides,
    DistTagNameConstructorParamsOverrides, LoopbackRegistryProductConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageVersionConstructorParamsOverrides,
    PackumentSynthesisInputViewOverrides, PackumentVersionInputOverrides,
    PackumentVersionRecordOverrides, PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, ProductFingerprintParamsOverrides,
    SignedAliasStatementConstructorParamsOverrides, SynthesizePortablePackumentParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_assembled_packument_view,
    build_canonical_registry_host, build_canonical_tarball_url_from_alias_params,
    build_client_evidence_alias_product, build_decode_portable_packument_params,
    build_dist_tag_name, build_loopback_registry_product, build_package_alias_key,
    build_package_integrity_digest, build_package_version, build_packument_synthesis_input_view,
    build_packument_version_input, build_packument_version_record,
    build_portable_packument_product, build_portable_packument_product_constructor_params,
    build_pre_parse_request_ceiling, build_product_fingerprint_params,
    build_signed_alias_statement, build_synthesize_portable_packument_params,
};

/// Covers: PR-09, XA-01, BRANCH-PACKUMENT-PRODUCT-ENCODE-VALIDATION-REFUSAL, BRANCH-PACKUMENT-PRODUCT-ENCODE-VALID, BRANCH-PACKUMENT-PRODUCT-DECODE-REFUSAL, BRANCH-PACKUMENT-PRODUCT-DECODE-VALID, BRANCH-SYNTHESIZE-PACKUMENT-AVAILABLE-DANGLING-DIST-TAG-REFUSAL, BRANCH-SYNTHESIZE-PACKUMENT-OUTAGE-OR-AVAILABLE-SUCCESS
/// Contract: PortablePackumentProduct validates Option C1, JSON objects, tarball URLs, and dist-tags on encode/decode, while synthesize_portable_packument refuses dangling dist-tags under Available and prunes them under Outage.
/// Arrange: invalid packument inputs (empty versions, bad package.json, mismatched tarball URL, integrity mismatch, dangling dist-tag, oversized dist-tags) and valid synthesis inputs under Available and Outage.
/// Act: invoke PortablePackumentProduct::try_new, decode_receipt, and synthesize_portable_packument.
/// Assert: exact whole-error refusals and valid canonical packument synthesis preserving portable HTTPS URLs.
#[test]
fn portable_packument_product_and_synthesis_enforce_portability_and_outage_rules() {
    // Arrange
    let assembled_form = PortablePackumentFormDescriptor::AssembledPackument {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let v1 = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.0.0".to_owned()),
    });
    let v2 = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("2.0.0".to_owned()),
    });
    let next_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("next".to_owned()),
    });
    let mut bad_json_versions = BTreeMap::new();
    bad_json_versions.insert(
        v1.clone(),
        build_packument_version_record(PackumentVersionRecordOverrides {
            package_json_bytes: Some(b"not-json".to_vec()),
            ..PackumentVersionRecordOverrides::default()
        }),
    );
    let other_host =
        build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides {
            origin: Some("https://other.example.org".to_owned()),
        });
    let alias_v1 = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let wrong_url =
        CanonicalTarballUrl::from_host_and_alias(build_canonical_tarball_url_from_alias_params(
            &other_host,
            &alias_v1,
            CanonicalTarballUrlFromAliasParamsOverrides,
        ));
    let mut bad_url_versions = BTreeMap::new();
    bad_url_versions.insert(
        v1.clone(),
        build_packument_version_record(PackumentVersionRecordOverrides {
            canonical_tarball_url: Some(wrong_url),
            ..PackumentVersionRecordOverrides::default()
        }),
    );
    let other_digest =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0x99_u8; 64]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        });
    let mut bad_stmt_versions = BTreeMap::new();
    bad_stmt_versions.insert(
        v1.clone(),
        build_packument_version_record(PackumentVersionRecordOverrides {
            statement: Some(AliasStatementRecord::SignedStatement(
                build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                    covered_integrity: Some(other_digest),
                    ..SignedAliasStatementConstructorParamsOverrides::default()
                }),
            )),
            ..PackumentVersionRecordOverrides::default()
        }),
    );
    let corrupt_product = PortablePackumentProduct {
        form_descriptor: assembled_form,
        canonical_bytes: vec![PackageHostEncodingVersion::V1.wire_code(), 2_u8, 0_u8],
    };
    let mut dangling_tags = BTreeMap::new();
    dangling_tags.insert(
        build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
        v1.clone(),
    );
    dangling_tags.insert(next_tag.clone(), v2.clone());
    let synth_input = build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides {
        source_dist_tags: Some(dangling_tags),
        ..PackumentSynthesisInputViewOverrides::default()
    });
    let outage_form = PortablePackumentFormDescriptor::AssembledPackument {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Outage,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let mut too_many_tags = BTreeMap::new();
    for idx in 0..=MAX_PACKUMENT_DIST_TAGS {
        let tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
            tag: Some(format!("tag-{idx}")),
        });
        too_many_tags.insert(tag, v2.clone());
    }
    let over_tags_input =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides {
            source_dist_tags: Some(too_many_tags),
            ..PackumentSynthesisInputViewOverrides::default()
        });
    let mut valid_input_versions = BTreeMap::new();
    valid_input_versions.insert(
        v1,
        build_packument_version_input(PackumentVersionInputOverrides::default()),
    );
    let clean_synth = build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides {
        decryptable_versions: Some(valid_input_versions),
        ..PackumentSynthesisInputViewOverrides::default()
    });

    // Act
    let valid_product = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let outage_product = synth_input
        .synthesize_portable_packument(build_synthesize_portable_packument_params(
            SynthesizePortablePackumentParamsOverrides {
                upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                ..SynthesizePortablePackumentParamsOverrides::default()
            },
        ))
        .expect("Outage prunes dangling dist-tags");
    let outage_view = outage_product
        .decode_receipt(build_decode_portable_packument_params(
            DecodePortablePackumentParamsOverrides {
                accepted_form: Some(outage_form),
            },
        ))
        .expect("synthesized outage packument decodes");
    let available_product = clean_synth
        .synthesize_portable_packument(build_synthesize_portable_packument_params(
            SynthesizePortablePackumentParamsOverrides::default(),
        ))
        .expect("Available synthesizes clean packument");
    let available_view = available_product
        .decode_receipt(build_decode_portable_packument_params(
            DecodePortablePackumentParamsOverrides {
                accepted_form: Some(assembled_form),
            },
        ))
        .expect("synthesized available packument decodes");

    // Assert
    assert_eq!(
        PortablePackumentProduct::try_new(build_portable_packument_product_constructor_params(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(assembled_form),
                view: Some(PortablePackumentView::AssembledPackument(
                    build_assembled_packument_view(AssembledPackumentViewOverrides {
                        versions: Some(BTreeMap::new()),
                        dist_tags: Some(BTreeMap::new()),
                        ..AssembledPackumentViewOverrides::default()
                    }),
                )),
            },
        )),
        Err(PackageHostDeclarationError::EmptyPackumentVersions)
    );
    assert_eq!(
        PortablePackumentProduct::try_new(build_portable_packument_product_constructor_params(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(assembled_form),
                view: Some(PortablePackumentView::AssembledPackument(
                    build_assembled_packument_view(AssembledPackumentViewOverrides {
                        versions: Some(bad_json_versions),
                        ..AssembledPackumentViewOverrides::default()
                    }),
                )),
            },
        )),
        Err(PackageHostDeclarationError::InvalidTarballPackageJson { byte_length: 8 })
    );
    assert_eq!(
        PortablePackumentProduct::try_new(build_portable_packument_product_constructor_params(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(assembled_form),
                view: Some(PortablePackumentView::AssembledPackument(
                    build_assembled_packument_view(AssembledPackumentViewOverrides {
                        versions: Some(bad_url_versions),
                        ..AssembledPackumentViewOverrides::default()
                    }),
                )),
            },
        )),
        Err(PackageHostDeclarationError::TarballUrlMismatch)
    );
    assert_eq!(
        PortablePackumentProduct::try_new(build_portable_packument_product_constructor_params(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(assembled_form),
                view: Some(PortablePackumentView::AssembledPackument(
                    build_assembled_packument_view(AssembledPackumentViewOverrides {
                        versions: Some(bad_stmt_versions),
                        ..AssembledPackumentViewOverrides::default()
                    }),
                )),
            },
        )),
        Err(PackageHostDeclarationError::AliasStatementIntegrityMismatch)
    );
    assert_eq!(valid_product.form_descriptor(), assembled_form);
    assert_eq!(
        valid_product.decode_receipt(build_decode_portable_packument_params(
            DecodePortablePackumentParamsOverrides {
                accepted_form: Some(assembled_form),
            },
        )),
        Ok(PortablePackumentView::AssembledPackument(
            build_assembled_packument_view(AssembledPackumentViewOverrides::default()),
        ))
    );
    assert_eq!(
        corrupt_product.decode_receipt(build_decode_portable_packument_params(
            DecodePortablePackumentParamsOverrides {
                accepted_form: Some(assembled_form),
            },
        )),
        Err(PackageHostDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        synth_input.synthesize_portable_packument(build_synthesize_portable_packument_params(
            SynthesizePortablePackumentParamsOverrides {
                upstream_availability: Some(UpstreamRegistryAvailability::Available),
                ..SynthesizePortablePackumentParamsOverrides::default()
            },
        )),
        Err(
            PackageHostDeclarationError::DistTagReferencesMissingVersion {
                dist_tag: next_tag,
                referenced_version: v2,
            }
        )
    );
    assert_eq!(
        outage_view,
        PortablePackumentView::AssembledPackument(build_assembled_packument_view(
            AssembledPackumentViewOverrides::default(),
        ))
    );
    assert_eq!(
        over_tags_input.synthesize_portable_packument(build_synthesize_portable_packument_params(
            SynthesizePortablePackumentParamsOverrides {
                upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                ..SynthesizePortablePackumentParamsOverrides::default()
            },
        )),
        Err(PackageHostDeclarationError::TooManyPackumentDistTags {
            actual_count: MAX_PACKUMENT_DIST_TAGS + 1,
            max_count: MAX_PACKUMENT_DIST_TAGS,
        })
    );
    assert_eq!(
        available_view,
        PortablePackumentView::AssembledPackument(build_assembled_packument_view(
            AssembledPackumentViewOverrides::default(),
        ))
    );
} // portable_packument_product_and_synthesis_enforce_portability_and_outage_rules

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-PRODUCT-FINGERPRINT-CONTEXT-OR-TRANSCRIPT-REFUSAL, BRANCH-PRODUCT-FINGERPRINT-SECRET-OR-IDEMPOTENCY-REFUSAL, BRANCH-PRODUCT-FINGERPRINT-SUCCESS
/// Contract: fingerprint refuses oversized context and invalid digest keys unchanged, binds secret and form-descriptor parameters injectively, and separates all three products cleanly.
/// Arrange: all three boundary products, two LoopbackRegistryProducts differing only in pre_parse_ceiling, oversized context, empty digest key, and a SecretWrapper.
/// Act: invoke fingerprint across valid, secret-bound, descriptor-varied, oversized-context, and empty-key cases.
/// Assert: exact error variants on refusals and distinct deterministic InputFingerprints across products, secrets, and descriptor ceilings.
#[test]
fn product_fingerprints_are_injective_secret_safe_and_bound_checked() {
    // Arrange
    let loopback_a =
        build_loopback_registry_product(LoopbackRegistryProductConstructorParamsOverrides {
            form_descriptor: Some(LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides {
                        max_bytes: Some(256),
                    },
                ),
            }),
            ..LoopbackRegistryProductConstructorParamsOverrides::default()
        });
    let loopback_b =
        build_loopback_registry_product(LoopbackRegistryProductConstructorParamsOverrides {
            form_descriptor: Some(LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides {
                        max_bytes: Some(512),
                    },
                ),
            }),
            ..LoopbackRegistryProductConstructorParamsOverrides::default()
        });
    let alias_prod = build_client_evidence_alias_product(
        ClientEvidenceAliasProductConstructorParamsOverrides::default(),
    );
    let packument_prod = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_ctx = vec![0xAB_u8; MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1];

    // Act
    let oversized_err = loopback_a.fingerprint(build_product_fingerprint_params(
        None,
        ProductFingerprintParamsOverrides {
            context: Some(&oversized_ctx),
            ..ProductFingerprintParamsOverrides::default()
        },
    ));
    let secret_key_err = alias_prod.fingerprint(build_product_fingerprint_params(
        Some(&secret),
        ProductFingerprintParamsOverrides {
            digest_key: Some(&[]),
            ..ProductFingerprintParamsOverrides::default()
        },
    ));
    let idemp_key_err = packument_prod.fingerprint(build_product_fingerprint_params(
        None,
        ProductFingerprintParamsOverrides {
            digest_key: Some(&[]),
            ..ProductFingerprintParamsOverrides::default()
        },
    ));
    let fp_a_no_secret = loopback_a
        .fingerprint(build_product_fingerprint_params(
            None,
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("loopback_a without secret fingerprints");
    let fp_a_repeat = loopback_a
        .fingerprint(build_product_fingerprint_params(
            None,
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("repeat fingerprint is deterministic");
    let fp_b_no_secret = loopback_b
        .fingerprint(build_product_fingerprint_params(
            None,
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("loopback_b fingerprints");
    let fp_a_with_secret = loopback_a
        .fingerprint(build_product_fingerprint_params(
            Some(&secret),
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("loopback_a with secret fingerprints");
    let fp_alias = alias_prod
        .fingerprint(build_product_fingerprint_params(
            Some(&secret),
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("alias product fingerprints");
    let fp_packument = packument_prod
        .fingerprint(build_product_fingerprint_params(
            Some(&secret),
            ProductFingerprintParamsOverrides::default(),
        ))
        .expect("packument product fingerprints");

    // Assert
    assert_eq!(
        oversized_err,
        Err(
            PackageHostDeclarationError::FingerprintContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        secret_key_err,
        Err(PackageHostDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        idemp_key_err,
        Err(PackageHostDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
    assert_eq!(fp_a_no_secret, fp_a_repeat);
    assert_ne!(fp_a_no_secret, fp_b_no_secret);
    assert_ne!(fp_a_no_secret, fp_a_with_secret);
    assert_ne!(fp_a_with_secret, fp_alias);
    assert_ne!(fp_alias, fp_packument);
} // product_fingerprints_are_injective_secret_safe_and_bound_checked
