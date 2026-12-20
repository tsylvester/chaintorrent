//! Unit tests covering [`UpstreamTarballProduct`] encoding, receipt decoding, and [`TarballFetchRequestView::admit_fetched_tarball`] for [`super`].

#![allow(clippy::expect_used)]

use package_host_port::declaration::{
    CanonicalTarballUrlConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_canonical_tarball_url, build_package_alias_key,
    build_package_integrity_digest, build_package_name,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, build_pinned_tls_profile_view,
    build_tls_profile_descriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MerkleCommitmentError,
    build_ct_merkle_512_root,
};

use super::interface::{
    IngestDeclarationError, IngestEncodingVersion, IngestIdentifier,
    MAX_UPSTREAM_TARBALL_ENCODED_BYTES, MIN_UPSTREAM_TARBALL_CEILING_BYTES,
    TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballView, VerifiedUpstreamTarballView,
};
use super::mock::{
    AdmitFetchedTarballParamsOverrides, DecodeUpstreamTarballParamsOverrides,
    IngestCallBudgetConstructorParamsOverrides, TarballFetchRequestViewOverrides,
    UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, VerifiedUpstreamTarballViewOverrides,
    build_admit_fetched_tarball_params, build_decode_upstream_tarball_params,
    build_ingest_call_budget, build_tarball_fetch_request_view, build_upstream_tarball_product,
    build_upstream_tarball_product_constructor_params, build_upstream_tarball_size_ceiling,
    build_verified_upstream_tarball_view,
};

/// Covers: FF-01, BRANCH-TARBALL-PRODUCT-ENCODE-VALIDATION-REFUSAL, BRANCH-TARBALL-PRODUCT-ENCODE-VALID, BRANCH-TARBALL-PRODUCT-DECODE-VALID
/// Contract: UpstreamTarballProduct::try_new refuses mismatched view arms, non-WebPkiBrowserEndpoint TLS profiles, non-CtMerkle512 schemes, mismatched canonical URLs, and empty/over-ceiling tarball bytes, while round-tripping valid FetchRequest and VerifiedTarball views.
/// Arrange: valid and invalid FetchRequest and VerifiedTarball descriptors and views.
/// Act: invoke UpstreamTarballProduct::try_new, form_descriptor, and decode_receipt.
/// Assert: exact refusal variants on invalid combinations and exact view equality on valid round-trips.
#[test]
fn upstream_tarball_product_enforces_form_invariants_and_roundtrips() {
    // Arrange
    let ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(MIN_UPSTREAM_TARBALL_CEILING_BYTES),
        });
    let budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides::default());
    let fetch_form = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: IngestIdentifier::Npm,
        namespace: package_host_port::declaration::PackageNamespaceIdentifier::Npm,
        tarball_ceiling: ceiling,
        call_budget: budget,
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    };
    let verified_form = UpstreamTarballFormDescriptor::VerifiedTarball {
        source_id: IngestIdentifier::Npm,
        namespace: package_host_port::declaration::PackageNamespaceIdentifier::Npm,
        tarball_ceiling: ceiling,
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let fetch_view = build_tarball_fetch_request_view(TarballFetchRequestViewOverrides::default());
    let verified_view =
        build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides::default());
    let pinned_tls = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
            build_pinned_tls_profile_view(Default::default()),
        )),
    });
    let wrong_url = build_canonical_tarball_url(CanonicalTarballUrlConstructorParamsOverrides {
        url: Some("https://registry.npmjs.org/other-pkg/-/other-pkg-2.0.0.tgz".to_owned()),
    });

    // Act
    let fetch_product =
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(fetch_form),
                view: Some(UpstreamTarballView::FetchRequest(fetch_view.clone())),
            },
        ))
        .expect("valid FetchRequest encodes");
    let verified_product =
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(verified_form),
                view: Some(UpstreamTarballView::VerifiedTarball(verified_view.clone())),
            },
        ))
        .expect("valid VerifiedTarball encodes");

    // Assert
    assert_eq!(fetch_product.form_descriptor(), fetch_form);
    assert_eq!(
        fetch_product.decode_receipt(build_decode_upstream_tarball_params(
            DecodeUpstreamTarballParamsOverrides {
                accepted_form: Some(fetch_form),
            },
        )),
        Ok(UpstreamTarballView::FetchRequest(fetch_view.clone()))
    );
    assert_eq!(verified_product.form_descriptor(), verified_form);
    assert_eq!(
        verified_product.decode_receipt(build_decode_upstream_tarball_params(
            DecodeUpstreamTarballParamsOverrides {
                accepted_form: Some(verified_form),
            },
        )),
        Ok(UpstreamTarballView::VerifiedTarball(verified_view.clone()))
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(fetch_form),
                view: Some(UpstreamTarballView::VerifiedTarball(verified_view.clone())),
            },
        )),
        Err(IngestDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(UpstreamTarballFormDescriptor::FetchRequest {
                    source_id: IngestIdentifier::Npm,
                    namespace: package_host_port::declaration::PackageNamespaceIdentifier::Npm,
                    tarball_ceiling: ceiling,
                    call_budget: budget,
                    mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                    tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                }),
                view: Some(UpstreamTarballView::FetchRequest(fetch_view)),
            },
        )),
        Err(IngestDeclarationError::InvalidUpstreamTlsProfileForm {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(fetch_form),
                view: Some(UpstreamTarballView::FetchRequest(
                    build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
                        tls_profile: Some(pinned_tls),
                        ..TarballFetchRequestViewOverrides::default()
                    })
                )),
            },
        )),
        Err(IngestDeclarationError::KeyCommitment(
            KeyCommitmentError::TlsProfileDescriptorFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            }
        ))
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(fetch_form),
                view: Some(UpstreamTarballView::FetchRequest(
                    build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
                        canonical_tarball_url: Some(wrong_url),
                        ..TarballFetchRequestViewOverrides::default()
                    })
                )),
            },
        )),
        Err(IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias)
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(UpstreamTarballFormDescriptor::VerifiedTarball {
                    source_id: IngestIdentifier::Npm,
                    namespace: package_host_port::declaration::PackageNamespaceIdentifier::Npm,
                    tarball_ceiling: ceiling,
                    mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                }),
                view: Some(UpstreamTarballView::VerifiedTarball(verified_view)),
            },
        )),
        Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(verified_form),
                view: Some(UpstreamTarballView::VerifiedTarball(
                    build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides {
                        tarball_bytes: Some(Vec::new()),
                        ..VerifiedUpstreamTarballViewOverrides::default()
                    })
                )),
            },
        )),
        Err(IngestDeclarationError::EmptyTarballPayload)
    );
    assert_eq!(
        UpstreamTarballProduct::try_new(build_upstream_tarball_product_constructor_params(
            UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(verified_form),
                view: Some(UpstreamTarballView::VerifiedTarball(
                    build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides {
                        tarball_bytes: Some(vec![0x55_u8; 1_025]),
                        ..VerifiedUpstreamTarballViewOverrides::default()
                    })
                )),
            },
        )),
        Err(IngestDeclarationError::TarballExceedsCeiling {
            actual_bytes: 1_025,
            ceiling_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
        })
    );
} // upstream_tarball_product_enforces_form_invariants_and_roundtrips

/// Covers: FF-01, BRANCH-TARBALL-PRODUCT-DECODE-VERSION-OR-FRAME-REFUSAL, BRANCH-TARBALL-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL
/// Contract: UpstreamTarballProduct::decode_receipt refuses mismatched descriptors, empty/over-ceiling/unsupported-version/truncated/trailing frames, and corrupt inner domain bytes including all-zero CtMerkle512Root.
/// Arrange: valid UpstreamTarballProduct mutated across form mismatch, empty bytes, bad version tag, over-ceiling bytes, trailing byte, and all-zero root bytes.
/// Act: call decode_receipt on each corrupted product.
/// Assert: exact refusal error variant for each corruption class.
#[test]
fn upstream_tarball_product_decode_refuses_version_frame_and_domain_corruptions() {
    // Arrange
    let valid_fetch =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides::default());
    let fetch_form = valid_fetch.form_descriptor();
    let other_form = UpstreamTarballFormDescriptor::VerifiedTarball {
        source_id: IngestIdentifier::Npm,
        namespace: package_host_port::declaration::PackageNamespaceIdentifier::Npm,
        tarball_ceiling: build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
        ),
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let valid_verified =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(other_form),
            view: None,
        });
    let mut with_trailing = valid_fetch.clone();
    with_trailing.canonical_bytes.push(0x99_u8);
    let mut all_zero_root_bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8, 1_u8];
    let pkg = b"lodash";
    all_zero_root_bytes.extend_from_slice(&u32::try_from(pkg.len()).unwrap_or(0).to_be_bytes());
    all_zero_root_bytes.extend_from_slice(pkg);
    let ver = b"1.0.0";
    all_zero_root_bytes.extend_from_slice(&u32::try_from(ver.len()).unwrap_or(0).to_be_bytes());
    all_zero_root_bytes.extend_from_slice(ver);
    let url = b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz";
    all_zero_root_bytes.extend_from_slice(&u32::try_from(url.len()).unwrap_or(0).to_be_bytes());
    all_zero_root_bytes.extend_from_slice(url);
    all_zero_root_bytes.extend_from_slice(&[0_u8; 64]);
    all_zero_root_bytes.push(1_u8);
    all_zero_root_bytes.extend_from_slice(&[0x5A_u8; 64]);
    all_zero_root_bytes.extend_from_slice(&4_u32.to_be_bytes());
    all_zero_root_bytes.extend_from_slice(b"tgz!");

    // Act
    let form_mismatch = valid_fetch.decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(other_form),
        },
    ));
    let empty_err = UpstreamTarballProduct {
        form_descriptor: fetch_form,
        canonical_bytes: Vec::new(),
    }
    .decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(fetch_form),
        },
    ));
    let version_err = UpstreamTarballProduct {
        form_descriptor: fetch_form,
        canonical_bytes: vec![0_u8, 1_u8],
    }
    .decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(fetch_form),
        },
    ));
    let over_ceiling_err = UpstreamTarballProduct {
        form_descriptor: fetch_form,
        canonical_bytes: vec![1_u8; MAX_UPSTREAM_TARBALL_ENCODED_BYTES + 1],
    }
    .decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(fetch_form),
        },
    ));
    let trailing_err = with_trailing.decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(fetch_form),
        },
    ));
    let zero_root_err = UpstreamTarballProduct {
        form_descriptor: valid_verified.form_descriptor(),
        canonical_bytes: all_zero_root_bytes,
    }
    .decode_receipt(build_decode_upstream_tarball_params(
        DecodeUpstreamTarballParamsOverrides {
            accepted_form: Some(valid_verified.form_descriptor()),
        },
    ));

    // Assert
    assert_eq!(
        form_mismatch,
        Err(IngestDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(empty_err, Err(IngestDeclarationError::EmptyProductEncoding));
    assert_eq!(
        version_err,
        Err(IngestDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        over_ceiling_err,
        Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: MAX_UPSTREAM_TARBALL_ENCODED_BYTES + 1,
            max_bytes: MAX_UPSTREAM_TARBALL_ENCODED_BYTES,
        })
    );
    assert_eq!(
        trailing_err,
        Err(IngestDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        zero_root_err,
        Err(IngestDeclarationError::MerkleCommitment(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        ))
    );
} // upstream_tarball_product_decode_refuses_version_frame_and_domain_corruptions

/// Covers: FF-01, BRANCH-ADMIT-FETCHED-TARBALL-REFUSAL, BRANCH-ADMIT-FETCHED-TARBALL-VALID
/// Contract: TarballFetchRequestView::admit_fetched_tarball refuses mismatched URLs, bad TLS profiles, empty/truncated/oversized bodies, and lockfile digest mismatches, while wrapping immutable bytes unmodified into VerifiedTarball.
/// Arrange: valid TarballFetchRequestView, corrupted URL/TLS request views, matching and mismatched raw bytes and integrity digests.
/// Act: invoke admit_fetched_tarball across refusal and success cases and decode the resulting VerifiedTarball product.
/// Assert: exact refusal errors and exact byte-for-byte immutable tarball preservation on success.
#[test]
fn admit_fetched_tarball_validates_request_bounds_and_integrity_without_mutating_bytes() {
    // Arrange
    let raw_bytes = b"\x1f\x8b\x08\x00immutable-upstream-tarball-bytes";
    let expected_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let wrong_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0x99_u8; 64]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        });
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let request = build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
        expected_lockfile_integrity: Some(Some(expected_integrity)),
        ..TarballFetchRequestViewOverrides::default()
    });
    let wrong_alias_request = build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
        alias_key: Some(build_package_alias_key(
            ValidatedPackageAliasKeyParamsOverrides {
                package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
                    name: Some("other-pkg".to_owned()),
                })),
                ..ValidatedPackageAliasKeyParamsOverrides::default()
            },
        )),
        canonical_tarball_url: Some(request.canonical_tarball_url.clone()),
        ..TarballFetchRequestViewOverrides::default()
    });
    let pinned_tls_request = build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
        tls_profile: Some(build_tls_profile_descriptor(
            TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                    build_pinned_tls_profile_view(Default::default()),
                )),
            },
        )),
        ..TarballFetchRequestViewOverrides::default()
    });

    // Act
    let admitted = request
        .admit_fetched_tarball(build_admit_fetched_tarball_params(
            raw_bytes,
            AdmitFetchedTarballParamsOverrides {
                computed_asset_root: Some(root),
                computed_integrity: Some(expected_integrity),
                ..AdmitFetchedTarballParamsOverrides::default()
            },
        ))
        .expect("matching tarball response is admitted");
    let decoded = admitted
        .decode_receipt(build_decode_upstream_tarball_params(
            DecodeUpstreamTarballParamsOverrides {
                accepted_form: Some(admitted.form_descriptor()),
            },
        ))
        .expect("admitted VerifiedTarball decodes");

    // Assert
    assert_eq!(
        decoded,
        UpstreamTarballView::VerifiedTarball(VerifiedUpstreamTarballView {
            alias_key: request.alias_key.clone(),
            canonical_tarball_url: request.canonical_tarball_url.clone(),
            asset_root: root,
            integrity: expected_integrity,
            tarball_bytes: raw_bytes.to_vec(),
        })
    );
    assert_eq!(
        wrong_alias_request.admit_fetched_tarball(build_admit_fetched_tarball_params(
            raw_bytes,
            AdmitFetchedTarballParamsOverrides::default(),
        )),
        Err(IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias)
    );
    assert_eq!(
        pinned_tls_request.admit_fetched_tarball(build_admit_fetched_tarball_params(
            raw_bytes,
            AdmitFetchedTarballParamsOverrides::default(),
        )),
        Err(IngestDeclarationError::KeyCommitment(
            KeyCommitmentError::TlsProfileDescriptorFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            }
        ))
    );
    assert_eq!(
        request.admit_fetched_tarball(build_admit_fetched_tarball_params(
            &[],
            AdmitFetchedTarballParamsOverrides {
                declared_content_length: Some(None),
                ..AdmitFetchedTarballParamsOverrides::default()
            },
        )),
        Err(IngestDeclarationError::EmptyTarballPayload)
    );
    assert_eq!(
        request.admit_fetched_tarball(build_admit_fetched_tarball_params(
            raw_bytes,
            AdmitFetchedTarballParamsOverrides {
                computed_integrity: Some(wrong_integrity),
                ..AdmitFetchedTarballParamsOverrides::default()
            },
        )),
        Err(IngestDeclarationError::TarballIntegrityMismatch)
    );
} // admit_fetched_tarball_validates_request_bounds_and_integrity_without_mutating_bytes
