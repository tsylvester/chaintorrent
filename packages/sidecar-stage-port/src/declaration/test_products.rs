//! Unit tests for [`HeaderSidecarBundle`] construction, `V1` canonical Merkle byte framing, and `decode_receipt` conformance checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    SidecarEntryProductReceiptParams, SidecarEntryViewOverrides, build_sidecar_entry_product,
    build_sidecar_entry_view,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, PlaintextRootDisclosureMode, build_merkle_outboard_product,
    build_merkle_outboard_view,
};
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, build_group_index,
};

use super::mock_fixtures::{build_aligned_bundle_view_for_form, canonical_merkle_root_for_scheme};
use super::{
    DecodeHeaderSidecarBundleParamsOverrides, HeaderSidecarBundle,
    HeaderSidecarBundleConstructorParams, HeaderSidecarBundleConstructorParamsOverrides,
    HeaderSidecarBundleFormOverrides, KeyedVerificationSidecarEntryConstructorParamsOverrides,
    MAX_SIDECAR_GROUPS_PER_BUILD, SIDECAR_OBJECT_HEADER_FIXED_BYTES, SidecarObjectEncodingVersion,
    SidecarStageDeclarationError, build_decode_header_sidecar_bundle_params,
    build_header_sidecar_bundle, build_header_sidecar_bundle_constructor_params,
    build_header_sidecar_bundle_form, build_keyed_verification_sidecar_entry,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-BUNDLE-TRY-NEW-FORM-COUNT-OR-ENTRY-REFUSAL
/// Contract: HeaderSidecarBundle::try_new refuses invalid forms, entry counts above MAX_SIDECAR_GROUPS_PER_BUILD or disagreeing with PieceGeometry::group_count, Option C1 Keyed entry presence mismatches, non-contiguous GroupIndex slots, and header binding mismatches.
/// Arrange: invalid escrow+Keyed bundle form, oversized 16,385-entry view, 1-entry view against 2-group geometry, unexpected Keyed entry under Public disclosure, non-contiguous group_index = 5 at slot 0, and mismatched DeploymentId on entry 0.
/// Act: invoke HeaderSidecarBundle::try_new across all six defective cases.
/// Assert: each case fails closed with the exact expected SidecarStageDeclarationError variant.
#[test]
fn header_sidecar_bundle_refuses_form_count_keyed_parity_contiguity_and_binding_violations() {
    // Arrange
    let base_params = build_header_sidecar_bundle_constructor_params(
        HeaderSidecarBundleConstructorParamsOverrides::default(),
    );
    let invalid_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..HeaderSidecarBundleFormOverrides::default()
    });

    let sample_entry = base_params.view.entries[0].clone();
    let mut over_ceiling_view = base_params.view.clone();
    over_ceiling_view.entries = vec![sample_entry; MAX_SIDECAR_GROUPS_PER_BUILD + 1];

    let mut wrong_count_view = base_params.view.clone();
    wrong_count_view.entries.pop();

    let mut unexpected_keyed_view = base_params.view.clone();
    unexpected_keyed_view.keyed_verification_entry = Some(build_keyed_verification_sidecar_entry(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(base_params.form.entry_form),
            view: None,
        },
    ));

    let entry0_view = base_params.view.entries[0]
        .decode_receipt(SidecarEntryProductReceiptParams {
            accepted_form: base_params.form.entry_form,
        })
        .expect("aligned entry 0 decodes");

    let non_contig_entry =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(base_params.form.entry_form),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                wrap_suite: Some(base_params.form.wrap_suite()),
                counter_layout: Some(base_params.form.counter_layout()),
                deployment_id: Some(base_params.view.deployment_id.clone()),
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(5),
                })),
                capsule: Some(entry0_view.capsule.clone()),
                ..SidecarEntryViewOverrides::default()
            })),
        });
    let mut non_contig_view = base_params.view.clone();
    non_contig_view.entries[0] = non_contig_entry;

    let other_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0xF1_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let mismatched_dep_entry =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(base_params.form.entry_form),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                wrap_suite: Some(base_params.form.wrap_suite()),
                counter_layout: Some(base_params.form.counter_layout()),
                deployment_id: Some(other_dep),
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(0),
                })),
                capsule: Some(entry0_view.capsule),
                ..SidecarEntryViewOverrides::default()
            })),
        });
    let mut mismatched_dep_view = base_params.view.clone();
    mismatched_dep_view.entries[0] = mismatched_dep_entry;

    // Act
    let r_form = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: invalid_form,
        view: base_params.view.clone(),
    });
    let r_ceiling = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: over_ceiling_view,
    });
    let r_count = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: wrong_count_view,
    });
    let r_keyed = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: unexpected_keyed_view,
    });
    let r_non_contig = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: non_contig_view,
    });
    let r_binding = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: mismatched_dep_view,
    });

    // Assert
    assert_eq!(
        r_form,
        Err(
            SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                actual_scope: IdentityScope::Asset,
                actual_mode: PlaintextRootDisclosureMode::Keyed,
            }
        )
    );
    assert_eq!(
        r_ceiling,
        Err(
            SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling {
                actual_entries: MAX_SIDECAR_GROUPS_PER_BUILD + 1,
                max_entries: MAX_SIDECAR_GROUPS_PER_BUILD,
            }
        )
    );
    assert_eq!(
        r_count,
        Err(
            SidecarStageDeclarationError::GroupEntryCountDisagreesWithGeometry {
                expected_groups: 2,
                actual_entries: 1,
            }
        )
    );
    assert_eq!(
        r_keyed,
        Err(
            SidecarStageDeclarationError::KeyedVerificationPresenceDisagreement {
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                has_keyed_entry: true,
            }
        )
    );
    assert_eq!(
        r_non_contig,
        Err(
            SidecarStageDeclarationError::NonContiguousOrMismatchedGroupEntry {
                expected_group_index: 0,
                actual_group_index: 5,
            }
        )
    );
    assert_eq!(
        r_binding,
        Err(
            SidecarStageDeclarationError::EntryBindingDisagreesWithSidecarHeader { group_index: 0 }
        )
    );
} // header_sidecar_bundle_refuses_form_count_keyed_parity_contiguity_and_binding_violations

/// Covers: CR-06, CR-11, EC-01, BRANCH-BUNDLE-TRY-NEW-FRAMING-OR-OUTBOARD-REFUSAL
/// Contract: HeaderSidecarBundle::try_new and decode_receipt refuse sidecar_outboard root/length disagreements, receipt form mismatches, empty encodings, unsupported encoding versions, and malformed u32le frames.
/// Arrange: bundle constructor params with mismatched outboard total_byte_length and mismatched outboard root, plus built HeaderSidecarBundle wrappers mutated with wrong accepted_form, empty encoding, unsupported version tag 0_u8, and trailing byte.
/// Act: invoke try_new() and decode_receipt() across all six cases.
/// Assert: each case fails closed with OutboardRootOrLengthDisagreement, BundleReceiptFormDisagreement, EmptyCanonicalEncoding, UnsupportedEncodingVersion, or MalformedCanonicalFrame.
#[test]
fn header_sidecar_bundle_refuses_outboard_framing_and_receipt_corruptions() {
    // Arrange
    let base_params = build_header_sidecar_bundle_constructor_params(
        HeaderSidecarBundleConstructorParamsOverrides::default(),
    );
    let expected_merkle_len = u64::try_from(
        base_params
            .view
            .encode_canonical_merkle_bytes(base_params.form)
            .expect("canonical Merkle bytes encode")
            .len(),
    )
    .expect("fits u64");

    let wrong_len_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(base_params.form.sidecar_outboard_form()),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                disclosure_mode: Some(None),
                root: Some(canonical_merkle_root_for_scheme(
                    CommitmentSchemeId::CtMerkle512_4kV1,
                    0x6E ^ 0x3A,
                )),
                total_byte_length: Some(149),
                outboard_bytes: Some(149_u64.to_le_bytes().to_vec()),
            })),
        });
    let mut wrong_len_view = base_params.view.clone();
    wrong_len_view.sidecar_outboard = wrong_len_outboard;

    let other_root = canonical_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, 0xAA);
    let expected_outboard_bytes_len = CommitmentSchemeId::CtMerkle512_4kV1
        .expected_outboard_byte_length(expected_merkle_len)
        .expect("outboard size");
    let mut other_outboard_bytes = vec![0x33_u8; expected_outboard_bytes_len];
    other_outboard_bytes[..8].copy_from_slice(&expected_merkle_len.to_le_bytes());
    let wrong_root_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(base_params.form.sidecar_outboard_form()),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                disclosure_mode: Some(None),
                root: Some(other_root),
                total_byte_length: Some(expected_merkle_len),
                outboard_bytes: Some(other_outboard_bytes),
            })),
        });
    let mut wrong_root_view = base_params.view.clone();
    wrong_root_view.sidecar_outboard = wrong_root_outboard;

    let valid_bundle =
        build_header_sidecar_bundle(HeaderSidecarBundleConstructorParamsOverrides::default());
    let other_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let empty_bundle = HeaderSidecarBundle {
        form: valid_bundle.form(),
        encoding: Vec::new(),
    };
    let zero_ver_bundle = HeaderSidecarBundle {
        form: valid_bundle.form(),
        encoding: vec![0_u8, 0, 0, 0, 0],
    };
    let mut trailing_bytes = valid_bundle.encoding.clone();
    trailing_bytes.push(0_u8);
    let trailing_bundle = HeaderSidecarBundle {
        form: valid_bundle.form(),
        encoding: trailing_bytes,
    };

    // Act
    let r_wrong_len = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: wrong_len_view,
    });
    let r_wrong_root = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: base_params.form,
        view: wrong_root_view,
    });
    let r_form_mismatch = valid_bundle.decode_receipt(build_decode_header_sidecar_bundle_params(
        DecodeHeaderSidecarBundleParamsOverrides {
            accepted_form: Some(other_form),
        },
    ));
    let r_empty = empty_bundle.decode_receipt(build_decode_header_sidecar_bundle_params(
        DecodeHeaderSidecarBundleParamsOverrides::default(),
    ));
    let r_zero_ver = zero_ver_bundle.decode_receipt(build_decode_header_sidecar_bundle_params(
        DecodeHeaderSidecarBundleParamsOverrides::default(),
    ));
    let r_trailing = trailing_bundle.decode_receipt(build_decode_header_sidecar_bundle_params(
        DecodeHeaderSidecarBundleParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        r_wrong_len,
        Err(
            SidecarStageDeclarationError::OutboardRootOrLengthDisagreement {
                expected_bytes: expected_merkle_len,
                actual_bytes: 149,
            }
        )
    );
    assert_eq!(
        r_wrong_root,
        Err(
            SidecarStageDeclarationError::OutboardRootOrLengthDisagreement {
                expected_bytes: expected_merkle_len,
                actual_bytes: expected_merkle_len,
            }
        )
    );
    assert_eq!(
        r_form_mismatch,
        Err(
            SidecarStageDeclarationError::BundleReceiptFormDisagreement {
                expected_form: other_form,
                actual_form: valid_bundle.form(),
            }
        )
    );
    assert_eq!(
        r_empty,
        Err(SidecarStageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        r_zero_ver,
        Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag: 0_u8 })
    );
    assert_eq!(
        r_trailing,
        Err(SidecarStageDeclarationError::MalformedCanonicalFrame)
    );
} // header_sidecar_bundle_refuses_outboard_framing_and_receipt_corruptions

/// Covers: CR-06, CR-11, EC-01, BRANCH-BUNDLE-VALID-AND-PROJECTIONS
/// Contract: HeaderSidecarBundleView::encode_canonical_merkle_bytes and HeaderSidecarBundle::try_new / decode_receipt round-trip 0-group Public and multi-group Keyed bundles with V1-prefixed 149-byte fixed headers.
/// Arrange: a 0-group Public HeaderSidecarBundleForm/View and a 2-group ExplicitPublisher Keyed HeaderSidecarBundleForm/View.
/// Act: encode canonical Merkle bytes, construct HeaderSidecarBundle wrappers via try_new, inspect form(), and decode via decode_receipt.
/// Assert: 0-group canonical Merkle bytes equal SIDECAR_OBJECT_HEADER_FIXED_BYTES (149), Keyed bundle carries Some(KeyedVerificationSidecarEntry), and both decode_receipt calls return the exact input views.
#[test]
fn header_sidecar_bundle_encodes_v1_merkle_stream_and_round_trips_receipt() {
    // Arrange
    let zero_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default());
    let zero_view =
        build_aligned_bundle_view_for_form(zero_form, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0, 0x33);
    let keyed_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
        entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let keyed_view =
        build_aligned_bundle_view_for_form(keyed_form, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2, 0x48);

    // Act
    let zero_merkle = zero_view
        .encode_canonical_merkle_bytes(zero_form)
        .expect("0-group merkle bytes");
    let zero_bundle = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: zero_form,
        view: zero_view.clone(),
    })
    .expect("0-group bundle constructs");
    let decoded_zero = zero_bundle
        .decode_receipt(build_decode_header_sidecar_bundle_params(
            DecodeHeaderSidecarBundleParamsOverrides {
                accepted_form: Some(zero_form),
            },
        ))
        .expect("0-group bundle decodes");

    let keyed_bundle = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
        form: keyed_form,
        view: keyed_view.clone(),
    })
    .expect("Keyed bundle constructs");
    let decoded_keyed = keyed_bundle
        .decode_receipt(build_decode_header_sidecar_bundle_params(
            DecodeHeaderSidecarBundleParamsOverrides {
                accepted_form: Some(keyed_form),
            },
        ))
        .expect("Keyed bundle decodes");

    // Assert
    assert_eq!(zero_merkle.len(), SIDECAR_OBJECT_HEADER_FIXED_BYTES);
    assert_eq!(zero_merkle[0], SidecarObjectEncodingVersion::V1.wire_tag());
    assert_eq!(zero_bundle.form(), zero_form);
    assert_eq!(decoded_zero, zero_view);
    assert_eq!(keyed_bundle.form(), keyed_form);
    assert!(decoded_keyed.keyed_verification_entry.is_some());
    assert_eq!(decoded_keyed, keyed_view);
} // header_sidecar_bundle_encodes_v1_merkle_stream_and_round_trips_receipt
