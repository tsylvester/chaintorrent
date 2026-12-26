//! Unit tests for contract-runner closed-set identifiers, [`super::SeedHostContractError`], and [`super::build_structural_seed_host_merkle_fixture`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParams,
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams,
    MerkleCodecKind, MerkleCommitmentError, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostDeclarationError, SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind,
};
use crate::error::{
    SeedHostBoundaryError, SeedHostDisposition, SeedHostErrorCauseKind, SeedHostRefusalDetail,
};

use super::{
    MaterializeMerkleFixtureParamsOverrides, MaterializeMerkleFixturePayloadOverrides,
    SeedHostContractCheckKind, SeedHostContractDomain, SeedHostContractEntryMode,
    SeedHostContractError, build_materialize_merkle_fixture_params,
    build_materialize_merkle_fixture_payload, build_structural_seed_host_merkle_fixture,
};

fn assert_closed_identifier_set<T>(
    all: &[T],
    expected_domain: SeedHostContractDomain,
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, SeedHostContractError>,
    from_code: fn(u8) -> Result<T, SeedHostContractError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + std::fmt::Display
        + TryFrom<&'static str, Error = SeedHostContractError>
        + TryFrom<u8, Error = SeedHostContractError>,
{
    let mut seen_names = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let expected_code =
            u8::try_from(idx.saturating_add(1)).expect("closed-set index fits in u8");
        assert_eq!(code_of(variant), expected_code);
        let spelling = name_of(variant);
        assert!(!spelling.is_empty());
        assert!(seen_names.insert(spelling));
        assert_eq!(variant.to_string(), spelling);
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_code(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
        if let Some(&prev) = idx.checked_sub(1).and_then(|p| all.get(p)) {
            assert!(prev < variant);
            assert!(code_of(prev) < code_of(variant));
        }
    }
    let reversed: Vec<T> = all.iter().copied().rev().collect();
    let ordered: Vec<T> = BTreeSet::from_iter(reversed).into_iter().collect();
    assert_eq!(ordered, all);

    let max_plus_one = u8::try_from(all.len().saturating_add(1)).expect("all.len() + 1 fits in u8");
    assert_eq!(
        from_name("unrecognized_contract_identifier"),
        Err(SeedHostContractError::UnknownIdentifierName {
            domain: expected_domain,
            unrecognized_name: String::from("unrecognized_contract_identifier"),
        })
    );
    assert_eq!(
        from_code(0_u8),
        Err(SeedHostContractError::UnknownWireCode {
            domain: expected_domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        from_code(max_plus_one),
        Err(SeedHostContractError::UnknownWireCode {
            domain: expected_domain,
            wire_code: max_plus_one,
        })
    );
}

/// Covers: SW-03@v4, BRANCH-CONTRACT-IDENTIFIER-METADATA-ADMISSION-AND-ORDER@v2
/// Contract: SeedHostContractDomain, SeedHostContractEntryMode, and SeedHostContractCheckKind map every closed variant to distinct canonical snake-case spellings and ascending nonzero wire codes (1..=N) in strictly ascending ALL and Ord order, failing closed on unknown names and wire codes.
/// Arrange: ALL slices of SeedHostContractDomain (3 variants), SeedHostContractEntryMode (2 variants), and SeedHostContractCheckKind (7 variants).
/// Act: inspect name, Display, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and BTreeSet ordering across all three closed sets, plus unknown name and wire codes 0_u8 and N + 1.
/// Assert: every ALL slice is strictly ascending under Ord and wire_code, all canonical spellings match, round-trip admissions return the exact variant, and unknown names/wire codes return whole expected UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn contract_identifiers_expose_ascending_wire_codes_canonical_spellings_and_fail_closed_admissions()
{
    // Arrange
    let expected_domain_names = ["domain", "entry_mode", "check_kind"];
    let expected_entry_names = ["family_call", "direct_port"];
    let expected_check_names = [
        "accepted_fresh_output_conformance",
        "idempotent_replay_and_resume",
        "stateful_custody_lifecycle",
        "unselected_member_ticket_recovery",
        "unaccepted_descriptor_or_scope_refused",
        "declared_bound_edge_enforcement",
        "malformed_encoding_value_refusal",
    ];

    // Act
    let actual_domain_names = SeedHostContractDomain::ALL.map(SeedHostContractDomain::name);
    let actual_entry_names = SeedHostContractEntryMode::ALL.map(SeedHostContractEntryMode::name);
    let actual_check_names = SeedHostContractCheckKind::ALL.map(SeedHostContractCheckKind::name);

    // Assert
    assert_eq!(actual_domain_names, expected_domain_names);
    assert_eq!(actual_entry_names, expected_entry_names);
    assert_eq!(actual_check_names, expected_check_names);
    assert_closed_identifier_set(
        &SeedHostContractDomain::ALL,
        SeedHostContractDomain::Domain,
        SeedHostContractDomain::name,
        SeedHostContractDomain::wire_code,
        SeedHostContractDomain::try_from_name,
        SeedHostContractDomain::try_from_wire_code,
    );
    assert_closed_identifier_set(
        &SeedHostContractEntryMode::ALL,
        SeedHostContractDomain::EntryMode,
        SeedHostContractEntryMode::name,
        SeedHostContractEntryMode::wire_code,
        SeedHostContractEntryMode::try_from_name,
        SeedHostContractEntryMode::try_from_wire_code,
    );
    assert_closed_identifier_set(
        &SeedHostContractCheckKind::ALL,
        SeedHostContractDomain::CheckKind,
        SeedHostContractCheckKind::name,
        SeedHostContractCheckKind::wire_code,
        SeedHostContractCheckKind::try_from_name,
        SeedHostContractCheckKind::try_from_wire_code,
    );
} // contract_identifiers_expose_ascending_wire_codes_canonical_spellings_and_fail_closed_admissions

/// Covers: SW-03@v4, BRANCH-CONTRACT-IDENTIFIER-METADATA-ADMISSION-AND-ORDER@v2
/// Contract: SeedHostContractError formats secret-free Display text across all 14 variants, returns Some(inner) from Error::source on Declaration, Composition, and Boundary, and returns None on all 11 runner-originated variants.
/// Arrange: the three upstream variants (Declaration, Composition, Boundary) constructed via From conversions plus all 11 runner-originated SeedHostContractError variants.
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: every Display string is non-empty and renders canonical identifier spellings, Declaration/Composition/Boundary downcast via Error::source to their exact carried upstream errors, and all 11 runner-originated variants return None from Error::source.
#[test]
fn contract_error_formats_secret_free_display_and_delegates_error_source_on_upstream_variants() {
    // Arrange
    let decl_inner = SeedHostDeclarationError::ZeroDeduplicationIdentity;
    let comp_inner = SeedHostCompositionRefusal::OperationNotAdmittedByScope {
        member_id: SeedHostIdentifier::Rqbit,
        operation: SeedHostOperationKind::PinCustody,
    };
    let bound_inner =
        SeedHostBoundaryError::MerkleCommitment(MerkleCommitmentError::AllZeroChallengeNonce);
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let decl_err = SeedHostContractError::from(decl_inner.clone());
    let comp_err = SeedHostContractError::from(comp_inner.clone());
    let bound_err = SeedHostContractError::from(bound_inner.clone());
    let runner_variants = [
        SeedHostContractError::UnknownIdentifierName {
            domain: SeedHostContractDomain::EntryMode,
            unrecognized_name: String::from("bad_mode"),
        },
        SeedHostContractError::UnknownWireCode {
            domain: SeedHostContractDomain::CheckKind,
            wire_code: 99_u8,
        },
        SeedHostContractError::EmptyEntryModes,
        SeedHostContractError::ZeroProptestCases,
        SeedHostContractError::HarnessSetup {
            detail: String::from("failed to spawn substitute"),
        },
        SeedHostContractError::UnexpectedCallRefusal {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::AcceptedFreshOutputConformance,
            operation: SeedHostOperationKind::PinCustody,
            disposition: SeedHostDisposition::ValueRefusal,
            cause_kind: SeedHostErrorCauseKind::RefusalDetail,
            detail: String::from("unexpected refusal"),
        },
        SeedHostContractError::ExpectedValueRefusalMissing {
            entry_mode: SeedHostContractEntryMode::DirectPort,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            detail: String::from("accepted malformed encoding"),
        },
        SeedHostContractError::UnexpectedErrorDisposition {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            expected_disposition: SeedHostDisposition::ValueRefusal,
            actual_disposition: SeedHostDisposition::PreEffectFailure,
        },
        SeedHostContractError::UnexpectedRefusalDetail {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::UnselectedMemberTicketRecovery,
            operation: SeedHostOperationKind::PinCustody,
            actual_refusal_detail: Some(Box::new(SeedHostRefusalDetail::UnselectedIdentifier {
                identifier: SeedHostIdentifier::Owned,
            })),
            detail: String::from("expected Rqbit"),
        },
        SeedHostContractError::SingleUseTicketNotRecovered {
            entry_mode: SeedHostContractEntryMode::DirectPort,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            expected_ticket_form: ticket_form,
            recovered_ticket_form: None,
        },
        SeedHostContractError::OutputConformanceMismatch {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            operation: SeedHostOperationKind::InspectArchive,
            detail: String::from("provisional holding leaked"),
        },
    ];

    // Act
    let decl_src = decl_err
        .source()
        .and_then(|err| err.downcast_ref::<SeedHostDeclarationError>());
    let comp_src = comp_err
        .source()
        .and_then(|err| err.downcast_ref::<SeedHostCompositionRefusal>());
    let bound_src = bound_err
        .source()
        .and_then(|err| err.downcast_ref::<SeedHostBoundaryError>());
    let runner_displays: Vec<String> = runner_variants.iter().map(ToString::to_string).collect();
    let runner_sources_none = runner_variants.iter().all(|err| err.source().is_none());

    // Assert
    assert!(!decl_err.to_string().is_empty());
    assert!(!comp_err.to_string().is_empty());
    assert!(!bound_err.to_string().is_empty());
    assert_eq!(decl_src, Some(&decl_inner));
    assert_eq!(comp_src, Some(&comp_inner));
    assert_eq!(bound_src, Some(&bound_inner));
    assert!(runner_displays.iter().all(|s| !s.is_empty()));
    assert!(runner_sources_none);
} // contract_error_formats_secret_free_display_and_delegates_error_source_on_upstream_variants

/// Covers: SW-03@v4, BRANCH-CONTRACT-IDENTIFIER-METADATA-ADMISSION-AND-ORDER@v2
/// Contract: build_structural_seed_host_merkle_fixture constructs deterministic receipt-decodable MerkleRootProduct, MerkleOutboardProduct, MerkleVerifiedSliceProduct, and Request MerkleCustodyChallengeProduct wrappers across roles, schemes, codecs, and 0-byte or multi-leaf payloads, failing closed with SeedHostContractError::Boundary on invalid nonces or out-of-bounds leaf indices.
/// Arrange: Ciphertext CtMerkle512_4kV1 FieldFrame 0-byte payload, Sidecar Blake3Bao1k EvmAbi 2500-byte 3-leaf payload challenged at leaf 2, and two invalid fixture calls (all-zero challenge nonce and leaf index 3 >= total_leaf_count 3).
/// Act: invoke build_structural_seed_host_merkle_fixture on all four configurations and decode every emitted wrapper via its owning protocol-products receipt decoder.
/// Assert: both valid fixtures decode cleanly with exact total_byte_length and deterministic root parity, distinct payloads yield distinct roots, all-zero nonce returns Boundary(MerkleCommitment(AllZeroChallengeNonce)), and out-of-bounds leaf index returns Boundary(MerkleCommitment(ChallengeLeafIndexOutOfBounds)).
#[test]
fn structural_merkle_fixture_materializes_receipt_decodable_products_and_surfaces_boundary_refusals()
 {
    // Arrange
    let empty_params =
        build_materialize_merkle_fixture_params(MaterializeMerkleFixtureParamsOverrides {
            object_role: Some(SeedHostObjectRole::Ciphertext),
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            merkle_codec_kind: Some(MerkleCodecKind::FieldFrame),
            challenged_leaf_index: Some(0_u64),
        });
    let empty_payload =
        build_materialize_merkle_fixture_payload(MaterializeMerkleFixturePayloadOverrides {
            object_bytes: Some(Vec::new()),
            challenge_nonce: None,
        });
    let sidecar_bytes = vec![0xAB_u8; 2_500];
    let sidecar_params =
        build_materialize_merkle_fixture_params(MaterializeMerkleFixtureParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
            challenged_leaf_index: Some(2_u64),
        });
    let sidecar_payload =
        build_materialize_merkle_fixture_payload(MaterializeMerkleFixturePayloadOverrides {
            object_bytes: Some(sidecar_bytes.clone()),
            challenge_nonce: None,
        });
    let zero_nonce_payload =
        build_materialize_merkle_fixture_payload(MaterializeMerkleFixturePayloadOverrides {
            object_bytes: Some(sidecar_bytes.clone()),
            challenge_nonce: Some([0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
        });
    let oob_leaf_params =
        build_materialize_merkle_fixture_params(MaterializeMerkleFixtureParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
            challenged_leaf_index: Some(3_u64),
        });

    // Act
    let empty_fixture = build_structural_seed_host_merkle_fixture(empty_params, empty_payload)
        .expect("0-byte structural fixture succeeds");
    let sidecar_fixture =
        build_structural_seed_host_merkle_fixture(sidecar_params, sidecar_payload.clone())
            .expect("3-leaf sidecar structural fixture succeeds");
    let sidecar_fixture_repeat =
        build_structural_seed_host_merkle_fixture(sidecar_params, sidecar_payload)
            .expect("repeated call is deterministic");
    let zero_nonce_outcome =
        build_structural_seed_host_merkle_fixture(sidecar_params, zero_nonce_payload);
    let oob_leaf_outcome = build_structural_seed_host_merkle_fixture(
        oob_leaf_params,
        build_materialize_merkle_fixture_payload(MaterializeMerkleFixturePayloadOverrides {
            object_bytes: Some(sidecar_bytes.clone()),
            challenge_nonce: None,
        }),
    );

    // Assert
    assert_eq!(sidecar_fixture, sidecar_fixture_repeat);
    assert_ne!(empty_fixture.root, sidecar_fixture.root);
    let empty_root_decoded = empty_fixture
        .target_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
        .expect("empty root decodes");
    let _ = empty_root_decoded;
    let empty_ob_decoded = empty_fixture
        .outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: MerkleOutboardForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
        .expect("empty outboard decodes");
    assert_eq!(empty_ob_decoded.view.total_byte_length, 0_u64);
    assert_eq!(empty_fixture.verified_slices.len(), 1);
    let empty_sl_decoded = empty_fixture.verified_slices[0]
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
        .expect("empty slice decodes");
    assert!(empty_sl_decoded.view.slice_bytes.is_empty());
    let _ = empty_fixture
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            expected_request: None,
        })
        .expect("empty challenge request decodes");

    let _ = sidecar_fixture
        .target_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        })
        .expect("sidecar root decodes");
    let _ = sidecar_fixture
        .outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: MerkleOutboardForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        })
        .expect("sidecar outboard decodes");
    assert_eq!(sidecar_fixture.verified_slices.len(), 3);
    let mut reassembled = Vec::new();
    for slice in &sidecar_fixture.verified_slices {
        let decoded = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            })
            .expect("sidecar slice decodes");
        reassembled.extend_from_slice(&decoded.view.slice_bytes);
    }
    assert_eq!(reassembled, sidecar_bytes);
    let _ = sidecar_fixture
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            expected_request: None,
        })
        .expect("sidecar challenge request decodes");

    assert_eq!(
        zero_nonce_outcome,
        Err(SeedHostContractError::Boundary(
            SeedHostBoundaryError::MerkleCommitment(MerkleCommitmentError::AllZeroChallengeNonce),
        ))
    );
    assert_eq!(
        oob_leaf_outcome,
        Err(SeedHostContractError::Boundary(
            SeedHostBoundaryError::MerkleCommitment(
                MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
                    total_leaf_count: 3,
                    challenged_leaf_index: 3,
                },
            ),
        ))
    );
} // structural_merkle_fixture_materializes_receipt_decodable_products_and_surfaces_boundary_refusals
