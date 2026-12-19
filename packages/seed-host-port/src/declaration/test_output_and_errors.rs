//! Unit tests for `SeedHostOutput::try_new` and `SeedHostDeclarationError` `Display` and `std::error::Error::source`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProductConstructorParamsOverrides, MerkleObjectRole, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_custody_challenge_product,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorDomain, SwarmLocatorScope, SwarmLocatorsError,
};

use super::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, SeedHostCustodyState,
    SeedHostDeclarationError, SeedHostDomain, SeedHostFinalityMode, SeedHostHoldingRecordOverrides,
    SeedHostIdentifier, SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutput, SeedHostOutputConstructorParamsOverrides, SeedHostOutputPayload,
    build_seed_host_holding_record, build_seed_host_output_constructor_params,
};

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-OUTPUT-TRY-NEW-REFUSED, BRANCH-OUTPUT-TRY-NEW-VALID
/// Contract: SeedHostOutput::try_new refuses over-bound eviction/archive vectors, Plaintext/ClaimSet roots, Provisional finalized holdings, non-AuditPacket or unverified challenge outputs, and hidden archive entries, while admitting valid outputs across all seven operation variants.
/// Arrange: invalid VoluntaryEvicted (>4096 roots and Plaintext root), CustodyCompensated (ClaimSet root), CustodyFinalized (Provisional holding), CustodyChallengeVerified (Request form and Provisional holding), ArchiveSnapshot (Provisional holding and >65536 records), and valid outputs for all seven operations.
/// Act: invoke SeedHostOutput::try_new across all invalid and valid payloads.
/// Assert: each invalid payload returns its exact SeedHostDeclarationError and each valid output reports its exact SeedHostOperationKind.
#[test]
fn output_try_new_enforces_bounds_visibility_audit_and_finalization_invariants() {
    // Arrange
    let valid_ct_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: None,
    });
    let plaintext_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: None,
    });
    let claim_set_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::ClaimSet {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: None,
    });
    let provisional_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        ..SeedHostHoldingRecordOverrides::default()
    });
    let verified_holding =
        build_seed_host_holding_record(SeedHostHoldingRecordOverrides::default());
    let request_challenge = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        },
    );
    let audit_challenge = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        },
    );

    let over_evict =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::VoluntaryEvicted {
                evicted_voluntary_roots: vec![
                    valid_ct_root.clone();
                    MAX_EVICTED_ROOTS_PER_CALL + 1
                ],
                reclaimed_bytes: 0,
                commit_receipt: None,
            }),
            capacity_snapshot: None,
        });
    let plaintext_evict =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::VoluntaryEvicted {
                evicted_voluntary_roots: vec![plaintext_root],
                reclaimed_bytes: 0,
                commit_receipt: None,
            }),
            capacity_snapshot: None,
        });
    let claim_set_comp =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyCompensated {
                object_role: SeedHostObjectRole::Ciphertext,
                compensated_root: claim_set_root,
                reclaimed_bytes: 0,
            }),
            capacity_snapshot: None,
        });
    let provisional_finalized =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyFinalized {
                holding: provisional_holding.clone(),
            }),
            capacity_snapshot: None,
        });
    let bad_challenge_form_out =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyChallengeVerified {
                holding: verified_holding.clone(),
                audit_packet: request_challenge,
            }),
            capacity_snapshot: None,
        });
    let unverified_challenge_out =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyChallengeVerified {
                holding: provisional_holding.clone(),
                audit_packet: audit_challenge.clone(),
            }),
            capacity_snapshot: None,
        });
    let hidden_archive =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
                holdings: vec![provisional_holding],
            }),
            capacity_snapshot: None,
        });
    let over_archive =
        build_seed_host_output_constructor_params(SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
                holdings: vec![verified_holding.clone(); MAX_ARCHIVE_HOLDING_RECORDS + 1],
            }),
            capacity_snapshot: None,
        });

    // Act
    let valid_pin_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides::default(),
    ))
    .expect("valid CustodyPinned output succeeds");
    let valid_finalized_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyFinalized {
                holding: verified_holding.clone(),
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid CustodyFinalized output succeeds");
    let valid_compensated_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyCompensated {
                object_role: SeedHostObjectRole::Ciphertext,
                compensated_root: valid_ct_root.clone(),
                reclaimed_bytes: 1_024,
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid CustodyCompensated output succeeds");
    let valid_updated_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::HoldingPolicyUpdated {
                holding: verified_holding.clone(),
                commit_receipt: None,
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid HoldingPolicyUpdated output succeeds");
    let valid_evicted_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::VoluntaryEvicted {
                evicted_voluntary_roots: vec![valid_ct_root],
                reclaimed_bytes: 1_024,
                commit_receipt: None,
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid VoluntaryEvicted output succeeds");
    let valid_challenge_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::CustodyChallengeVerified {
                holding: verified_holding.clone(),
                audit_packet: audit_challenge,
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid CustodyChallengeVerified output succeeds");
    let valid_archive_out = SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
                holdings: vec![verified_holding],
            }),
            capacity_snapshot: None,
        },
    ))
    .expect("valid ArchiveSnapshot output succeeds");

    // Assert
    assert_eq!(
        SeedHostOutput::try_new(over_evict),
        Err(SeedHostDeclarationError::EvictedRootCountExceedsMaximum {
            actual_count: MAX_EVICTED_ROOTS_PER_CALL + 1,
            max_count: MAX_EVICTED_ROOTS_PER_CALL,
        })
    );
    assert_eq!(
        SeedHostOutput::try_new(plaintext_evict),
        Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::Plaintext,
        })
    );
    assert_eq!(
        SeedHostOutput::try_new(claim_set_comp),
        Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::ClaimSet,
        })
    );
    assert_eq!(
        SeedHostOutput::try_new(provisional_finalized),
        Err(SeedHostDeclarationError::FinalizedHoldingRemainsProvisional)
    );
    assert_eq!(
        SeedHostOutput::try_new(bad_challenge_form_out),
        Err(SeedHostDeclarationError::AuditPacketOutputCarriesRequestForm)
    );
    assert_eq!(
        SeedHostOutput::try_new(unverified_challenge_out),
        Err(
            SeedHostDeclarationError::AuditStatusInconsistentWithCustodyState {
                custody_state: SeedHostCustodyState::Provisional,
                has_audit_status: false,
            }
        )
    );
    assert_eq!(
        SeedHostOutput::try_new(hidden_archive),
        Err(SeedHostDeclarationError::HiddenHoldingInArchiveSnapshot {
            custody_state: SeedHostCustodyState::Provisional,
        })
    );
    assert_eq!(
        SeedHostOutput::try_new(over_archive),
        Err(SeedHostDeclarationError::ArchiveRecordCountExceedsMaximum {
            actual_count: MAX_ARCHIVE_HOLDING_RECORDS + 1,
            max_count: MAX_ARCHIVE_HOLDING_RECORDS,
        })
    );
    assert_eq!(
        valid_pin_out.operation_kind(),
        SeedHostOperationKind::PinCustody
    );
    assert_eq!(
        valid_finalized_out.operation_kind(),
        SeedHostOperationKind::FinalizeCustody
    );
    assert_eq!(
        valid_compensated_out.operation_kind(),
        SeedHostOperationKind::CompensateCustody
    );
    assert_eq!(
        valid_updated_out.operation_kind(),
        SeedHostOperationKind::UpdateHoldingPolicy
    );
    assert_eq!(
        valid_evicted_out.operation_kind(),
        SeedHostOperationKind::EvictVoluntary
    );
    assert_eq!(
        valid_challenge_out.operation_kind(),
        SeedHostOperationKind::ChallengeCustody
    );
    assert_eq!(
        valid_archive_out.operation_kind(),
        SeedHostOperationKind::InspectArchive
    );
} // output_try_new_enforces_bounds_visibility_audit_and_finalization_invariants

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: SeedHostDeclarationError formats non-empty secret-free diagnostics using canonical identifier spellings and exposes Some(inner) from Error::source on all seven upstream wrapper/product variants and None on owned variants.
/// Arrange: all seven upstream wrapper/product error variants plus representative owned identifier, quota, scope, plan, slot, ticket, and archive SeedHostDeclarationError variants.
/// Act: format each error via Display and query std::error::Error::source with reference downcasting.
/// Assert: every upstream variant returns Some(inner) matching the exact inner error by equality and every owned variant returns None with non-empty canonical diagnostic text.
#[test]
fn declaration_error_display_and_error_source_preserve_upstream_errors_and_canonical_names() {
    // Arrange
    let inner_secret = SecretWrapperError::EmptyDigestKey;
    let inner_su = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let inner_idem = IdempotencyPrimitiveError::ZeroCorrelationId;
    let inner_dep = DeploymentIdentityError::ZeroDeploymentId;
    let inner_geom = PieceGeometryError::EmptyProductEncoding;
    let inner_merkle = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let inner_swarm = SwarmLocatorsError::UnknownWireCode {
        domain: SwarmLocatorDomain::LocatorKind,
        wire_code: 99,
    };

    let upstream_cases: [(SeedHostDeclarationError, bool); 7] = [
        (SeedHostDeclarationError::SecretWrapper(inner_secret), true),
        (SeedHostDeclarationError::SingleUseWrapper(inner_su), true),
        (
            SeedHostDeclarationError::IdempotencyPrimitive(inner_idem),
            true,
        ),
        (
            SeedHostDeclarationError::DeploymentIdentity(inner_dep.clone()),
            true,
        ),
        (
            SeedHostDeclarationError::PieceGeometry(inner_geom.clone()),
            true,
        ),
        (
            SeedHostDeclarationError::MerkleCommitment(inner_merkle.clone()),
            true,
        ),
        (
            SeedHostDeclarationError::SwarmLocators(inner_swarm.clone()),
            true,
        ),
    ];

    let owned_variants = [
        SeedHostDeclarationError::UnknownIdentifierName {
            domain: SeedHostDomain::Member,
            unrecognized_name: String::from("bad"),
        },
        SeedHostDeclarationError::UnknownWireCode {
            domain: SeedHostDomain::OperationKind,
            wire_code: 0,
        },
        SeedHostDeclarationError::ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::Plaintext,
        },
        SeedHostDeclarationError::UnboundedQuotaCarriesByteLimit {
            unexpected_max_bytes: 10,
        },
        SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit,
        SeedHostDeclarationError::CapacityByteArithmeticOverflow {
            current_total_bytes: u64::MAX,
            additional_bytes: 1,
        },
        SeedHostDeclarationError::DelegatedMemberRequiresCustodyChallenge {
            member_id: SeedHostIdentifier::Rqbit,
        },
        SeedHostDeclarationError::MissingRequiredInputSlot {
            operation: SeedHostOperationKind::PinCustody,
            slot: SeedHostInputSlot::PieceGeometry,
        },
        SeedHostDeclarationError::ProvisionalFlagFinalityMismatch {
            operation: SeedHostOperationKind::PinCustody,
            effective_finality: Some(SeedHostFinalityMode::Compensable),
            provisional_on_return: false,
        },
        SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        },
        SeedHostDeclarationError::UnsupportedSingleUseCommitMode {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        },
        SeedHostDeclarationError::LocatorScopeMismatch {
            expected_scope: SwarmLocatorScope::RootOnly,
            actual_scope: SwarmLocatorScope::DeploymentSidecar,
        },
        SeedHostDeclarationError::MerkleCodecMismatch {
            expected_codec: MerkleCodecKind::FieldFrame,
            actual_codec: MerkleCodecKind::EvmAbi,
        },
        SeedHostDeclarationError::SwarmCodecMismatch {
            expected_codec: SwarmCodecKind::FieldFrame,
            actual_codec: SwarmCodecKind::EvmAbi,
        },
        SeedHostDeclarationError::HiddenHoldingInArchiveSnapshot {
            custody_state: SeedHostCustodyState::ResumingTransfer,
        },
    ];

    // Act
    let owned_rendered: Vec<String> = owned_variants.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(owned_rendered.len(), owned_variants.len());
    for (err, expects_source) in &upstream_cases {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.source().is_some(), *expects_source);
    }
    assert_eq!(
        upstream_cases[0]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&inner_secret)
    );
    assert_eq!(
        upstream_cases[1]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&inner_su)
    );
    assert_eq!(
        upstream_cases[2]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&inner_idem)
    );
    assert_eq!(
        upstream_cases[3]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&inner_dep)
    );
    assert_eq!(
        upstream_cases[4]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&inner_geom)
    );
    assert_eq!(
        upstream_cases[5]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&inner_merkle)
    );
    assert_eq!(
        upstream_cases[6]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&inner_swarm)
    );

    for err in &owned_variants {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(err.source().is_none());
    }
    assert!(owned_variants[6].to_string().contains("rqbit"));
    assert!(owned_variants[7].to_string().contains("piece_geometry"));
    assert!(owned_variants[14].to_string().contains("resuming_transfer"));
} // declaration_error_display_and_error_source_preserve_upstream_errors_and_canonical_names
