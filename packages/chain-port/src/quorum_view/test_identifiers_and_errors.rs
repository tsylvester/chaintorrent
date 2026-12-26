//! Unit tests proving closed-set ordering, identifier spellings/wire codes, boundary admissions, and query/reference/output projections.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, EntitlementIdConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::call::{ChainEndpointOrdinalConstructorParamsOverrides, build_chain_endpoint_ordinal};
use crate::declaration::{ChainOperation, ChainOutputSlot};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides, ChainIdentifier,
    SettlementReferenceOverrides, build_archive_envelope_lookup_key, build_attempt_context,
    build_settlement_reference,
};
use crate::port::{
    AssetLedgerQueryTarget, CurrentSettlementReferenceOutput,
    EvaluateAuthorizationBatchOutputOverrides, EvaluateAuthorizationOutputOverrides,
    InspectReferenceTierOutputOverrides, ReadAccountAndEnvelopeKeysOutputOverrides,
    ReadAssetSupplyAndParameterSetsOutputOverrides, ReadDeploymentAndLocatorsOutputOverrides,
    ReadEntitlementTransitionsAndLocksOutputOverrides, ReadGrantRequestsBatchOutputOverrides,
    RecoverArchiveEnvelopeOutputOverrides, VerifyStateAndEventProofsOutputOverrides,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_output,
    build_inspect_reference_tier_output, build_read_account_and_envelope_keys_output,
    build_read_asset_supply_and_parameter_sets_output, build_read_deployment_and_locators_output,
    build_read_entitlement_transitions_and_locks_output, build_read_grant_requests_batch_output,
    build_recover_archive_envelope_output, build_verify_state_and_event_proofs_output,
};

use super::interface::{
    QuorumEndpointDisposition, QuorumQueryKind, QuorumReadQuery, QuorumReferenceMode,
    QuorumReferenceSelection, QuorumVerifiedOutput, QuorumViewDomain, QuorumViewValidationError,
};
use super::mock::{
    QuorumEndpointObservationOverrides, QuorumFreshnessEvidenceOverrides,
    build_quorum_endpoint_observation, build_quorum_freshness_evidence,
};
use super::test_fixture_helpers::build_ref_at;

/// Covers: XA-06@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders every ALL slice in strictly ascending Ord and nonzero wire_code order and orders QuorumReferenceSelection, QuorumEndpointObservation, and QuorumFreshnessEvidence deterministically.
/// Arrange: ALL slices of QuorumViewDomain, QuorumReferenceMode, QuorumQueryKind, and QuorumEndpointDisposition plus paired QuorumReferenceSelection, QuorumEndpointObservation, and QuorumFreshnessEvidence values.
/// Act: check pairwise derived Ord and wire_code ascent and round-trip each ALL slice through BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code with BTreeSet iteration reproducing ALL, and composite ordering compares deterministically by variant/field.
#[test]
fn closed_sets_and_value_records_preserve_strict_ascending_order() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        100,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let sel_a = QuorumReferenceSelection::DiscoverCommonHead {
        target_tier: SettlementTierIdentifier::Soft,
    };
    let sel_b = QuorumReferenceSelection::PinnedCheckpoint {
        reference: Box::new(base_ref),
    };
    let obs_0 = build_quorum_endpoint_observation(QuorumEndpointObservationOverrides {
        endpoint_ordinal: Some(build_chain_endpoint_ordinal(
            ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(0) },
        )),
        ..QuorumEndpointObservationOverrides::default()
    });
    let obs_1 = build_quorum_endpoint_observation(QuorumEndpointObservationOverrides {
        endpoint_ordinal: Some(build_chain_endpoint_ordinal(
            ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(1) },
        )),
        ..QuorumEndpointObservationOverrides::default()
    });
    let fresh_a = build_quorum_freshness_evidence(QuorumFreshnessEvidenceOverrides {
        anchor_unix_millis: Some(1_700_000_000_000),
        ..QuorumFreshnessEvidenceOverrides::default()
    });
    let fresh_b = build_quorum_freshness_evidence(QuorumFreshnessEvidenceOverrides {
        anchor_unix_millis: Some(1_700_000_001_000),
        ..QuorumFreshnessEvidenceOverrides::default()
    });

    // Act
    let domain_set: BTreeSet<QuorumViewDomain> = QuorumViewDomain::ALL.into_iter().collect();
    let mode_set: BTreeSet<QuorumReferenceMode> = QuorumReferenceMode::ALL.into_iter().collect();
    let query_set: BTreeSet<QuorumQueryKind> = QuorumQueryKind::ALL.into_iter().collect();
    let disp_set: BTreeSet<QuorumEndpointDisposition> =
        QuorumEndpointDisposition::ALL.into_iter().collect();

    // Assert
    assert!(
        QuorumViewDomain::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        QuorumReferenceMode::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        QuorumQueryKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        QuorumEndpointDisposition::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        QuorumViewDomain::ALL
    );
    assert_eq!(
        mode_set.into_iter().collect::<Vec<_>>(),
        QuorumReferenceMode::ALL
    );
    assert_eq!(
        query_set.into_iter().collect::<Vec<_>>(),
        QuorumQueryKind::ALL
    );
    assert_eq!(
        disp_set.into_iter().collect::<Vec<_>>(),
        QuorumEndpointDisposition::ALL
    );
    assert!(sel_a < sel_b);
    assert!(obs_0 < obs_1);
    assert!(fresh_a < fresh_b);
} // closed_sets_and_value_records_preserve_strict_ascending_order

/// Covers: XA-06@v3, BS36, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all four wire-coded closed identifiers map to distinct snake-case spellings and 1..=N wire codes, round-trip through try_from_name/try_from_wire_code and TryFrom, and fail closed on unknown names and reserved zero or out-of-range wire codes.
/// Arrange: all variants across QuorumViewDomain, QuorumReferenceMode, QuorumQueryKind, and QuorumEndpointDisposition plus invalid names and wire codes (0 and out-of-range).
/// Act: exercise name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: valid spellings and wire codes round-trip identically and invalid names/codes return exact typed UnknownIdentifierName and UnrecognizedWireCode errors.
#[test]
fn closed_identifiers_admit_canonical_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let bad_names = ["", " ", "DOMAIN", "quorum_view_domain ", "unknown_value"];

    // Act
    let domain_codes: Vec<u8> = QuorumViewDomain::ALL
        .into_iter()
        .map(QuorumViewDomain::wire_code)
        .collect();
    let mode_codes: Vec<u8> = QuorumReferenceMode::ALL
        .into_iter()
        .map(QuorumReferenceMode::wire_code)
        .collect();
    let query_codes: Vec<u8> = QuorumQueryKind::ALL
        .into_iter()
        .map(QuorumQueryKind::wire_code)
        .collect();
    let disp_codes: Vec<u8> = QuorumEndpointDisposition::ALL
        .into_iter()
        .map(QuorumEndpointDisposition::wire_code)
        .collect();

    // Assert
    assert_eq!(domain_codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(mode_codes, vec![1_u8, 2_u8]);
    assert_eq!(query_codes, (1_u8..=11_u8).collect::<Vec<_>>());
    assert_eq!(disp_codes, (1_u8..=6_u8).collect::<Vec<_>>());
    for (idx, variant) in QuorumViewDomain::ALL.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(QuorumViewDomain::try_from_name(variant.name()), Ok(variant));
        assert_eq!(QuorumViewDomain::try_from(variant.name()), Ok(variant));
        assert_eq!(
            QuorumViewDomain::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(QuorumViewDomain::try_from(expected_code), Ok(variant));
    }
    for (idx, variant) in QuorumReferenceMode::ALL.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            QuorumReferenceMode::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(QuorumReferenceMode::try_from(variant.name()), Ok(variant));
        assert_eq!(
            QuorumReferenceMode::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(QuorumReferenceMode::try_from(expected_code), Ok(variant));
    }
    for (idx, variant) in QuorumQueryKind::ALL.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.name(), variant.into_chain_operation().name());
        assert_eq!(QuorumQueryKind::try_from_name(variant.name()), Ok(variant));
        assert_eq!(QuorumQueryKind::try_from(variant.name()), Ok(variant));
        assert_eq!(
            QuorumQueryKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(QuorumQueryKind::try_from(expected_code), Ok(variant));
    }
    for (idx, variant) in QuorumEndpointDisposition::ALL.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            QuorumEndpointDisposition::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            QuorumEndpointDisposition::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            QuorumEndpointDisposition::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            QuorumEndpointDisposition::try_from(expected_code),
            Ok(variant)
        );
    }
    for bad in bad_names {
        assert_eq!(
            QuorumViewDomain::try_from_name(bad),
            Err(QuorumViewValidationError::UnknownIdentifierName {
                domain: QuorumViewDomain::Domain,
            })
        );
        assert_eq!(
            QuorumReferenceMode::try_from_name(bad),
            Err(QuorumViewValidationError::UnknownIdentifierName {
                domain: QuorumViewDomain::ReferenceMode,
            })
        );
        assert_eq!(
            QuorumQueryKind::try_from_name(bad),
            Err(QuorumViewValidationError::UnknownIdentifierName {
                domain: QuorumViewDomain::QueryKind,
            })
        );
        assert_eq!(
            QuorumEndpointDisposition::try_from_name(bad),
            Err(QuorumViewValidationError::UnknownIdentifierName {
                domain: QuorumViewDomain::EndpointDisposition,
            })
        );
    }
    for bad_code in [0_u8, 5_u8, u8::MAX] {
        assert_eq!(
            QuorumViewDomain::try_from_wire_code(bad_code),
            Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::Domain,
                wire_code: bad_code,
            })
        );
    }
    for bad_code in [0_u8, 3_u8, u8::MAX] {
        assert_eq!(
            QuorumReferenceMode::try_from_wire_code(bad_code),
            Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::ReferenceMode,
                wire_code: bad_code,
            })
        );
    }
    for bad_code in [0_u8, 12_u8, u8::MAX] {
        assert_eq!(
            QuorumQueryKind::try_from_wire_code(bad_code),
            Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::QueryKind,
                wire_code: bad_code,
            })
        );
    }
    for bad_code in [0_u8, 7_u8, u8::MAX] {
        assert_eq!(
            QuorumEndpointDisposition::try_from_wire_code(bad_code),
            Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::EndpointDisposition,
                wire_code: bad_code,
            })
        );
    }
} // closed_identifiers_admit_canonical_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: XA-06@v3, BS36, BRANCH-QUERY-AND-REFERENCE-PROJECTIONS
/// Contract: QuorumQueryKind, QuorumReferenceSelection, QuorumReadQuery, and QuorumVerifiedOutput project bijectively across all eleven quorum operations, refuse non-quorum operations, and flag Chain_PQ proof companions accurately.
/// Arrange: all eleven QuorumQueryKind, QuorumReadQuery, and QuorumVerifiedOutput variants plus both QuorumReferenceSelection modes and both non-quorum ChainOperation values.
/// Act: invoke into_chain_operation, from_chain_operation, requires_chain_pq_proof_companion, mode, target_tier, pinned_reference, query_kind, operation, and output_slot.
/// Assert: all eleven variants match bijectively, ReadServiceDeclaration and EstimateFeeAndResources return DisallowedNonQuorumOperation, and Chain_PQ proof companions are required on exactly the eight state/authorization/archive kinds.
#[test]
fn query_reference_and_output_projections_align_across_all_eleven_operations() {
    // Arrange
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..SettlementReferenceOverrides::default()
    });
    let discover = QuorumReferenceSelection::DiscoverCommonHead {
        target_tier: SettlementTierIdentifier::Soft,
    };
    let pinned = QuorumReferenceSelection::PinnedCheckpoint {
        reference: Box::new(base_ref),
    };
    let queries = [
        QuorumReadQuery::SettlementHead,
        QuorumReadQuery::ReferenceTierInspection,
        QuorumReadQuery::SingleAuthorization {
            attempt_context: build_attempt_context(AttemptContextOverrides::default()),
        },
        QuorumReadQuery::AuthorizationBatch {
            contexts: vec![build_attempt_context(AttemptContextOverrides::default())],
            page_offset: 0,
            max_page_items: 1,
        },
        QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        QuorumReadQuery::AssetSupplyAndParameterSets {
            target: AssetLedgerQueryTarget::AssetRoot {
                asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    ..MerkleRootConstructorParamsOverrides::default()
                }),
                root_product: None,
            },
        },
        QuorumReadQuery::EntitlementTransitionsAndLocks {
            entitlement_contract: build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ),
            entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
            target_interval: None,
        },
        QuorumReadQuery::GrantRequestsBatch {
            include_closed_requests: false,
            asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
            requester_filter: None,
            page_offset: 0,
            max_page_items: 1,
        },
        QuorumReadQuery::AccountAndEnvelopeKeys {
            suite_filter: None,
            account_principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
        },
        QuorumReadQuery::StateAndEventProofs {
            state_slot_queries: Vec::new(),
            event_log_queries: Vec::new(),
            supplied_proof_bundle: None,
        },
        QuorumReadQuery::ArchiveEnvelopeRecovery {
            lookup_key: build_archive_envelope_lookup_key(
                ArchiveEnvelopeLookupKeyOverrides::default(),
            ),
        },
    ];
    let outputs = [
        (
            QuorumVerifiedOutput::SettlementHead(CurrentSettlementReferenceOutput {
                reference: base_ref,
            }),
            ChainOutputSlot::CurrentReference,
        ),
        (
            QuorumVerifiedOutput::ReferenceTierInspection(build_inspect_reference_tier_output(
                InspectReferenceTierOutputOverrides::default(),
            )),
            ChainOutputSlot::InspectedReferenceStatus,
        ),
        (
            QuorumVerifiedOutput::SingleAuthorization(build_evaluate_authorization_output(
                EvaluateAuthorizationOutputOverrides::default(),
            )),
            ChainOutputSlot::SingleAuthorizationEvaluation,
        ),
        (
            QuorumVerifiedOutput::AuthorizationBatch(build_evaluate_authorization_batch_output(
                EvaluateAuthorizationBatchOutputOverrides::default(),
            )),
            ChainOutputSlot::PaginatedAuthorizationBatch,
        ),
        (
            QuorumVerifiedOutput::DeploymentAndLocators(build_read_deployment_and_locators_output(
                ReadDeploymentAndLocatorsOutputOverrides::default(),
            )),
            ChainOutputSlot::DeploymentAndLocatorsRecord,
        ),
        (
            QuorumVerifiedOutput::AssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_output(
                    ReadAssetSupplyAndParameterSetsOutputOverrides::default(),
                ),
            ),
            ChainOutputSlot::AssetSupplyAndParameterSetsRecord,
        ),
        (
            QuorumVerifiedOutput::EntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_output(
                    ReadEntitlementTransitionsAndLocksOutputOverrides::default(),
                ),
            ),
            ChainOutputSlot::EntitlementTransitionsAndLocksRecord,
        ),
        (
            QuorumVerifiedOutput::GrantRequestsBatch(build_read_grant_requests_batch_output(
                ReadGrantRequestsBatchOutputOverrides::default(),
            )),
            ChainOutputSlot::PaginatedGrantRequests,
        ),
        (
            QuorumVerifiedOutput::AccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_output(
                    ReadAccountAndEnvelopeKeysOutputOverrides::default(),
                ),
            ),
            ChainOutputSlot::AccountAndEnvelopeKeysRecord,
        ),
        (
            QuorumVerifiedOutput::StateAndEventProofs(build_verify_state_and_event_proofs_output(
                VerifyStateAndEventProofsOutputOverrides::default(),
            )),
            ChainOutputSlot::VerifiedStateAndEventProofs,
        ),
        (
            QuorumVerifiedOutput::ArchiveEnvelopeRecovery(build_recover_archive_envelope_output(
                RecoverArchiveEnvelopeOutputOverrides::default(),
            )),
            ChainOutputSlot::RecoveredEnvelopeRecord,
        ),
    ];

    // Act
    let discover_mode = discover.mode();
    let discover_tier = discover.target_tier();
    let discover_pinned = discover.pinned_reference();
    let pinned_mode = pinned.mode();
    let pinned_tier = pinned.target_tier();
    let pinned_ref = pinned.pinned_reference();

    // Assert
    assert_eq!(discover_mode, QuorumReferenceMode::DiscoverCommonHead);
    assert_eq!(discover_tier, SettlementTierIdentifier::Soft);
    assert_eq!(discover_pinned, None);
    assert_eq!(pinned_mode, QuorumReferenceMode::PinnedCheckpoint);
    assert_eq!(pinned_tier, SettlementTierIdentifier::Hard);
    assert_eq!(pinned_ref, Some(&base_ref));
    for disallowed in [
        ChainOperation::ReadServiceDeclaration,
        ChainOperation::EstimateFeeAndResources,
    ] {
        assert_eq!(
            QuorumQueryKind::from_chain_operation(disallowed),
            Err(QuorumViewValidationError::DisallowedNonQuorumOperation {
                operation: disallowed,
            })
        );
    }
    let mut pq_companion_count = 0_usize;
    for ((kind, query), (output, expected_slot)) in QuorumQueryKind::ALL
        .into_iter()
        .zip(queries.iter())
        .zip(outputs.iter())
    {
        let op = kind.into_chain_operation();
        assert_eq!(QuorumQueryKind::from_chain_operation(op), Ok(kind));
        assert_eq!(query.query_kind(), kind);
        assert_eq!(query.operation(), op);
        assert_eq!(output.query_kind(), kind);
        assert_eq!(output.operation(), op);
        assert_eq!(output.output_slot(), *expected_slot);
        assert!(!kind.requires_chain_pq_proof_companion(ChainIdentifier::Base));
        if kind.requires_chain_pq_proof_companion(ChainIdentifier::ChainPq) {
            pq_companion_count = pq_companion_count.saturating_add(1);
        }
    }
    assert_eq!(pq_companion_count, 8);
} // query_reference_and_output_projections_align_across_all_eleven_operations
