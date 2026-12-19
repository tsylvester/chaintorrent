//! Unit tests for closed domain, chain-member, and ledger/view policy identifiers: canonical `Ord`/`wire_code` ordering, snake-case spellings, and boundary admissions and refusals.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::{
    ArchiveEnvelopeSourceKind, AuthorizationDecision, AuthorizationDenialReason,
    BFreezeContinuityPosture, BaseCatalogPricingPolicy, BaseSettlementReferenceOverrides,
    ChainIdentifier, ChainLedgerViewError, ChainLedgerViewsDomain,
    ChainPqMultiRootHeaderParamsOverrides, ChainPqSettlementReferenceOverrides,
    DeclaredFreshnessWindowSecondsOverrides, EntitlementTransitionKind, GrantRequestStatus,
    ParameterSetLifecycleState, PaymentLockStatus, PqPairingPrecompileMode, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture, SettlementHeaderRootsConstructorParams,
    SettlementHeaderRootsOverrides, SettlementReferenceOverrides, SponsorshipQuotaStatus,
    build_base_settlement_reference, build_chain_pq_multi_root_header_params,
    build_chain_pq_settlement_reference, build_declared_freshness_window_seconds,
    build_settlement_header_roots, build_settlement_reference,
};

fn assert_closed_set_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
        assert_ne!(wire_code_fn(pair[0]), 0_u8);
    }
    if let Some(last) = all.last() {
        assert_ne!(wire_code_fn(*last), 0_u8);
    }
    let btree: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = btree.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: LC-01, LC-04, LC04, BS36, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier ALL slice and every ordered reference/window type (DeclaredFreshnessWindowSeconds, SettlementHeaderRoots, SettlementReference, BaseSettlementReference, ChainPqSettlementReference) orders strictly ascending under derived Ord, wire_code, and BTreeSet insertion.
/// Arrange: ALL slices of all 15 closed identifiers, ascending DeclaredFreshnessWindowSeconds, Base vs ChainPq SettlementHeaderRoots, and monotonic Base/ChainPq SettlementReference instances differing by chain, height, and settlement tier.
/// Act: verify adjacent Ord and wire_code pairs across all 15 ALL slices and insert reversed ordered reference/window samples into BTreeSet collections.
/// Assert: every ALL slice matches BTreeSet iteration order with strictly ascending nonzero wire codes, and BTreeSet orders freshness windows, header roots, and settlement references monotonically.
#[test]
fn closed_sets_and_ordered_references_obey_canonical_ord_and_wire_code_order() {
    // Arrange
    let win_low =
        build_declared_freshness_window_seconds(DeclaredFreshnessWindowSecondsOverrides {
            seconds: Some(60),
        });
    let win_high =
        build_declared_freshness_window_seconds(DeclaredFreshnessWindowSecondsOverrides {
            seconds: Some(300),
        });
    let roots_base = build_settlement_header_roots(SettlementHeaderRootsOverrides {
        params: Some(SettlementHeaderRootsConstructorParams::BaseEvm {
            block_hash: [0x10_u8; 32],
            state_root: [0x20_u8; 32],
        }),
    });
    let roots_pq = build_settlement_header_roots(SettlementHeaderRootsOverrides {
        params: Some(SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(
            Box::new(build_chain_pq_multi_root_header_params(
                ChainPqMultiRootHeaderParamsOverrides {
                    block_hash: Some([0x01_u8; 64]),
                    ..ChainPqMultiRootHeaderParamsOverrides::default()
                },
            )),
        )),
    });
    let ref_base_soft = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        block_height: Some(100),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..SettlementReferenceOverrides::default()
    });
    let ref_base_hard = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        block_height: Some(100),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..SettlementReferenceOverrides::default()
    });
    let ref_pq_low = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(10),
        settlement_tier: Some(SettlementTierIdentifier::Included),
        ..SettlementReferenceOverrides::default()
    });
    let base_narrow_low = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(50),
        ..BaseSettlementReferenceOverrides::default()
    });
    let base_narrow_high = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(51),
        ..BaseSettlementReferenceOverrides::default()
    });
    let pq_narrow_low = build_chain_pq_settlement_reference(ChainPqSettlementReferenceOverrides {
        block_height: Some(80),
        ..ChainPqSettlementReferenceOverrides::default()
    });
    let pq_narrow_high = build_chain_pq_settlement_reference(ChainPqSettlementReferenceOverrides {
        block_height: Some(81),
        ..ChainPqSettlementReferenceOverrides::default()
    });

    // Act
    let ordered_windows: Vec<_> = BTreeSet::from([win_high, win_low]).into_iter().collect();
    let ordered_roots: Vec<_> = BTreeSet::from([roots_pq, roots_base]).into_iter().collect();
    let ordered_refs: Vec<_> = BTreeSet::from([ref_pq_low, ref_base_hard, ref_base_soft])
        .into_iter()
        .collect();
    let ordered_base_narrow: Vec<_> = BTreeSet::from([base_narrow_high, base_narrow_low])
        .into_iter()
        .collect();
    let ordered_pq_narrow: Vec<_> = BTreeSet::from([pq_narrow_high, pq_narrow_low])
        .into_iter()
        .collect();

    // Assert
    assert_closed_set_strictly_ascending(
        &ChainLedgerViewsDomain::ALL,
        ChainLedgerViewsDomain::wire_code,
    );
    assert_closed_set_strictly_ascending(&ChainIdentifier::ALL, ChainIdentifier::wire_code);
    assert_closed_set_strictly_ascending(
        &BaseCatalogPricingPolicy::ALL,
        BaseCatalogPricingPolicy::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &PqPairingPrecompileMode::ALL,
        PqPairingPrecompileMode::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &PqUtilityPrecompilePosture::ALL,
        PqUtilityPrecompilePosture::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &PqStarkVerifierPosture::ALL,
        PqStarkVerifierPosture::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &BFreezeContinuityPosture::ALL,
        BFreezeContinuityPosture::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &AuthorizationDecision::ALL,
        AuthorizationDecision::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &AuthorizationDenialReason::ALL,
        AuthorizationDenialReason::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &ParameterSetLifecycleState::ALL,
        ParameterSetLifecycleState::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &EntitlementTransitionKind::ALL,
        EntitlementTransitionKind::wire_code,
    );
    assert_closed_set_strictly_ascending(&PaymentLockStatus::ALL, PaymentLockStatus::wire_code);
    assert_closed_set_strictly_ascending(&GrantRequestStatus::ALL, GrantRequestStatus::wire_code);
    assert_closed_set_strictly_ascending(
        &SponsorshipQuotaStatus::ALL,
        SponsorshipQuotaStatus::wire_code,
    );
    assert_closed_set_strictly_ascending(
        &ArchiveEnvelopeSourceKind::ALL,
        ArchiveEnvelopeSourceKind::wire_code,
    );
    assert_eq!(ordered_windows, vec![win_low, win_high]);
    assert_eq!(ordered_roots, vec![roots_base, roots_pq]);
    assert_eq!(ordered_refs, vec![ref_base_soft, ref_base_hard, ref_pq_low]);
    assert_eq!(ordered_base_narrow, vec![base_narrow_low, base_narrow_high]);
    assert_eq!(ordered_pq_narrow, vec![pq_narrow_low, pq_narrow_high]);
} // closed_sets_and_ordered_references_obey_canonical_ord_and_wire_code_order

/// Covers: LC-01, LC-03, LC-05, LC-06, LC-07, LC-09, LC-10, LC-11, LC-12, LC09, BS29, BS36, S23, S43, R11, R13, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed identifier variant across all 15 closed enums projects its unique canonical snake-case spelling and distinct nonzero u8 wire code 1..=N.
/// Arrange: ALL slices of all 15 closed domain, chain-member, and policy identifier enums.
/// Act: map each ALL slice to (name(), wire_code()) tuples.
/// Assert: every enum's (name(), wire_code()) table matches its declared canonical spellings and 1..=N wire codes with zero 0_u8 codes.
#[test]
fn closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = ChainLedgerViewsDomain::ALL;
    let chains = ChainIdentifier::ALL;
    let denial_reasons = AuthorizationDenialReason::ALL;

    // Act
    let domain_table = domains.map(|d| (d.name(), d.wire_code()));
    let chain_table = chains.map(|c| (c.name(), c.wire_code()));
    let denial_table = denial_reasons.map(|r| (r.name(), r.wire_code()));

    // Assert
    assert_eq!(
        domain_table,
        [
            ("domain", 1_u8),
            ("chain_member", 2_u8),
            ("base_catalog_pricing_policy", 3_u8),
            ("pq_pairing_precompile_mode", 4_u8),
            ("pq_utility_precompile_posture", 5_u8),
            ("pq_stark_verifier_posture", 6_u8),
            ("b_freeze_continuity_posture", 7_u8),
            ("authorization_decision", 8_u8),
            ("authorization_denial_reason", 9_u8),
            ("parameter_set_lifecycle_state", 10_u8),
            ("entitlement_transition_kind", 11_u8),
            ("payment_lock_status", 12_u8),
            ("grant_request_status", 13_u8),
            ("sponsorship_quota_status", 14_u8),
            ("archive_envelope_source_kind", 15_u8),
        ]
    );
    assert_eq!(chain_table, [("base", 1_u8), ("chain_pq", 2_u8)]);
    assert_eq!(
        BaseCatalogPricingPolicy::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("public_plaintext_zero_price", 1_u8),
            ("project_dogfood_flow_proof", 2_u8),
        ]
    );
    assert_eq!(
        PqPairingPrecompileMode::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("disabled_standalone_classical", 1_u8),
            ("conjunctive_alternative_d_only", 2_u8),
        ]
    );
    assert_eq!(
        PqUtilityPrecompilePosture::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("pending_pre_work_gate", 1_u8),
            ("retained_qrvm_512_adapted", 2_u8),
            ("removed_from_genesis", 3_u8),
        ]
    );
    assert_eq!(
        PqStarkVerifierPosture::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("reserved_future_seam_inactive", 1_u8),
            ("active_hash_based_fri_stark", 2_u8),
        ]
    );
    assert_eq!(
        BFreezeContinuityPosture::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("pre_cutover_base_live", 1_u8),
            ("imported_hard_b_freeze_snapshot", 2_u8),
        ]
    );
    assert_eq!(
        AuthorizationDecision::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("authorized", 1_u8),
            ("pending_settlement", 2_u8),
            ("denied", 3_u8),
        ]
    );
    assert_eq!(
        denial_table,
        [
            ("asset_mismatch", 1_u8),
            ("deployment_unregistered_for_asset", 2_u8),
            ("unknown_entitlement", 3_u8),
            ("principal_not_current_holder", 4_u8),
            ("handshake_key_not_admitted", 5_u8),
            ("stale_or_mismatched_interval", 6_u8),
            ("missing_recorded_interval_envelope", 7_u8),
            ("open_grant_request_confers_zero_authority", 8_u8),
            ("license_window_expired", 9_u8),
        ]
    );
    assert_eq!(
        ParameterSetLifecycleState::ALL.map(|v| (v.name(), v.wire_code())),
        [("live", 1_u8), ("retired_zero_live_entitlements", 2_u8)]
    );
    assert_eq!(
        EntitlementTransitionKind::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("mint_delivery", 1_u8),
            ("holder_grant_delivery", 2_u8),
            ("resale_lock_delivery", 3_u8),
            ("replacement_set_delivery", 4_u8),
        ]
    );
    assert_eq!(
        PaymentLockStatus::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("active_escrowed", 1_u8),
            ("released_on_delivery", 2_u8),
            ("refunded_at_expiry", 3_u8),
            ("auto_refunded_at_b_freeze", 4_u8),
        ]
    );
    assert_eq!(
        GrantRequestStatus::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("open_zero_authority", 1_u8),
            ("fulfilled_by_settled_grant", 2_u8),
            ("withdrawn_by_requester", 3_u8),
        ]
    );
    assert_eq!(
        SponsorshipQuotaStatus::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("admitted_within_cap", 1_u8),
            ("global_window_exhausted", 2_u8),
            ("liability_ceiling_reached", 3_u8),
            ("identity_window_exhausted", 4_u8),
        ]
    );
    assert_eq!(
        ArchiveEnvelopeSourceKind::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("base_calldata_or_event_log", 1_u8),
            ("chain_pq_segregated_tx_envelope_tree", 2_u8),
        ]
    );
} // closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes

/// Covers: LC-01, LC04, BS36, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every canonical spelling and nonzero wire code across all 15 closed identifiers.
/// Arrange: ALL slices of all 15 closed identifier enums.
/// Act: round-trip every variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every boundary admission returns Ok(variant).
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    macro_rules! check_admissions {
        ($ty:ty) => {
            for item in <$ty>::ALL {
                assert_eq!(<$ty>::try_from_name(item.name()), Ok(item));
                assert_eq!(<$ty>::try_from(item.name()), Ok(item));
                assert_eq!(<$ty>::try_from_wire_code(item.wire_code()), Ok(item));
                assert_eq!(<$ty>::try_from(item.wire_code()), Ok(item));
            }
        };
    }

    // Act
    let admitted_pq = ChainIdentifier::try_from_name("chain_pq");
    let admitted_pq_code = ChainIdentifier::try_from_wire_code(2_u8);

    // Assert
    assert_eq!(admitted_pq, Ok(ChainIdentifier::ChainPq));
    assert_eq!(admitted_pq_code, Ok(ChainIdentifier::ChainPq));
    check_admissions!(ChainLedgerViewsDomain);
    check_admissions!(ChainIdentifier);
    check_admissions!(BaseCatalogPricingPolicy);
    check_admissions!(PqPairingPrecompileMode);
    check_admissions!(PqUtilityPrecompilePosture);
    check_admissions!(PqStarkVerifierPosture);
    check_admissions!(BFreezeContinuityPosture);
    check_admissions!(AuthorizationDecision);
    check_admissions!(AuthorizationDenialReason);
    check_admissions!(ParameterSetLifecycleState);
    check_admissions!(EntitlementTransitionKind);
    check_admissions!(PaymentLockStatus);
    check_admissions!(GrantRequestStatus);
    check_admissions!(SponsorshipQuotaStatus);
    check_admissions!(ArchiveEnvelopeSourceKind);
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: LC-01, LC04, BS36, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name and try_from_wire_code refuse empty, uppercase, whitespace-padded, or unknown spellings and 0_u8 or out-of-range wire codes across all 15 closed identifiers with UnknownIdentifierName or UnknownWireCode.
/// Arrange: invalid spellings and reserved 0_u8 / out-of-bounds u8 wire codes across all 15 closed identifier domains.
/// Act: invoke try_from_name and try_from_wire_code on each invalid candidate.
/// Assert: every call returns Err(UnknownIdentifierName { domain, .. }) or Err(UnknownWireCode { domain, .. }) naming the exact ChainLedgerViewsDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes() {
    // Arrange
    macro_rules! check_refusals {
        ($ty:ty, $domain:expr, $max_plus_one:expr) => {
            for bad in ["", "BASE", " base", "chain_pq ", "unknown_variant"] {
                assert_eq!(
                    <$ty>::try_from_name(bad),
                    Err(ChainLedgerViewError::UnknownIdentifierName {
                        domain: $domain,
                        unrecognized_name: bad.to_owned(),
                    })
                );
            }
            for bad_code in [0_u8, $max_plus_one, u8::MAX] {
                assert_eq!(
                    <$ty>::try_from_wire_code(bad_code),
                    Err(ChainLedgerViewError::UnknownWireCode {
                        domain: $domain,
                        wire_code: bad_code,
                    })
                );
            }
        };
    }

    // Act
    let zero_chain = ChainIdentifier::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(
        zero_chain,
        Err(ChainLedgerViewError::UnknownWireCode {
            domain: ChainLedgerViewsDomain::ChainMember,
            wire_code: 0_u8,
        })
    );
    check_refusals!(
        ChainLedgerViewsDomain,
        ChainLedgerViewsDomain::Domain,
        16_u8
    );
    check_refusals!(ChainIdentifier, ChainLedgerViewsDomain::ChainMember, 3_u8);
    check_refusals!(
        BaseCatalogPricingPolicy,
        ChainLedgerViewsDomain::BaseCatalogPricingPolicy,
        3_u8
    );
    check_refusals!(
        PqPairingPrecompileMode,
        ChainLedgerViewsDomain::PqPairingPrecompileMode,
        3_u8
    );
    check_refusals!(
        PqUtilityPrecompilePosture,
        ChainLedgerViewsDomain::PqUtilityPrecompilePosture,
        4_u8
    );
    check_refusals!(
        PqStarkVerifierPosture,
        ChainLedgerViewsDomain::PqStarkVerifierPosture,
        3_u8
    );
    check_refusals!(
        BFreezeContinuityPosture,
        ChainLedgerViewsDomain::BFreezeContinuityPosture,
        3_u8
    );
    check_refusals!(
        AuthorizationDecision,
        ChainLedgerViewsDomain::AuthorizationDecision,
        4_u8
    );
    check_refusals!(
        AuthorizationDenialReason,
        ChainLedgerViewsDomain::AuthorizationDenialReason,
        10_u8
    );
    check_refusals!(
        ParameterSetLifecycleState,
        ChainLedgerViewsDomain::ParameterSetLifecycleState,
        3_u8
    );
    check_refusals!(
        EntitlementTransitionKind,
        ChainLedgerViewsDomain::EntitlementTransitionKind,
        5_u8
    );
    check_refusals!(
        PaymentLockStatus,
        ChainLedgerViewsDomain::PaymentLockStatus,
        5_u8
    );
    check_refusals!(
        GrantRequestStatus,
        ChainLedgerViewsDomain::GrantRequestStatus,
        4_u8
    );
    check_refusals!(
        SponsorshipQuotaStatus,
        ChainLedgerViewsDomain::SponsorshipQuotaStatus,
        5_u8
    );
    check_refusals!(
        ArchiveEnvelopeSourceKind,
        ChainLedgerViewsDomain::ArchiveEnvelopeSourceKind,
        3_u8
    );
} // closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes
