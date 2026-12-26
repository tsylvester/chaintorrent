//! Unit tests for closed-set ordering, identifier spellings/wire codes, finality narrowing, and posture projections in [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::ChainOperation;
use crate::error::{
    ChainPreEffectDisposition, ValidChainQuorumRefusal, ValidServiceDeclarationFailure,
    VerifiedInsufficientQuorumAgreement, ZeroReachableQuorumParams,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainPortScenarioSlot, ChainPortVerificationProfile, ChainSubstituteActivePosture,
    ChainSubstituteChainAgnosticPosture, ChainSubstituteDomain, ChainSubstituteEndpointHealth,
    ChainSubstituteError, ChainSubstituteMemberError, ChainSubstituteTable,
    ChainSubstituteTransferStage, HardOrSettledTier, PreHardSettlementTier,
    SettlementTierFinalitySplit, build_chain_port_contract_params,
    build_chain_port_contract_summary, build_chain_substitute_alias_key,
    build_chain_substitute_divergent_overlay, build_verified_chain_declaration_and_head,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("port_substitute ready future returned Pending"),
    }
}

/// Covers: XA-06@v3, EC-08, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set ALL slice is strictly ascending under derived Ord and wire_code, BTreeSet iteration reproduces ALL, and parameterized Ord types order strictly by variant then declared fields.
/// Arrange: ALL slices for all nine unit closed-set enums plus ordered values of SettlementTierFinalitySplit, ChainSubstituteMemberError, ChainSubstituteAliasKey, ChainPortContractParams, and ChainPortContractSummary.
/// Act: collect each ALL slice into a BTreeSet, check consecutive Ord/wire_code ordering, and compare parameterized values.
/// Assert: every BTreeSet reproduces ALL identically, wire_codes ascend strictly, and parameterized comparisons match field order.
#[test]
fn closed_sets_and_parameterized_types_order_strictly_by_derived_ord() {
    // Arrange
    let domain_set: BTreeSet<_> = ChainSubstituteDomain::ALL.into_iter().collect();
    let health_set: BTreeSet<_> = ChainSubstituteEndpointHealth::ALL.into_iter().collect();
    let stage_set: BTreeSet<_> = ChainSubstituteTransferStage::ALL.into_iter().collect();
    let slot_set: BTreeSet<_> = ChainPortScenarioSlot::ALL.into_iter().collect();
    let profile_set: BTreeSet<_> = ChainPortVerificationProfile::ALL.into_iter().collect();
    let table_set: BTreeSet<_> = ChainSubstituteTable::ALL.into_iter().collect();
    let pre_hard_set: BTreeSet<_> = PreHardSettlementTier::ALL.into_iter().collect();
    let finalized_set: BTreeSet<_> = HardOrSettledTier::ALL.into_iter().collect();
    let agnostic_set: BTreeSet<_> = ChainSubstituteChainAgnosticPosture::ALL
        .into_iter()
        .collect();

    let key_a = build_chain_substitute_alias_key(super::ChainSubstituteAliasKeyOverrides {
        namespace: Some("alpha".to_owned()),
        opaque_version_key: Some(vec![1_u8]),
    });
    let key_a2 = build_chain_substitute_alias_key(super::ChainSubstituteAliasKeyOverrides {
        namespace: Some("alpha".to_owned()),
        opaque_version_key: Some(vec![2_u8]),
    });
    let key_b = build_chain_substitute_alias_key(super::ChainSubstituteAliasKeyOverrides {
        namespace: Some("beta".to_owned()),
        opaque_version_key: Some(vec![1_u8]),
    });
    let member_variants = [
        ChainSubstituteMemberError::PreFoldTransportTimeout {
            chain: ChainIdentifier::Base,
        },
        ChainSubstituteMemberError::RpcEndpointUnavailable {
            chain: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
        },
        ChainSubstituteMemberError::TargetTierNotYetReached {
            chain: ChainIdentifier::Base,
            requested_tier: SettlementTierIdentifier::Hard,
            highest_available_tier: SettlementTierIdentifier::Soft,
        },
        ChainSubstituteMemberError::UnseededLedgerResource {
            chain: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
        },
        ChainSubstituteMemberError::EndpointDataCorruption {
            chain: ChainIdentifier::ChainPq,
            operation: ChainOperation::VerifyStateAndEventProofs,
        },
    ];
    let params_base = build_chain_port_contract_params(super::ChainPortContractParamsOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let params_pq = build_chain_port_contract_params(super::ChainPortContractParamsOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });
    let sum_a = build_chain_port_contract_summary(super::ChainPortContractSummaryOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let sum_b = build_chain_port_contract_summary(super::ChainPortContractSummaryOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });

    // Act
    let domain_vec: Vec<_> = domain_set.into_iter().collect();
    let health_vec: Vec<_> = health_set.into_iter().collect();
    let stage_vec: Vec<_> = stage_set.into_iter().collect();
    let slot_vec: Vec<_> = slot_set.into_iter().collect();
    let profile_vec: Vec<_> = profile_set.into_iter().collect();
    let table_vec: Vec<_> = table_set.into_iter().collect();
    let pre_hard_vec: Vec<_> = pre_hard_set.into_iter().collect();
    let finalized_vec: Vec<_> = finalized_set.into_iter().collect();
    let agnostic_vec: Vec<_> = agnostic_set.into_iter().collect();

    // Assert
    assert_eq!(domain_vec.as_slice(), ChainSubstituteDomain::ALL);
    assert_eq!(health_vec.as_slice(), ChainSubstituteEndpointHealth::ALL);
    assert_eq!(stage_vec.as_slice(), ChainSubstituteTransferStage::ALL);
    assert_eq!(slot_vec.as_slice(), ChainPortScenarioSlot::ALL);
    assert_eq!(profile_vec.as_slice(), ChainPortVerificationProfile::ALL);
    assert_eq!(table_vec.as_slice(), ChainSubstituteTable::ALL);
    assert_eq!(pre_hard_vec.as_slice(), PreHardSettlementTier::ALL);
    assert_eq!(finalized_vec.as_slice(), HardOrSettledTier::ALL);
    assert_eq!(
        agnostic_vec.as_slice(),
        ChainSubstituteChainAgnosticPosture::ALL
    );
    assert!(
        ChainSubstituteDomain::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        ChainSubstituteEndpointHealth::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        ChainSubstituteTransferStage::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        ChainPortScenarioSlot::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        ChainPortVerificationProfile::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        ChainSubstituteTable::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Included)
            < SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Soft)
    );
    assert!(
        SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Soft)
            < SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Hard)
    );
    assert!(
        SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Hard)
            < SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Settled)
    );
    assert!(member_variants.windows(2).all(|w| w[0] < w[1]));
    assert!(
        ChainSubstituteMemberError::RpcEndpointUnavailable {
            chain: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
        } < ChainSubstituteMemberError::RpcEndpointUnavailable {
            chain: ChainIdentifier::Base,
            operation: ChainOperation::EvaluateAuthorization,
        }
    );
    assert!(key_a < key_a2 && key_a2 < key_b);
    assert!(params_base < params_pq);
    assert!(sum_a < sum_b);
} // closed_sets_and_parameterized_types_order_strictly_by_derived_ord

use super::interface::InternalSubstituteAdmissionReturn;

fn assert_wire_coded_round_trip<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    from_name: fn(&str) -> InternalSubstituteAdmissionReturn<T>,
    from_code: fn(u8) -> InternalSubstituteAdmissionReturn<T>,
) where
    T: Copy
        + std::fmt::Debug
        + Eq
        + for<'a> TryFrom<&'a str, Error = ChainSubstituteError>
        + TryFrom<u8, Error = ChainSubstituteError>,
{
    let mut names = BTreeSet::new();
    for (idx, item) in all.iter().enumerate() {
        let spelling = name_fn(*item);
        let code = code_fn(*item);
        assert!(
            !spelling.is_empty()
                && spelling
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert!(names.insert(spelling));
        assert_eq!(Some(usize::from(code)), idx.checked_add(1));
        assert_eq!(from_name(spelling), Ok(*item));
        assert_eq!(T::try_from(spelling), Ok(*item));
        assert_eq!(from_code(code), Ok(*item));
        assert_eq!(T::try_from(code), Ok(*item));
    }
}

fn assert_wire_coded_refusals<T>(
    domain: ChainSubstituteDomain,
    bad_names: &[&str],
    bad_codes: &[u8],
    from_name: fn(&str) -> InternalSubstituteAdmissionReturn<T>,
    from_code: fn(u8) -> InternalSubstituteAdmissionReturn<T>,
) where
    T: std::fmt::Debug + Eq,
{
    for &bad in bad_names {
        assert_eq!(
            from_name(bad),
            Err(ChainSubstituteError::UnknownIdentifierName { domain })
        );
    }
    for &code in bad_codes {
        assert_eq!(
            from_code(code),
            Err(ChainSubstituteError::UnrecognizedWireCode {
                domain,
                wire_code: code,
            })
        );
    }
}

/// Covers: XA-06@v3, EC-08, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier variant maps to a unique lowercase snake-case name and distinct nonzero u8 wire code and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices for all six wire-coded identifier enums plus PreHardSettlementTier, HardOrSettledTier, and ChainSubstituteChainAgnosticPosture.
/// Act: inspect name() and wire_code() and round-trip every variant via both inherent and TryFrom admissions.
/// Assert: names are unique non-empty lowercase snake-case, wire codes are 1..=len, and every round-trip equals the source variant.
#[test]
fn wire_coded_identifiers_expose_canonical_spellings_and_round_trip() {
    // Arrange
    let tier_names = [
        (PreHardSettlementTier::Included.name(), "included"),
        (PreHardSettlementTier::Soft.name(), "soft"),
        (HardOrSettledTier::Hard.name(), "hard"),
        (HardOrSettledTier::Settled.name(), "settled"),
        (
            ChainSubstituteChainAgnosticPosture::HealthyCanonical.name(),
            "healthy_canonical",
        ),
        (
            ChainSubstituteChainAgnosticPosture::TransportUnavailable.name(),
            "transport_unavailable",
        ),
    ];

    // Act & Assert
    assert_wire_coded_round_trip(
        &ChainSubstituteDomain::ALL,
        ChainSubstituteDomain::name,
        ChainSubstituteDomain::wire_code,
        ChainSubstituteDomain::try_from_name,
        ChainSubstituteDomain::try_from_wire_code,
    );
    assert_wire_coded_round_trip(
        &ChainSubstituteEndpointHealth::ALL,
        ChainSubstituteEndpointHealth::name,
        ChainSubstituteEndpointHealth::wire_code,
        ChainSubstituteEndpointHealth::try_from_name,
        ChainSubstituteEndpointHealth::try_from_wire_code,
    );
    assert_wire_coded_round_trip(
        &ChainSubstituteTransferStage::ALL,
        ChainSubstituteTransferStage::name,
        ChainSubstituteTransferStage::wire_code,
        ChainSubstituteTransferStage::try_from_name,
        ChainSubstituteTransferStage::try_from_wire_code,
    );
    assert_wire_coded_round_trip(
        &ChainPortScenarioSlot::ALL,
        ChainPortScenarioSlot::name,
        ChainPortScenarioSlot::wire_code,
        ChainPortScenarioSlot::try_from_name,
        ChainPortScenarioSlot::try_from_wire_code,
    );
    assert_wire_coded_round_trip(
        &ChainPortVerificationProfile::ALL,
        ChainPortVerificationProfile::name,
        ChainPortVerificationProfile::wire_code,
        ChainPortVerificationProfile::try_from_name,
        ChainPortVerificationProfile::try_from_wire_code,
    );
    assert_wire_coded_round_trip(
        &ChainSubstituteTable::ALL,
        ChainSubstituteTable::name,
        ChainSubstituteTable::wire_code,
        ChainSubstituteTable::try_from_name,
        ChainSubstituteTable::try_from_wire_code,
    );
    for (actual, expected) in tier_names {
        assert_eq!(actual, expected);
    }
} // wire_coded_identifiers_expose_canonical_spellings_and_round_trip

/// Covers: XA-06@v3, EC-08, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unknown, uppercase, whitespace-padded, or empty text names return UnknownIdentifierName for the owning domain, and reserved 0_u8 or out-of-range wire codes return UnrecognizedWireCode.
/// Arrange: invalid name strings ("", "DOMAIN", " healthy_canonical ", "unknown") and invalid wire codes (0_u8, 255_u8) across all six wire-coded identifier domains.
/// Act: invoke try_from_name and try_from_wire_code on each closed identifier.
/// Assert: every call returns the exact domain-tagged ChainSubstituteError variant with whole-error equality.
#[test]
fn wire_coded_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = ["", "DOMAIN", " healthy_canonical ", "unknown"];
    let bad_codes = [0_u8, 255_u8];

    // Act & Assert
    assert_wire_coded_refusals(
        ChainSubstituteDomain::Domain,
        &bad_names,
        &bad_codes,
        ChainSubstituteDomain::try_from_name,
        ChainSubstituteDomain::try_from_wire_code,
    );
    assert_wire_coded_refusals(
        ChainSubstituteDomain::EndpointHealthMode,
        &bad_names,
        &bad_codes,
        ChainSubstituteEndpointHealth::try_from_name,
        ChainSubstituteEndpointHealth::try_from_wire_code,
    );
    assert_wire_coded_refusals(
        ChainSubstituteDomain::TransferLifecycleStage,
        &bad_names,
        &bad_codes,
        ChainSubstituteTransferStage::try_from_name,
        ChainSubstituteTransferStage::try_from_wire_code,
    );
    assert_wire_coded_refusals(
        ChainSubstituteDomain::ScenarioSlot,
        &bad_names,
        &bad_codes,
        ChainPortScenarioSlot::try_from_name,
        ChainPortScenarioSlot::try_from_wire_code,
    );
    assert_wire_coded_refusals(
        ChainSubstituteDomain::VerificationProfile,
        &bad_names,
        &bad_codes,
        ChainPortVerificationProfile::try_from_name,
        ChainPortVerificationProfile::try_from_wire_code,
    );
    assert_wire_coded_refusals(
        ChainSubstituteDomain::LedgerTable,
        &bad_names,
        &bad_codes,
        ChainSubstituteTable::try_from_name,
        ChainSubstituteTable::try_from_wire_code,
    );
} // wire_coded_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-06@v3, EC-08, BRANCH-TIER-FINALITY-NARROWING-AND-POSTURE-PROJECTIONS
/// Contract: SettlementTierFinalitySplit partitions Included/Soft into PreHard and Hard/Settled into Finalized, narrowed subsets project back losslessly, and all seven ChainSubstituteActivePosture arms project bijectively onto ChainSubstituteEndpointHealth.
/// Arrange: all four SettlementTierIdentifier variants, both ChainSubstituteChainAgnosticPosture variants, and all seven ChainSubstituteActivePosture arms.
/// Act: project via from_settlement_tier, into_tier, into_active_posture, and health_mode.
/// Assert: every projection matches its exact target variant across the full closed set.
#[test]
fn finality_narrowing_and_active_posture_projections_cover_all_variants() {
    // Arrange
    let verified = build_verified_chain_declaration_and_head(Default::default());
    let head = *verified.canonical_head();
    let insp = verified.canonical_inspection().clone();
    let three = std::num::NonZeroU8::new(3_u8).expect("3 is nonzero");
    let postures = [
        (
            ChainSubstituteActivePosture::HealthyCanonical,
            ChainSubstituteEndpointHealth::HealthyCanonical,
        ),
        (
            ChainSubstituteActivePosture::PreFoldFault {
                failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                    chain_identifier: ChainIdentifier::Base,
                    expected_profile_form: verified
                        .member_declaration()
                        .service_capabilities()
                        .tls_profile_form(),
                },
                attach_member_source: false,
            },
            ChainSubstituteEndpointHealth::PreFoldFaultInjected,
        ),
        (
            ChainSubstituteActivePosture::TransportUnavailable,
            ChainSubstituteEndpointHealth::TransportUnavailable,
        ),
        (
            ChainSubstituteActivePosture::LaggingBehindHead {
                lagging_head: head,
                canonical_inspection: insp.clone(),
            },
            ChainSubstituteEndpointHealth::LaggingBehindHead,
        ),
        (
            ChainSubstituteActivePosture::StalledHeadReference {
                stalled_head: head,
                canonical_inspection: insp,
            },
            ChainSubstituteEndpointHealth::StalledHeadReference,
        ),
        (
            ChainSubstituteActivePosture::DivergentOverlay(Box::new(
                build_chain_substitute_divergent_overlay(Default::default()),
            )),
            ChainSubstituteEndpointHealth::DivergentViewOverlay,
        ),
        (
            ChainSubstituteActivePosture::QuorumFault {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                    chain_identifier: ChainIdentifier::Base,
                    operation: ChainOperation::CurrentSettlementReference,
                    counts: VerifiedInsufficientQuorumAgreement::from_valid(
                        ZeroReachableQuorumParams {
                            configured_endpoint_count: three,
                        },
                    ),
                },
            },
            ChainSubstituteEndpointHealth::QuorumFaultInjected,
        ),
    ];

    // Act & Assert
    assert_eq!(
        SettlementTierFinalitySplit::from_settlement_tier(SettlementTierIdentifier::Included),
        SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Included)
    );
    assert_eq!(
        SettlementTierFinalitySplit::from_settlement_tier(SettlementTierIdentifier::Soft),
        SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Soft)
    );
    assert_eq!(
        SettlementTierFinalitySplit::from_settlement_tier(SettlementTierIdentifier::Hard),
        SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Hard)
    );
    assert_eq!(
        SettlementTierFinalitySplit::from_settlement_tier(SettlementTierIdentifier::Settled),
        SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Settled)
    );
    assert_eq!(
        PreHardSettlementTier::Included.into_tier(),
        SettlementTierIdentifier::Included
    );
    assert_eq!(
        PreHardSettlementTier::Soft.into_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(
        HardOrSettledTier::Hard.into_tier(),
        SettlementTierIdentifier::Hard
    );
    assert_eq!(
        HardOrSettledTier::Settled.into_tier(),
        SettlementTierIdentifier::Settled
    );
    assert_eq!(
        ChainSubstituteChainAgnosticPosture::HealthyCanonical.into_active_posture(),
        ChainSubstituteActivePosture::HealthyCanonical
    );
    assert_eq!(
        ChainSubstituteChainAgnosticPosture::TransportUnavailable.into_active_posture(),
        ChainSubstituteActivePosture::TransportUnavailable
    );
    let mut seen_healths = BTreeSet::new();
    for (posture, expected) in postures {
        assert_eq!(posture.health_mode(), expected);
        assert!(seen_healths.insert(expected));
    }
    assert_eq!(seen_healths.len(), ChainSubstituteEndpointHealth::ALL.len());
} // finality_narrowing_and_active_posture_projections_cover_all_variants
