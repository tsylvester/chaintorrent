//! Unit tests for closed-set canonical ordering, snake-case spellings, nonzero wire codes, and boundary text/wire-code admissions in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fmt::Debug;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::{
    ExpiryRefundTrigger, PaymentCrashRepetitionPolicy, PaymentDeclarationDomain,
    PaymentDeclarationError, PaymentFinalityMode, PaymentFundingMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockLifecycleState, PaymentOperationKind,
    PaymentOutputFormDescriptor,
};

struct ClosedSetProbeResult {
    actual_names: Vec<&'static str>,
    actual_codes: Vec<u8>,
    names_round_tripped: bool,
    try_from_name_round_tripped: bool,
    codes_round_tripped: bool,
    try_from_code_round_tripped: bool,
    distinct_variants: bool,
    distinct_names: bool,
    distinct_codes: bool,
    btreeset_matches_all: bool,
    strictly_ascending_ord: bool,
    strictly_ascending_codes: bool,
    unknown_name_res: Result<(), PaymentDeclarationError>,
    zero_code_res: Result<(), PaymentDeclarationError>,
    out_of_range_code_res: Result<(), PaymentDeclarationError>,
    out_of_range_code: u8,
}

fn probe_closed_set_contract<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, PaymentDeclarationError>,
    from_code_fn: fn(u8) -> Result<T, PaymentDeclarationError>,
) -> ClosedSetProbeResult
where
    T: Copy
        + Ord
        + Debug
        + TryFrom<&'static str, Error = PaymentDeclarationError>
        + TryFrom<u8, Error = PaymentDeclarationError>,
{
    let mut actual_names = Vec::with_capacity(all.len());
    let mut actual_codes = Vec::with_capacity(all.len());
    let mut set = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    let mut names_round_tripped = true;
    let mut try_from_name_round_tripped = true;
    let mut codes_round_tripped = true;
    let mut try_from_code_round_tripped = true;
    let mut distinct_variants = true;
    let mut distinct_names = true;
    let mut distinct_codes = true;

    for &variant in all {
        let name = name_fn(variant);
        let code = wire_code_fn(variant);
        actual_names.push(name);
        actual_codes.push(code);
        names_round_tripped &= from_name_fn(name) == Ok(variant);
        try_from_name_round_tripped &= T::try_from(name) == Ok(variant);
        codes_round_tripped &= from_code_fn(code) == Ok(variant);
        try_from_code_round_tripped &= T::try_from(code) == Ok(variant);
        distinct_variants &= set.insert(variant);
        distinct_names &= seen_names.insert(name);
        distinct_codes &= seen_codes.insert(code);
    }

    let ordered: Vec<T> = set.into_iter().collect();
    let btreeset_matches_all = ordered.as_slice() == all;
    let strictly_ascending_ord = all.windows(2).all(|pair| pair[0] < pair[1]);
    let strictly_ascending_codes = all
        .windows(2)
        .all(|pair| wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    let out_of_range_code = u8::try_from(all.len().checked_add(1).expect("len + 1 fits"))
        .expect("out-of-range wire code fits u8");

    ClosedSetProbeResult {
        actual_names,
        actual_codes,
        names_round_tripped,
        try_from_name_round_tripped,
        codes_round_tripped,
        try_from_code_round_tripped,
        distinct_variants,
        distinct_names,
        distinct_codes,
        btreeset_matches_all,
        strictly_ascending_ord,
        strictly_ascending_codes,
        unknown_name_res: from_name_fn("unrecognized_variant").map(|_| ()),
        zero_code_res: from_code_fn(0_u8).map(|_| ()),
        out_of_range_code_res: from_code_fn(out_of_range_code).map(|_| ()),
        out_of_range_code,
    }
}

fn assert_closed_set_probe(
    probe: &ClosedSetProbeResult,
    domain: PaymentDeclarationDomain,
    expected_names: &[&'static str],
) {
    let expected_codes: Vec<u8> = (1..=expected_names.len())
        .map(|idx| u8::try_from(idx).expect("closed set wire code fits u8"))
        .collect();
    assert_eq!(probe.actual_names.as_slice(), expected_names);
    assert_eq!(probe.actual_codes, expected_codes);
    assert!(probe.names_round_tripped);
    assert!(probe.try_from_name_round_tripped);
    assert!(probe.codes_round_tripped);
    assert!(probe.try_from_code_round_tripped);
    assert!(probe.distinct_variants);
    assert!(probe.distinct_names);
    assert!(probe.distinct_codes);
    assert!(probe.btreeset_matches_all);
    assert!(probe.strictly_ascending_ord);
    assert!(probe.strictly_ascending_codes);
    assert_eq!(
        probe.unknown_name_res,
        Err(PaymentDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_variant".to_owned(),
        })
    );
    assert_eq!(
        probe.zero_code_res,
        Err(PaymentDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        probe.out_of_range_code_res,
        Err(PaymentDeclarationError::UnknownWireCode {
            domain,
            wire_code: probe.out_of_range_code,
        })
    );
}

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed-set identifier exposes ALL in strictly ascending Ord and wire_code order, distinct snake-case spellings and nonzero u8 wire codes, admits known names and wire codes, and fails closed on unknown names, 0_u8, and out-of-range wire codes.
/// Arrange: all eight closed-set identifier enums with their declared domain and expected canonical spellings.
/// Act: probe ordering, spellings, wire codes, boundary admissions, and boundary refusals across all eight identifier enums.
/// Assert: ALL matches BTreeSet iteration order with ascending wire codes 1..=N, every spelling and wire code round-trips via try_from_* and TryFrom, and unknown names or wire codes return exact typed errors.
#[test]
fn closed_set_identifiers_satisfy_order_spelling_wire_code_and_admission_contracts() {
    // Arrange
    let domain_names = [
        "domain",
        "payment_identifier",
        "operation_kind",
        "finality_mode",
        "funding_mode",
        "expiry_refund_trigger",
        "lock_lifecycle_state",
        "crash_repetition_policy",
        "input_form",
        "output_form",
        "chain_namespace",
        "outcome_record_version",
    ];
    let payment_names = ["native", "contract_asset"];
    let operation_names = ["create_lock", "release_on_delivery", "refund_on_expiry"];
    let finality_names = ["compensable", "terminal"];
    let funding_names = ["buyer_self_funded", "sponsored_subsidy"];
    let trigger_names = ["deadline_lapsed", "freeze_cutover"];
    let lifecycle_names = [
        "absent",
        "provisional_locked",
        "released_to_seller",
        "refunded_to_buyer",
    ];
    let crash_names = ["reconcile_by_key", "idempotent_replay_only"];

    // Act
    let domain_probe = probe_closed_set_contract(
        &PaymentDeclarationDomain::ALL,
        PaymentDeclarationDomain::name,
        PaymentDeclarationDomain::wire_code,
        PaymentDeclarationDomain::try_from_name,
        PaymentDeclarationDomain::try_from_wire_code,
    );
    let payment_probe = probe_closed_set_contract(
        &PaymentIdentifier::ALL,
        PaymentIdentifier::name,
        PaymentIdentifier::wire_code,
        PaymentIdentifier::try_from_name,
        PaymentIdentifier::try_from_wire_code,
    );
    let operation_probe = probe_closed_set_contract(
        &PaymentOperationKind::ALL,
        PaymentOperationKind::name,
        PaymentOperationKind::wire_code,
        PaymentOperationKind::try_from_name,
        PaymentOperationKind::try_from_wire_code,
    );
    let finality_probe = probe_closed_set_contract(
        &PaymentFinalityMode::ALL,
        PaymentFinalityMode::name,
        PaymentFinalityMode::wire_code,
        PaymentFinalityMode::try_from_name,
        PaymentFinalityMode::try_from_wire_code,
    );
    let funding_probe = probe_closed_set_contract(
        &PaymentFundingMode::ALL,
        PaymentFundingMode::name,
        PaymentFundingMode::wire_code,
        PaymentFundingMode::try_from_name,
        PaymentFundingMode::try_from_wire_code,
    );
    let trigger_probe = probe_closed_set_contract(
        &ExpiryRefundTrigger::ALL,
        ExpiryRefundTrigger::name,
        ExpiryRefundTrigger::wire_code,
        ExpiryRefundTrigger::try_from_name,
        ExpiryRefundTrigger::try_from_wire_code,
    );
    let lifecycle_probe = probe_closed_set_contract(
        &PaymentLockLifecycleState::ALL,
        PaymentLockLifecycleState::name,
        PaymentLockLifecycleState::wire_code,
        PaymentLockLifecycleState::try_from_name,
        PaymentLockLifecycleState::try_from_wire_code,
    );
    let crash_probe = probe_closed_set_contract(
        &PaymentCrashRepetitionPolicy::ALL,
        PaymentCrashRepetitionPolicy::name,
        PaymentCrashRepetitionPolicy::wire_code,
        PaymentCrashRepetitionPolicy::try_from_name,
        PaymentCrashRepetitionPolicy::try_from_wire_code,
    );

    // Assert
    assert_closed_set_probe(
        &domain_probe,
        PaymentDeclarationDomain::Domain,
        &domain_names,
    );
    assert_closed_set_probe(
        &payment_probe,
        PaymentDeclarationDomain::PaymentIdentifier,
        &payment_names,
    );
    assert_closed_set_probe(
        &operation_probe,
        PaymentDeclarationDomain::OperationKind,
        &operation_names,
    );
    assert_closed_set_probe(
        &finality_probe,
        PaymentDeclarationDomain::FinalityMode,
        &finality_names,
    );
    assert_closed_set_probe(
        &funding_probe,
        PaymentDeclarationDomain::FundingMode,
        &funding_names,
    );
    assert_closed_set_probe(
        &trigger_probe,
        PaymentDeclarationDomain::ExpiryRefundTrigger,
        &trigger_names,
    );
    assert_closed_set_probe(
        &lifecycle_probe,
        PaymentDeclarationDomain::LockLifecycleState,
        &lifecycle_names,
    );
    assert_closed_set_probe(
        &crash_probe,
        PaymentDeclarationDomain::CrashRepetitionPolicy,
        &crash_names,
    );
} // closed_set_identifiers_satisfy_order_spelling_wire_code_and_admission_contracts

/// Covers: LC-05, LC-10, BS28, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord on PaymentInputFormDescriptor and PaymentOutputFormDescriptor ranks variants in declared order and orders equal variants deterministically by declared fields.
/// Arrange: distinct Native and ContractAsset LockCreation, DeliveryRelease, and ExpiryRefund input descriptors and their expected V1 output descriptors.
/// Act: insert the descriptors in reverse order into BTreeSet<PaymentInputFormDescriptor> and BTreeSet<PaymentOutputFormDescriptor>.
/// Assert: BTreeSet iteration matches exact declared variant and field ordering for both input and output form descriptors.
#[test]
fn parameterized_form_descriptors_order_deterministically_by_variant_and_fields() {
    // Arrange
    let lock_native = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let lock_contract = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let release_native = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let refund_native = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let out_lock_native = lock_native.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let out_lock_contract = lock_contract.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let out_release = release_native.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let out_refund = refund_native.expected_output_form(SettlementOutcomeRecordVersion::V1);

    // Act
    let input_ordered: Vec<PaymentInputFormDescriptor> =
        BTreeSet::from([refund_native, release_native, lock_contract, lock_native])
            .into_iter()
            .collect();
    let output_ordered: Vec<PaymentOutputFormDescriptor> =
        BTreeSet::from([out_refund, out_release, out_lock_contract, out_lock_native])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(
        input_ordered,
        vec![lock_native, lock_contract, release_native, refund_native]
    );
    assert_eq!(
        output_ordered,
        vec![out_lock_native, out_lock_contract, out_release, out_refund]
    );
} // parameterized_form_descriptors_order_deterministically_by_variant_and_fields
