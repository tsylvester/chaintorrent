//! Multi-sample seeded `proptest` strategies (`arb_*`) for namespaced keys, lease/fencing protocol witnesses, and stage-payload mismatch witnesses in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams,
};
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;

use super::interface::{
    InFlightSagaLease, InFlightSagaLeaseConstructorParams, InFlightStageLease,
    InFlightStageLeaseConstructorParams, LapsedSagaLease, LapsedSagaLeaseConstructorParams,
    LapsedStageLease, LapsedStageLeaseConstructorParams, MAX_LEASE_DURATION_MILLIS,
    MIN_LEASE_DURATION_MILLIS, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    NamespacedSagaRunKey, NamespacedSagaRunKeyConstructorParams, NamespacedStageKey,
    NamespacedStageKeyConstructorParams, NonCurrentFencingWitness,
    NonCurrentFencingWitnessConstructorParams, StagePayloadMismatchWitness,
    StagePayloadMismatchWitnessConstructorParams,
};
use super::mock_proptest::{arb_idempotency_namespace, arb_non_zero_keyed_digest};
use super::mock_proptest_records::{arb_service_deduplication_identity, arb_stage_key_for_scope};
use super::mock_proptest_saga_and_forms::arb_saga_run_progress_record;

fn arb_fencing_token() -> BoxedStrategy<FencingToken> {
    prop_oneof![
        Just(INITIAL_FENCING_TOKEN_VALUE),
        Just(2_u64),
        Just(1_000_000_u64),
        1_u64..=10_000_u64,
    ]
    .prop_map(|sequence| {
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .expect("nonzero sequence constructs FencingToken")
    })
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`NamespacedRecordKey`].
pub fn arb_namespaced_record_key() -> BoxedStrategy<NamespacedRecordKey> {
    (
        arb_idempotency_namespace(),
        sample::select(IdempotencyScopeKind::ALL.to_vec()).prop_flat_map(arb_stage_key_for_scope),
    )
        .prop_map(|(namespace, key)| {
            NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams { namespace, key })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`NamespacedStageKey`].
pub fn arb_namespaced_stage_key() -> BoxedStrategy<NamespacedStageKey> {
    let stage_scopes = vec![
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    (
        arb_idempotency_namespace(),
        sample::select(stage_scopes).prop_flat_map(arb_stage_key_for_scope),
    )
        .prop_map(|(namespace, stage_key)| {
            NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
                namespace,
                stage_key,
            })
            .expect("stage scope constructs NamespacedStageKey")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`NamespacedSagaRunKey`].
pub fn arb_namespaced_saga_run_key() -> BoxedStrategy<NamespacedSagaRunKey> {
    (
        arb_idempotency_namespace(),
        arb_stage_key_for_scope(IdempotencyScopeKind::SagaRun),
    )
        .prop_map(|(namespace, run_key)| {
            NamespacedSagaRunKey::try_new(NamespacedSagaRunKeyConstructorParams {
                namespace,
                run_key,
            })
            .expect("SagaRun scope constructs NamespacedSagaRunKey")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`InFlightStageLease`].
pub fn arb_in_flight_stage_lease() -> BoxedStrategy<InFlightStageLease> {
    (
        arb_namespaced_stage_key(),
        arb_fencing_token(),
        prop_oneof![
            Just(1_u64),
            Just(MIN_LEASE_DURATION_MILLIS),
            Just(MAX_LEASE_DURATION_MILLIS),
            MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        ],
    )
        .prop_map(|(stage_key, active_fencing_token, expiry_delta)| {
            let lease_expires_at_unix_millis = stage_key
                .stage_key()
                .issued_at_unix_millis()
                .saturating_add(expiry_delta);
            InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
                stage_key,
                active_fencing_token,
                lease_expires_at_unix_millis,
            })
            .expect("positive expiry_delta constructs InFlightStageLease")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`LapsedStageLease`].
pub fn arb_lapsed_stage_lease() -> BoxedStrategy<LapsedStageLease> {
    (
        arb_namespaced_stage_key(),
        arb_fencing_token(),
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        prop_oneof![Just(0_u64), Just(1_u64), 0_u64..=60_000_u64],
    )
        .prop_map(
            |(stage_key, lapsed_fencing_token, expiry_delta, lapse_delta)| {
                let lease_expires_at_unix_millis = stage_key
                    .stage_key()
                    .issued_at_unix_millis()
                    .saturating_add(expiry_delta);
                let observed_at_unix_millis =
                    lease_expires_at_unix_millis.saturating_add(lapse_delta);
                LapsedStageLease::try_new(LapsedStageLeaseConstructorParams {
                    stage_key,
                    lapsed_fencing_token,
                    lease_expires_at_unix_millis,
                    observed_at_unix_millis,
                })
                .expect("causal expiry and lapse observation construct LapsedStageLease")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`InFlightSagaLease`].
pub fn arb_in_flight_saga_lease() -> BoxedStrategy<InFlightSagaLease> {
    (
        arb_saga_run_progress_record(),
        arb_fencing_token(),
        prop_oneof![
            Just(1_u64),
            Just(MIN_LEASE_DURATION_MILLIS),
            Just(MAX_LEASE_DURATION_MILLIS),
            MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        ],
    )
        .prop_map(|(progress_record, active_fencing_token, expiry_delta)| {
            let lease_expires_at_unix_millis = progress_record
                .run_key()
                .issued_at_unix_millis()
                .saturating_add(expiry_delta);
            InFlightSagaLease::try_new(InFlightSagaLeaseConstructorParams {
                progress_record,
                active_fencing_token,
                lease_expires_at_unix_millis,
            })
            .expect("positive expiry_delta constructs InFlightSagaLease")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`LapsedSagaLease`].
pub fn arb_lapsed_saga_lease() -> BoxedStrategy<LapsedSagaLease> {
    (
        arb_saga_run_progress_record(),
        arb_fencing_token(),
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        prop_oneof![Just(0_u64), Just(1_u64), 0_u64..=60_000_u64],
    )
        .prop_map(
            |(progress_record, lapsed_fencing_token, expiry_delta, lapse_delta)| {
                let lease_expires_at_unix_millis = progress_record
                    .run_key()
                    .issued_at_unix_millis()
                    .saturating_add(expiry_delta);
                let observed_at_unix_millis =
                    lease_expires_at_unix_millis.saturating_add(lapse_delta);
                LapsedSagaLease::try_new(LapsedSagaLeaseConstructorParams {
                    progress_record,
                    lapsed_fencing_token,
                    lease_expires_at_unix_millis,
                    observed_at_unix_millis,
                })
                .expect("causal expiry and lapse observation construct LapsedSagaLease")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`NonCurrentFencingWitness`].
pub fn arb_non_current_fencing_witness() -> BoxedStrategy<NonCurrentFencingWitness> {
    (
        arb_namespaced_record_key(),
        1_u64..=10_000_u64,
        1_u64..=1_000_u64,
        sample::select(vec![false, true]),
    )
        .prop_map(|(record_key, base_seq, delta_seq, is_ahead)| {
            let low = FencingToken::try_new(FencingTokenConstructorParams { sequence: base_seq })
                .expect("nonzero base sequence constructs FencingToken");
            let high = FencingToken::try_new(FencingTokenConstructorParams {
                sequence: base_seq.saturating_add(delta_seq),
            })
            .expect("strictly greater sequence constructs FencingToken");
            let (presented_token, current_grant) = if is_ahead { (high, low) } else { (low, high) };
            NonCurrentFencingWitness::try_new(NonCurrentFencingWitnessConstructorParams {
                record_key,
                presented_token,
                current_grant,
            })
            .expect("distinct token sequences construct NonCurrentFencingWitness")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`StagePayloadMismatchWitness`].
pub fn arb_stage_payload_mismatch_witness() -> BoxedStrategy<StagePayloadMismatchWitness> {
    (
        arb_namespaced_stage_key(),
        arb_non_zero_keyed_digest(),
        arb_non_zero_keyed_digest(),
        option::of(arb_service_deduplication_identity()),
        option::of(arb_service_deduplication_identity()),
    )
        .prop_map(
            |(
                stage_key,
                recorded_digest,
                mut presented_digest,
                recorded_dedup,
                presented_dedup,
            )| {
                if recorded_digest == presented_digest && recorded_dedup == presented_dedup {
                    presented_digest.bytes[0] = presented_digest.bytes[0].wrapping_add(1).max(1);
                    if presented_digest == recorded_digest {
                        presented_digest.bytes[0] = 2_u8;
                    }
                }
                let recorded_fingerprint =
                    InputFingerprint::try_new(InputFingerprintConstructorParams {
                        digest: recorded_digest,
                    })
                    .expect("non-zero digest constructs InputFingerprint");
                let presented_fingerprint =
                    InputFingerprint::try_new(InputFingerprintConstructorParams {
                        digest: presented_digest,
                    })
                    .expect("non-zero digest constructs InputFingerprint");
                StagePayloadMismatchWitness::try_new(StagePayloadMismatchWitnessConstructorParams {
                    stage_key,
                    recorded_fingerprint,
                    presented_fingerprint,
                    recorded_deduplication: recorded_dedup,
                    presented_deduplication: presented_dedup,
                })
                .expect("divergent payload tuple constructs StagePayloadMismatchWitness")
            },
        )
        .boxed()
}
