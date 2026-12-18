//! Reusable `test-support` builders for lease-grant, in-flight lease, and observed-lease protocol witnesses in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeRecordVersion, build_fencing_token,
};

use super::interface::{
    InFlightRecordLease, InFlightRecordLeaseConstructorParams, InFlightSagaLease,
    InFlightSagaLeaseConstructorParams, InFlightStageLease, InFlightStageLeaseConstructorParams,
    NamespacedRecordKey, NamespacedStageKey, ObserveSagaLeaseParams, ObserveStageLeaseParams,
    ObservedSagaLease, ObservedSagaLeaseConstructorParams, ObservedStageLease,
    ObservedStageLeaseConstructorParams, SagaEscalationState, SagaLeaseGrantParams,
    SagaRunProgressRecord, StageLeaseGrantParams, ValidSagaLifecycleAndEscalation,
};
use super::mock::DEFAULT_LEASE_DURATION_MILLIS;
use super::mock_keys_and_leases::{build_namespaced_record_key, build_namespaced_stage_key};
use super::mock_saga_and_forms::build_saga_run_progress_record;

/// Optional field overrides for [`build_stage_lease_grant_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageLeaseGrantParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `granted_at_unix_millis`.
    pub granted_at_unix_millis: Option<u64>,
}

/// Builds a valid [`StageLeaseGrantParams`].
#[must_use]
pub fn build_stage_lease_grant_params(
    overrides: StageLeaseGrantParamsOverrides,
) -> StageLeaseGrantParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_namespaced_stage_key(Default::default()));
    let granted_at_unix_millis = overrides
        .granted_at_unix_millis
        .unwrap_or_else(|| stage_key.stage_key().issued_at_unix_millis());
    StageLeaseGrantParams {
        stage_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        granted_at_unix_millis,
    }
}

/// Optional field overrides for [`build_saga_lease_grant_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaLeaseGrantParamsOverrides {
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `granted_at_unix_millis`.
    pub granted_at_unix_millis: Option<u64>,
}

/// Builds a valid [`SagaLeaseGrantParams`].
#[must_use]
pub fn build_saga_lease_grant_params(
    overrides: SagaLeaseGrantParamsOverrides,
) -> SagaLeaseGrantParams {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let granted_at_unix_millis = overrides
        .granted_at_unix_millis
        .unwrap_or_else(|| progress_record.run_key().issued_at_unix_millis());
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    SagaLeaseGrantParams {
        progress_record,
        active_fencing_token,
        granted_at_unix_millis,
    }
}

/// Optional field overrides for [`build_in_flight_stage_lease_constructor_params`] and [`build_in_flight_stage_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InFlightStageLeaseConstructorParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Alias for [`InFlightStageLeaseConstructorParamsOverrides`].
pub type InFlightStageLeaseOverrides = InFlightStageLeaseConstructorParamsOverrides;

/// Builds a valid [`InFlightStageLeaseConstructorParams`].
#[must_use]
pub fn build_in_flight_stage_lease_constructor_params(
    overrides: InFlightStageLeaseConstructorParamsOverrides,
) -> InFlightStageLeaseConstructorParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_namespaced_stage_key(Default::default()));
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .stage_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    InFlightStageLeaseConstructorParams {
        stage_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lease_expires_at_unix_millis,
    }
}

/// Builds a valid [`InFlightStageLease`] via [`InFlightStageLease::try_new`].
#[must_use]
pub fn build_in_flight_stage_lease(overrides: InFlightStageLeaseOverrides) -> InFlightStageLease {
    InFlightStageLease::try_new(build_in_flight_stage_lease_constructor_params(overrides))
        .expect("built InFlightStageLeaseConstructorParams carry causal lease expiry")
}

/// Optional field overrides for [`build_in_flight_saga_lease_constructor_params`] and [`build_in_flight_saga_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InFlightSagaLeaseConstructorParamsOverrides {
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Alias for [`InFlightSagaLeaseConstructorParamsOverrides`].
pub type InFlightSagaLeaseOverrides = InFlightSagaLeaseConstructorParamsOverrides;

/// Builds a valid [`InFlightSagaLeaseConstructorParams`].
#[must_use]
pub fn build_in_flight_saga_lease_constructor_params(
    overrides: InFlightSagaLeaseConstructorParamsOverrides,
) -> InFlightSagaLeaseConstructorParams {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            progress_record
                .run_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    InFlightSagaLeaseConstructorParams {
        progress_record,
        active_fencing_token,
        lease_expires_at_unix_millis,
    }
}

/// Builds a valid [`InFlightSagaLease`] via [`InFlightSagaLease::try_new`].
#[must_use]
pub fn build_in_flight_saga_lease(overrides: InFlightSagaLeaseOverrides) -> InFlightSagaLease {
    InFlightSagaLease::try_new(build_in_flight_saga_lease_constructor_params(overrides))
        .expect("built InFlightSagaLeaseConstructorParams carry causal lease expiry")
}

/// Optional field overrides for [`build_in_flight_record_lease_constructor_params`] and [`build_in_flight_record_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InFlightRecordLeaseConstructorParamsOverrides {
    /// Optional replacement [`NamespacedRecordKey`].
    pub record_key: Option<NamespacedRecordKey>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `saga_record_version`.
    pub saga_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`ValidSagaLifecycleAndEscalation`].
    pub saga_lifecycle_and_escalation: Option<ValidSagaLifecycleAndEscalation>,
}

/// Alias for [`InFlightRecordLeaseConstructorParamsOverrides`].
pub type InFlightRecordLeaseOverrides = InFlightRecordLeaseConstructorParamsOverrides;

/// Builds a valid [`InFlightRecordLeaseConstructorParams`].
#[must_use]
pub fn build_in_flight_record_lease_constructor_params(
    overrides: InFlightRecordLeaseConstructorParamsOverrides,
) -> InFlightRecordLeaseConstructorParams {
    let record_key = overrides
        .record_key
        .unwrap_or_else(|| build_namespaced_record_key(Default::default()));
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            record_key
                .key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    InFlightRecordLeaseConstructorParams {
        record_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lease_expires_at_unix_millis,
        saga_record_version: overrides
            .saga_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        saga_lifecycle_and_escalation: overrides.saga_lifecycle_and_escalation.unwrap_or(
            ValidSagaLifecycleAndEscalation::ExecutingForward {
                escalation_state: SagaEscalationState::Clear,
            },
        ),
    }
}

/// Builds a valid [`InFlightRecordLease`] via [`InFlightRecordLease::try_new`].
#[must_use]
pub fn build_in_flight_record_lease(
    overrides: InFlightRecordLeaseOverrides,
) -> InFlightRecordLease {
    InFlightRecordLease::try_new(build_in_flight_record_lease_constructor_params(overrides))
        .expect("built InFlightRecordLeaseConstructorParams carry causal lease expiry")
}

/// Optional field overrides for [`build_observe_stage_lease_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserveStageLeaseParamsOverrides {
    /// Optional replacement [`InFlightStageLease`].
    pub lease: Option<InFlightStageLease>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ObserveStageLeaseParams`].
#[must_use]
pub fn build_observe_stage_lease_params(
    overrides: ObserveStageLeaseParamsOverrides,
) -> ObserveStageLeaseParams {
    let lease = overrides
        .lease
        .unwrap_or_else(|| build_in_flight_stage_lease(Default::default()));
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease.lease_expires_at_unix_millis());
    ObserveStageLeaseParams {
        lease,
        observed_at_unix_millis,
    }
}

/// Optional field overrides for [`build_observed_stage_lease_constructor_params`] and [`build_observed_stage_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedStageLeaseConstructorParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Alias for [`ObservedStageLeaseConstructorParamsOverrides`].
pub type ObservedStageLeaseOverrides = ObservedStageLeaseConstructorParamsOverrides;

/// Builds a valid [`ObservedStageLeaseConstructorParams`].
#[must_use]
pub fn build_observed_stage_lease_constructor_params(
    overrides: ObservedStageLeaseConstructorParamsOverrides,
) -> ObservedStageLeaseConstructorParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_namespaced_stage_key(Default::default()));
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .stage_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or(lease_expires_at_unix_millis);
    ObservedStageLeaseConstructorParams {
        stage_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}

/// Builds a valid [`ObservedStageLease`] via [`ObservedStageLease::try_new`].
#[must_use]
pub fn build_observed_stage_lease(overrides: ObservedStageLeaseOverrides) -> ObservedStageLease {
    ObservedStageLease::try_new(build_observed_stage_lease_constructor_params(overrides))
        .expect("built ObservedStageLeaseConstructorParams carry causal lease expiry")
}

/// Optional field overrides for [`build_observe_saga_lease_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserveSagaLeaseParamsOverrides {
    /// Optional replacement [`InFlightSagaLease`].
    pub lease: Option<InFlightSagaLease>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ObserveSagaLeaseParams`].
#[must_use]
pub fn build_observe_saga_lease_params(
    overrides: ObserveSagaLeaseParamsOverrides,
) -> ObserveSagaLeaseParams {
    let lease = overrides
        .lease
        .unwrap_or_else(|| build_in_flight_saga_lease(Default::default()));
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease.lease_expires_at_unix_millis());
    ObserveSagaLeaseParams {
        lease,
        observed_at_unix_millis,
    }
}

/// Optional field overrides for [`build_observed_saga_lease_constructor_params`] and [`build_observed_saga_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedSagaLeaseConstructorParamsOverrides {
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Alias for [`ObservedSagaLeaseConstructorParamsOverrides`].
pub type ObservedSagaLeaseOverrides = ObservedSagaLeaseConstructorParamsOverrides;

/// Builds a valid [`ObservedSagaLeaseConstructorParams`].
#[must_use]
pub fn build_observed_saga_lease_constructor_params(
    overrides: ObservedSagaLeaseConstructorParamsOverrides,
) -> ObservedSagaLeaseConstructorParams {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            progress_record
                .run_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or(lease_expires_at_unix_millis);
    ObservedSagaLeaseConstructorParams {
        progress_record,
        active_fencing_token,
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}

/// Builds a valid [`ObservedSagaLease`] via [`ObservedSagaLease::try_new`].
#[must_use]
pub fn build_observed_saga_lease(overrides: ObservedSagaLeaseOverrides) -> ObservedSagaLease {
    ObservedSagaLease::try_new(build_observed_saga_lease_constructor_params(overrides))
        .expect("built ObservedSagaLeaseConstructorParams carry causal lease expiry")
}
