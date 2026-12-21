//! Reusable `test-support` `Overrides` structs, `build_*` builders, and production-typed function mock [`mock_run_operator_escalation_port_contract`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_retention_and_lease_policy,
};

use crate::declaration::{
    DegradedDependencyKind, EscalationProtocolProfile, EscalationRecordDisposition,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationMemberDeclaration, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductConstructorParamsOverrides,
    OperatorEscalationReceiptView, OperatorEscalationReceiptViewOverrides, OperatorRecoveryAction,
    build_host_unresolvable_lease_alert_view, build_operator_escalation_alert_product,
    build_operator_escalation_receipt_product, build_operator_escalation_receipt_view,
};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::interface::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    DEFAULT_SUBSTITUTE_DIGEST_SECRET_BYTES, DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS,
    DEFAULT_SUBSTITUTE_RETENTION_DURATION_MILLIS, EscalationSubstituteClockAdvanced,
    EscalationSubstituteFromFactoryParams, EscalationSubstituteStateTransitioned,
    InspectEscalationSubstituteParams, InspectEscalationSubstitutePayload,
    OperatorEscalationPortSubstitute, OperatorEscalationPortSubstituteConstructorParams,
    OperatorEscalationSubstituteSnapshot, OperatorEscalationSubstituteState,
    OperatorEscalationSubstituteSubjectFactory,
    OperatorEscalationSubstituteSubjectFactoryConstructorParams, RecordedEscalatedIncident,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
};

pub use super::mock_contract::{
    OperatorEscalationPortContractReportOverrides,
    OperatorEscalationPortContractRunnerDepsOverrides,
    OperatorEscalationPortContractRunnerParamsOverrides,
    OperatorEscalationPortContractRunnerPayloadOverrides,
    PrepareEscalationPortContractSubjectParamsOverrides,
    PrepareEscalationPortContractSubjectPayloadOverrides,
    PreparedEscalationPortContractSubjectOverrides, build_operator_escalation_port_contract_report,
    build_operator_escalation_port_contract_runner_deps,
    build_operator_escalation_port_contract_runner_params,
    build_operator_escalation_port_contract_runner_payload,
    build_prepare_escalation_port_contract_subject_params,
    build_prepare_escalation_port_contract_subject_payload,
    build_prepared_escalation_port_contract_subject, mock_run_operator_escalation_port_contract,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_DIGEST_SECRET_FILL: u8 = 0x5A_u8;
const DEFAULT_DIGEST_KEY: &[u8] = b"operator-escalation-substitute-digest-key";
const DEFAULT_TRANSCRIPT_CONTEXT: &[u8] = b"operator-escalation-substitute-context-v1";

pub(super) fn build_default_timing_policy() -> RetentionAndLeasePolicy {
    build_retention_and_lease_policy(RetentionAndLeasePolicyConstructorParamsOverrides {
        lease_duration_millis: Some(DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS),
        retention_duration_millis: Some(DEFAULT_SUBSTITUTE_RETENTION_DURATION_MILLIS),
    })
}

pub(super) fn build_default_digest_witness() -> EscalationDigestKeyMaterial {
    EscalationDigestKeyMaterial {
        key_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: DEFAULT_SUBSTITUTE_DIGEST_SECRET_BYTES,
            }),
            secret_bytes: Some(vec![
                DEFAULT_DIGEST_SECRET_FILL;
                DEFAULT_SUBSTITUTE_DIGEST_SECRET_BYTES
            ]),
        }),
        digest_key: DEFAULT_DIGEST_KEY.to_vec(),
        transcript_context: DEFAULT_TRANSCRIPT_CONTEXT.to_vec(),
    }
}

/// Optional field overrides for [`build_operator_escalation_port_substitute_constructor_params`] and [`build_operator_escalation_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OperatorEscalationPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement initial [`OperatorEscalationSubstituteState`].
    pub initial_state: Option<OperatorEscalationSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement [`EscalationDigestKeyMaterial`].
    pub digest_witness: Option<EscalationDigestKeyMaterial>,
    /// Optional replacement [`DegradedDependencyKind`].
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`OperatorRecoveryAction`].
    pub recovery_action: Option<OperatorRecoveryAction>,
}

/// Builds valid [`OperatorEscalationPortSubstituteConstructorParams`] defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()`.
#[must_use]
pub fn build_operator_escalation_port_substitute_constructor_params(
    overrides: OperatorEscalationPortSubstituteConstructorParamsOverrides,
) -> OperatorEscalationPortSubstituteConstructorParams {
    OperatorEscalationPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| OperatorEscalationIdentifier::Ipc.canonical_declaration()),
        initial_state: overrides
            .initial_state
            .unwrap_or(OperatorEscalationSubstituteState::Healthy),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(build_default_timing_policy),
        digest_witness: overrides
            .digest_witness
            .unwrap_or_else(build_default_digest_witness),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
    }
}

/// Builds a real stateful [`OperatorEscalationPortSubstitute`] from valid overrides.
#[must_use]
pub fn build_operator_escalation_port_substitute(
    overrides: OperatorEscalationPortSubstituteConstructorParamsOverrides,
) -> OperatorEscalationPortSubstitute {
    OperatorEscalationPortSubstitute::try_new(
        build_operator_escalation_port_substitute_constructor_params(overrides),
    )
    .expect("built OperatorEscalationPortSubstituteConstructorParams satisfy setup invariants")
}

/// Optional field overrides for [`build_operator_escalation_substitute_subject_factory_constructor_params`] and [`build_operator_escalation_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement [`EscalationDigestKeyMaterial`].
    pub digest_witness: Option<EscalationDigestKeyMaterial>,
    /// Optional replacement [`DegradedDependencyKind`].
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`OperatorRecoveryAction`].
    pub recovery_action: Option<OperatorRecoveryAction>,
}

/// Builds valid [`OperatorEscalationSubstituteSubjectFactoryConstructorParams`] defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()`.
#[must_use]
pub fn build_operator_escalation_substitute_subject_factory_constructor_params(
    overrides: OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides,
) -> OperatorEscalationSubstituteSubjectFactoryConstructorParams {
    OperatorEscalationSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| OperatorEscalationIdentifier::Ipc.canonical_declaration()),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(build_default_timing_policy),
        digest_witness: overrides
            .digest_witness
            .unwrap_or_else(build_default_digest_witness),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
    }
}

/// Builds a real validated [`OperatorEscalationSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_operator_escalation_substitute_subject_factory(
    overrides: OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides,
) -> OperatorEscalationSubstituteSubjectFactory {
    OperatorEscalationSubstituteSubjectFactory::try_new(
        build_operator_escalation_substitute_subject_factory_constructor_params(overrides),
    )
    .expect(
        "built OperatorEscalationSubstituteSubjectFactoryConstructorParams satisfy setup invariants",
    )
}

/// Optional field overrides for [`build_escalation_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EscalationSubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`OperatorEscalationSubstituteSubjectFactory`].
    pub factory: Option<OperatorEscalationSubstituteSubjectFactory>,
    /// Optional explicit `Option<OperatorEscalationMemberDeclaration>` overriding the factory's declaration.
    pub declaration_override: Option<Option<OperatorEscalationMemberDeclaration>>,
    /// Optional replacement initial [`OperatorEscalationSubstituteState`].
    pub initial_state: Option<OperatorEscalationSubstituteState>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`EscalationSubstituteFromFactoryParams`].
#[must_use]
pub fn build_escalation_substitute_from_factory_params(
    overrides: EscalationSubstituteFromFactoryParamsOverrides,
) -> EscalationSubstituteFromFactoryParams {
    let factory = overrides.factory.unwrap_or_else(|| {
        build_operator_escalation_substitute_subject_factory(Default::default())
    });
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    EscalationSubstituteFromFactoryParams {
        factory,
        declaration_override: overrides.declaration_override.unwrap_or(None),
        initial_state: overrides
            .initial_state
            .unwrap_or(OperatorEscalationSubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_transition_escalation_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionEscalationSubstituteStateParamsOverrides {
    /// Optional replacement target [`OperatorEscalationSubstituteState`].
    pub target_state: Option<OperatorEscalationSubstituteState>,
}

/// Builds valid [`TransitionEscalationSubstituteStateParams`].
#[must_use]
pub const fn build_transition_escalation_substitute_state_params(
    overrides: TransitionEscalationSubstituteStateParamsOverrides,
) -> TransitionEscalationSubstituteStateParams {
    TransitionEscalationSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => OperatorEscalationSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_escalation_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionEscalationSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionEscalationSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_escalation_substitute_state_payload(
    _overrides: TransitionEscalationSubstituteStatePayloadOverrides,
) -> TransitionEscalationSubstituteStatePayload {
    TransitionEscalationSubstituteStatePayload
}

/// Optional field overrides for [`build_escalation_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EscalationSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<OperatorEscalationSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<OperatorEscalationSubstituteState>,
}

/// Builds valid [`EscalationSubstituteStateTransitioned`].
#[must_use]
pub const fn build_escalation_substitute_state_transitioned(
    overrides: EscalationSubstituteStateTransitionedOverrides,
) -> EscalationSubstituteStateTransitioned {
    EscalationSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => OperatorEscalationSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect,
        },
    }
}

/// Optional field overrides for [`build_advance_escalation_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceEscalationSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceEscalationSubstituteClockParams`].
#[must_use]
pub const fn build_advance_escalation_substitute_clock_params(
    overrides: AdvanceEscalationSubstituteClockParamsOverrides,
) -> AdvanceEscalationSubstituteClockParams {
    AdvanceEscalationSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_escalation_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceEscalationSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceEscalationSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_escalation_substitute_clock_payload(
    _overrides: AdvanceEscalationSubstituteClockPayloadOverrides,
) -> AdvanceEscalationSubstituteClockPayload {
    AdvanceEscalationSubstituteClockPayload
}

/// Optional field overrides for [`build_escalation_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EscalationSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`EscalationSubstituteClockAdvanced`].
#[must_use]
pub const fn build_escalation_substitute_clock_advanced(
    overrides: EscalationSubstituteClockAdvancedOverrides,
) -> EscalationSubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    EscalationSubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}

/// Optional field overrides for [`build_inspect_escalation_substitute_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectEscalationSubstituteParamsOverrides {
    /// Optional explicit `Option<OperatorEscalationIncidentKind>` filter.
    pub incident_kind_filter: Option<Option<OperatorEscalationIncidentKind>>,
    /// Optional explicit `Option<EscalationProtocolProfile>` filter.
    pub protocol_profile_filter: Option<Option<EscalationProtocolProfile>>,
}

/// Builds valid [`InspectEscalationSubstituteParams`].
#[must_use]
pub const fn build_inspect_escalation_substitute_params(
    overrides: InspectEscalationSubstituteParamsOverrides,
) -> InspectEscalationSubstituteParams {
    InspectEscalationSubstituteParams {
        incident_kind_filter: match overrides.incident_kind_filter {
            Some(filter) => filter,
            None => None,
        },
        protocol_profile_filter: match overrides.protocol_profile_filter {
            Some(filter) => filter,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_inspect_escalation_substitute_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectEscalationSubstitutePayloadOverrides;

/// Builds valid [`InspectEscalationSubstitutePayload`].
#[must_use]
pub const fn build_inspect_escalation_substitute_payload(
    _overrides: InspectEscalationSubstitutePayloadOverrides,
) -> InspectEscalationSubstitutePayload {
    InspectEscalationSubstitutePayload
}

/// Optional field overrides for [`build_recorded_escalated_incident`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordedEscalatedIncidentOverrides {
    /// Optional replacement `idempotency_key`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `alert_fingerprint`.
    pub alert_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `alert_form`.
    pub alert_form: Option<OperatorEscalationAlertFormDescriptor>,
    /// Optional replacement `alert_product`.
    pub alert_product: Option<OperatorEscalationAlertProduct>,
    /// Optional replacement `alert_view`.
    pub alert_view: Option<OperatorEscalationAlertView>,
    /// Optional replacement `receipt_form`.
    pub receipt_form: Option<OperatorEscalationReceiptFormDescriptor>,
    /// Optional replacement `initial_receipt_product`.
    pub initial_receipt_product: Option<OperatorEscalationReceiptProduct>,
    /// Optional replacement `initial_receipt_view`.
    pub initial_receipt_view: Option<OperatorEscalationReceiptView>,
    /// Optional replacement `recorded_at_unix_millis`.
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement `replay_count`.
    pub replay_count: Option<u32>,
}

/// Builds a valid [`RecordedEscalatedIncident`] with key- and form-aligned host unresolvable-lease defaults.
#[must_use]
pub fn build_recorded_escalated_incident(
    overrides: RecordedEscalatedIncidentOverrides,
) -> RecordedEscalatedIncident {
    let default_view = OperatorEscalationAlertView::HostProcessUnresolvableLease(
        build_host_unresolvable_lease_alert_view(Default::default()),
    );
    let alert_view = overrides.alert_view.unwrap_or(default_view);
    let alert_form = overrides
        .alert_form
        .unwrap_or_else(|| alert_view.form_descriptor());
    let alert_product = overrides.alert_product.unwrap_or_else(|| {
        build_operator_escalation_alert_product(
            OperatorEscalationAlertProductConstructorParamsOverrides {
                form_descriptor: Some(alert_form),
                view: Some(alert_view.clone()),
            },
        )
    });
    let diag = alert_view.diagnostic();
    let idempotency_key = overrides.idempotency_key.unwrap_or(diag.idempotency_key);
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or(diag.fencing_token);
    let alert_fingerprint = overrides
        .alert_fingerprint
        .unwrap_or(diag.input_fingerprint);
    let receipt_form = overrides
        .receipt_form
        .unwrap_or_else(|| OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form));
    let recorded_at_unix_millis = overrides.recorded_at_unix_millis.unwrap_or_else(|| {
        diag.escalated_at_unix_millis
            .max(DEFAULT_INITIAL_UNIX_MILLIS)
    });
    let initial_receipt_view = overrides.initial_receipt_view.unwrap_or_else(|| {
        build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
            idempotency_key: Some(idempotency_key),
            fencing_token: Some(settled_fencing_token),
            alert_fingerprint: Some(alert_fingerprint),
            failed_capability: Some(diag.failed_capability),
            degraded_dependency: Some(diag.degraded_dependency),
            compatibility_status: Some(diag.compatibility_status),
            durable_job_state: Some(diag.durable_job_state),
            recovery_action: Some(diag.recovery_action),
            record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
            recorded_at_unix_millis: Some(recorded_at_unix_millis),
        })
    });
    let initial_receipt_product = overrides.initial_receipt_product.unwrap_or_else(|| {
        build_operator_escalation_receipt_product(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(receipt_form),
                view: Some(initial_receipt_view),
            },
        )
    });
    RecordedEscalatedIncident {
        idempotency_key,
        settled_fencing_token,
        alert_fingerprint,
        alert_form,
        alert_product,
        alert_view,
        receipt_form,
        initial_receipt_product,
        initial_receipt_view,
        recorded_at_unix_millis,
        replay_count: overrides.replay_count.unwrap_or(0_u32),
    }
}

/// Optional field overrides for [`build_operator_escalation_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationSubstituteSnapshotOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement `active_state`.
    pub active_state: Option<OperatorEscalationSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
    /// Optional explicit `Option<FencingToken>` `last_issued_fencing_token`.
    pub last_issued_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `in_flight_lease_count`.
    pub in_flight_lease_count: Option<usize>,
    /// Optional replacement `settled_observed_failure_count`.
    pub settled_observed_failure_count: Option<usize>,
    /// Optional replacement `recorded_incidents`.
    pub recorded_incidents: Option<BTreeMap<StageIdempotencyKey, RecordedEscalatedIncident>>,
}

/// Builds valid [`OperatorEscalationSubstituteSnapshot`].
#[must_use]
pub fn build_operator_escalation_substitute_snapshot(
    overrides: OperatorEscalationSubstituteSnapshotOverrides,
) -> OperatorEscalationSubstituteSnapshot {
    OperatorEscalationSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| OperatorEscalationIdentifier::Ipc.canonical_declaration()),
        active_state: overrides
            .active_state
            .unwrap_or(OperatorEscalationSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        lease_duration_millis: overrides
            .lease_duration_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS),
        last_issued_fencing_token: overrides.last_issued_fencing_token.unwrap_or(None),
        in_flight_lease_count: overrides.in_flight_lease_count.unwrap_or(0_usize),
        settled_observed_failure_count: overrides.settled_observed_failure_count.unwrap_or(0_usize),
        recorded_incidents: overrides.recorded_incidents.unwrap_or_default(),
    }
}
