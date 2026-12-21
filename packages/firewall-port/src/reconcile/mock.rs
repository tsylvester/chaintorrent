//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mock [`mock_reconcile_firewall`] for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Debug, Formatter};
use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind, SettledOutputSlot,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyNarrowing, build_execution_stage_idempotency_key, build_fencing_token,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, build_idempotency_store_plan_params,
};

use crate::declaration::{
    FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION, FirewallActiveConsentPolicy,
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallPortRange,
    FirewallPortRangeConstructorParamsOverrides, FirewallRuleAppliedStatus,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpec,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_member_declaration,
    build_firewall_port_range, build_firewall_rule_base_form, build_firewall_rule_label,
    build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::error::{FirewallError, FirewallErrorConstructorParamsOverrides, build_firewall_error};
use crate::port::{
    FirewallOutput, FirewallOutputConstructorParamsOverrides, build_firewall_output,
};

use super::interface::{
    FirewallContradictoryStateDetail, FirewallEscalationDisposition,
    FirewallFingerprintMismatchDetail, FirewallObservedFactEncodeParams,
    FirewallReconcileFingerprintContext, FirewallReconcileFingerprintContextConstructorParams,
    FirewallReconcileMember, FirewallReconcileMemberMap, FirewallReconcileMemberParams,
    FirewallReconcilePortHandle, FirewallReconciliationResolution, FirewallRuleSpecMismatchDetail,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
    FirewallSettledPortFailure, FirewallSettledRecordDecodeParams, FirewallSettledSlotDecodeParams,
    FirewallUnsettledPortFailure, ReconcileFirewallDeps, ReconcileFirewallDepsConstructorParams,
    ReconcileFirewallFuture, ReconcileFirewallParams, ReconcileFirewallPayload,
    ReconcileFirewallSuccessReturn,
};

const DEFAULT_CALL_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_006_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_066_000;
const DEFAULT_DIGEST_KEY_BYTES: [u8; 32] = [0x4B_u8; 32];

fn default_provisional_output_form() -> FirewallOutputFormDescriptor {
    FirewallOutputFormDescriptor::ProvisionalRuleApplied {
        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    }
}

/// Optional field overrides for [`build_firewall_reconcile_member_params`] and [`build_firewall_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallReconcileMemberParamsOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
}

/// Builds valid [`FirewallReconcileMemberParams`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_firewall_reconcile_member_params(
    port: FirewallReconcilePortHandle,
    overrides: FirewallReconcileMemberParamsOverrides,
) -> FirewallReconcileMemberParams {
    FirewallReconcileMemberParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Builds a validated [`FirewallReconcileMember`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_firewall_reconcile_member(
    port: FirewallReconcilePortHandle,
    overrides: FirewallReconcileMemberParamsOverrides,
) -> FirewallReconcileMember {
    FirewallReconcileMember::new(build_firewall_reconcile_member_params(port, overrides))
}

/// Fieldless overrides struct for [`build_reconcile_firewall_deps_constructor_params`] and [`build_reconcile_firewall_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconcileFirewallDepsConstructorParamsOverrides;

/// Builds valid [`ReconcileFirewallDepsConstructorParams`], taking handed `idempotency_store` and `firewall_members` ahead of `_overrides`.
#[must_use]
pub fn build_reconcile_firewall_deps_constructor_params(
    idempotency_store: IdempotencyStoreCallDeps,
    firewall_members: FirewallReconcileMemberMap,
    _overrides: ReconcileFirewallDepsConstructorParamsOverrides,
) -> ReconcileFirewallDepsConstructorParams {
    ReconcileFirewallDepsConstructorParams {
        idempotency_store,
        firewall_members,
    }
}

/// Builds a real validated [`ReconcileFirewallDeps`] via [`ReconcileFirewallDeps::try_new`], taking handed collaborators ahead of `overrides`.
#[must_use]
pub fn build_reconcile_firewall_deps(
    idempotency_store: IdempotencyStoreCallDeps,
    firewall_members: FirewallReconcileMemberMap,
    overrides: ReconcileFirewallDepsConstructorParamsOverrides,
) -> ReconcileFirewallDeps {
    ReconcileFirewallDeps::try_new(build_reconcile_firewall_deps_constructor_params(
        idempotency_store,
        firewall_members,
        overrides,
    ))
    .expect("handed collaborators satisfy ReconcileFirewallDeps::try_new invariants")
}

/// Optional field overrides for [`build_firewall_settled_slot_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallSettledSlotDecodeParamsOverrides {
    /// Optional replacement expected [`FirewallOutputFormDescriptor`].
    pub expected_output_form: Option<FirewallOutputFormDescriptor>,
}

/// Builds valid [`FirewallSettledSlotDecodeParams`], taking handed borrowed `slot` ahead of `overrides`.
#[must_use]
pub fn build_firewall_settled_slot_decode_params<'a>(
    slot: &'a SettledOutputSlot,
    overrides: FirewallSettledSlotDecodeParamsOverrides,
) -> FirewallSettledSlotDecodeParams<'a> {
    FirewallSettledSlotDecodeParams {
        slot,
        expected_output_form: overrides
            .expected_output_form
            .unwrap_or_else(default_provisional_output_form),
    }
}

/// Optional field overrides for [`build_firewall_settled_record_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallSettledRecordDecodeParamsOverrides {
    /// Optional replacement expected [`FirewallOutputFormDescriptor`].
    pub expected_output_form: Option<FirewallOutputFormDescriptor>,
}

/// Builds valid [`FirewallSettledRecordDecodeParams`], taking handed borrowed `outcome_record` ahead of `overrides`.
#[must_use]
pub fn build_firewall_settled_record_decode_params<'a>(
    outcome_record: &'a IdempotencyOutcomeRecord,
    overrides: FirewallSettledRecordDecodeParamsOverrides,
) -> FirewallSettledRecordDecodeParams<'a> {
    FirewallSettledRecordDecodeParams {
        outcome_record,
        expected_output_form: overrides
            .expected_output_form
            .unwrap_or_else(default_provisional_output_form),
    }
}

/// Optional field overrides for [`build_firewall_observed_fact_encode_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallObservedFactEncodeParamsOverrides {
    pub planned_operation: Option<FirewallOperationKind>,
    pub finality_mode: Option<FirewallFinalityMode>,
    pub observed_status: Option<FirewallRuleAppliedStatus>,
    pub port_range: Option<FirewallPortRange>,
    pub rule_label: Option<FirewallRuleLabel>,
}

/// Builds valid [`FirewallObservedFactEncodeParams`].
#[must_use]
pub fn build_firewall_observed_fact_encode_params(
    overrides: FirewallObservedFactEncodeParamsOverrides,
) -> FirewallObservedFactEncodeParams {
    FirewallObservedFactEncodeParams {
        planned_operation: overrides
            .planned_operation
            .unwrap_or(FirewallOperationKind::ApplyRule),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(FirewallFinalityMode::Compensable),
        observed_status: overrides
            .observed_status
            .unwrap_or(FirewallRuleAppliedStatus::Absent),
        port_range: overrides.port_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        rule_label: overrides.rule_label.unwrap_or_else(|| {
            build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_firewall_settled_outcome_slot_constructor_params`] and [`build_firewall_settled_outcome_slot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallSettledOutcomeSlotConstructorParamsOverrides {
    pub output: Option<FirewallOutput>,
}

/// Builds valid [`FirewallSettledOutcomeSlotConstructorParams`].
#[must_use]
pub fn build_firewall_settled_outcome_slot_constructor_params(
    overrides: FirewallSettledOutcomeSlotConstructorParamsOverrides,
) -> FirewallSettledOutcomeSlotConstructorParams {
    FirewallSettledOutcomeSlotConstructorParams {
        output: overrides.output.unwrap_or_else(|| {
            build_firewall_output(FirewallOutputConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated [`FirewallSettledOutcomeSlot`] via [`FirewallSettledOutcomeSlot::try_new`].
#[must_use]
pub fn build_firewall_settled_outcome_slot(
    overrides: FirewallSettledOutcomeSlotConstructorParamsOverrides,
) -> FirewallSettledOutcomeSlot {
    FirewallSettledOutcomeSlot::try_new(build_firewall_settled_outcome_slot_constructor_params(
        overrides,
    ))
    .expect("built FirewallSettledOutcomeSlotConstructorParams satisfy V1 outcome codec invariants")
}

/// Optional field overrides for [`build_firewall_reconcile_fingerprint_context_constructor_params`] and [`build_firewall_reconcile_fingerprint_context`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FirewallReconcileFingerprintContextConstructorParamsOverrides {
    pub secret: Option<SecretWrapper>,
    pub digest_key: Option<Vec<u8>>,
    pub customization: Option<Vec<u8>>,
}

impl Debug for FirewallReconcileFingerprintContextConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallReconcileFingerprintContextConstructorParamsOverrides")
            .field(
                "secret_form",
                &self.secret.as_ref().map(SecretWrapper::form_descriptor),
            )
            .field("digest_key_len", &self.digest_key.as_ref().map(Vec::len))
            .field(
                "customization_len",
                &self.customization.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Builds valid [`FirewallReconcileFingerprintContextConstructorParams`].
#[must_use]
pub fn build_firewall_reconcile_fingerprint_context_constructor_params(
    overrides: FirewallReconcileFingerprintContextConstructorParamsOverrides,
) -> FirewallReconcileFingerprintContextConstructorParams {
    FirewallReconcileFingerprintContextConstructorParams {
        secret: overrides.secret.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default())
        }),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(|| DEFAULT_DIGEST_KEY_BYTES.to_vec()),
        customization: overrides
            .customization
            .unwrap_or_else(|| FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION.to_vec()),
    }
}

/// Builds a real validated [`FirewallReconcileFingerprintContext`] via [`FirewallReconcileFingerprintContext::try_new`].
#[must_use]
pub fn build_firewall_reconcile_fingerprint_context(
    overrides: FirewallReconcileFingerprintContextConstructorParamsOverrides,
) -> FirewallReconcileFingerprintContext {
    FirewallReconcileFingerprintContext::try_new(
        build_firewall_reconcile_fingerprint_context_constructor_params(overrides),
    )
    .expect(
        "built FirewallReconcileFingerprintContextConstructorParams satisfy KMAC256 bound invariants",
    )
}

/// Optional field overrides for [`build_reconcile_firewall_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileFirewallParamsOverrides {
    pub firewall_identifier: Option<FirewallIdentifier>,
    pub firewall_plan_params: Option<FirewallStagePlanParams>,
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds valid [`ReconcileFirewallParams`].
#[must_use]
pub fn build_reconcile_firewall_params(
    overrides: ReconcileFirewallParamsOverrides,
) -> ReconcileFirewallParams {
    ReconcileFirewallParams {
        firewall_identifier: overrides
            .firewall_identifier
            .unwrap_or(FirewallIdentifier::Linux),
        firewall_plan_params: overrides.firewall_plan_params.unwrap_or_else(|| {
            build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides.store_plan_params.unwrap_or_else(|| {
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reconcile_firewall_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileFirewallPayloadOverrides {
    pub run_key: Option<StageIdempotencyKey>,
    pub stage_key: Option<StageIdempotencyKey>,
    pub call_started_at_unix_millis: Option<u64>,
    pub rule_spec: Option<FirewallRuleSpec>,
    pub custodied_presence_form: Option<FirewallActivePresenceForm>,
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    pub fingerprint_context: Option<Option<FirewallReconcileFingerprintContext>>,
}

/// Builds valid [`ReconcileFirewallPayload`].
#[must_use]
pub fn build_reconcile_firewall_payload(
    overrides: ReconcileFirewallPayloadOverrides,
) -> ReconcileFirewallPayload {
    ReconcileFirewallPayload {
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        call_started_at_unix_millis: overrides
            .call_started_at_unix_millis
            .unwrap_or(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS),
        rule_spec: overrides.rule_spec.unwrap_or_else(|| {
            build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
        }),
        custodied_presence_form: overrides
            .custodied_presence_form
            .unwrap_or(FirewallActivePresenceForm::SingleUsePresenceNonce32),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        fingerprint_context: overrides.fingerprint_context.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_reconcile_firewall_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileFirewallSuccessReturnOverrides {
    pub identifier: Option<FirewallIdentifier>,
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    pub resolution: Option<FirewallReconciliationResolution>,
    pub output_digest: Option<Option<KeyedDigest>>,
}

/// Builds valid [`ReconcileFirewallSuccessReturn`].
#[must_use]
pub fn build_reconcile_firewall_success_return(
    overrides: ReconcileFirewallSuccessReturnOverrides,
) -> ReconcileFirewallSuccessReturn {
    ReconcileFirewallSuccessReturn {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        resolution: overrides.resolution.unwrap_or_else(|| {
            FirewallReconciliationResolution::SettledReplay {
                output: Box::new(build_firewall_output(
                    FirewallOutputConstructorParamsOverrides::default(),
                )),
                settled_fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
                retention_expires_at_unix_millis: DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS,
            }
        }),
        output_digest: overrides.output_digest.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_firewall_rule_spec_mismatch_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallRuleSpecMismatchDetailOverrides {
    pub expected_form: Option<FirewallRuleFormDescriptor>,
    pub actual_form: Option<FirewallRuleFormDescriptor>,
    pub planned_range: Option<FirewallPortRange>,
    pub spec_range: Option<FirewallPortRange>,
}

/// Builds valid [`FirewallRuleSpecMismatchDetail`].
#[must_use]
pub fn build_firewall_rule_spec_mismatch_detail(
    overrides: FirewallRuleSpecMismatchDetailOverrides,
) -> FirewallRuleSpecMismatchDetail {
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    FirewallRuleSpecMismatchDetail {
        expected_form: overrides.expected_form.unwrap_or(
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
        ),
        actual_form: overrides.actual_form.unwrap_or(
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
            },
        ),
        planned_range: overrides.planned_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        spec_range: overrides.spec_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(6_882),
                end_port: Some(6_882),
            })
        }),
    }
}

/// Optional field overrides for [`build_firewall_settled_port_failure`].
#[derive(Debug, Default)]
pub struct FirewallSettledPortFailureOverrides {
    pub port_error: Option<FirewallError>,
    pub observed_fact_kind: Option<ObservedSettlementFactKind>,
    pub settled_fencing_token: Option<FencingToken>,
    pub settled_at_unix_millis: Option<u64>,
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds valid [`FirewallSettledPortFailure`].
#[must_use]
pub fn build_firewall_settled_port_failure(
    overrides: FirewallSettledPortFailureOverrides,
) -> FirewallSettledPortFailure {
    FirewallSettledPortFailure {
        port_error: overrides.port_error.unwrap_or_else(|| {
            build_firewall_error(FirewallErrorConstructorParamsOverrides::default())
        }),
        observed_fact_kind: overrides
            .observed_fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        settled_fencing_token: overrides.settled_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
        }),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_firewall_unsettled_port_failure`].
#[derive(Debug, Default)]
pub struct FirewallUnsettledPortFailureOverrides {
    pub port_error: Option<FirewallError>,
    pub reclaimed_fencing_token: Option<FencingToken>,
    pub escalation_disposition: Option<FirewallEscalationDisposition>,
}

/// Builds valid [`FirewallUnsettledPortFailure`].
#[must_use]
pub fn build_firewall_unsettled_port_failure(
    overrides: FirewallUnsettledPortFailureOverrides,
) -> FirewallUnsettledPortFailure {
    FirewallUnsettledPortFailure {
        port_error: overrides.port_error.unwrap_or_else(|| {
            build_firewall_error(FirewallErrorConstructorParamsOverrides::default())
        }),
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
        }),
        escalation_disposition: overrides
            .escalation_disposition
            .unwrap_or(FirewallEscalationDisposition::RetryAfterLapse),
    }
}

/// Optional field overrides for [`build_firewall_fingerprint_mismatch_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallFingerprintMismatchDetailOverrides {
    pub recorded: Option<InputFingerprint>,
    pub computed: Option<InputFingerprint>,
}

/// Builds valid [`FirewallFingerprintMismatchDetail`].
#[must_use]
pub fn build_firewall_fingerprint_mismatch_detail(
    overrides: FirewallFingerprintMismatchDetailOverrides,
) -> FirewallFingerprintMismatchDetail {
    FirewallFingerprintMismatchDetail {
        recorded: overrides.recorded.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(KeyedDigest {
                    bytes: [0x11_u8; KEYED_DIGEST_BYTE_LENGTH],
                }),
            })
        }),
        computed: overrides.computed.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(KeyedDigest {
                    bytes: [0x22_u8; KEYED_DIGEST_BYTE_LENGTH],
                }),
            })
        }),
    }
}

/// Optional field overrides for [`build_firewall_contradictory_state_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallContradictoryStateDetailOverrides {
    pub planned_operation: Option<FirewallOperationKind>,
    pub finality_mode: Option<FirewallFinalityMode>,
    pub expected_status: Option<FirewallRuleAppliedStatus>,
    pub observed_status: Option<FirewallRuleAppliedStatus>,
    pub fact_kind: Option<ObservedSettlementFactKind>,
    pub settled_fencing_token: Option<FencingToken>,
    pub settled_at_unix_millis: Option<u64>,
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds valid [`FirewallContradictoryStateDetail`].
#[must_use]
pub fn build_firewall_contradictory_state_detail(
    overrides: FirewallContradictoryStateDetailOverrides,
) -> FirewallContradictoryStateDetail {
    FirewallContradictoryStateDetail {
        planned_operation: overrides
            .planned_operation
            .unwrap_or(FirewallOperationKind::ApplyRule),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(FirewallFinalityMode::Compensable),
        expected_status: overrides
            .expected_status
            .unwrap_or(FirewallRuleAppliedStatus::Provisional),
        observed_status: overrides
            .observed_status
            .unwrap_or(FirewallRuleAppliedStatus::CommittedActive),
        fact_kind: overrides
            .fact_kind
            .unwrap_or(ObservedSettlementFactKind::CounterpartyStateOccupied),
        settled_fencing_token: overrides.settled_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
        }),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Production-typed standalone function mock implementing [`super::ReconcileFirewallFn`] with zero extra parameters or state.
pub fn mock_reconcile_firewall<'a>(
    _deps: &'a ReconcileFirewallDeps,
    params: ReconcileFirewallParams,
    payload: ReconcileFirewallPayload,
) -> ReconcileFirewallFuture<'a> {
    let stage_key = match payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(key) => key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
    };
    Box::pin(ready(Ok(build_reconcile_firewall_success_return(
        ReconcileFirewallSuccessReturnOverrides {
            identifier: Some(params.firewall_identifier),
            stage_key: Some(stage_key),
            ..Default::default()
        },
    ))))
}
