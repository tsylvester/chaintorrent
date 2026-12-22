//! Closed-set `ALL`/`name` projections, `PublishStageReconcileOutcome` projections, metadata-only `Debug` formatters, and `PublishStageReconcileProtocolError` `Display`/`Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use super::interface::{
    PublishStageEscalationReason, PublishStageReconcileDeps, PublishStageReconcileMember,
    PublishStageReconcileOutcome, PublishStageReconcileProtocolError,
    PublishStageReconcileResolutionKind, PublishStageReexecutionTrigger,
};

impl PublishStageReconcileResolutionKind {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AlreadySettledReplay,
        Self::ObservedOutputSettled,
        Self::ObservedDefinitiveRefusalSettled,
        Self::ReexecutedAndSettled,
        Self::RequiresOperatorEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this resolution kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledReplay => "already_settled_replay",
            Self::ObservedOutputSettled => "observed_output_settled",
            Self::ObservedDefinitiveRefusalSettled => "observed_definitive_refusal_settled",
            Self::ReexecutedAndSettled => "reexecuted_and_settled",
            Self::RequiresOperatorEscalation => "requires_operator_escalation",
        }
    }
}

impl PublishStageReexecutionTrigger {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::NoEffectRecorded, Self::AdmittedCrashRepetition];

    /// Returns the total canonical lowercase snake-case spelling for this re-execution trigger.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoEffectRecorded => "no_effect_recorded",
            Self::AdmittedCrashRepetition => "admitted_crash_repetition",
        }
    }
}

impl PublishStageEscalationReason {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::UnqueryableWithoutCrashRepetitionAdmission];

    /// Returns the total canonical lowercase snake-case spelling for this operator-escalation reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnqueryableWithoutCrashRepetitionAdmission => {
                "unqueryable_without_crash_repetition_admission"
            }
        }
    }
}

impl PublishStageReconcileOutcome {
    /// Projects this closed reconciliation outcome onto its matching [`PublishStageReconcileResolutionKind`].
    #[must_use]
    pub const fn resolution_kind(&self) -> PublishStageReconcileResolutionKind {
        match self {
            Self::AlreadySettledReplay(_) => {
                PublishStageReconcileResolutionKind::AlreadySettledReplay
            }
            Self::ObservedOutputSettled(_) => {
                PublishStageReconcileResolutionKind::ObservedOutputSettled
            }
            Self::ObservedDefinitiveRefusalSettled(_) => {
                PublishStageReconcileResolutionKind::ObservedDefinitiveRefusalSettled
            }
            Self::ReexecutedAndSettled(_) => {
                PublishStageReconcileResolutionKind::ReexecutedAndSettled
            }
            Self::RequiresOperatorEscalation(_) => {
                PublishStageReconcileResolutionKind::RequiresOperatorEscalation
            }
        }
    }

    /// Returns the reconciled narrowed [`ExecutionStageIdempotencyKey`] carried by this outcome arm.
    #[must_use]
    pub fn stage_key(&self) -> ExecutionStageIdempotencyKey {
        match self {
            Self::AlreadySettledReplay(replay) => replay.stage_key,
            Self::ObservedOutputSettled(settled) => settled.stage_key,
            Self::ObservedDefinitiveRefusalSettled(refusal) => refusal.stage_key,
            Self::ReexecutedAndSettled(reexecuted) => reexecuted.stage_key,
            Self::RequiresOperatorEscalation(report) => report.stage_key,
        }
    }
}

impl Debug for PublishStageReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

struct MemberDeclarationsDebug<'a>(&'a super::interface::PublishStageReconcileMemberMap);

impl Debug for MemberDeclarationsDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (identifier, member) in self.0 {
            map.entry(identifier, &member.declaration);
        }
        map.finish()
    }
}

impl Debug for PublishStageReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageReconcileDeps")
            .field("store_deps", &self.store_deps)
            .field("members", &MemberDeclarationsDebug(&self.members))
            .finish()
    }
}

impl Display for PublishStageReconcileProtocolError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedStoreOutputVariant {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "idempotency store returned unexpected output variant for {}: got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::OutputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "publish stage returned output for {} when {} was planned",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::MissingSettlementOutcomeEnvelope { operation } => write!(
                f,
                "publish stage {} settlement observation omitted required settlement_outcome_envelope",
                operation.name()
            ),
            Self::SettlementEnvelopeFencingMismatch {
                expected_token,
                actual_token,
            } => write!(
                f,
                "publish stage settlement envelope fencing token {} disagreed with reclaimed token {}",
                actual_token.sequence(),
                expected_token.sequence()
            ),
            Self::OutcomeRecordFormMismatch { operation } => write!(
                f,
                "publish stage {} outcome record disagreed with expected output outcome form",
                operation.name()
            ),
            Self::InvalidOutcomeRecord(inner) => write!(
                f,
                "publish stage settlement outcome record failed declaration validation: {inner}"
            ),
            Self::UnexpectedObservedSettlementArm { operation } => write!(
                f,
                "publish stage {} replayed failure narrowed to OutputProducts instead of ObservedSettlement",
                operation.name()
            ),
        }
    }
}

impl Error for PublishStageReconcileProtocolError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOutcomeRecord(inner) => Some(inner),
            Self::UnexpectedStoreOutputVariant { .. }
            | Self::OutputOperationMismatch { .. }
            | Self::MissingSettlementOutcomeEnvelope { .. }
            | Self::SettlementEnvelopeFencingMismatch { .. }
            | Self::OutcomeRecordFormMismatch { .. }
            | Self::UnexpectedObservedSettlementArm { .. } => None,
        }
    }
}
