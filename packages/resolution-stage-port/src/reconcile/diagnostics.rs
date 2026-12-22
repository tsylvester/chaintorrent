//! Closed outcome-kind ordering and projections, report count helpers, secret-free `Debug`, and outer `PartialEq`/`Eq` implementations for [`super`].

use std::fmt::{Debug, Formatter};

use super::interface::{
    ReconciledObservedFailure, ResolutionStageReconcileEntry, ResolutionStageReconcileMember,
    ResolutionStageReconcileOutcome, ResolutionStageReconcileOutcomeKind,
    ResolutionStageReconcileReport,
};

impl ResolutionStageReconcileOutcomeKind {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::SettledOutput,
        Self::SettledObservedFailure,
        Self::AlreadySettledOutput,
        Self::AlreadySettledObservedFailure,
        Self::DeferredLiveLeaseConflict,
        Self::DeferredForRetry,
        Self::UnresolvableForEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this outcome classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledOutput => "settled_output",
            Self::SettledObservedFailure => "settled_observed_failure",
            Self::AlreadySettledOutput => "already_settled_output",
            Self::AlreadySettledObservedFailure => "already_settled_observed_failure",
            Self::DeferredLiveLeaseConflict => "deferred_live_lease_conflict",
            Self::DeferredForRetry => "deferred_for_retry",
            Self::UnresolvableForEscalation => "unresolvable_for_escalation",
        }
    }

    /// Returns `true` solely when this outcome requires operator escalation via `operator-escalation-port` (`XA-03`).
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::UnresolvableForEscalation => true,
            Self::SettledOutput
            | Self::SettledObservedFailure
            | Self::AlreadySettledOutput
            | Self::AlreadySettledObservedFailure
            | Self::DeferredLiveLeaseConflict
            | Self::DeferredForRetry => false,
        }
    }
}

impl ResolutionStageReconcileOutcome {
    /// Projects the closed [`ResolutionStageReconcileOutcomeKind`] discriminant for this outcome.
    #[must_use]
    pub const fn outcome_kind(&self) -> ResolutionStageReconcileOutcomeKind {
        match self {
            Self::SettledOutput(_) => ResolutionStageReconcileOutcomeKind::SettledOutput,
            Self::SettledObservedFailure(_) => {
                ResolutionStageReconcileOutcomeKind::SettledObservedFailure
            }
            Self::AlreadySettledOutput(_) => {
                ResolutionStageReconcileOutcomeKind::AlreadySettledOutput
            }
            Self::AlreadySettledObservedFailure(_) => {
                ResolutionStageReconcileOutcomeKind::AlreadySettledObservedFailure
            }
            Self::DeferredLiveLeaseConflict(_) => {
                ResolutionStageReconcileOutcomeKind::DeferredLiveLeaseConflict
            }
            Self::DeferredForRetry(_) => ResolutionStageReconcileOutcomeKind::DeferredForRetry,
            Self::UnresolvableForEscalation(_) => {
                ResolutionStageReconcileOutcomeKind::UnresolvableForEscalation
            }
        }
    }

    /// Returns `true` solely when this outcome requires operator escalation (`XA-03`).
    #[must_use]
    pub const fn requires_operator_escalation(&self) -> bool {
        self.outcome_kind().requires_operator_escalation()
    }
}

impl ResolutionStageReconcileEntry {
    /// Projects the closed [`ResolutionStageReconcileOutcomeKind`] of `self.outcome`.
    #[must_use]
    pub const fn outcome_kind(&self) -> ResolutionStageReconcileOutcomeKind {
        self.outcome.outcome_kind()
    }

    /// Returns `true` solely when `self.outcome` requires operator escalation (`XA-03`).
    #[must_use]
    pub const fn requires_operator_escalation(&self) -> bool {
        self.outcome.requires_operator_escalation()
    }
}

fn checked_count_matching<F>(entries: &[ResolutionStageReconcileEntry], predicate: F) -> usize
where
    F: Fn(ResolutionStageReconcileOutcomeKind) -> bool,
{
    let mut total: usize = 0_usize;
    for entry in entries {
        if predicate(entry.outcome_kind())
            && let Some(next) = total.checked_add(1_usize)
        {
            total = next;
        }
    }
    total
}

impl ResolutionStageReconcileReport {
    /// Returns the number of entries that settled committed `OutputProducts`.
    #[must_use]
    pub fn settled_output_count(&self) -> usize {
        checked_count_matching(&self.entries, |kind| {
            matches!(kind, ResolutionStageReconcileOutcomeKind::SettledOutput)
        })
    }

    /// Returns the number of entries that settled a data-only `ObservedServiceSettlement` failure.
    #[must_use]
    pub fn settled_observed_failure_count(&self) -> usize {
        checked_count_matching(&self.entries, |kind| {
            matches!(
                kind,
                ResolutionStageReconcileOutcomeKind::SettledObservedFailure
            )
        })
    }

    /// Returns the number of entries that were already settled (`AlreadySettledOutput` or `AlreadySettledObservedFailure`).
    #[must_use]
    pub fn already_settled_count(&self) -> usize {
        checked_count_matching(&self.entries, |kind| {
            matches!(
                kind,
                ResolutionStageReconcileOutcomeKind::AlreadySettledOutput
                    | ResolutionStageReconcileOutcomeKind::AlreadySettledObservedFailure
            )
        })
    }

    /// Returns the number of entries deferred for a concurrent live holder or later retry (`DeferredLiveLeaseConflict` or `DeferredForRetry`).
    #[must_use]
    pub fn deferred_count(&self) -> usize {
        checked_count_matching(&self.entries, |kind| {
            matches!(
                kind,
                ResolutionStageReconcileOutcomeKind::DeferredLiveLeaseConflict
                    | ResolutionStageReconcileOutcomeKind::DeferredForRetry
            )
        })
    }

    /// Returns the number of entries flagged for operator escalation (`UnresolvableForEscalation`).
    #[must_use]
    pub fn unresolvable_count(&self) -> usize {
        checked_count_matching(&self.entries, |kind| {
            matches!(
                kind,
                ResolutionStageReconcileOutcomeKind::UnresolvableForEscalation
            )
        })
    }

    /// Returns `true` when at least one entry requires operator escalation via `operator-escalation-port`.
    #[must_use]
    pub fn has_unresolvable_entries(&self) -> bool {
        self.entries
            .iter()
            .any(ResolutionStageReconcileEntry::requires_operator_escalation)
    }

    /// Consumes this report and returns all per-record entries by move without dropping any released single-use inputs.
    #[must_use]
    pub fn into_entries(self) -> Vec<ResolutionStageReconcileEntry> {
        self.entries
    }
}

impl Debug for ResolutionStageReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolutionStageReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for ReconciledObservedFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconciledObservedFailure")
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field("settled_fencing_token", &self.settled_fencing_token)
            .field("observed_fact_kind", &self.observed_fact_kind.name())
            .field("settled_at_unix_millis", &self.settled_at_unix_millis)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("stage_error", &self.stage_error)
            .field(
                "released_unconsumed_slot_count",
                &self.released_unconsumed_inputs.total_slot_count(),
            )
            .field(
                "released_unconsumed_inputs",
                &self.released_unconsumed_inputs,
            )
            .finish()
    }
}

impl PartialEq for ReconciledObservedFailure {
    fn eq(&self, other: &Self) -> bool {
        let base_equal = self.previous_lapsed_token == other.previous_lapsed_token
            && self.settled_fencing_token == other.settled_fencing_token
            && self.observed_fact_kind == other.observed_fact_kind
            && self.settled_at_unix_millis == other.settled_at_unix_millis
            && self.retention_expires_at_unix_millis == other.retention_expires_at_unix_millis
            && self.stage_error == other.stage_error;
        if !base_equal {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.released_unconsumed_inputs == other.released_unconsumed_inputs
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let lhs = &self.released_unconsumed_inputs;
            let rhs = &other.released_unconsumed_inputs;
            lhs.total_slot_count() == rhs.total_slot_count()
                && lhs.raw_wrappers.len() == rhs.raw_wrappers.len()
                && lhs
                    .raw_wrappers
                    .iter()
                    .zip(rhs.raw_wrappers.iter())
                    .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
                && lhs.deployment_allocations.len() == rhs.deployment_allocations.len()
                && lhs
                    .deployment_allocations
                    .iter()
                    .zip(rhs.deployment_allocations.iter())
                    .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
                && lhs.issuance_secrets.len() == rhs.issuance_secrets.len()
                && lhs
                    .issuance_secrets
                    .iter()
                    .zip(rhs.issuance_secrets.iter())
                    .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
                && lhs.signed_intents.len() == rhs.signed_intents.len()
                && lhs
                    .signed_intents
                    .iter()
                    .zip(rhs.signed_intents.iter())
                    .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
                && lhs.claim_vouchers.len() == rhs.claim_vouchers.len()
                && lhs
                    .claim_vouchers
                    .iter()
                    .zip(rhs.claim_vouchers.iter())
                    .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
        }
    }
}

impl Eq for ReconciledObservedFailure {}

impl Debug for ResolutionStageReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SettledOutput(val) => f.debug_tuple("SettledOutput").field(val).finish(),
            Self::SettledObservedFailure(val) => {
                f.debug_tuple("SettledObservedFailure").field(val).finish()
            }
            Self::AlreadySettledOutput(val) => {
                f.debug_tuple("AlreadySettledOutput").field(val).finish()
            }
            Self::AlreadySettledObservedFailure(val) => f
                .debug_tuple("AlreadySettledObservedFailure")
                .field(val)
                .finish(),
            Self::DeferredLiveLeaseConflict(val) => f
                .debug_tuple("DeferredLiveLeaseConflict")
                .field(val)
                .finish(),
            Self::DeferredForRetry(val) => f.debug_tuple("DeferredForRetry").field(val).finish(),
            Self::UnresolvableForEscalation(val) => f
                .debug_tuple("UnresolvableForEscalation")
                .field(val)
                .finish(),
        }
    }
}

impl Debug for ResolutionStageReconcileEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolutionStageReconcileEntry")
            .field("stage_key_scope", &self.stage_key.scope_kind().name())
            .field(
                "stage_key_issued_at_unix_millis",
                &self.stage_key.issued_at_unix_millis(),
            )
            .field("outcome_kind", &self.outcome_kind().name())
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl Debug for ResolutionStageReconcileReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolutionStageReconcileReport")
            .field("operating_mode", &self.operating_mode.name())
            .field("operation_kind", &self.operation_kind.name())
            .field("member_id", &self.member_id.name())
            .field("expected_output_form", &self.expected_output_form)
            .field("observed_at_unix_millis", &self.observed_at_unix_millis)
            .field("has_next_cursor", &self.next_cursor.is_some())
            .field("entry_count", &self.entries.len())
            .field("entries", &self.entries)
            .finish()
    }
}
