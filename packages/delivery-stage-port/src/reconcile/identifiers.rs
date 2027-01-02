//! Closed-set identifier arrays, canonical spellings, nonzero wire codes, boundary parsers, outcome projections, and [`DeliveryStageReconcileIdentifierError`] formatting for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageEscalationReasonAdmissionReturn,
    DeliveryStageReconcileDomain, DeliveryStageReconcileDomainAdmissionReturn,
    DeliveryStageReconcileErrorKind, DeliveryStageReconcileErrorKindAdmissionReturn,
    DeliveryStageReconcileIdentifierError, DeliveryStageReconcileOutcome,
    DeliveryStageReconcileOutcomeKind, DeliveryStageReconcileOutcomeKindAdmissionReturn,
    DeliveryStageReconcilePortDefect, DeliveryStageReconcilePortDefectAdmissionReturn,
};

impl DeliveryStageReconcileDomain {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::OutcomeKind,
        Self::EscalationReason,
        Self::ErrorKind,
        Self::PortDefect,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OutcomeKind => "outcome_kind",
            Self::EscalationReason => "escalation_reason",
            Self::ErrorKind => "error_kind",
            Self::PortDefect => "port_defect",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`DeliveryStageReconcileDomain`].
    pub fn try_from_name(name: &str) -> DeliveryStageReconcileDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::OutcomeKind => 2_u8,
            Self::EscalationReason => 3_u8,
            Self::ErrorKind => 4_u8,
            Self::PortDefect => 5_u8,
        }
    }

    /// Admits a distinct nonzero `u8` wire code (`1_u8..=5_u8`) into [`DeliveryStageReconcileDomain`].
    pub const fn try_from_wire_code(wire_code: u8) -> DeliveryStageReconcileDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::OutcomeKind),
            3_u8 => Ok(Self::EscalationReason),
            4_u8 => Ok(Self::ErrorKind),
            5_u8 => Ok(Self::PortDefect),
            0_u8 | 6_u8..=u8::MAX => Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for DeliveryStageReconcileDomain {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: &str) -> DeliveryStageReconcileDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStageReconcileDomain {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: u8) -> DeliveryStageReconcileDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStageReconcileOutcomeKind {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 9] = [
        Self::AlreadySettledOutputs,
        Self::AlreadySettledObservedRefusal,
        Self::LiveLeaseHeld,
        Self::RecordAbsentInStore,
        Self::SettledFromExternalObservation,
        Self::SettledAfterRerun,
        Self::SettledObservedRefusal,
        Self::StillPending,
        Self::EscalationRequired,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this outcome kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledOutputs => "already_settled_outputs",
            Self::AlreadySettledObservedRefusal => "already_settled_observed_refusal",
            Self::LiveLeaseHeld => "live_lease_held",
            Self::RecordAbsentInStore => "record_absent_in_store",
            Self::SettledFromExternalObservation => "settled_from_external_observation",
            Self::SettledAfterRerun => "settled_after_rerun",
            Self::SettledObservedRefusal => "settled_observed_refusal",
            Self::StillPending => "still_pending",
            Self::EscalationRequired => "escalation_required",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`DeliveryStageReconcileOutcomeKind`].
    pub fn try_from_name(name: &str) -> DeliveryStageReconcileOutcomeKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
            domain: DeliveryStageReconcileDomain::OutcomeKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=9_u8`) for this outcome kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AlreadySettledOutputs => 1_u8,
            Self::AlreadySettledObservedRefusal => 2_u8,
            Self::LiveLeaseHeld => 3_u8,
            Self::RecordAbsentInStore => 4_u8,
            Self::SettledFromExternalObservation => 5_u8,
            Self::SettledAfterRerun => 6_u8,
            Self::SettledObservedRefusal => 7_u8,
            Self::StillPending => 8_u8,
            Self::EscalationRequired => 9_u8,
        }
    }

    /// Admits a distinct nonzero `u8` wire code (`1_u8..=9_u8`) into [`DeliveryStageReconcileOutcomeKind`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DeliveryStageReconcileOutcomeKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AlreadySettledOutputs),
            2_u8 => Ok(Self::AlreadySettledObservedRefusal),
            3_u8 => Ok(Self::LiveLeaseHeld),
            4_u8 => Ok(Self::RecordAbsentInStore),
            5_u8 => Ok(Self::SettledFromExternalObservation),
            6_u8 => Ok(Self::SettledAfterRerun),
            7_u8 => Ok(Self::SettledObservedRefusal),
            8_u8 => Ok(Self::StillPending),
            9_u8 => Ok(Self::EscalationRequired),
            0_u8 | 10_u8..=u8::MAX => Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                domain: DeliveryStageReconcileDomain::OutcomeKind,
                wire_code,
            }),
        }
    }

    /// Returns `true` when reconciliation reached a terminal durable state for the stage idempotency key.
    #[must_use]
    pub const fn is_terminal_for_key(self) -> bool {
        match self {
            Self::AlreadySettledOutputs
            | Self::AlreadySettledObservedRefusal
            | Self::RecordAbsentInStore
            | Self::SettledFromExternalObservation
            | Self::SettledAfterRerun
            | Self::SettledObservedRefusal => true,
            Self::LiveLeaseHeld | Self::StillPending | Self::EscalationRequired => false,
        }
    }

    /// Returns `true` solely when operator escalation is required (`EscalationRequired`).
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::EscalationRequired => true,
            Self::AlreadySettledOutputs
            | Self::AlreadySettledObservedRefusal
            | Self::LiveLeaseHeld
            | Self::RecordAbsentInStore
            | Self::SettledFromExternalObservation
            | Self::SettledAfterRerun
            | Self::SettledObservedRefusal
            | Self::StillPending => false,
        }
    }
}

impl TryFrom<&str> for DeliveryStageReconcileOutcomeKind {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: &str) -> DeliveryStageReconcileOutcomeKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStageReconcileOutcomeKind {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: u8) -> DeliveryStageReconcileOutcomeKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStageEscalationReason {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::MissingDeduplicationIdentity,
        Self::SingleUseOutputCustodyUnavailable,
        Self::AmbiguousRerunOutcome,
        Self::SettledPostEffectRerunFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this escalation reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingDeduplicationIdentity => "missing_deduplication_identity",
            Self::SingleUseOutputCustodyUnavailable => "single_use_output_custody_unavailable",
            Self::AmbiguousRerunOutcome => "ambiguous_rerun_outcome",
            Self::SettledPostEffectRerunFailure => "settled_post_effect_rerun_failure",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`DeliveryStageEscalationReason`].
    pub fn try_from_name(name: &str) -> DeliveryStageEscalationReasonAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
            domain: DeliveryStageReconcileDomain::EscalationReason,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this escalation reason.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MissingDeduplicationIdentity => 1_u8,
            Self::SingleUseOutputCustodyUnavailable => 2_u8,
            Self::AmbiguousRerunOutcome => 3_u8,
            Self::SettledPostEffectRerunFailure => 4_u8,
        }
    }

    /// Admits a distinct nonzero `u8` wire code (`1_u8..=4_u8`) into [`DeliveryStageEscalationReason`].
    pub const fn try_from_wire_code(wire_code: u8) -> DeliveryStageEscalationReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::MissingDeduplicationIdentity),
            2_u8 => Ok(Self::SingleUseOutputCustodyUnavailable),
            3_u8 => Ok(Self::AmbiguousRerunOutcome),
            4_u8 => Ok(Self::SettledPostEffectRerunFailure),
            0_u8 | 5_u8..=u8::MAX => Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                domain: DeliveryStageReconcileDomain::EscalationReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for DeliveryStageEscalationReason {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: &str) -> DeliveryStageEscalationReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStageEscalationReason {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: u8) -> DeliveryStageEscalationReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStageReconcileErrorKind {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 11] = [
        Self::UnselectedDeliveryMember,
        Self::ZeroReconcileStartTimestamp,
        Self::AdmittedOutputFormsInconsistent,
        Self::DeliveryOnlyOwnershipGuardMissing,
        Self::ExecutionScopeDisallowed,
        Self::ExpectedOutcomeFormInvalid,
        Self::StorePlanMissingRequiredOperation,
        Self::IdempotencyStore,
        Self::DeliveryStageInspection,
        Self::DeliveryStageRerun,
        Self::NonConformantPortOutput,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnselectedDeliveryMember => "unselected_delivery_member",
            Self::ZeroReconcileStartTimestamp => "zero_reconcile_start_timestamp",
            Self::AdmittedOutputFormsInconsistent => "admitted_output_forms_inconsistent",
            Self::DeliveryOnlyOwnershipGuardMissing => "delivery_only_ownership_guard_missing",
            Self::ExecutionScopeDisallowed => "execution_scope_disallowed",
            Self::ExpectedOutcomeFormInvalid => "expected_outcome_form_invalid",
            Self::StorePlanMissingRequiredOperation => "store_plan_missing_required_operation",
            Self::IdempotencyStore => "idempotency_store",
            Self::DeliveryStageInspection => "delivery_stage_inspection",
            Self::DeliveryStageRerun => "delivery_stage_rerun",
            Self::NonConformantPortOutput => "non_conformant_port_output",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`DeliveryStageReconcileErrorKind`].
    pub fn try_from_name(name: &str) -> DeliveryStageReconcileErrorKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
            domain: DeliveryStageReconcileDomain::ErrorKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=11_u8`) for this error kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnselectedDeliveryMember => 1_u8,
            Self::ZeroReconcileStartTimestamp => 2_u8,
            Self::AdmittedOutputFormsInconsistent => 3_u8,
            Self::DeliveryOnlyOwnershipGuardMissing => 4_u8,
            Self::ExecutionScopeDisallowed => 5_u8,
            Self::ExpectedOutcomeFormInvalid => 6_u8,
            Self::StorePlanMissingRequiredOperation => 7_u8,
            Self::IdempotencyStore => 8_u8,
            Self::DeliveryStageInspection => 9_u8,
            Self::DeliveryStageRerun => 10_u8,
            Self::NonConformantPortOutput => 11_u8,
        }
    }

    /// Admits a distinct nonzero `u8` wire code (`1_u8..=11_u8`) into [`DeliveryStageReconcileErrorKind`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DeliveryStageReconcileErrorKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::UnselectedDeliveryMember),
            2_u8 => Ok(Self::ZeroReconcileStartTimestamp),
            3_u8 => Ok(Self::AdmittedOutputFormsInconsistent),
            4_u8 => Ok(Self::DeliveryOnlyOwnershipGuardMissing),
            5_u8 => Ok(Self::ExecutionScopeDisallowed),
            6_u8 => Ok(Self::ExpectedOutcomeFormInvalid),
            7_u8 => Ok(Self::StorePlanMissingRequiredOperation),
            8_u8 => Ok(Self::IdempotencyStore),
            9_u8 => Ok(Self::DeliveryStageInspection),
            10_u8 => Ok(Self::DeliveryStageRerun),
            11_u8 => Ok(Self::NonConformantPortOutput),
            0_u8 | 12_u8..=u8::MAX => Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                domain: DeliveryStageReconcileDomain::ErrorKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for DeliveryStageReconcileErrorKind {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: &str) -> DeliveryStageReconcileErrorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStageReconcileErrorKind {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: u8) -> DeliveryStageReconcileErrorKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStageReconcilePortDefect {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::SnapshotOperationMismatch,
        Self::SettledSnapshotCarriesObservedRefusal,
        Self::SettlementTimestampPrecedesKeyIssue,
        Self::OutcomeEnvelopeDisagreesWithForm,
        Self::RerunOutputArmMismatch,
        Self::RerunTierBelowMinimum,
        Self::HandoverSecretFormMismatch,
        Self::RerunOutputCarriesObservedRefusal,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this port defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SnapshotOperationMismatch => "snapshot_operation_mismatch",
            Self::SettledSnapshotCarriesObservedRefusal => {
                "settled_snapshot_carries_observed_refusal"
            }
            Self::SettlementTimestampPrecedesKeyIssue => "settlement_timestamp_precedes_key_issue",
            Self::OutcomeEnvelopeDisagreesWithForm => "outcome_envelope_disagrees_with_form",
            Self::RerunOutputArmMismatch => "rerun_output_arm_mismatch",
            Self::RerunTierBelowMinimum => "rerun_tier_below_minimum",
            Self::HandoverSecretFormMismatch => "handover_secret_form_mismatch",
            Self::RerunOutputCarriesObservedRefusal => "rerun_output_carries_observed_refusal",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`DeliveryStageReconcilePortDefect`].
    pub fn try_from_name(name: &str) -> DeliveryStageReconcilePortDefectAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
            domain: DeliveryStageReconcileDomain::PortDefect,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=8_u8`) for this port defect.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SnapshotOperationMismatch => 1_u8,
            Self::SettledSnapshotCarriesObservedRefusal => 2_u8,
            Self::SettlementTimestampPrecedesKeyIssue => 3_u8,
            Self::OutcomeEnvelopeDisagreesWithForm => 4_u8,
            Self::RerunOutputArmMismatch => 5_u8,
            Self::RerunTierBelowMinimum => 6_u8,
            Self::HandoverSecretFormMismatch => 7_u8,
            Self::RerunOutputCarriesObservedRefusal => 8_u8,
        }
    }

    /// Admits a distinct nonzero `u8` wire code (`1_u8..=8_u8`) into [`DeliveryStageReconcilePortDefect`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DeliveryStageReconcilePortDefectAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SnapshotOperationMismatch),
            2_u8 => Ok(Self::SettledSnapshotCarriesObservedRefusal),
            3_u8 => Ok(Self::SettlementTimestampPrecedesKeyIssue),
            4_u8 => Ok(Self::OutcomeEnvelopeDisagreesWithForm),
            5_u8 => Ok(Self::RerunOutputArmMismatch),
            6_u8 => Ok(Self::RerunTierBelowMinimum),
            7_u8 => Ok(Self::HandoverSecretFormMismatch),
            8_u8 => Ok(Self::RerunOutputCarriesObservedRefusal),
            0_u8 | 9_u8..=u8::MAX => Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                domain: DeliveryStageReconcileDomain::PortDefect,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for DeliveryStageReconcilePortDefect {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: &str) -> DeliveryStageReconcilePortDefectAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStageReconcilePortDefect {
    type Error = DeliveryStageReconcileIdentifierError;

    fn try_from(value: u8) -> DeliveryStageReconcilePortDefectAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStageReconcileOutcome {
    /// Projects the closed parameterless [`DeliveryStageReconcileOutcomeKind`] matching this outcome variant.
    #[must_use]
    pub const fn kind(&self) -> DeliveryStageReconcileOutcomeKind {
        match self {
            Self::AlreadySettledOutputs(_) => {
                DeliveryStageReconcileOutcomeKind::AlreadySettledOutputs
            }
            Self::AlreadySettledObservedRefusal(_) => {
                DeliveryStageReconcileOutcomeKind::AlreadySettledObservedRefusal
            }
            Self::LiveLeaseHeld(_) => DeliveryStageReconcileOutcomeKind::LiveLeaseHeld,
            Self::RecordAbsentInStore(_) => DeliveryStageReconcileOutcomeKind::RecordAbsentInStore,
            Self::SettledFromExternalObservation(_) => {
                DeliveryStageReconcileOutcomeKind::SettledFromExternalObservation
            }
            Self::SettledAfterRerun(_) => DeliveryStageReconcileOutcomeKind::SettledAfterRerun,
            Self::SettledObservedRefusal(_) => {
                DeliveryStageReconcileOutcomeKind::SettledObservedRefusal
            }
            Self::StillPending(_) => DeliveryStageReconcileOutcomeKind::StillPending,
            Self::EscalationRequired(_) => DeliveryStageReconcileOutcomeKind::EscalationRequired,
        }
    }
}

impl Display for DeliveryStageReconcileIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid {} identifier wire code {}",
                domain.name(),
                wire_code
            ),
        }
    }
}

impl Error for DeliveryStageReconcileIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
