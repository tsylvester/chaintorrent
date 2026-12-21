//! Closed-set identifier tables, spellings, tags, boundary admissions, and `V1` outcome-record form derivation for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};

use super::interface_identifiers::{
    REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
    RedirectOutcomeSlotVersionReturn, RedirectReconcileAdmissionError, RedirectReconcileDomain,
    RedirectReconcileDomainReturn, RedirectReconcileErrorKind, RedirectReconcileErrorKindReturn,
    RedirectReconcileOutcomeKind, RedirectReconcileOutcomeKindReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RedirectReconcileDomain,
    name: &str,
) -> Result<T, RedirectReconcileAdmissionError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(
        RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: name.to_owned(),
        },
    )
}

fn admit_by_tag<T: Copy>(
    all: &[T],
    tag_fn: fn(T) -> u8,
    domain: RedirectReconcileDomain,
    tag: u8,
) -> Result<T, RedirectReconcileAdmissionError> {
    for &variant in all {
        if tag_fn(variant) == tag {
            return Ok(variant);
        }
    }
    Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag { domain, tag })
}

impl RedirectReconcileDomain {
    /// Complete closed member set in strictly ascending derived `Ord` and nonzero `u8` tag order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::OutcomeSlotVersion,
        Self::OutcomeKind,
        Self::ErrorKind,
    ];

    /// Returns the total canonical snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OutcomeSlotVersion => "outcome_slot_version",
            Self::OutcomeKind => "outcome_kind",
            Self::ErrorKind => "error_kind",
        }
    }

    /// Admits boundary text into [`RedirectReconcileDomain`], failing closed on unrecognized spellings.
    pub fn from_name(name: &str) -> RedirectReconcileDomainReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=4_u8`) for this identifier domain.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::OutcomeSlotVersion => 2_u8,
            Self::OutcomeKind => 3_u8,
            Self::ErrorKind => 4_u8,
        }
    }

    /// Admits a nonzero `u8` tag into [`RedirectReconcileDomain`], failing closed on `0_u8` or out-of-range tags.
    pub fn from_tag(tag: u8) -> RedirectReconcileDomainReturn {
        admit_by_tag(&Self::ALL, Self::tag, Self::Domain, tag)
    }
}

impl TryFrom<&str> for RedirectReconcileDomain {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: &str) -> RedirectReconcileDomainReturn {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectReconcileDomain {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: u8) -> RedirectReconcileDomainReturn {
        Self::from_tag(value)
    }
}

impl RedirectOutcomeSlotVersion {
    /// Complete closed member set in strictly ascending derived `Ord` and nonzero `u8` tag order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical snake-case spelling for this outcome-slot framing version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into [`RedirectOutcomeSlotVersion`], failing closed on unrecognized spellings.
    pub fn from_name(name: &str) -> RedirectOutcomeSlotVersionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectReconcileDomain::OutcomeSlotVersion,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8`) for this outcome-slot framing version.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a nonzero `u8` tag into [`RedirectOutcomeSlotVersion`], failing closed on `0_u8` or out-of-range tags.
    pub fn from_tag(tag: u8) -> RedirectOutcomeSlotVersionReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectReconcileDomain::OutcomeSlotVersion,
            tag,
        )
    }

    /// Derives the canonical single-slot `PublicMultiUse` [`IdempotencyOutcomeRecordForm`] shared across `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome`.
    #[must_use]
    pub fn expected_outcome_record_form(self) -> IdempotencyOutcomeRecordForm {
        let minimum_record_version = match self {
            Self::V1 => SettlementOutcomeRecordVersion::V1,
        };
        let output_slot =
            OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                slot_index: REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX,
                slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                    MultiUseOutputCustodyMode::PublicCanonical,
                ),
            });
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version,
            output_slot,
        })
    }
}

impl TryFrom<&str> for RedirectOutcomeSlotVersion {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: &str) -> RedirectOutcomeSlotVersionReturn {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectOutcomeSlotVersion {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: u8) -> RedirectOutcomeSlotVersionReturn {
        Self::from_tag(value)
    }
}

impl RedirectReconcileOutcomeKind {
    /// Complete closed member set in strictly ascending derived `Ord` and nonzero `u8` tag order.
    pub const ALL: [Self; 4] = [
        Self::ReplayedOutput,
        Self::CommittedHostOutput,
        Self::ReExecutedHostOutput,
        Self::ObservedServiceSettlement,
    ];

    /// Returns the total canonical snake-case spelling for this reconciliation outcome kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReplayedOutput => "replayed_output",
            Self::CommittedHostOutput => "committed_host_output",
            Self::ReExecutedHostOutput => "re_executed_host_output",
            Self::ObservedServiceSettlement => "observed_service_settlement",
        }
    }

    /// Admits boundary text into [`RedirectReconcileOutcomeKind`], failing closed on unrecognized spellings.
    pub fn from_name(name: &str) -> RedirectReconcileOutcomeKindReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectReconcileDomain::OutcomeKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=4_u8`) for this reconciliation outcome kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ReplayedOutput => 1_u8,
            Self::CommittedHostOutput => 2_u8,
            Self::ReExecutedHostOutput => 3_u8,
            Self::ObservedServiceSettlement => 4_u8,
        }
    }

    /// Admits a nonzero `u8` tag into [`RedirectReconcileOutcomeKind`], failing closed on `0_u8` or out-of-range tags.
    pub fn from_tag(tag: u8) -> RedirectReconcileOutcomeKindReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectReconcileDomain::OutcomeKind,
            tag,
        )
    }
}

impl TryFrom<&str> for RedirectReconcileOutcomeKind {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: &str) -> RedirectReconcileOutcomeKindReturn {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectReconcileOutcomeKind {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: u8) -> RedirectReconcileOutcomeKindReturn {
        Self::from_tag(value)
    }
}

impl RedirectReconcileErrorKind {
    /// Complete closed member set in strictly ascending derived `Ord` and nonzero `u8` tag order.
    pub const ALL: [Self; 14] = [
        Self::UnselectedMember,
        Self::ZeroStartTimestamp,
        Self::Acceptance,
        Self::ObservePayload,
        Self::PriorSnapshotFormMismatch,
        Self::IdempotencyStore,
        Self::CustodySlotMismatch,
        Self::UnexpectedStoreOutput,
        Self::SettledSlotDecode,
        Self::RedirectPort,
        Self::ObservationReceipt,
        Self::EmittedOutputReceipt,
        Self::OutcomeRecordAssembly,
        Self::RefusalSettlement,
    ];

    /// Returns the total canonical snake-case spelling for this reconciliation error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnselectedMember => "unselected_member",
            Self::ZeroStartTimestamp => "zero_start_timestamp",
            Self::Acceptance => "acceptance",
            Self::ObservePayload => "observe_payload",
            Self::PriorSnapshotFormMismatch => "prior_snapshot_form_mismatch",
            Self::IdempotencyStore => "idempotency_store",
            Self::CustodySlotMismatch => "custody_slot_mismatch",
            Self::UnexpectedStoreOutput => "unexpected_store_output",
            Self::SettledSlotDecode => "settled_slot_decode",
            Self::RedirectPort => "redirect_port",
            Self::ObservationReceipt => "observation_receipt",
            Self::EmittedOutputReceipt => "emitted_output_receipt",
            Self::OutcomeRecordAssembly => "outcome_record_assembly",
            Self::RefusalSettlement => "refusal_settlement",
        }
    }

    /// Admits boundary text into [`RedirectReconcileErrorKind`], failing closed on unrecognized spellings.
    pub fn from_name(name: &str) -> RedirectReconcileErrorKindReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectReconcileDomain::ErrorKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=14_u8`) for this reconciliation error kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::UnselectedMember => 1_u8,
            Self::ZeroStartTimestamp => 2_u8,
            Self::Acceptance => 3_u8,
            Self::ObservePayload => 4_u8,
            Self::PriorSnapshotFormMismatch => 5_u8,
            Self::IdempotencyStore => 6_u8,
            Self::CustodySlotMismatch => 7_u8,
            Self::UnexpectedStoreOutput => 8_u8,
            Self::SettledSlotDecode => 9_u8,
            Self::RedirectPort => 10_u8,
            Self::ObservationReceipt => 11_u8,
            Self::EmittedOutputReceipt => 12_u8,
            Self::OutcomeRecordAssembly => 13_u8,
            Self::RefusalSettlement => 14_u8,
        }
    }

    /// Admits a nonzero `u8` tag into [`RedirectReconcileErrorKind`], failing closed on `0_u8` or out-of-range tags.
    pub fn from_tag(tag: u8) -> RedirectReconcileErrorKindReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectReconcileDomain::ErrorKind,
            tag,
        )
    }
}

impl TryFrom<&str> for RedirectReconcileErrorKind {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: &str) -> RedirectReconcileErrorKindReturn {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectReconcileErrorKind {
    type Error = RedirectReconcileAdmissionError;

    fn try_from(value: u8) -> RedirectReconcileErrorKindReturn {
        Self::from_tag(value)
    }
}

impl Display for RedirectReconcileAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redirect reconcile identifier name `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::OutOfRangeIdentifierTag { domain, tag } => write!(
                f,
                "out-of-range redirect reconcile identifier tag `{tag}` in domain `{}`",
                domain.name()
            ),
        }
    }
}

impl Error for RedirectReconcileAdmissionError {}
