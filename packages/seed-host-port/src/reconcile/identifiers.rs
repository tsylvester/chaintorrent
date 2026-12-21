//! Closed-set identifier implementations, `Debug` on [`super::SeedHostReconcileRegisteredMember`], and [`super::SeedHostReconcileSuccessReturn`] projections for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::declaration::{SeedHostIdentifier, SeedHostOutputForm};

use super::interface::{
    SeedHostReconcileDomain, SeedHostReconcileDomainAdmissionReturn, SeedHostReconcileErrorKind,
    SeedHostReconcileErrorKindAdmissionReturn, SeedHostReconcileFailureDisposition,
    SeedHostReconcileFailureDispositionAdmissionReturn, SeedHostReconcileOutputViolationKind,
    SeedHostReconcileOutputViolationKindAdmissionReturn, SeedHostReconcileRegisteredMember,
    SeedHostReconcileResolutionKind, SeedHostReconcileResolutionKindAdmissionReturn,
    SeedHostReconcileSuccessReturn, SeedHostReconcileValidationError,
    SeedHostReconciledInFlightRecord, SeedHostSettledReplayRecord,
    SeedHostStoreRecordIntegrityKind, SeedHostStoreRecordIntegrityKindAdmissionReturn,
};
use super::interface_identifiers::InternalIdentifierAdmissionReturn;

fn admit_by_name<T: Copy>(
    domain: SeedHostReconcileDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    candidate: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(SeedHostReconcileValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    domain: SeedHostReconcileDomain,
    all: &[T],
    code_fn: fn(T) -> u8,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(SeedHostReconcileValidationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_reconcile_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:literal,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the distinct canonical lowercase snake-case spelling of this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits a canonical lowercase snake-case spelling or fails closed with [`SeedHostReconcileValidationError::UnknownIdentifierName`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name($domain, &Self::ALL, Self::name, name)
            }

            /// Returns the distinct nonzero `u8` wire code of this variant (`0_u8` reserved outside `ALL`).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a nonzero `u8` wire code or fails closed with [`SeedHostReconcileValidationError::UnknownWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code($domain, &Self::ALL, Self::wire_code, wire_code)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SeedHostReconcileValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SeedHostReconcileValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_reconcile_identifier!(
    SeedHostReconcileDomain,
    SeedHostReconcileDomainAdmissionReturn,
    SeedHostReconcileDomain::Domain,
    6,
    [
        (Domain, "domain", 1_u8),
        (ResolutionKind, "resolution_kind", 2_u8),
        (FailureDisposition, "failure_disposition", 3_u8),
        (ErrorKind, "error_kind", 4_u8),
        (IntegrityKind, "integrity_kind", 5_u8),
        (OutputViolationKind, "output_violation_kind", 6_u8),
    ]
);

impl_reconcile_identifier!(
    SeedHostReconcileResolutionKind,
    SeedHostReconcileResolutionKindAdmissionReturn,
    SeedHostReconcileDomain::ResolutionKind,
    2,
    [
        (ReconciledInFlight, "reconciled_in_flight", 1_u8),
        (AlreadySettledReplay, "already_settled_replay", 2_u8),
    ]
);

impl_reconcile_identifier!(
    SeedHostReconcileFailureDisposition,
    SeedHostReconcileFailureDispositionAdmissionReturn,
    SeedHostReconcileDomain::FailureDisposition,
    5,
    [
        (CallerOrPlanRefusal, "caller_or_plan_refusal", 1_u8),
        (
            ContendedOrSupersededLease,
            "contended_or_superseded_lease",
            2_u8
        ),
        (
            AlreadySettledFailureReplay,
            "already_settled_failure_replay",
            3_u8
        ),
        (
            RetryableInFlightOrTransient,
            "retryable_in_flight_or_transient",
            4_u8
        ),
        (
            UnresolvableEscalationRequired,
            "unresolvable_escalation_required",
            5_u8
        ),
    ]
);

impl SeedHostReconcileFailureDisposition {
    /// Returns `true` solely on [`Self::UnresolvableEscalationRequired`] so callers route unresolvable lapsed records to operator escalation without parsing text.
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::UnresolvableEscalationRequired => true,
            Self::CallerOrPlanRefusal
            | Self::ContendedOrSupersededLease
            | Self::AlreadySettledFailureReplay
            | Self::RetryableInFlightOrTransient => false,
        }
    }
}

impl_reconcile_identifier!(
    SeedHostReconcileErrorKind,
    SeedHostReconcileErrorKindAdmissionReturn,
    SeedHostReconcileDomain::ErrorKind,
    7,
    [
        (UnselectedMember, "unselected_member", 1_u8),
        (Validation, "validation", 2_u8),
        (Acceptance, "acceptance", 3_u8),
        (IdempotencyStore, "idempotency_store", 4_u8),
        (StoreRecordIntegrity, "store_record_integrity", 5_u8),
        (SeedHostPort, "seed_host_port", 6_u8),
        (EmittedOutputViolation, "emitted_output_violation", 7_u8),
    ]
);

impl_reconcile_identifier!(
    SeedHostStoreRecordIntegrityKind,
    SeedHostStoreRecordIntegrityKindAdmissionReturn,
    SeedHostReconcileDomain::IntegrityKind,
    13,
    [
        (
            UnexpectedStoreOutputVariant,
            "unexpected_store_output_variant",
            1_u8
        ),
        (StageKeyMismatch, "stage_key_mismatch", 2_u8),
        (NamespaceMismatch, "namespace_mismatch", 3_u8),
        (
            SettledOutcomeFormMismatch,
            "settled_outcome_form_mismatch",
            4_u8
        ),
        (
            NonMonotonicFencingGrant,
            "non_monotonic_fencing_grant",
            5_u8
        ),
        (
            CustodySlotCountMismatch,
            "custody_slot_count_mismatch",
            6_u8
        ),
        (
            CustodySlotIndexMismatch,
            "custody_slot_index_mismatch",
            7_u8
        ),
        (CustodySlotFormMismatch, "custody_slot_form_mismatch", 8_u8),
        (
            CustodyPayloadConformanceFailed,
            "custody_payload_conformance_failed",
            9_u8
        ),
        (
            ForeignDeduplicationDomain,
            "foreign_deduplication_domain",
            10_u8
        ),
        (
            DeduplicationSchemeMismatch,
            "deduplication_scheme_mismatch",
            11_u8
        ),
        (
            DeduplicationPayloadConformanceFailed,
            "deduplication_payload_conformance_failed",
            12_u8
        ),
        (
            DeduplicationIdentityDerivationFailed,
            "deduplication_identity_derivation_failed",
            13_u8
        ),
    ]
);

impl_reconcile_identifier!(
    SeedHostReconcileOutputViolationKind,
    SeedHostReconcileOutputViolationKindAdmissionReturn,
    SeedHostReconcileDomain::OutputViolationKind,
    8,
    [
        (OperationMismatch, "operation_mismatch", 1_u8),
        (
            MissingExpectedOutputSlot,
            "missing_expected_output_slot",
            2_u8
        ),
        (
            UnexpectedPopulatedOutputSlot,
            "unexpected_populated_output_slot",
            3_u8
        ),
        (
            OutputFormDescriptorMismatch,
            "output_form_descriptor_mismatch",
            4_u8
        ),
        (
            ProvisionalCustodyStateMismatch,
            "provisional_custody_state_mismatch",
            5_u8
        ),
        (
            EffectiveHoldingKindMismatch,
            "effective_holding_kind_mismatch",
            6_u8
        ),
        (
            EvictedRootRoleOutsideScope,
            "evicted_root_role_outside_scope",
            7_u8
        ),
        (
            ProductReceiptDecodeFailed,
            "product_receipt_decode_failed",
            8_u8
        ),
    ]
);

impl Debug for SeedHostReconcileRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl SeedHostReconcileSuccessReturn {
    /// Classifies this reconciliation success outcome as [`SeedHostReconcileResolutionKind::ReconciledInFlight`] or [`SeedHostReconcileResolutionKind::AlreadySettledReplay`].
    #[must_use]
    pub const fn resolution_kind(&self) -> SeedHostReconcileResolutionKind {
        match self {
            Self::ReconciledInFlight(_) => SeedHostReconcileResolutionKind::ReconciledInFlight,
            Self::AlreadySettledReplay(_) => SeedHostReconcileResolutionKind::AlreadySettledReplay,
        }
    }

    /// Returns the reconciled or replayed stage [`StageIdempotencyKey`].
    #[must_use]
    pub fn stage_key(&self) -> StageIdempotencyKey {
        match self {
            Self::ReconciledInFlight(record) => record.stage_key,
            Self::AlreadySettledReplay(record) => record.stage_key,
        }
    }

    /// Returns the selected [`SeedHostIdentifier`].
    #[must_use]
    pub fn member_id(&self) -> SeedHostIdentifier {
        match self {
            Self::ReconciledInFlight(record) => record.member_id,
            Self::AlreadySettledReplay(record) => record.member_id,
        }
    }

    /// Returns the selected durable [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        match self {
            Self::ReconciledInFlight(record) => record.store_identifier,
            Self::AlreadySettledReplay(record) => record.store_identifier,
        }
    }

    /// Borrows the pre-store accepted [`SeedHostOutputForm`].
    #[must_use]
    pub fn accepted_output_form(&self) -> &SeedHostOutputForm {
        match self {
            Self::ReconciledInFlight(record) => &record.accepted_output_form,
            Self::AlreadySettledReplay(record) => &record.accepted_output_form,
        }
    }

    /// Borrows the [`SeedHostReconciledInFlightRecord`] when `self` is `ReconciledInFlight`, or `None` on `AlreadySettledReplay`.
    #[must_use]
    pub fn reconciled_in_flight(&self) -> Option<&SeedHostReconciledInFlightRecord> {
        match self {
            Self::ReconciledInFlight(record) => Some(record.as_ref()),
            Self::AlreadySettledReplay(_) => None,
        }
    }

    /// Borrows the [`SeedHostSettledReplayRecord`] when `self` is `AlreadySettledReplay`, or `None` on `ReconciledInFlight`.
    #[must_use]
    pub fn settled_replay(&self) -> Option<&SeedHostSettledReplayRecord> {
        match self {
            Self::ReconciledInFlight(_) => None,
            Self::AlreadySettledReplay(record) => Some(record.as_ref()),
        }
    }
}
