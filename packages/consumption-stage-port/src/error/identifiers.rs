//! Canonical `ALL` arrays, total snake-case `name` projections, boundary `try_from_name` / `TryFrom<&str>` admissions, single-use recovery gating, safe recovery guidance, and quorum/device/interval subset conversions for [`super`].

use crate::declaration::{
    DeviceAuthorizationStatus, IntervalZeroizationAction, QuorumAgreementOutcome,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionFailedCapabilityAdmissionReturn,
    ConsumptionRecoveryAction, ConsumptionRecoveryActionAdmissionReturn,
    ConsumptionStageDisposition, ConsumptionStageDispositionAdmissionReturn,
    ConsumptionStageErrorDomain, ConsumptionStageErrorDomainAdmissionReturn,
    ConsumptionStageErrorValidationError, ConsumptionStageRefusalDetailKind,
    ConsumptionStageRefusalDetailKindAdmissionReturn, DeviceRejectionReason,
    DeviceRejectionReasonAdmissionReturn, DeviceRejectionReasonReturn, IntervalStopReason,
    IntervalStopReasonAdmissionReturn, IntervalStopReasonReturn, QuorumRejectionReason,
    QuorumRejectionReasonAdmissionReturn, QuorumRejectionReasonReturn,
};

fn admit_from_all<T: Copy>(
    all: &[T],
    domain: ConsumptionStageErrorDomain,
    name_fn: fn(T) -> &'static str,
    candidate: &str,
) -> Result<T, ConsumptionStageErrorValidationError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(
        ConsumptionStageErrorValidationError::UnknownIdentifierName {
            domain,
            unrecognized_name: candidate.to_owned(),
        },
    )
}

macro_rules! impl_try_from_str {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = ConsumptionStageErrorValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }
    };
}

impl ConsumptionStageErrorDomain {
    /// All closed [`ConsumptionStageErrorDomain`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::Disposition,
        Self::FailedCapability,
        Self::RecoveryAction,
        Self::RefusalDetailKind,
        Self::QuorumRejectionReason,
        Self::DeviceRejectionReason,
        Self::IntervalStopReason,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
            Self::RefusalDetailKind => "refusal_detail_kind",
            Self::QuorumRejectionReason => "quorum_rejection_reason",
            Self::DeviceRejectionReason => "device_rejection_reason",
            Self::IntervalStopReason => "interval_stop_reason",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionStageErrorDomain`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionStageErrorDomainAdmissionReturn {
        admit_from_all(&Self::ALL, Self::Domain, Self::name, name)
    }
}
impl_try_from_str!(ConsumptionStageErrorDomain);

impl ConsumptionStageDisposition {
    /// All closed [`ConsumptionStageDisposition`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionStageDisposition`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionStageDispositionAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::Disposition,
            Self::name,
            name,
        )
    }

    /// Returns `true` solely on `ValueRefusal` and `PreEffectFailure` so unconsumed single-use decrypt inputs return by move only when no irreversible effect is in flight or settled (`CR-07`, `EC-08`).
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}
impl_try_from_str!(ConsumptionStageDisposition);

impl ConsumptionFailedCapability {
    /// All closed [`ConsumptionFailedCapability`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::FamilyDispatch,
        Self::ReceiptValidation,
        Self::QuorumAuthorization,
        Self::EnvelopeUnwrap,
        Self::CredentialCheck,
        Self::CapsuleDecapsulation,
        Self::StreamingDecryption,
        Self::PlaintextVerification,
        Self::IntervalZeroization,
        Self::CustodyAccess,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FamilyDispatch => "family_dispatch",
            Self::ReceiptValidation => "receipt_validation",
            Self::QuorumAuthorization => "quorum_authorization",
            Self::EnvelopeUnwrap => "envelope_unwrap",
            Self::CredentialCheck => "credential_check",
            Self::CapsuleDecapsulation => "capsule_decapsulation",
            Self::StreamingDecryption => "streaming_decryption",
            Self::PlaintextVerification => "plaintext_verification",
            Self::IntervalZeroization => "interval_zeroization",
            Self::CustodyAccess => "custody_access",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionFailedCapability`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionFailedCapabilityAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::FailedCapability,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionFailedCapability);

impl ConsumptionRecoveryAction {
    /// All closed [`ConsumptionRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::AlignPlanDeclarationAndRetry,
        Self::RetryWithBoundedBackoff,
        Self::RefreshQuorumStateView,
        Self::RefreshDeviceWalletAssertion,
        Self::PurgeLocalEnvelopesAndReEnrollDevice,
        Self::AcquireValidEntitlementSeparately,
        Self::ReFetchAuthenticatedObjectAndSidecar,
        Self::VerifyRecipientCustodyBinding,
        Self::ReconcileInnerEffectStatus,
        Self::InspectMemberDiagnosticsAndEscalate,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlignPlanDeclarationAndRetry => "align_plan_declaration_and_retry",
            Self::RetryWithBoundedBackoff => "retry_with_bounded_backoff",
            Self::RefreshQuorumStateView => "refresh_quorum_state_view",
            Self::RefreshDeviceWalletAssertion => "refresh_device_wallet_assertion",
            Self::PurgeLocalEnvelopesAndReEnrollDevice => {
                "purge_local_envelopes_and_re_enroll_device"
            }
            Self::AcquireValidEntitlementSeparately => "acquire_valid_entitlement_separately",
            Self::ReFetchAuthenticatedObjectAndSidecar => {
                "re_fetch_authenticated_object_and_sidecar"
            }
            Self::VerifyRecipientCustodyBinding => "verify_recipient_custody_binding",
            Self::ReconcileInnerEffectStatus => "reconcile_inner_effect_status",
            Self::InspectMemberDiagnosticsAndEscalate => "inspect_member_diagnostics_and_escalate",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionRecoveryAction`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionRecoveryActionAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::RecoveryAction,
            Self::name,
            name,
        )
    }

    /// Emits a secret-free, concrete-independent actionable recovery instruction that never suggests relaxing quorum, freshness, verification, or custody controls (`XA-04`, `CR-07`).
    #[must_use]
    pub const fn guidance_message(self) -> &'static str {
        match self {
            Self::AlignPlanDeclarationAndRetry => {
                "Align plan parameters, compatibility forms, and member declarations, then retry with valid receipts."
            }
            Self::RetryWithBoundedBackoff => {
                "Wait for entitlement settlement and retry using declared bounded exponential backoff with jitter within the retry deadline."
            }
            Self::RefreshQuorumStateView => {
                "Refresh the 2-of-3 quorum state view from fresh agreeing nodes within tau_soft and verify required chain proofs before retrying."
            }
            Self::RefreshDeviceWalletAssertion => {
                "Obtain a fresh device-key wallet-control assertion within tau_wallet and re-run per-attempt authorization."
            }
            Self::PurgeLocalEnvelopesAndReEnrollDevice => {
                "Immediately purge local credential envelopes and envelope secrets for the revoked device, then re-enroll an authorized device."
            }
            Self::AcquireValidEntitlementSeparately => {
                "Acquire a valid entitlement for the target interval through the separate entitlement write path before attempting consumption."
            }
            Self::ReFetchAuthenticatedObjectAndSidecar => {
                "Re-fetch the authenticated ciphertext, sidecar, and Merkle proof slices from compatible locators and verify commitments before decrypting."
            }
            Self::VerifyRecipientCustodyBinding => {
                "Verify recipient custody key binding, credential interval alignment, and envelope integrity before retrying unwrap."
            }
            Self::ReconcileInnerEffectStatus => {
                "Reconcile the inner effect settlement status from authoritative state before starting any new attempt."
            }
            Self::InspectMemberDiagnosticsAndEscalate => {
                "Inspect structured member error diagnostics and escalate to operations without relaxing verification or custody controls."
            }
        }
    }
}
impl_try_from_str!(ConsumptionRecoveryAction);

impl ConsumptionStageRefusalDetailKind {
    /// All closed [`ConsumptionStageRefusalDetailKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 14] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
        Self::CrossSlotRelationViolation,
        Self::QuorumViewRejection,
        Self::DeviceAuthorizationRejection,
        Self::AttemptDenied,
        Self::PendingSettlementRetryExhausted,
        Self::IntervalTransferObserved,
        Self::PreDecapsulationCheckFailure,
        Self::PlaintextIntegrityMismatch,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this refusal detail kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::CrossSlotRelationViolation => "cross_slot_relation_violation",
            Self::QuorumViewRejection => "quorum_view_rejection",
            Self::DeviceAuthorizationRejection => "device_authorization_rejection",
            Self::AttemptDenied => "attempt_denied",
            Self::PendingSettlementRetryExhausted => "pending_settlement_retry_exhausted",
            Self::IntervalTransferObserved => "interval_transfer_observed",
            Self::PreDecapsulationCheckFailure => "pre_decapsulation_check_failure",
            Self::PlaintextIntegrityMismatch => "plaintext_integrity_mismatch",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionStageRefusalDetailKind`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionStageRefusalDetailKindAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::RefusalDetailKind,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionStageRefusalDetailKind);

impl QuorumRejectionReason {
    /// All closed [`QuorumRejectionReason`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::DivergentStateAtCommonReference,
        Self::InsufficientFreshReachableNodes,
        Self::StaleViewExceedsTauSoft,
        Self::InvalidChainPqProof,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this quorum rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DivergentStateAtCommonReference => "divergent_state_at_common_reference",
            Self::InsufficientFreshReachableNodes => "insufficient_fresh_reachable_nodes",
            Self::StaleViewExceedsTauSoft => "stale_view_exceeds_tau_soft",
            Self::InvalidChainPqProof => "invalid_chain_pq_proof",
        }
    }

    /// Admits a boundary spelling into [`QuorumRejectionReason`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> QuorumRejectionReasonAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::QuorumRejectionReason,
            Self::name,
            name,
        )
    }

    /// Widens this rejection reason onto its corresponding non-agreed [`QuorumAgreementOutcome`].
    #[must_use]
    pub const fn into_quorum_outcome(self) -> QuorumAgreementOutcome {
        match self {
            Self::DivergentStateAtCommonReference => {
                QuorumAgreementOutcome::DivergentStateAtCommonReference
            }
            Self::InsufficientFreshReachableNodes => {
                QuorumAgreementOutcome::InsufficientFreshReachableNodes
            }
            Self::StaleViewExceedsTauSoft => QuorumAgreementOutcome::StaleViewExceedsTauSoft,
            Self::InvalidChainPqProof => QuorumAgreementOutcome::InvalidChainPqProof,
        }
    }

    /// Narrows a fail-closed [`QuorumAgreementOutcome`] into [`QuorumRejectionReason`], refusing `QuorumAgreed` (`EC-04`, `XA-06`).
    pub fn try_from_quorum_outcome(outcome: QuorumAgreementOutcome) -> QuorumRejectionReasonReturn {
        match outcome {
            QuorumAgreementOutcome::QuorumAgreed => {
                Err(ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection)
            }
            QuorumAgreementOutcome::DivergentStateAtCommonReference => {
                Ok(Self::DivergentStateAtCommonReference)
            }
            QuorumAgreementOutcome::InsufficientFreshReachableNodes => {
                Ok(Self::InsufficientFreshReachableNodes)
            }
            QuorumAgreementOutcome::StaleViewExceedsTauSoft => Ok(Self::StaleViewExceedsTauSoft),
            QuorumAgreementOutcome::InvalidChainPqProof => Ok(Self::InvalidChainPqProof),
        }
    }
}
impl_try_from_str!(QuorumRejectionReason);

impl DeviceRejectionReason {
    /// All closed [`DeviceRejectionReason`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::AssertionExceedsTauWallet,
        Self::AssertionMissing,
        Self::RevokedPurgeRequired,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this device rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AssertionExceedsTauWallet => "assertion_exceeds_tau_wallet",
            Self::AssertionMissing => "assertion_missing",
            Self::RevokedPurgeRequired => "revoked_purge_required",
        }
    }

    /// Admits a boundary spelling into [`DeviceRejectionReason`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> DeviceRejectionReasonAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::DeviceRejectionReason,
            Self::name,
            name,
        )
    }

    /// Widens this rejection reason onto its corresponding non-admitted [`DeviceAuthorizationStatus`].
    #[must_use]
    pub const fn into_device_status(self) -> DeviceAuthorizationStatus {
        match self {
            Self::AssertionExceedsTauWallet => DeviceAuthorizationStatus::AssertionExceedsTauWallet,
            Self::AssertionMissing => DeviceAuthorizationStatus::AssertionMissing,
            Self::RevokedPurgeRequired => DeviceAuthorizationStatus::RevokedPurgeRequired,
        }
    }

    /// Returns `true` solely on `RevokedPurgeRequired` when local envelopes and envelope secrets must be purged immediately (`EC-04`).
    #[must_use]
    pub const fn requires_local_envelope_purge(self) -> bool {
        match self {
            Self::RevokedPurgeRequired => true,
            Self::AssertionExceedsTauWallet | Self::AssertionMissing => false,
        }
    }

    /// Narrows a rejected [`DeviceAuthorizationStatus`] into [`DeviceRejectionReason`], refusing `AdmittedWithinFreshnessWindow` (`EC-04`).
    pub fn try_from_device_status(
        status: DeviceAuthorizationStatus,
    ) -> DeviceRejectionReasonReturn {
        match status {
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow => {
                Err(ConsumptionStageErrorValidationError::AdmittedDeviceStatusNotARejection)
            }
            DeviceAuthorizationStatus::AssertionExceedsTauWallet => {
                Ok(Self::AssertionExceedsTauWallet)
            }
            DeviceAuthorizationStatus::AssertionMissing => Ok(Self::AssertionMissing),
            DeviceAuthorizationStatus::RevokedPurgeRequired => Ok(Self::RevokedPurgeRequired),
        }
    }
}
impl_try_from_str!(DeviceRejectionReason);

impl IntervalStopReason {
    /// All closed [`IntervalStopReason`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::StopNewAttemptsRetainDecryptState,
        Self::DestroyDecryptMaterialRetainPersistentCustody,
        Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this interval stop reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StopNewAttemptsRetainDecryptState => "stop_new_attempts_retain_decrypt_state",
            Self::DestroyDecryptMaterialRetainPersistentCustody => {
                "destroy_decrypt_material_retain_persistent_custody"
            }
            Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice => {
                "purge_envelopes_and_decrypt_material_for_revoked_device"
            }
        }
    }

    /// Admits a boundary spelling into [`IntervalStopReason`] or fails closed with [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> IntervalStopReasonAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionStageErrorDomain::IntervalStopReason,
            Self::name,
            name,
        )
    }

    /// Widens this stop reason onto its corresponding non-continuing [`IntervalZeroizationAction`].
    #[must_use]
    pub const fn into_zeroization_action(self) -> IntervalZeroizationAction {
        match self {
            Self::StopNewAttemptsRetainDecryptState => {
                IntervalZeroizationAction::StopNewAttemptsRetainDecryptState
            }
            Self::DestroyDecryptMaterialRetainPersistentCustody => {
                IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody
            }
            Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice => {
                IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice
            }
        }
    }

    /// Narrows a stop, destroy, or purge [`IntervalZeroizationAction`] into [`IntervalStopReason`], refusing `ContinueAttempts` (`EC-04`, `EC-08`).
    pub fn try_from_zeroization_action(
        action: IntervalZeroizationAction,
    ) -> IntervalStopReasonReturn {
        match action {
            IntervalZeroizationAction::ContinueAttempts => {
                Err(ConsumptionStageErrorValidationError::ContinueActionNotAnIntervalStop)
            }
            IntervalZeroizationAction::StopNewAttemptsRetainDecryptState => {
                Ok(Self::StopNewAttemptsRetainDecryptState)
            }
            IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody => {
                Ok(Self::DestroyDecryptMaterialRetainPersistentCustody)
            }
            IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice => {
                Ok(Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice)
            }
        }
    }
}
impl_try_from_str!(IntervalStopReason);
