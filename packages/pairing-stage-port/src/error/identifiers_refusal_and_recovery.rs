//! `ALL`, canonical spellings, boundary admission, `XA-04` refusal-kind mappings, and recoverable-inputs classification for [`PairingRefusalKind`], [`PairingFailedCapability`], [`PairingRecoveryAction`], and [`PairingRecoverableInputsKind`].

use crate::declaration::PairingRecoverableSingleUseInputs;

use super::identifiers::admit_closed_name;
use super::interface::{
    PairingErrorDomain, PairingFailedCapability, PairingFailedCapabilityAdmissionReturn,
    PairingRecoverableInputsKind, PairingRecoverableInputsKindAdmissionReturn,
    PairingRecoveryAction, PairingRecoveryActionAdmissionReturn, PairingRefusalKind,
    PairingRefusalKindAdmissionReturn, PairingUnknownIdentifierError,
};

impl PairingRefusalKind {
    /// All `20` closed [`PairingRefusalKind`] variants in strictly ascending [`Ord`] and [`super::PairingStageRefusalDetail`] declaration order.
    pub const ALL: [Self; 20] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
        Self::CommitRevealBindingMismatch,
        Self::SasTranscriptMismatch,
        Self::InteractivePresenceConfirmationMissing,
        Self::RootCustodyConfinementViolation,
        Self::ForbiddenSyncedSecretKeyForm,
        Self::SingleUseCommitModeViolation,
        Self::UnconfirmedDeviceAdmissionTier,
        Self::PrincipalBindingDisagreement,
        Self::DeviceIdentityBindingInvalid,
        Self::SessionNonceReplayOrFloor,
        Self::CredentialScopeSecretIncompatible,
        Self::PairwiseKeyOrCipherAuthenticationFailed,
        Self::UnhedgedOrMismatchedWrapCoins,
        Self::ChainOrSessionKdfIncompatible,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::CommitRevealBindingMismatch => "commit_reveal_binding_mismatch",
            Self::SasTranscriptMismatch => "sas_transcript_mismatch",
            Self::InteractivePresenceConfirmationMissing => {
                "interactive_presence_confirmation_missing"
            }
            Self::RootCustodyConfinementViolation => "root_custody_confinement_violation",
            Self::ForbiddenSyncedSecretKeyForm => "forbidden_synced_secret_key_form",
            Self::SingleUseCommitModeViolation => "single_use_commit_mode_violation",
            Self::UnconfirmedDeviceAdmissionTier => "unconfirmed_device_admission_tier",
            Self::PrincipalBindingDisagreement => "principal_binding_disagreement",
            Self::DeviceIdentityBindingInvalid => "device_identity_binding_invalid",
            Self::SessionNonceReplayOrFloor => "session_nonce_replay_or_floor",
            Self::CredentialScopeSecretIncompatible => "credential_scope_secret_incompatible",
            Self::PairwiseKeyOrCipherAuthenticationFailed => {
                "pairwise_key_or_cipher_authentication_failed"
            }
            Self::UnhedgedOrMismatchedWrapCoins => "unhedged_or_mismatched_wrap_coins",
            Self::ChainOrSessionKdfIncompatible => "chain_or_session_kdf_incompatible",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::RefusalKind`].
    pub fn try_from_name(name: &str) -> PairingRefusalKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::RefusalKind,
            name,
        )
    }

    /// Maps `self` deterministically to its `XA-04` [`PairingFailedCapability`] identifier.
    #[must_use]
    pub const fn failed_capability(self) -> PairingFailedCapability {
        match self {
            Self::UnselectedIdentifier => PairingFailedCapability::StageMemberSelection,
            Self::ReceiptFormRefusal => PairingFailedCapability::ReceiptSlotFormValidation,
            Self::ReplayedFailure
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => {
                PairingFailedCapability::IdempotencyCustodyGuard
            }
            Self::CommitRevealBindingMismatch => PairingFailedCapability::CommitThenRevealBinding,
            Self::SasTranscriptMismatch => PairingFailedCapability::SasTranscriptVerification,
            Self::InteractivePresenceConfirmationMissing => {
                PairingFailedCapability::DaemonLocalPresenceConfirmation
            }
            Self::RootCustodyConfinementViolation
            | Self::ForbiddenSyncedSecretKeyForm
            | Self::SingleUseCommitModeViolation => {
                PairingFailedCapability::RootHolderSeedCustodyConfinement
            }
            Self::UnconfirmedDeviceAdmissionTier => {
                PairingFailedCapability::DeviceAdmissionFinalityCheck
            }
            Self::PrincipalBindingDisagreement | Self::DeviceIdentityBindingInvalid => {
                PairingFailedCapability::PrincipalAndDeviceAnchorBinding
            }
            Self::SessionNonceReplayOrFloor => {
                PairingFailedCapability::ExplicitSessionNonceReplayGuard
            }
            Self::PairwiseKeyOrCipherAuthenticationFailed | Self::UnhedgedOrMismatchedWrapCoins => {
                PairingFailedCapability::HedgedPairwiseKemAndSecretWrap
            }
            Self::CredentialScopeSecretIncompatible | Self::ChainOrSessionKdfIncompatible => {
                PairingFailedCapability::SuiteAndRecipientBundleCompatibility
            }
        }
    }

    /// Maps `self` deterministically to its safe `XA-04` [`PairingRecoveryAction`] excluding all insecure bypasses.
    #[must_use]
    pub const fn recovery_action(self) -> PairingRecoveryAction {
        match self {
            Self::UnselectedIdentifier => {
                PairingRecoveryAction::RegisterPairingMemberAtCompositionRoot
            }
            Self::ReceiptFormRefusal
            | Self::CredentialScopeSecretIncompatible
            | Self::ChainOrSessionKdfIncompatible => {
                PairingRecoveryAction::ReplanWithCompatiblePairingForms
            }
            Self::ReplayedFailure
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => {
                PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry
            }
            Self::CommitRevealBindingMismatch
            | Self::SasTranscriptMismatch
            | Self::PrincipalBindingDisagreement
            | Self::DeviceIdentityBindingInvalid
            | Self::PairwiseKeyOrCipherAuthenticationFailed => {
                PairingRecoveryAction::AbortAndStartFreshPairingSession
            }
            Self::InteractivePresenceConfirmationMissing => {
                PairingRecoveryAction::ConfirmInteractivePresenceOnDaemonSurface
            }
            Self::RootCustodyConfinementViolation
            | Self::ForbiddenSyncedSecretKeyForm
            | Self::SingleUseCommitModeViolation => {
                PairingRecoveryAction::ConfineSyncBundleToRecipientEnvelopeSecrets
            }
            Self::UnconfirmedDeviceAdmissionTier => {
                PairingRecoveryAction::AwaitConfirmedDeviceAdmissionFinality
            }
            Self::SessionNonceReplayOrFloor | Self::UnhedgedOrMismatchedWrapCoins => {
                PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness
            }
        }
    }
}

impl TryFrom<&str> for PairingRefusalKind {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingRefusalKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingFailedCapability {
    /// All `12` closed [`PairingFailedCapability`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 12] = [
        Self::StageMemberSelection,
        Self::ReceiptSlotFormValidation,
        Self::IdempotencyCustodyGuard,
        Self::CommitThenRevealBinding,
        Self::SasTranscriptVerification,
        Self::DaemonLocalPresenceConfirmation,
        Self::RootHolderSeedCustodyConfinement,
        Self::DeviceAdmissionFinalityCheck,
        Self::PrincipalAndDeviceAnchorBinding,
        Self::ExplicitSessionNonceReplayGuard,
        Self::HedgedPairwiseKemAndSecretWrap,
        Self::SuiteAndRecipientBundleCompatibility,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageMemberSelection => "stage_member_selection",
            Self::ReceiptSlotFormValidation => "receipt_slot_form_validation",
            Self::IdempotencyCustodyGuard => "idempotency_custody_guard",
            Self::CommitThenRevealBinding => "commit_then_reveal_binding",
            Self::SasTranscriptVerification => "sas_transcript_verification",
            Self::DaemonLocalPresenceConfirmation => "daemon_local_presence_confirmation",
            Self::RootHolderSeedCustodyConfinement => "root_holder_seed_custody_confinement",
            Self::DeviceAdmissionFinalityCheck => "device_admission_finality_check",
            Self::PrincipalAndDeviceAnchorBinding => "principal_and_device_anchor_binding",
            Self::ExplicitSessionNonceReplayGuard => "explicit_session_nonce_replay_guard",
            Self::HedgedPairwiseKemAndSecretWrap => "hedged_pairwise_kem_and_secret_wrap",
            Self::SuiteAndRecipientBundleCompatibility => {
                "suite_and_recipient_bundle_compatibility"
            }
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::FailedCapability`].
    pub fn try_from_name(name: &str) -> PairingFailedCapabilityAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::FailedCapability,
            name,
        )
    }
}

impl TryFrom<&str> for PairingFailedCapability {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingFailedCapabilityAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingRecoveryAction {
    /// All `8` closed [`PairingRecoveryAction`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 8] = [
        Self::RegisterPairingMemberAtCompositionRoot,
        Self::ReplanWithCompatiblePairingForms,
        Self::AbortAndStartFreshPairingSession,
        Self::ConfirmInteractivePresenceOnDaemonSurface,
        Self::ConfineSyncBundleToRecipientEnvelopeSecrets,
        Self::AwaitConfirmedDeviceAdmissionFinality,
        Self::AdvanceExplicitSessionNonceWithHedgedRandomness,
        Self::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegisterPairingMemberAtCompositionRoot => {
                "register_pairing_member_at_composition_root"
            }
            Self::ReplanWithCompatiblePairingForms => "replan_with_compatible_pairing_forms",
            Self::AbortAndStartFreshPairingSession => "abort_and_start_fresh_pairing_session",
            Self::ConfirmInteractivePresenceOnDaemonSurface => {
                "confirm_interactive_presence_on_daemon_surface"
            }
            Self::ConfineSyncBundleToRecipientEnvelopeSecrets => {
                "confine_sync_bundle_to_recipient_envelope_secrets"
            }
            Self::AwaitConfirmedDeviceAdmissionFinality => {
                "await_confirmed_device_admission_finality"
            }
            Self::AdvanceExplicitSessionNonceWithHedgedRandomness => {
                "advance_explicit_session_nonce_with_hedged_randomness"
            }
            Self::InspectIdempotencyOutcomeOrAwaitLeaseExpiry => {
                "inspect_idempotency_outcome_or_await_lease_expiry"
            }
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::RecoveryAction`].
    pub fn try_from_name(name: &str) -> PairingRecoveryActionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::RecoveryAction,
            name,
        )
    }
}

impl TryFrom<&str> for PairingRecoveryAction {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingRecoverableInputsKind {
    /// All `5` closed [`PairingRecoverableInputsKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::NoneSupplied,
        Self::HedgedCoins,
        Self::QrRootWrap,
        Self::CommitRevealRootWrap,
        Self::ReaderUnwrap,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoneSupplied => "none_supplied",
            Self::HedgedCoins => "hedged_coins",
            Self::QrRootWrap => "qr_root_wrap",
            Self::CommitRevealRootWrap => "commit_reveal_root_wrap",
            Self::ReaderUnwrap => "reader_unwrap",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::RecoverableInputsKind`].
    pub fn try_from_name(name: &str) -> PairingRecoverableInputsKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::RecoverableInputsKind,
            name,
        )
    }

    /// Classifies the active arm of [`PairingRecoverableSingleUseInputs`] non-consumingly without reading raw secret or nonce bytes.
    #[must_use]
    pub const fn from_recoverable_inputs(inputs: &PairingRecoverableSingleUseInputs) -> Self {
        match inputs {
            PairingRecoverableSingleUseInputs::NoneSupplied => Self::NoneSupplied,
            PairingRecoverableSingleUseInputs::HedgedCoins(_) => Self::HedgedCoins,
            PairingRecoverableSingleUseInputs::QrRootWrap(_) => Self::QrRootWrap,
            PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_) => {
                Self::CommitRevealRootWrap
            }
            PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => Self::ReaderUnwrap,
        }
    }

    /// Returns `false` on `NoneSupplied` and `true` on the four populated recovery arms.
    #[must_use]
    pub const fn is_some(self) -> bool {
        match self {
            Self::NoneSupplied => false,
            Self::HedgedCoins
            | Self::QrRootWrap
            | Self::CommitRevealRootWrap
            | Self::ReaderUnwrap => true,
        }
    }
}

impl TryFrom<&str> for PairingRecoverableInputsKind {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingRecoverableInputsKindAdmissionReturn {
        Self::try_from_name(value)
    }
}
