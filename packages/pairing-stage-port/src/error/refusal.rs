//! Projections, narrowing, and widening for [`PairingStageRefusalDetail`], [`PairingPreEffectRefusalDetail`], and [`PairingNonRecoverableRefusalDetail`].

use super::interface::{
    PairingFailedCapability, PairingNonRecoverableRefusalDetail, PairingPreEffectRefusalDetail,
    PairingRecoveryAction, PairingRefusalDetailNarrowing, PairingRefusalKind,
    PairingStageRefusalDetail,
};

impl PairingStageRefusalDetail {
    /// Returns the closed [`PairingRefusalKind`] discriminant for `self`.
    #[must_use]
    pub const fn kind(&self) -> PairingRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => PairingRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => PairingRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => PairingRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict { .. } => PairingRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch { .. } => PairingRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput { .. } => {
                PairingRefusalKind::AlreadyClaimedSingleUseOutput
            }
            Self::CommitRevealBindingMismatch { .. } => {
                PairingRefusalKind::CommitRevealBindingMismatch
            }
            Self::SasTranscriptMismatch { .. } => PairingRefusalKind::SasTranscriptMismatch,
            Self::InteractivePresenceConfirmationMissing { .. } => {
                PairingRefusalKind::InteractivePresenceConfirmationMissing
            }
            Self::RootCustodyConfinementViolation { .. } => {
                PairingRefusalKind::RootCustodyConfinementViolation
            }
            Self::ForbiddenSyncedSecretKeyForm { .. } => {
                PairingRefusalKind::ForbiddenSyncedSecretKeyForm
            }
            Self::SingleUseCommitModeViolation { .. } => {
                PairingRefusalKind::SingleUseCommitModeViolation
            }
            Self::UnconfirmedDeviceAdmissionTier { .. } => {
                PairingRefusalKind::UnconfirmedDeviceAdmissionTier
            }
            Self::PrincipalBindingDisagreement { .. } => {
                PairingRefusalKind::PrincipalBindingDisagreement
            }
            Self::DeviceIdentityBindingInvalid { .. } => {
                PairingRefusalKind::DeviceIdentityBindingInvalid
            }
            Self::SessionNonceReplayOrFloor { .. } => PairingRefusalKind::SessionNonceReplayOrFloor,
            Self::CredentialScopeSecretIncompatible { .. } => {
                PairingRefusalKind::CredentialScopeSecretIncompatible
            }
            Self::PairwiseKeyOrCipherAuthenticationFailed { .. } => {
                PairingRefusalKind::PairwiseKeyOrCipherAuthenticationFailed
            }
            Self::UnhedgedOrMismatchedWrapCoins { .. } => {
                PairingRefusalKind::UnhedgedOrMismatchedWrapCoins
            }
            Self::ChainOrSessionKdfIncompatible { .. } => {
                PairingRefusalKind::ChainOrSessionKdfIncompatible
            }
        }
    }

    /// Returns the deterministic `XA-04` [`PairingFailedCapability`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn failed_capability(&self) -> PairingFailedCapability {
        self.kind().failed_capability()
    }

    /// Returns the deterministic safe `XA-04` [`PairingRecoveryAction`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn recovery_action(&self) -> PairingRecoveryAction {
        self.kind().recovery_action()
    }

    /// Returns `false` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, and `true` on the `18` pre-effect recoverable variants.
    #[must_use]
    pub const fn admits_recoverable_single_use_inputs(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput { .. } => false,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::CommitRevealBindingMismatch { .. }
            | Self::SasTranscriptMismatch { .. }
            | Self::InteractivePresenceConfirmationMissing { .. }
            | Self::RootCustodyConfinementViolation { .. }
            | Self::ForbiddenSyncedSecretKeyForm { .. }
            | Self::SingleUseCommitModeViolation { .. }
            | Self::UnconfirmedDeviceAdmissionTier { .. }
            | Self::PrincipalBindingDisagreement { .. }
            | Self::DeviceIdentityBindingInvalid { .. }
            | Self::SessionNonceReplayOrFloor { .. }
            | Self::CredentialScopeSecretIncompatible { .. }
            | Self::PairwiseKeyOrCipherAuthenticationFailed { .. }
            | Self::UnhedgedOrMismatchedWrapCoins { .. }
            | Self::ChainOrSessionKdfIncompatible { .. } => true,
        }
    }

    /// Narrows `self` into [`PairingRefusalDetailNarrowing`] via one exhaustive consuming `match`.
    #[must_use]
    pub fn into_narrowing(self) -> PairingRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                PairingRefusalDetailNarrowing::PreEffectRecoverable(
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal { slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                PairingRefusalDetailNarrowing::PreEffectRecoverable(
                    PairingPreEffectRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::ReplayedFailure { outcome } => {
                PairingRefusalDetailNarrowing::NonRecoverableCustody(
                    PairingNonRecoverableRefusalDetail::ReplayedFailure { outcome },
                )
            }
            Self::LiveLeaseConflict {
                execution_key,
                active_fencing_token,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::LiveLeaseConflict {
                    execution_key,
                    active_fencing_token,
                },
            ),
            Self::KeyPayloadMismatch {
                execution_key,
                expected_fingerprint,
                observed_fingerprint,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::KeyPayloadMismatch {
                    execution_key,
                    expected_fingerprint,
                    observed_fingerprint,
                },
            ),
            Self::AlreadyClaimedSingleUseOutput {
                execution_key,
                output_slot,
            } => PairingRefusalDetailNarrowing::NonRecoverableCustody(
                PairingNonRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput {
                    execution_key,
                    output_slot,
                },
            ),
            Self::CommitRevealBindingMismatch {
                commit_reveal_form,
                session_form,
                ephemeral_public_key_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
                    commit_reveal_form,
                    session_form,
                    ephemeral_public_key_form,
                },
            ),
            Self::SasTranscriptMismatch {
                sas_form,
                commit_reveal_form,
                kem_suite,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::SasTranscriptMismatch {
                    sas_form,
                    commit_reveal_form,
                    kem_suite,
                },
            ),
            Self::InteractivePresenceConfirmationMissing {
                sas_form,
                expected_nonce_form,
                required_material,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::InteractivePresenceConfirmationMissing {
                    sas_form,
                    expected_nonce_form,
                    required_material,
                },
            ),
            Self::RootCustodyConfinementViolation {
                slot,
                forbidden_material,
                actual_custody_class,
                expected_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::RootCustodyConfinementViolation {
                    slot,
                    forbidden_material,
                    actual_custody_class,
                    expected_form,
                },
            ),
            Self::ForbiddenSyncedSecretKeyForm { actual_form } => {
                PairingRefusalDetailNarrowing::PreEffectRecoverable(
                    PairingPreEffectRefusalDetail::ForbiddenSyncedSecretKeyForm { actual_form },
                )
            }
            Self::SingleUseCommitModeViolation {
                slot,
                attempted_mode,
                wrapper_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::SingleUseCommitModeViolation {
                    slot,
                    attempted_mode,
                    wrapper_form,
                },
            ),
            Self::UnconfirmedDeviceAdmissionTier {
                observed_tier,
                minimum_required_tier,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::UnconfirmedDeviceAdmissionTier {
                    observed_tier,
                    minimum_required_tier,
                },
            ),
            Self::PrincipalBindingDisagreement {
                expected_principal_form,
                actual_principal_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::PrincipalBindingDisagreement {
                    expected_principal_form,
                    actual_principal_form,
                },
            ),
            Self::DeviceIdentityBindingInvalid {
                commitment_form,
                anchor_form,
                actual_scheme,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
                    commitment_form,
                    anchor_form,
                    actual_scheme,
                },
            ),
            Self::SessionNonceReplayOrFloor {
                keying_mode,
                presented_session_nonce,
                minimum_unspent_nonce,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::SessionNonceReplayOrFloor {
                    keying_mode,
                    presented_session_nonce,
                    minimum_unspent_nonce,
                },
            ),
            Self::CredentialScopeSecretIncompatible {
                secret_form,
                capability_choice,
                credential_form,
                identity_scope,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::CredentialScopeSecretIncompatible {
                    secret_form,
                    capability_choice,
                    credential_form,
                    identity_scope,
                },
            ),
            Self::PairwiseKeyOrCipherAuthenticationFailed {
                kem_suite,
                algebra,
                public_key_form,
                pop_form,
                envelope_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
                    kem_suite,
                    algebra,
                    public_key_form,
                    pop_form,
                    envelope_form,
                },
            ),
            Self::UnhedgedOrMismatchedWrapCoins {
                kem_suite,
                expected_coins_form,
                actual_coins_form,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::UnhedgedOrMismatchedWrapCoins {
                    kem_suite,
                    expected_coins_form,
                    actual_coins_form,
                },
            ),
            Self::ChainOrSessionKdfIncompatible {
                expected_chain_forms,
                actual_chain_forms,
                attempted_kdf,
            } => PairingRefusalDetailNarrowing::PreEffectRecoverable(
                PairingPreEffectRefusalDetail::ChainOrSessionKdfIncompatible {
                    expected_chain_forms,
                    actual_chain_forms,
                    attempted_kdf,
                },
            ),
        }
    }
}

impl PairingPreEffectRefusalDetail {
    /// Widens this pre-effect refusal detail infallibly into [`PairingStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> PairingStageRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                PairingStageRefusalDetail::ReceiptFormRefusal { slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                PairingStageRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict {
                execution_key,
                active_fencing_token,
            } => PairingStageRefusalDetail::LiveLeaseConflict {
                execution_key,
                active_fencing_token,
            },
            Self::KeyPayloadMismatch {
                execution_key,
                expected_fingerprint,
                observed_fingerprint,
            } => PairingStageRefusalDetail::KeyPayloadMismatch {
                execution_key,
                expected_fingerprint,
                observed_fingerprint,
            },
            Self::CommitRevealBindingMismatch {
                commit_reveal_form,
                session_form,
                ephemeral_public_key_form,
            } => PairingStageRefusalDetail::CommitRevealBindingMismatch {
                commit_reveal_form,
                session_form,
                ephemeral_public_key_form,
            },
            Self::SasTranscriptMismatch {
                sas_form,
                commit_reveal_form,
                kem_suite,
            } => PairingStageRefusalDetail::SasTranscriptMismatch {
                sas_form,
                commit_reveal_form,
                kem_suite,
            },
            Self::InteractivePresenceConfirmationMissing {
                sas_form,
                expected_nonce_form,
                required_material,
            } => PairingStageRefusalDetail::InteractivePresenceConfirmationMissing {
                sas_form,
                expected_nonce_form,
                required_material,
            },
            Self::RootCustodyConfinementViolation {
                slot,
                forbidden_material,
                actual_custody_class,
                expected_form,
            } => PairingStageRefusalDetail::RootCustodyConfinementViolation {
                slot,
                forbidden_material,
                actual_custody_class,
                expected_form,
            },
            Self::ForbiddenSyncedSecretKeyForm { actual_form } => {
                PairingStageRefusalDetail::ForbiddenSyncedSecretKeyForm { actual_form }
            }
            Self::SingleUseCommitModeViolation {
                slot,
                attempted_mode,
                wrapper_form,
            } => PairingStageRefusalDetail::SingleUseCommitModeViolation {
                slot,
                attempted_mode,
                wrapper_form,
            },
            Self::UnconfirmedDeviceAdmissionTier {
                observed_tier,
                minimum_required_tier,
            } => PairingStageRefusalDetail::UnconfirmedDeviceAdmissionTier {
                observed_tier,
                minimum_required_tier,
            },
            Self::PrincipalBindingDisagreement {
                expected_principal_form,
                actual_principal_form,
            } => PairingStageRefusalDetail::PrincipalBindingDisagreement {
                expected_principal_form,
                actual_principal_form,
            },
            Self::DeviceIdentityBindingInvalid {
                commitment_form,
                anchor_form,
                actual_scheme,
            } => PairingStageRefusalDetail::DeviceIdentityBindingInvalid {
                commitment_form,
                anchor_form,
                actual_scheme,
            },
            Self::SessionNonceReplayOrFloor {
                keying_mode,
                presented_session_nonce,
                minimum_unspent_nonce,
            } => PairingStageRefusalDetail::SessionNonceReplayOrFloor {
                keying_mode,
                presented_session_nonce,
                minimum_unspent_nonce,
            },
            Self::CredentialScopeSecretIncompatible {
                secret_form,
                capability_choice,
                credential_form,
                identity_scope,
            } => PairingStageRefusalDetail::CredentialScopeSecretIncompatible {
                secret_form,
                capability_choice,
                credential_form,
                identity_scope,
            },
            Self::PairwiseKeyOrCipherAuthenticationFailed {
                kem_suite,
                algebra,
                public_key_form,
                pop_form,
                envelope_form,
            } => PairingStageRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
                kem_suite,
                algebra,
                public_key_form,
                pop_form,
                envelope_form,
            },
            Self::UnhedgedOrMismatchedWrapCoins {
                kem_suite,
                expected_coins_form,
                actual_coins_form,
            } => PairingStageRefusalDetail::UnhedgedOrMismatchedWrapCoins {
                kem_suite,
                expected_coins_form,
                actual_coins_form,
            },
            Self::ChainOrSessionKdfIncompatible {
                expected_chain_forms,
                actual_chain_forms,
                attempted_kdf,
            } => PairingStageRefusalDetail::ChainOrSessionKdfIncompatible {
                expected_chain_forms,
                actual_chain_forms,
                attempted_kdf,
            },
        }
    }

    /// Returns the closed [`PairingRefusalKind`] discriminant for `self`.
    #[must_use]
    pub const fn kind(&self) -> PairingRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => PairingRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => PairingRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict { .. } => PairingRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch { .. } => PairingRefusalKind::KeyPayloadMismatch,
            Self::CommitRevealBindingMismatch { .. } => {
                PairingRefusalKind::CommitRevealBindingMismatch
            }
            Self::SasTranscriptMismatch { .. } => PairingRefusalKind::SasTranscriptMismatch,
            Self::InteractivePresenceConfirmationMissing { .. } => {
                PairingRefusalKind::InteractivePresenceConfirmationMissing
            }
            Self::RootCustodyConfinementViolation { .. } => {
                PairingRefusalKind::RootCustodyConfinementViolation
            }
            Self::ForbiddenSyncedSecretKeyForm { .. } => {
                PairingRefusalKind::ForbiddenSyncedSecretKeyForm
            }
            Self::SingleUseCommitModeViolation { .. } => {
                PairingRefusalKind::SingleUseCommitModeViolation
            }
            Self::UnconfirmedDeviceAdmissionTier { .. } => {
                PairingRefusalKind::UnconfirmedDeviceAdmissionTier
            }
            Self::PrincipalBindingDisagreement { .. } => {
                PairingRefusalKind::PrincipalBindingDisagreement
            }
            Self::DeviceIdentityBindingInvalid { .. } => {
                PairingRefusalKind::DeviceIdentityBindingInvalid
            }
            Self::SessionNonceReplayOrFloor { .. } => PairingRefusalKind::SessionNonceReplayOrFloor,
            Self::CredentialScopeSecretIncompatible { .. } => {
                PairingRefusalKind::CredentialScopeSecretIncompatible
            }
            Self::PairwiseKeyOrCipherAuthenticationFailed { .. } => {
                PairingRefusalKind::PairwiseKeyOrCipherAuthenticationFailed
            }
            Self::UnhedgedOrMismatchedWrapCoins { .. } => {
                PairingRefusalKind::UnhedgedOrMismatchedWrapCoins
            }
            Self::ChainOrSessionKdfIncompatible { .. } => {
                PairingRefusalKind::ChainOrSessionKdfIncompatible
            }
        }
    }

    /// Returns the deterministic `XA-04` [`PairingFailedCapability`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn failed_capability(&self) -> PairingFailedCapability {
        self.kind().failed_capability()
    }

    /// Returns the deterministic safe `XA-04` [`PairingRecoveryAction`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn recovery_action(&self) -> PairingRecoveryAction {
        self.kind().recovery_action()
    }
}

impl PairingNonRecoverableRefusalDetail {
    /// Widens this non-recoverable custody refusal detail infallibly into [`PairingStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> PairingStageRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => {
                PairingStageRefusalDetail::ReplayedFailure { outcome }
            }
            Self::AlreadyClaimedSingleUseOutput {
                execution_key,
                output_slot,
            } => PairingStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                execution_key,
                output_slot,
            },
        }
    }

    /// Returns the closed [`PairingRefusalKind`] discriminant for `self`.
    #[must_use]
    pub const fn kind(&self) -> PairingRefusalKind {
        match self {
            Self::ReplayedFailure { .. } => PairingRefusalKind::ReplayedFailure,
            Self::AlreadyClaimedSingleUseOutput { .. } => {
                PairingRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Returns the deterministic `XA-04` [`PairingFailedCapability`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn failed_capability(&self) -> PairingFailedCapability {
        self.kind().failed_capability()
    }

    /// Returns the deterministic safe `XA-04` [`PairingRecoveryAction`] delegated from [`Self::kind`].
    #[must_use]
    pub const fn recovery_action(&self) -> PairingRecoveryAction {
        self.kind().recovery_action()
    }
}
