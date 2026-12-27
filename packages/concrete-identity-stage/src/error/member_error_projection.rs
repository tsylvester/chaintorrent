//! Safe recovery-action classification and projection into [`IdentityStageError`] for [`super::IdentityLifecycleError`].

use identity_stage_port::declaration::IdentityStageOperationKind;
use identity_stage_port::error::{
    IdentityStageDispositionNarrowing, IdentityStageError, IdentityStagePostEffectDisposition,
    IdentityStagePostEffectMemberErrorParams, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectMemberErrorParams,
    IdentityStagePreEffectRecoveryAction, IdentityStageRecoveryAction,
    IdentityStageSettledRecoveryAction,
};

use super::interface::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
    OfflineKitRefusal, RecoveryBundleRefusal, RestoreFsmRefusal,
};

impl IdentityLifecycleError {
    fn pre_effect_recovery_action(
        &self,
        pre_effect_disposition: IdentityStagePreEffectDisposition,
        operation: IdentityStageOperationKind,
    ) -> IdentityStagePreEffectRecoveryAction {
        match self {
            Self::RestoreFsm(RestoreFsmRefusal::ReaderRoleForbidden) => {
                IdentityStagePreEffectRecoveryAction::ReauthenticateOnRootDevice
            }
            Self::LifecycleStage(LifecycleStageRefusal::RevocationViewStale { .. }) => {
                IdentityStagePreEffectRecoveryAction::CompleteRevokedDevicePurge
            }
            Self::LifecycleStage(LifecycleStageRefusal::AuthorityRotationBindingDrift) => {
                IdentityStagePreEffectRecoveryAction::VerifyPrincipalAndAuthorityBindings
            }
            Self::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed)
            | Self::OfflineKit(OfflineKitRefusal::CompanionSheetRenderFailed)
            | Self::RestoreFsm(RestoreFsmRefusal::QuorumPreflightHalted) => {
                IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency
            }
            Self::DeclarationPolicy(_)
            | Self::StageDeclaration(_)
            | Self::CompositionRefusal(_)
            | Self::BackupPolicy(_)
            | Self::RecoveryBundle(
                RecoveryBundleRefusal::BytesExceedMaximum { .. }
                | RecoveryBundleRefusal::InvalidUtf8
                | RecoveryBundleRefusal::JsonDepthExceedsMaximum { .. }
                | RecoveryBundleRefusal::DuplicateJsonKey { .. }
                | RecoveryBundleRefusal::UnknownJsonField { .. }
                | RecoveryBundleRefusal::MalformedSyntax
                | RecoveryBundleRefusal::UnsupportedBundleVersion { .. }
                | RecoveryBundleRefusal::UnsupportedKdfProfile { .. }
                | RecoveryBundleRefusal::Argon2idBoundsRefused
                | RecoveryBundleRefusal::PassphrasePolicyRefused
                | RecoveryBundleRefusal::InvalidAadOrCiphertextFraming
                | RecoveryBundleRefusal::KeyCommitmentMismatch
                | RecoveryBundleRefusal::AeadAuthenticationFailed
                | RecoveryBundleRefusal::ProvenanceSignatureInvalid,
            )
            | Self::OfflineKit(
                OfflineKitRefusal::PlaintextHolderSeedForbidden
                | OfflineKitRefusal::QrCapacityExceeded { .. }
                | OfflineKitRefusal::InvalidBech32mEncoding
                | OfflineKitRefusal::Bech32mLineLengthExceeded { .. }
                | OfflineKitRefusal::IncompleteBech32mSequence { .. },
            )
            | Self::RestoreFsm(
                RestoreFsmRefusal::CacheOnlyModeForbidden
                | RestoreFsmRefusal::HealthyProfilePreserved
                | RestoreFsmRefusal::FreshProfileBranchUnselected
                | RestoreFsmRefusal::LocalContinuityFailed
                | RestoreFsmRefusal::PreBindingGateRefused { .. }
                | RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst
                | RestoreFsmRefusal::OverflowBackfillInterrupted { .. }
                | RestoreFsmRefusal::LastControlBranchProtected
                | RestoreFsmRefusal::InvalidStateTransition { .. },
            )
            | Self::LifecycleStage(
                LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey
                | LifecycleStageRefusal::PqRotationRequiresExistingAnchor
                | LifecycleStageRefusal::CustodyUpgradeVerificationFailed { .. }
                | LifecycleStageRefusal::MissingInFlightCheckpoint,
            ) => IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm,
            Self::Entropy(_)
            | Self::Clock(_)
            | Self::IdempotencyStore(_)
            | Self::AtRestCipher(_)
            | Self::Hashing(_)
            | Self::Kdf(_)
            | Self::Signature(_)
            | Self::ChainForms(_)
            | Self::Envelope(_)
            | Self::Chain(_)
            | Self::QuorumView(_)
            | Self::Custody(_)
            | Self::PairingStage(_)
            | Self::Wallet(_)
            | Self::Identity(_)
            | Self::Submission(_) => match pre_effect_disposition {
                IdentityStagePreEffectDisposition::ValueRefusal => match operation {
                    IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
                        IdentityStagePreEffectRecoveryAction::CompleteRevokedDevicePurge
                    }
                    IdentityStageOperationKind::RotateAuthority => {
                        IdentityStagePreEffectRecoveryAction::VerifyPrincipalAndAuthorityBindings
                    }
                    IdentityStageOperationKind::UpgradeCustodyInPlace => {
                        IdentityStagePreEffectRecoveryAction::VerifyCustodyAndRollback
                    }
                    IdentityStageOperationKind::BindIdentity
                    | IdentityStageOperationKind::RegisterEnvelopeKeys
                    | IdentityStageOperationKind::RotatePqKeyCommitment
                    | IdentityStageOperationKind::CoordinateQ17gPairing
                    | IdentityStageOperationKind::AdmitDevice
                    | IdentityStageOperationKind::RescopeDevice
                    | IdentityStageOperationKind::RevokeDevice
                    | IdentityStageOperationKind::RecoverIdentity => {
                        IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm
                    }
                },
                IdentityStagePreEffectDisposition::PreEffectFailure => match operation {
                    IdentityStageOperationKind::UpgradeCustodyInPlace => {
                        IdentityStagePreEffectRecoveryAction::VerifyCustodyAndRollback
                    }
                    IdentityStageOperationKind::BindIdentity
                    | IdentityStageOperationKind::RegisterEnvelopeKeys
                    | IdentityStageOperationKind::RotatePqKeyCommitment
                    | IdentityStageOperationKind::CoordinateQ17gPairing
                    | IdentityStageOperationKind::AdmitDevice
                    | IdentityStageOperationKind::RescopeDevice
                    | IdentityStageOperationKind::RevokeDevice
                    | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                    | IdentityStageOperationKind::RecoverIdentity
                    | IdentityStageOperationKind::RotateAuthority => {
                        IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency
                    }
                },
            },
        }
    }

    fn settled_recovery_action(
        &self,
        operation: IdentityStageOperationKind,
    ) -> IdentityStageSettledRecoveryAction {
        match self {
            Self::LifecycleStage(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
                ..
            }) => IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback,
            Self::Entropy(_)
            | Self::Clock(_)
            | Self::IdempotencyStore(_)
            | Self::AtRestCipher(_)
            | Self::Hashing(_)
            | Self::Kdf(_)
            | Self::Signature(_)
            | Self::ChainForms(_)
            | Self::Envelope(_)
            | Self::Chain(_)
            | Self::QuorumView(_)
            | Self::Custody(_)
            | Self::PairingStage(_)
            | Self::Wallet(_)
            | Self::Identity(_)
            | Self::Submission(_)
            | Self::DeclarationPolicy(_)
            | Self::StageDeclaration(_)
            | Self::CompositionRefusal(_)
            | Self::RecoveryBundle(_)
            | Self::OfflineKit(_)
            | Self::BackupPolicy(_)
            | Self::RestoreFsm(_)
            | Self::LifecycleStage(
                LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey
                | LifecycleStageRefusal::PqRotationRequiresExistingAnchor
                | LifecycleStageRefusal::RevocationViewStale { .. }
                | LifecycleStageRefusal::AuthorityRotationBindingDrift
                | LifecycleStageRefusal::MissingInFlightCheckpoint,
            ) => match operation {
                IdentityStageOperationKind::UpgradeCustodyInPlace => {
                    IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback
                }
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
                    IdentityStageSettledRecoveryAction::CompleteRevokedDevicePurge
                }
                IdentityStageOperationKind::RotateAuthority => {
                    IdentityStageSettledRecoveryAction::VerifyPrincipalAndAuthorityBindings
                }
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::RotatePqKeyCommitment
                | IdentityStageOperationKind::CoordinateQ17gPairing
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::RecoverIdentity => {
                    IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan
                }
            },
        }
    }

    /// Computes the bypass-free [`IdentityStageRecoveryAction`] for this error under `operation`.
    #[must_use]
    pub fn safe_recovery_action(
        &self,
        operation: IdentityStageOperationKind,
    ) -> IdentityStageRecoveryAction {
        match self.disposition().into_narrowing() {
            IdentityStageDispositionNarrowing::BeforeCustody(pre_effect_disposition) => self
                .pre_effect_recovery_action(pre_effect_disposition, operation)
                .into_recovery_action(),
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::SettledPostEffect,
            ) => self
                .settled_recovery_action(operation)
                .into_recovery_action(),
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::AmbiguousInFlight,
            ) => IdentityStageRecoveryAction::ReconcileInFlightStage,
        }
    }

    /// Projects this concrete member error into [`IdentityStageError`], preserving `&self` for opaque reference downcasting and returning `params.unconsumed_inputs` by move on pre-effect failures.
    #[must_use]
    pub fn into_identity_stage_error(
        self,
        params: IdentityLifecycleProjectionParams,
    ) -> IdentityStageError {
        let IdentityLifecycleProjectionParams {
            operation,
            unconsumed_inputs,
        } = params;
        let failed_capability = self.failed_capability(operation);
        match self.disposition().into_narrowing() {
            IdentityStageDispositionNarrowing::BeforeCustody(pre_effect_disposition) => {
                let recovery_action =
                    self.pre_effect_recovery_action(pre_effect_disposition, operation);
                IdentityStageError::from_pre_effect_member_source(
                    IdentityStagePreEffectMemberErrorParams {
                        disposition: pre_effect_disposition,
                        failed_capability,
                        recovery_action,
                        member_source: Box::new(self),
                        unconsumed_inputs,
                    },
                )
            }
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::SettledPostEffect,
            ) => {
                let recovery_action = self.settled_recovery_action(operation);
                drop(unconsumed_inputs);
                IdentityStageError::from_post_effect_member_source(
                    IdentityStagePostEffectMemberErrorParams {
                        outcome: IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                            recovery_action,
                        },
                        failed_capability,
                        member_source: Box::new(self),
                    },
                )
            }
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::AmbiguousInFlight,
            ) => {
                drop(unconsumed_inputs);
                IdentityStageError::from_post_effect_member_source(
                    IdentityStagePostEffectMemberErrorParams {
                        outcome: IdentityStagePostEffectMemberOutcome::AmbiguousInFlight,
                        failed_capability,
                        member_source: Box::new(self),
                    },
                )
            }
        }
    }
}
