//! Disposition, capability, recovery-action, family-refusal conversion, and secret-free `Display` implementations for [`super::HedgedResolutionProtocolRefusal`].

use std::fmt::{Display, Formatter};

use resolution_stage_port::declaration::{
    IndependencePendingReason, PrefetchDeferralConstraint, ResolutionOperatingMode,
    ResolutionSourceStage,
};
use resolution_stage_port::error::{
    GrantRequestRefusalReason, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageRefusalDetail,
};

use super::interface::HedgedResolutionProtocolRefusal;

impl HedgedResolutionProtocolRefusal {
    /// Classifies this concrete protocol refusal into its concrete-independent [`ResolutionStageDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ResolutionStageDisposition {
        match self {
            Self::SourceExhausted(_)
            | Self::HealthProbeUnready { .. }
            | Self::LeaseFencingConflict { .. } => ResolutionStageDisposition::PreEffectFailure,
            Self::CompetingAliasRoots(_)
            | Self::SetMatchMismatch(_)
            | Self::CiphertextAuthorizationRequired { .. }
            | Self::PlaintextCasIsolationViolation { .. }
            | Self::PlaintextIntegrityMismatch { .. }
            | Self::GrantRequestAssetRefused { .. }
            | Self::DeadDeploymentRootDetected { .. }
            | Self::PrefetchDeferred { .. }
            | Self::IndependenceIncomplete { .. }
            | Self::CacheOnlyModeViolation { .. } => ResolutionStageDisposition::ValueRefusal,
        }
    }

    /// Classifies this concrete protocol refusal into its concrete-independent [`ResolutionFailedCapability`].
    #[must_use]
    pub const fn failed_capability(&self) -> ResolutionFailedCapability {
        match self {
            Self::SourceExhausted(_) | Self::DeadDeploymentRootDetected { .. } => {
                ResolutionFailedCapability::HedgedSourceResolution
            }
            Self::CompetingAliasRoots(_) => ResolutionFailedCapability::OutagePackumentSynthesis,
            Self::SetMatchMismatch(_) => ResolutionFailedCapability::SetMatchPrefetch,
            Self::CiphertextAuthorizationRequired { .. } => {
                ResolutionFailedCapability::CiphertextAuthorization
            }
            Self::PlaintextCasIsolationViolation { .. } => {
                ResolutionFailedCapability::PlaintextCasLookup
            }
            Self::PlaintextIntegrityMismatch { source_stage, .. } => match source_stage {
                ResolutionSourceStage::LocalPlaintextCas => {
                    ResolutionFailedCapability::PlaintextCasLookup
                }
                ResolutionSourceStage::IngestSource => {
                    ResolutionFailedCapability::UpstreamIngestServe
                }
                ResolutionSourceStage::LocalCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant => {
                    ResolutionFailedCapability::HedgedSourceResolution
                }
            },
            Self::GrantRequestAssetRefused { .. } => {
                ResolutionFailedCapability::GrantRequestBatching
            }
            Self::PrefetchDeferred { constraint, .. } => match constraint {
                PrefetchDeferralConstraint::CacheOnlyBypass => {
                    ResolutionFailedCapability::CacheOnlyIsolation
                }
                PrefetchDeferralConstraint::BandwidthLimit
                | PrefetchDeferralConstraint::MeteredNetwork
                | PrefetchDeferralConstraint::BatteryPower
                | PrefetchDeferralConstraint::CiphertextStoreQuota
                | PrefetchDeferralConstraint::ConsentDisabled => {
                    ResolutionFailedCapability::SetMatchPrefetch
                }
            },
            Self::IndependenceIncomplete { .. } | Self::HealthProbeUnready { .. } => {
                ResolutionFailedCapability::IndependenceHealthProbe
            }
            Self::CacheOnlyModeViolation { .. } => ResolutionFailedCapability::CacheOnlyIsolation,
            Self::LeaseFencingConflict { .. } => ResolutionFailedCapability::FamilyDispatch,
        }
    }

    /// Projects this concrete protocol refusal onto its concrete-independent bypass-free [`ResolutionRecoveryAction`].
    #[must_use]
    pub fn recovery_action(&self) -> ResolutionRecoveryAction {
        match self {
            Self::SourceExhausted(report) => match report.operating_mode() {
                ResolutionOperatingMode::DefaultHedged => {
                    ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition
                }
                ResolutionOperatingMode::CacheOnly => {
                    ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode
                }
            },
            Self::CompetingAliasRoots(_) => {
                ResolutionRecoveryAction::SupplyClientIntegrityEvidenceForAlias
            }
            Self::SetMatchMismatch(_) => {
                ResolutionRecoveryAction::RefetchMatchingParameterSetDeployment
            }
            Self::CiphertextAuthorizationRequired { .. } => {
                ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow
            }
            Self::PlaintextCasIsolationViolation { .. } => {
                ResolutionRecoveryAction::VerifyPlaintextCasLocally
            }
            Self::PlaintextIntegrityMismatch { source_stage, .. } => match source_stage {
                ResolutionSourceStage::LocalPlaintextCas => {
                    ResolutionRecoveryAction::VerifyPlaintextCasLocally
                }
                ResolutionSourceStage::IngestSource => {
                    ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking
                }
                ResolutionSourceStage::LocalCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant => {
                    ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow
                }
            },
            Self::GrantRequestAssetRefused { reason, .. } => match reason {
                GrantRequestRefusalReason::PricedNoticeOnlyNoTransaction => {
                    ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly
                }
                GrantRequestRefusalReason::QueuedBehindKeyRegistration
                | GrantRequestRefusalReason::QueuedInfrastructureUnavailable => {
                    ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability
                }
                GrantRequestRefusalReason::SkippedAlreadyHeld
                | GrantRequestRefusalReason::SkippedAbsentFromLedger
                | GrantRequestRefusalReason::WithdrawnDeadDeploymentRoot
                | GrantRequestRefusalReason::RoutedExplicitPublisherPolicy => {
                    ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate
                }
            },
            Self::DeadDeploymentRootDetected { .. } => {
                ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking
            }
            Self::PrefetchDeferred { constraint, .. } => match constraint {
                PrefetchDeferralConstraint::CacheOnlyBypass => {
                    ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode
                }
                PrefetchDeferralConstraint::BandwidthLimit
                | PrefetchDeferralConstraint::MeteredNetwork
                | PrefetchDeferralConstraint::BatteryPower
                | PrefetchDeferralConstraint::CiphertextStoreQuota
                | PrefetchDeferralConstraint::ConsentDisabled => {
                    ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater
                }
            },
            Self::IndependenceIncomplete { pending_reason, .. } => match pending_reason {
                IndependencePendingReason::PricedNoticeOnly => {
                    ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly
                }
                IndependencePendingReason::SetMatchRefetchPending => {
                    ResolutionRecoveryAction::RefetchMatchingParameterSetDeployment
                }
                IndependencePendingReason::ChainUnavailable
                | IndependencePendingReason::RelayerUnavailable
                | IndependencePendingReason::KeyRegistrationPending => {
                    ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability
                }
                IndependencePendingReason::NoHolder
                | IndependencePendingReason::Quota
                | IndependencePendingReason::Metered
                | IndependencePendingReason::Battery
                | IndependencePendingReason::Budget
                | IndependencePendingReason::Policy
                | IndependencePendingReason::DeploymentDead
                | IndependencePendingReason::PlaintextNotCached
                | IndependencePendingReason::CiphertextNotPrefetched
                | IndependencePendingReason::CredentialNotLoaded => {
                    ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater
                }
            },
            Self::HealthProbeUnready { .. } | Self::CacheOnlyModeViolation { .. } => {
                ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode
            }
            Self::LeaseFencingConflict { .. } => {
                ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect
            }
        }
    }

    /// Converts this concrete protocol refusal 1-to-1 into its family-level [`ResolutionStageRefusalDetail`].
    #[must_use]
    pub fn into_family_refusal_detail(self) -> ResolutionStageRefusalDetail {
        match self {
            Self::SourceExhausted(report) => {
                ResolutionStageRefusalDetail::AllSourcesExhausted { report: *report }
            }
            Self::CompetingAliasRoots(report) => {
                ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved { report: *report }
            }
            Self::SetMatchMismatch(report) => {
                ResolutionStageRefusalDetail::SetMatchDeploymentMismatch { report: *report }
            }
            Self::CiphertextAuthorizationRequired {
                asset_root,
                source_stage,
            } => ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
                asset_root,
                source_stage,
            },
            Self::PlaintextCasIsolationViolation { asset_root } => {
                ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { asset_root }
            }
            Self::PlaintextIntegrityMismatch {
                asset_root,
                source_stage,
            } => ResolutionStageRefusalDetail::PlaintextIntegrityMismatch {
                asset_root,
                source_stage,
            },
            Self::GrantRequestAssetRefused { asset_root, reason } => {
                ResolutionStageRefusalDetail::GrantRequestAssetRefused { asset_root, reason }
            }
            Self::DeadDeploymentRootDetected {
                asset_root,
                deployment_id,
            } => ResolutionStageRefusalDetail::DeadDeploymentRootDetected {
                asset_root,
                deployment_id,
            },
            Self::PrefetchDeferred {
                asset_root,
                constraint,
            } => ResolutionStageRefusalDetail::PrefetchDeferredByConstraint {
                asset_root,
                constraint,
            },
            Self::IndependenceIncomplete {
                asset_root,
                pending_reason,
            } => ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete {
                asset_root,
                pending_reason,
            },
            Self::HealthProbeUnready { component, status } => {
                ResolutionStageRefusalDetail::HealthProbeComponentUnready { component, status }
            }
            Self::CacheOnlyModeViolation {
                forbidden_operation,
            } => ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                forbidden_operation,
            },
            Self::LeaseFencingConflict { .. } => ResolutionStageRefusalDetail::LiveLeaseConflict,
        }
    }
}

impl Display for HedgedResolutionProtocolRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let disposition = self.disposition().name();
        let capability = self.failed_capability().name();
        let recovery = self.recovery_action().name();
        match self {
            Self::SourceExhausted(report) => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): all sources exhausted in mode {} at stage {}",
                report.operating_mode().name(),
                report.last_attempted_stage().name()
            ),
            Self::CompetingAliasRoots(report) => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): {} competing alias roots unresolved",
                report.count()
            ),
            Self::SetMatchMismatch(_) => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): held deployment parameter set mismatched granted parameter set"
            ),
            Self::CiphertextAuthorizationRequired { source_stage, .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): ciphertext authorization required for stage {}",
                source_stage.name()
            ),
            Self::PlaintextCasIsolationViolation { .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): plaintext CAS isolation violation"
            ),
            Self::PlaintextIntegrityMismatch { source_stage, .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): plaintext integrity mismatch from stage {}",
                source_stage.name()
            ),
            Self::GrantRequestAssetRefused { reason, .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): grant request asset refused ({})",
                reason.name()
            ),
            Self::DeadDeploymentRootDetected { .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): dead deployment root detected"
            ),
            Self::PrefetchDeferred { constraint, .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): prefetch deferred by {}",
                constraint.name()
            ),
            Self::IndependenceIncomplete { pending_reason, .. } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): independence incomplete ({})",
                pending_reason.name()
            ),
            Self::HealthProbeUnready { component, status } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): health probe component {} unready ({})",
                component.name(),
                status.name()
            ),
            Self::CacheOnlyModeViolation {
                forbidden_operation,
            } => write!(
                f,
                "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): cache-only mode forbids {}",
                forbidden_operation.name()
            ),
            Self::LeaseFencingConflict {
                idempotency_key,
                active_fencing_token,
            } => match active_fencing_token {
                Some(token) => write!(
                    f,
                    "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): lease fencing conflict on scope {} (active_fencing_token={token})",
                    idempotency_key.execution_scope_kind().name()
                ),
                None => write!(
                    f,
                    "hedged resolution protocol refusal ({disposition}, {capability}, {recovery}): lease fencing conflict on scope {} (active_fencing_token=none)",
                    idempotency_key.execution_scope_kind().name()
                ),
            },
        }
    }
}
