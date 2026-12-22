//! Narrowed domain-rejection closed subsets (`CiphertextSourceStage`, `DefaultHedgedOnlyOperation`, `GrantRequestRefusalReason`, and `UnreadyHealthProbeStatus`) boundary admission and widening/narrowing projections for [`super`].

use crate::declaration::{
    ActiveHealthProbeStatus, GrantRequestAssetDisposition, ResolutionSourceStage,
    ResolutionStageOperationKind,
};

use super::identifiers::impl_closed_identifier;
use super::interface::{
    CiphertextSourceStage, CiphertextSourceStageAdmissionReturn, CiphertextSourceStageReturn,
    DefaultHedgedOnlyOperation, DefaultHedgedOnlyOperationAdmissionReturn,
    DefaultHedgedOnlyOperationReturn, GrantRequestRefusalReason,
    GrantRequestRefusalReasonAdmissionReturn, GrantRequestRefusalReasonReturn,
    ResolutionStageErrorDomain, ResolutionStageErrorValidationError, UnreadyHealthProbeStatus,
    UnreadyHealthProbeStatusAdmissionReturn, UnreadyHealthProbeStatusReturn,
};

impl_closed_identifier!(
    CiphertextSourceStage,
    CiphertextSourceStageAdmissionReturn,
    ResolutionStageErrorDomain::CiphertextSource,
    3,
    [
        (
            LocalCiphertextHeldCredential,
            "local_ciphertext_held_credential",
            1_u8
        ),
        (
            SwarmCiphertextHeldCredential,
            "swarm_ciphertext_held_credential",
            2_u8
        ),
        (
            SwarmCiphertextBoundedWaitGrant,
            "swarm_ciphertext_bounded_wait_grant",
            3_u8
        ),
    ]
);

impl CiphertextSourceStage {
    /// Widens this ciphertext source stage onto its matching [`ResolutionSourceStage`] variant (`PR-07`).
    #[must_use]
    pub const fn into_source_stage(self) -> ResolutionSourceStage {
        match self {
            Self::LocalCiphertextHeldCredential => {
                ResolutionSourceStage::LocalCiphertextHeldCredential
            }
            Self::SwarmCiphertextHeldCredential => {
                ResolutionSourceStage::SwarmCiphertextHeldCredential
            }
            Self::SwarmCiphertextBoundedWaitGrant => {
                ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant
            }
        }
    }

    /// Narrows a ciphertext [`ResolutionSourceStage`] into [`CiphertextSourceStage`], refusing `LocalPlaintextCas` and `IngestSource` (`PR-07`).
    pub const fn try_from_source_stage(
        stage: ResolutionSourceStage,
    ) -> CiphertextSourceStageReturn {
        match stage {
            ResolutionSourceStage::LocalCiphertextHeldCredential => {
                Ok(Self::LocalCiphertextHeldCredential)
            }
            ResolutionSourceStage::SwarmCiphertextHeldCredential => {
                Ok(Self::SwarmCiphertextHeldCredential)
            }
            ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant => {
                Ok(Self::SwarmCiphertextBoundedWaitGrant)
            }
            ResolutionSourceStage::LocalPlaintextCas | ResolutionSourceStage::IngestSource => {
                Err(ResolutionStageErrorValidationError::NonCiphertextSourceStage { stage })
            }
        }
    }
}

impl_closed_identifier!(
    DefaultHedgedOnlyOperation,
    DefaultHedgedOnlyOperationAdmissionReturn,
    ResolutionStageErrorDomain::DefaultHedgedOperation,
    3,
    [
        (
            SynthesizeOutagePackument,
            "synthesize_outage_packument",
            1_u8
        ),
        (
            EnqueueGrantRequestBatch,
            "enqueue_grant_request_batch",
            2_u8
        ),
        (PrefetchSetMatch, "prefetch_set_match", 3_u8),
    ]
);

impl DefaultHedgedOnlyOperation {
    /// Widens this default-hedged-only operation onto its matching [`ResolutionStageOperationKind`] variant (`SI-20`).
    #[must_use]
    pub const fn into_operation_kind(self) -> ResolutionStageOperationKind {
        match self {
            Self::SynthesizeOutagePackument => {
                ResolutionStageOperationKind::SynthesizeOutagePackument
            }
            Self::EnqueueGrantRequestBatch => {
                ResolutionStageOperationKind::EnqueueGrantRequestBatch
            }
            Self::PrefetchSetMatch => ResolutionStageOperationKind::PrefetchSetMatch,
        }
    }

    /// Narrows a cache-only-disallowed [`ResolutionStageOperationKind`] into [`DefaultHedgedOnlyOperation`], refusing `ResolvePackage` and `EvaluateIndependenceHealth` (`SI-20`).
    pub const fn try_from_operation_kind(
        operation_kind: ResolutionStageOperationKind,
    ) -> DefaultHedgedOnlyOperationReturn {
        match operation_kind {
            ResolutionStageOperationKind::SynthesizeOutagePackument => {
                Ok(Self::SynthesizeOutagePackument)
            }
            ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
                Ok(Self::EnqueueGrantRequestBatch)
            }
            ResolutionStageOperationKind::PrefetchSetMatch => Ok(Self::PrefetchSetMatch),
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => Err(
                ResolutionStageErrorValidationError::OperationAdmittedInCacheOnly {
                    operation_kind,
                },
            ),
        }
    }
}

impl_closed_identifier!(
    GrantRequestRefusalReason,
    GrantRequestRefusalReasonAdmissionReturn,
    ResolutionStageErrorDomain::GrantRequestRefusal,
    7,
    [
        (
            QueuedBehindKeyRegistration,
            "queued_behind_key_registration",
            1_u8
        ),
        (
            QueuedInfrastructureUnavailable,
            "queued_infrastructure_unavailable",
            2_u8
        ),
        (SkippedAlreadyHeld, "skipped_already_held", 3_u8),
        (SkippedAbsentFromLedger, "skipped_absent_from_ledger", 4_u8),
        (
            WithdrawnDeadDeploymentRoot,
            "withdrawn_dead_deployment_root",
            5_u8
        ),
        (
            RoutedExplicitPublisherPolicy,
            "routed_explicit_publisher_policy",
            6_u8
        ),
        (
            PricedNoticeOnlyNoTransaction,
            "priced_notice_only_no_transaction",
            7_u8
        ),
    ]
);

impl GrantRequestRefusalReason {
    /// Widens this grant-request refusal reason onto its matching non-emitting [`GrantRequestAssetDisposition`] variant (`PR-10`).
    #[must_use]
    pub const fn into_asset_disposition(self) -> GrantRequestAssetDisposition {
        match self {
            Self::QueuedBehindKeyRegistration => {
                GrantRequestAssetDisposition::QueuedBehindKeyRegistration
            }
            Self::QueuedInfrastructureUnavailable => {
                GrantRequestAssetDisposition::QueuedInfrastructureUnavailable
            }
            Self::SkippedAlreadyHeld => GrantRequestAssetDisposition::SkippedAlreadyHeld,
            Self::SkippedAbsentFromLedger => GrantRequestAssetDisposition::SkippedAbsentFromLedger,
            Self::WithdrawnDeadDeploymentRoot => {
                GrantRequestAssetDisposition::WithdrawnDeadDeploymentRoot
            }
            Self::RoutedExplicitPublisherPolicy => {
                GrantRequestAssetDisposition::RoutedExplicitPublisherPolicy
            }
            Self::PricedNoticeOnlyNoTransaction => {
                GrantRequestAssetDisposition::PricedNoticeOnlyNoTransaction
            }
        }
    }

    /// Narrows a non-emitting [`GrantRequestAssetDisposition`] into [`GrantRequestRefusalReason`], refusing `EligibleBatchedFree` (`PR-10`).
    pub const fn try_from_asset_disposition(
        disposition: GrantRequestAssetDisposition,
    ) -> GrantRequestRefusalReasonReturn {
        match disposition {
            GrantRequestAssetDisposition::EligibleBatchedFree => {
                Err(ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused)
            }
            GrantRequestAssetDisposition::QueuedBehindKeyRegistration => {
                Ok(Self::QueuedBehindKeyRegistration)
            }
            GrantRequestAssetDisposition::QueuedInfrastructureUnavailable => {
                Ok(Self::QueuedInfrastructureUnavailable)
            }
            GrantRequestAssetDisposition::SkippedAlreadyHeld => Ok(Self::SkippedAlreadyHeld),
            GrantRequestAssetDisposition::SkippedAbsentFromLedger => {
                Ok(Self::SkippedAbsentFromLedger)
            }
            GrantRequestAssetDisposition::WithdrawnDeadDeploymentRoot => {
                Ok(Self::WithdrawnDeadDeploymentRoot)
            }
            GrantRequestAssetDisposition::RoutedExplicitPublisherPolicy => {
                Ok(Self::RoutedExplicitPublisherPolicy)
            }
            GrantRequestAssetDisposition::PricedNoticeOnlyNoTransaction => {
                Ok(Self::PricedNoticeOnlyNoTransaction)
            }
        }
    }
}

impl_closed_identifier!(
    UnreadyHealthProbeStatus,
    UnreadyHealthProbeStatusAdmissionReturn,
    ResolutionStageErrorDomain::UnreadyProbeStatus,
    3,
    [
        (EndpointNonfunctional, "endpoint_nonfunctional", 1_u8),
        (ProbeDeadlineExceeded, "probe_deadline_exceeded", 2_u8),
        (SkippedCacheOnlyBypass, "skipped_cache_only_bypass", 3_u8),
    ]
);

impl UnreadyHealthProbeStatus {
    /// Widens this unready status onto its matching non-ready [`ActiveHealthProbeStatus`] variant (`PR-12`, `SI-20`).
    #[must_use]
    pub const fn into_probe_status(self) -> ActiveHealthProbeStatus {
        match self {
            Self::EndpointNonfunctional => ActiveHealthProbeStatus::NotReadyEndpointNonfunctional,
            Self::ProbeDeadlineExceeded => ActiveHealthProbeStatus::NotReadyProbeDeadlineExceeded,
            Self::SkippedCacheOnlyBypass => ActiveHealthProbeStatus::SkippedCacheOnlyBypass,
        }
    }

    /// Narrows a non-ready [`ActiveHealthProbeStatus`] into [`UnreadyHealthProbeStatus`], refusing `ReadyActiveProbePassed` (`PR-12`, `SI-20`).
    pub const fn try_from_probe_status(
        status: ActiveHealthProbeStatus,
    ) -> UnreadyHealthProbeStatusReturn {
        match status {
            ActiveHealthProbeStatus::ReadyActiveProbePassed => {
                Err(ResolutionStageErrorValidationError::ReadyProbeStatusNotAFailure)
            }
            ActiveHealthProbeStatus::NotReadyEndpointNonfunctional => {
                Ok(Self::EndpointNonfunctional)
            }
            ActiveHealthProbeStatus::NotReadyProbeDeadlineExceeded => {
                Ok(Self::ProbeDeadlineExceeded)
            }
            ActiveHealthProbeStatus::SkippedCacheOnlyBypass => Ok(Self::SkippedCacheOnlyBypass),
        }
    }
}
