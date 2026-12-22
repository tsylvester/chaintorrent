//! Policy, mode, operation, source-stage, and status projection methods for closed identifiers.

use super::interface::{
    ActiveHealthProbeStatus, DurableGrantRequestState, GrantRequestAssetDisposition,
    HealthProbeComponent, OutageAliasEvidenceKind, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageFinalityMode,
    ResolutionStageOperationKind, SetMatchStatus,
};

const CACHE_ONLY_SOURCE_SEQUENCE: [ResolutionSourceStage; 2] = [
    ResolutionSourceStage::LocalPlaintextCas,
    ResolutionSourceStage::IngestSource,
];

impl ResolutionOperatingMode {
    /// Returns whether this operating mode permits chain, relayer, or swarm traffic (`SI-20`).
    #[must_use]
    pub const fn permits_chain_relayer_or_swarm_traffic(self) -> bool {
        match self {
            Self::DefaultHedged => true,
            Self::CacheOnly => false,
        }
    }

    /// Returns whether this operating mode creates chain identity or grant requests (`SI-20`).
    #[must_use]
    pub const fn creates_chain_identity_or_requests(self) -> bool {
        match self {
            Self::DefaultHedged => true,
            Self::CacheOnly => false,
        }
    }

    /// Returns the strict canonical source precedence sequence for this operating mode (`PR-03`, `SI-20`).
    #[must_use]
    pub const fn canonical_source_sequence(self) -> &'static [ResolutionSourceStage] {
        match self {
            Self::DefaultHedged => &ResolutionSourceStage::ALL,
            Self::CacheOnly => &CACHE_ONLY_SOURCE_SEQUENCE,
        }
    }
}

impl ResolutionStageOperationKind {
    /// Returns whether this operation is admitted in `mode` (`SI-20`).
    #[must_use]
    pub const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool {
        match mode {
            ResolutionOperatingMode::DefaultHedged => match self {
                Self::ResolvePackage
                | Self::SynthesizeOutagePackument
                | Self::EnqueueGrantRequestBatch
                | Self::PrefetchSetMatch
                | Self::EvaluateIndependenceHealth => true,
            },
            ResolutionOperatingMode::CacheOnly => match self {
                Self::ResolvePackage | Self::EvaluateIndependenceHealth => true,
                Self::SynthesizeOutagePackument
                | Self::EnqueueGrantRequestBatch
                | Self::PrefetchSetMatch => false,
            },
        }
    }

    /// Returns whether this operation performs an irreversible side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ResolvePackage | Self::EnqueueGrantRequestBatch | Self::PrefetchSetMatch => true,
            Self::SynthesizeOutagePackument | Self::EvaluateIndependenceHealth => false,
        }
    }

    /// Returns whether this operation requires lease-lapse reconciliation (`XA-03`).
    #[must_use]
    pub const fn requires_reconciliation_on_lease_lapse(self) -> bool {
        match self {
            Self::EnqueueGrantRequestBatch | Self::PrefetchSetMatch => true,
            Self::ResolvePackage
            | Self::SynthesizeOutagePackument
            | Self::EvaluateIndependenceHealth => false,
        }
    }
}

impl ResolutionSourceStage {
    /// Returns whether this source stage is admitted in `mode` (`PR-03`, `SI-20`).
    #[must_use]
    pub const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool {
        match mode {
            ResolutionOperatingMode::DefaultHedged => match self {
                Self::LocalPlaintextCas
                | Self::LocalCiphertextHeldCredential
                | Self::SwarmCiphertextHeldCredential
                | Self::IngestSource
                | Self::SwarmCiphertextBoundedWaitGrant => true,
            },
            ResolutionOperatingMode::CacheOnly => match self {
                Self::LocalPlaintextCas | Self::IngestSource => true,
                Self::LocalCiphertextHeldCredential
                | Self::SwarmCiphertextHeldCredential
                | Self::SwarmCiphertextBoundedWaitGrant => false,
            },
        }
    }

    /// Returns whether serving from this source stage requires authenticated decryption authorization (`PR-06`, `PR-07`, `PR-08`).
    #[must_use]
    pub const fn requires_decryption_authorization(self) -> bool {
        match self {
            Self::LocalCiphertextHeldCredential
            | Self::SwarmCiphertextHeldCredential
            | Self::SwarmCiphertextBoundedWaitGrant => true,
            Self::LocalPlaintextCas | Self::IngestSource => false,
        }
    }

    /// Returns whether this source stage requires remote network or chain access (`PR-06`).
    #[must_use]
    pub const fn requires_remote_network_or_chain(self) -> bool {
        match self {
            Self::LocalPlaintextCas => false,
            Self::LocalCiphertextHeldCredential
            | Self::SwarmCiphertextHeldCredential
            | Self::IngestSource
            | Self::SwarmCiphertextBoundedWaitGrant => true,
        }
    }

    /// Returns whether this source stage is entered solely when `IngestSource` is unavailable (`PR-03`).
    #[must_use]
    pub const fn requires_ingest_unavailable(self) -> bool {
        match self {
            Self::SwarmCiphertextBoundedWaitGrant => true,
            Self::LocalPlaintextCas
            | Self::LocalCiphertextHeldCredential
            | Self::SwarmCiphertextHeldCredential
            | Self::IngestSource => false,
        }
    }
}

impl ResolutionStageFinalityMode {
    /// Returns whether this finality mode requires finalizer and compensation wiring.
    #[must_use]
    pub const fn requires_finalizer_and_compensation_wiring(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable => false,
        }
    }
}

impl ResolutionInnerFamilySlot {
    /// Returns whether this inner family slot is admitted in `mode` (`SI-20`).
    #[must_use]
    pub const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool {
        match mode {
            ResolutionOperatingMode::DefaultHedged => match self {
                Self::Cas
                | Self::Ingest
                | Self::ConsumptionStage
                | Self::Chain
                | Self::Submission
                | Self::Transport
                | Self::Discovery
                | Self::SeedHost
                | Self::Custody
                | Self::Storage
                | Self::Clock
                | Self::IdempotencyStore => true,
            },
            ResolutionOperatingMode::CacheOnly => match self {
                Self::Cas | Self::Ingest | Self::Storage | Self::Clock => true,
                Self::ConsumptionStage
                | Self::Chain
                | Self::Submission
                | Self::Transport
                | Self::Discovery
                | Self::SeedHost
                | Self::Custody
                | Self::IdempotencyStore => false,
            },
        }
    }
}

impl GrantRequestAssetDisposition {
    /// Returns whether this asset disposition emits an on-chain grant request (`PR-10`).
    #[must_use]
    pub const fn emits_chain_grant_request(self) -> bool {
        match self {
            Self::EligibleBatchedFree => true,
            Self::QueuedBehindKeyRegistration
            | Self::QueuedInfrastructureUnavailable
            | Self::SkippedAlreadyHeld
            | Self::SkippedAbsentFromLedger
            | Self::WithdrawnDeadDeploymentRoot
            | Self::RoutedExplicitPublisherPolicy
            | Self::PricedNoticeOnlyNoTransaction => false,
        }
    }
}

impl DurableGrantRequestState {
    /// Returns `false` across every closed state because an open request confers zero decryption authorization on its own (`LC-12`).
    #[must_use]
    pub const fn confers_authorization_without_entitlement_view(self) -> bool {
        match self {
            Self::Queued
            | Self::Open
            | Self::FulfilledSettled
            | Self::WithdrawnByRequester
            | Self::PolicyRefused => false,
        }
    }
}

impl SetMatchStatus {
    /// Returns whether this status satisfies `PR-11` `SET_MATCH`.
    #[must_use]
    pub const fn satisfies_set_match(self) -> bool {
        match self {
            Self::MatchedHeldDeployment | Self::RefetchedMatchingDeployment => true,
            Self::PendingGrant | Self::MismatchRefetchRequired => false,
        }
    }
}

impl OutageAliasEvidenceKind {
    /// Returns whether client-side evidence unambiguously resolves the outage alias (`PR-09`).
    #[must_use]
    pub const fn resolves_unambiguously(self) -> bool {
        match self {
            Self::SignedStatementMatchingIntegrity | Self::DecryptedTarballIntegrityMatch => true,
            Self::CompetingRootsNoClientEvidence => false,
        }
    }
}

impl HealthProbeComponent {
    /// Returns whether this active readiness probe component is admitted in `mode` (`SI-13`, `SI-20`).
    #[must_use]
    pub const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool {
        match mode {
            ResolutionOperatingMode::DefaultHedged => match self {
                Self::PlaintextCas
                | Self::IngestEndpoint
                | Self::LedgerQuorum
                | Self::SwarmTransport
                | Self::SeedHost
                | Self::KeyCustody
                | Self::IdempotencyStore => true,
            },
            ResolutionOperatingMode::CacheOnly => match self {
                Self::PlaintextCas | Self::IngestEndpoint => true,
                Self::LedgerQuorum
                | Self::SwarmTransport
                | Self::SeedHost
                | Self::KeyCustody
                | Self::IdempotencyStore => false,
            },
        }
    }
}

impl ActiveHealthProbeStatus {
    /// Returns whether this active end-to-end probe outcome confirms readiness (`SI-13`).
    #[must_use]
    pub const fn is_ready(self) -> bool {
        match self {
            Self::ReadyActiveProbePassed => true,
            Self::NotReadyEndpointNonfunctional
            | Self::NotReadyProbeDeadlineExceeded
            | Self::SkippedCacheOnlyBypass => false,
        }
    }
}
