//! Closed-set `ALL` arrays, canonical spellings, wire codes, and boundary admissions for forbidden settings, protocol-fixed fields, document versions, limit modes, and bound field kinds in [`super`].

use super::identifiers_core::{admit_by_name, admit_by_wire_code};
use super::interface_constants::SettingsDeclarationError;
use super::interface_identifiers::{
    BandwidthLimitMode, BandwidthLimitModeAdmissionReturn, ForbiddenSettingKind,
    ForbiddenSettingKindAdmissionReturn, IdleCpuLimitMode, IdleCpuLimitModeAdmissionReturn,
    ProtocolFixedFieldKind, ProtocolFixedFieldKindAdmissionReturn, SettingsBoundFieldKind,
    SettingsBoundFieldKindAdmissionReturn, SettingsDeclarationDomain, SettingsDocumentVersion,
    SettingsDocumentVersionAdmissionReturn,
};

impl ForbiddenSettingKind {
    /// All `14` closed [`ForbiddenSettingKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 14] = [
        Self::SkipPerAttemptQuorumView,
        Self::WeakenDeploymentFreshnessBound,
        Self::PersistDecryptCapableMaterial,
        Self::DisableHardZeroization,
        Self::ServeUnverifiedCiphertextPlaintext,
        Self::PublishConfidentialPaidCatalogOnBase,
        Self::PermitNonDeliveryOrEnvelopelessTransition,
        Self::LocalDeploymentIdChoiceOrReuse,
        Self::EnableClassicalOnlyEcdhe,
        Self::EnableKyberDraftTls,
        Self::EnableZeroRttReplay,
        Self::ReuseCompositeComponentKey,
        Self::ApplyOuterFiatShamirParallelRepetition,
        Self::KeyReplayProtectionOnSignatureBytes,
    ];

    /// Returns the canonical lowercase snake-case spelling for this forbidden setting.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SkipPerAttemptQuorumView => "skip_per_attempt_quorum_view",
            Self::WeakenDeploymentFreshnessBound => "weaken_deployment_freshness_bound",
            Self::PersistDecryptCapableMaterial => "persist_decrypt_capable_material",
            Self::DisableHardZeroization => "disable_hard_zeroization",
            Self::ServeUnverifiedCiphertextPlaintext => "serve_unverified_ciphertext_plaintext",
            Self::PublishConfidentialPaidCatalogOnBase => {
                "publish_confidential_paid_catalog_on_base"
            }
            Self::PermitNonDeliveryOrEnvelopelessTransition => {
                "permit_non_delivery_or_envelopeless_transition"
            }
            Self::LocalDeploymentIdChoiceOrReuse => "local_deployment_id_choice_or_reuse",
            Self::EnableClassicalOnlyEcdhe => "enable_classical_only_ecdhe",
            Self::EnableKyberDraftTls => "enable_kyber_draft_tls",
            Self::EnableZeroRttReplay => "enable_zero_rtt_replay",
            Self::ReuseCompositeComponentKey => "reuse_composite_component_key",
            Self::ApplyOuterFiatShamirParallelRepetition => {
                "apply_outer_fiat_shamir_parallel_repetition"
            }
            Self::KeyReplayProtectionOnSignatureBytes => "key_replay_protection_on_signature_bytes",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=14_u8`) for this forbidden setting.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SkipPerAttemptQuorumView => 1_u8,
            Self::WeakenDeploymentFreshnessBound => 2_u8,
            Self::PersistDecryptCapableMaterial => 3_u8,
            Self::DisableHardZeroization => 4_u8,
            Self::ServeUnverifiedCiphertextPlaintext => 5_u8,
            Self::PublishConfidentialPaidCatalogOnBase => 6_u8,
            Self::PermitNonDeliveryOrEnvelopelessTransition => 7_u8,
            Self::LocalDeploymentIdChoiceOrReuse => 8_u8,
            Self::EnableClassicalOnlyEcdhe => 9_u8,
            Self::EnableKyberDraftTls => 10_u8,
            Self::EnableZeroRttReplay => 11_u8,
            Self::ReuseCompositeComponentKey => 12_u8,
            Self::ApplyOuterFiatShamirParallelRepetition => 13_u8,
            Self::KeyReplayProtectionOnSignatureBytes => 14_u8,
        }
    }

    /// Admits canonical boundary text into [`ForbiddenSettingKind`].
    pub fn try_from_name(name: &str) -> ForbiddenSettingKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ForbiddenSetting,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ForbiddenSettingKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ForbiddenSettingKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ForbiddenSetting,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ForbiddenSettingKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ForbiddenSettingKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ForbiddenSettingKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ForbiddenSettingKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ProtocolFixedFieldKind {
    /// All `7` closed [`ProtocolFixedFieldKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::PieceGroupSize,
        Self::PayloadCipherIv,
        Self::TauSoftFreshnessWindow,
        Self::TauWalletFreshnessWindow,
        Self::DeploymentMinSettlementTier,
        Self::RegistryDeploymentId,
        Self::CompatibilitySuite,
    ];

    /// Returns the canonical lowercase snake-case spelling for this protocol-fixed field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PieceGroupSize => "piece_group_size",
            Self::PayloadCipherIv => "payload_cipher_iv",
            Self::TauSoftFreshnessWindow => "tau_soft_freshness_window",
            Self::TauWalletFreshnessWindow => "tau_wallet_freshness_window",
            Self::DeploymentMinSettlementTier => "deployment_min_settlement_tier",
            Self::RegistryDeploymentId => "registry_deployment_id",
            Self::CompatibilitySuite => "compatibility_suite",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=7_u8`) for this protocol-fixed field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PieceGroupSize => 1_u8,
            Self::PayloadCipherIv => 2_u8,
            Self::TauSoftFreshnessWindow => 3_u8,
            Self::TauWalletFreshnessWindow => 4_u8,
            Self::DeploymentMinSettlementTier => 5_u8,
            Self::RegistryDeploymentId => 6_u8,
            Self::CompatibilitySuite => 7_u8,
        }
    }

    /// Admits canonical boundary text into [`ProtocolFixedFieldKind`].
    pub fn try_from_name(name: &str) -> ProtocolFixedFieldKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ProtocolFixedField,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ProtocolFixedFieldKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ProtocolFixedFieldKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ProtocolFixedField,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ProtocolFixedFieldKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ProtocolFixedFieldKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ProtocolFixedFieldKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ProtocolFixedFieldKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsDocumentVersion {
    /// All `1` closed [`SettingsDocumentVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this document version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8`) for this document version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsDocumentVersion`].
    pub fn try_from_name(name: &str) -> SettingsDocumentVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::DocumentVersion,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingsDocumentVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDocumentVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::DocumentVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingsDocumentVersion {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingsDocumentVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDocumentVersion {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingsDocumentVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BandwidthLimitMode {
    /// All `2` closed [`BandwidthLimitMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Unlimited, Self::BoundedBytesPerSecond];

    /// Returns the canonical lowercase snake-case spelling for this bandwidth limit mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
            Self::BoundedBytesPerSecond => "bounded_bytes_per_second",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=2_u8`) for this bandwidth limit mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unlimited => 1_u8,
            Self::BoundedBytesPerSecond => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`BandwidthLimitMode`].
    pub fn try_from_name(name: &str) -> BandwidthLimitModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::BandwidthLimitMode,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`BandwidthLimitMode`].
    pub fn try_from_wire_code(wire_code: u8) -> BandwidthLimitModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::BandwidthLimitMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BandwidthLimitMode {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> BandwidthLimitModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BandwidthLimitMode {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> BandwidthLimitModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdleCpuLimitMode {
    /// All `2` closed [`IdleCpuLimitMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Unlimited, Self::BoundedPercent];

    /// Returns the canonical lowercase snake-case spelling for this idle-CPU limit mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
            Self::BoundedPercent => "bounded_percent",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=2_u8`) for this idle-CPU limit mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unlimited => 1_u8,
            Self::BoundedPercent => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`IdleCpuLimitMode`].
    pub fn try_from_name(name: &str) -> IdleCpuLimitModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::IdleCpuLimitMode,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`IdleCpuLimitMode`].
    pub fn try_from_wire_code(wire_code: u8) -> IdleCpuLimitModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::IdleCpuLimitMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IdleCpuLimitMode {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> IdleCpuLimitModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdleCpuLimitMode {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> IdleCpuLimitModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsBoundFieldKind {
    /// All `19` closed [`SettingsBoundFieldKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 19] = [
        Self::BandwidthBytesPerSecond,
        Self::IdleCpuPercent,
        Self::LoopbackPort,
        Self::QuorumEndpointCount,
        Self::HedgedStageDelayMillis,
        Self::HedgedSourceDeadlineMillis,
        Self::HedgedStageFiveGrantWaitMillis,
        Self::MaxPeerConnections,
        Self::MaxPeersPerSwarm,
        Self::WorkerPoolThreads,
        Self::MaxConcurrentJobs,
        Self::PreParseSettingsDocumentBytes,
        Self::PreParseIpcFrameBytes,
        Self::PreParseLoopbackRequestBytes,
        Self::AdapterDeadlineMillis,
        Self::AdapterRetryAttempts,
        Self::AdapterRetryBackoffMillis,
        Self::ShutdownDrainDeadlineMillis,
        Self::MetricsRetentionHours,
    ];

    /// Returns the canonical lowercase snake-case spelling for this bounded field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BandwidthBytesPerSecond => "bandwidth_bytes_per_second",
            Self::IdleCpuPercent => "idle_cpu_percent",
            Self::LoopbackPort => "loopback_port",
            Self::QuorumEndpointCount => "quorum_endpoint_count",
            Self::HedgedStageDelayMillis => "hedged_stage_delay_millis",
            Self::HedgedSourceDeadlineMillis => "hedged_source_deadline_millis",
            Self::HedgedStageFiveGrantWaitMillis => "hedged_stage_five_grant_wait_millis",
            Self::MaxPeerConnections => "max_peer_connections",
            Self::MaxPeersPerSwarm => "max_peers_per_swarm",
            Self::WorkerPoolThreads => "worker_pool_threads",
            Self::MaxConcurrentJobs => "max_concurrent_jobs",
            Self::PreParseSettingsDocumentBytes => "pre_parse_settings_document_bytes",
            Self::PreParseIpcFrameBytes => "pre_parse_ipc_frame_bytes",
            Self::PreParseLoopbackRequestBytes => "pre_parse_loopback_request_bytes",
            Self::AdapterDeadlineMillis => "adapter_deadline_millis",
            Self::AdapterRetryAttempts => "adapter_retry_attempts",
            Self::AdapterRetryBackoffMillis => "adapter_retry_backoff_millis",
            Self::ShutdownDrainDeadlineMillis => "shutdown_drain_deadline_millis",
            Self::MetricsRetentionHours => "metrics_retention_hours",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=19_u8`) for this bounded field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BandwidthBytesPerSecond => 1_u8,
            Self::IdleCpuPercent => 2_u8,
            Self::LoopbackPort => 3_u8,
            Self::QuorumEndpointCount => 4_u8,
            Self::HedgedStageDelayMillis => 5_u8,
            Self::HedgedSourceDeadlineMillis => 6_u8,
            Self::HedgedStageFiveGrantWaitMillis => 7_u8,
            Self::MaxPeerConnections => 8_u8,
            Self::MaxPeersPerSwarm => 9_u8,
            Self::WorkerPoolThreads => 10_u8,
            Self::MaxConcurrentJobs => 11_u8,
            Self::PreParseSettingsDocumentBytes => 12_u8,
            Self::PreParseIpcFrameBytes => 13_u8,
            Self::PreParseLoopbackRequestBytes => 14_u8,
            Self::AdapterDeadlineMillis => 15_u8,
            Self::AdapterRetryAttempts => 16_u8,
            Self::AdapterRetryBackoffMillis => 17_u8,
            Self::ShutdownDrainDeadlineMillis => 18_u8,
            Self::MetricsRetentionHours => 19_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsBoundFieldKind`].
    pub fn try_from_name(name: &str) -> SettingsBoundFieldKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::BoundField,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingsBoundFieldKind`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsBoundFieldKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::BoundField,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingsBoundFieldKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingsBoundFieldKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsBoundFieldKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingsBoundFieldKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
