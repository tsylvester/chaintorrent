//! Closed-set identifier tables, canonical spellings, recovery predicates, and validated `StageId`/`SlotName` implementations for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    ConfigurationSectionKind, ErrorPrimitiveValidationError, MAX_SLOT_NAME_BYTE_LENGTH,
    MAX_STAGE_ID_BYTE_LENGTH, MissingCompensableHandlerKind, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, OrchestratorFamilyIdentifierReturn, OrchestratorRecoveryAction,
    RecoveredInputOrigin, ServiceDeclarationRefusalKind, SlotName, SlotNameConstructorParams,
    SlotNameReturn, StageFinalityMode, StageId, StageIdConstructorParams, StageIdReturn,
};

impl OrchestratorFamilyIdentifier {
    /// All `46` admitted upstream Ring 2a family port identifiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 46] = [
        Self::ArtifactVerifier,
        Self::AtRestCipher,
        Self::Cas,
        Self::Chain,
        Self::ChainForms,
        Self::Cipher,
        Self::ClaimStage,
        Self::ClaimVerifier,
        Self::Clock,
        Self::ConsumptionStage,
        Self::CredentialStore,
        Self::Custody,
        Self::DeliveryStage,
        Self::Discovery,
        Self::Entropy,
        Self::Envelope,
        Self::Filesystem,
        Self::Firewall,
        Self::FirstFinderStage,
        Self::Hashing,
        Self::IdempotencyStore,
        Self::Identity,
        Self::IdentityStage,
        Self::Ingest,
        Self::InstallStage,
        Self::Ipc,
        Self::Kdf,
        Self::Kem,
        Self::Lifecycle,
        Self::OperatorEscalation,
        Self::PackageHost,
        Self::PairingStage,
        Self::Payment,
        Self::PlatformPaths,
        Self::Proof,
        Self::PublishStage,
        Self::PublisherProof,
        Self::Redirect,
        Self::ResolutionStage,
        Self::SeedHost,
        Self::SidecarStage,
        Self::Signature,
        Self::Storage,
        Self::Submission,
        Self::Transport,
        Self::Wallet,
    ];

    /// Returns the canonical lowercase snake-case port stem spelling for this family identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ArtifactVerifier => "artifact_verifier",
            Self::AtRestCipher => "at_rest_cipher",
            Self::Cas => "cas",
            Self::Chain => "chain",
            Self::ChainForms => "chain_forms",
            Self::Cipher => "cipher",
            Self::ClaimStage => "claim_stage",
            Self::ClaimVerifier => "claim_verifier",
            Self::Clock => "clock",
            Self::ConsumptionStage => "consumption_stage",
            Self::CredentialStore => "credential_store",
            Self::Custody => "custody",
            Self::DeliveryStage => "delivery_stage",
            Self::Discovery => "discovery",
            Self::Entropy => "entropy",
            Self::Envelope => "envelope",
            Self::Filesystem => "filesystem",
            Self::Firewall => "firewall",
            Self::FirstFinderStage => "first_finder_stage",
            Self::Hashing => "hashing",
            Self::IdempotencyStore => "idempotency_store",
            Self::Identity => "identity",
            Self::IdentityStage => "identity_stage",
            Self::Ingest => "ingest",
            Self::InstallStage => "install_stage",
            Self::Ipc => "ipc",
            Self::Kdf => "kdf",
            Self::Kem => "kem",
            Self::Lifecycle => "lifecycle",
            Self::OperatorEscalation => "operator_escalation",
            Self::PackageHost => "package_host",
            Self::PairingStage => "pairing_stage",
            Self::Payment => "payment",
            Self::PlatformPaths => "platform_paths",
            Self::Proof => "proof",
            Self::PublishStage => "publish_stage",
            Self::PublisherProof => "publisher_proof",
            Self::Redirect => "redirect",
            Self::ResolutionStage => "resolution_stage",
            Self::SeedHost => "seed_host",
            Self::SidecarStage => "sidecar_stage",
            Self::Signature => "signature",
            Self::Storage => "storage",
            Self::Submission => "submission",
            Self::Transport => "transport",
            Self::Wallet => "wallet",
        }
    }

    /// Admits a canonical lowercase snake-case family spelling at an untrusted intake boundary.
    pub fn try_from_name(name: &str) -> OrchestratorFamilyIdentifierReturn {
        match name {
            "artifact_verifier" => Ok(Self::ArtifactVerifier),
            "at_rest_cipher" => Ok(Self::AtRestCipher),
            "cas" => Ok(Self::Cas),
            "chain" => Ok(Self::Chain),
            "chain_forms" => Ok(Self::ChainForms),
            "cipher" => Ok(Self::Cipher),
            "claim_stage" => Ok(Self::ClaimStage),
            "claim_verifier" => Ok(Self::ClaimVerifier),
            "clock" => Ok(Self::Clock),
            "consumption_stage" => Ok(Self::ConsumptionStage),
            "credential_store" => Ok(Self::CredentialStore),
            "custody" => Ok(Self::Custody),
            "delivery_stage" => Ok(Self::DeliveryStage),
            "discovery" => Ok(Self::Discovery),
            "entropy" => Ok(Self::Entropy),
            "envelope" => Ok(Self::Envelope),
            "filesystem" => Ok(Self::Filesystem),
            "firewall" => Ok(Self::Firewall),
            "first_finder_stage" => Ok(Self::FirstFinderStage),
            "hashing" => Ok(Self::Hashing),
            "idempotency_store" => Ok(Self::IdempotencyStore),
            "identity" => Ok(Self::Identity),
            "identity_stage" => Ok(Self::IdentityStage),
            "ingest" => Ok(Self::Ingest),
            "install_stage" => Ok(Self::InstallStage),
            "ipc" => Ok(Self::Ipc),
            "kdf" => Ok(Self::Kdf),
            "kem" => Ok(Self::Kem),
            "lifecycle" => Ok(Self::Lifecycle),
            "operator_escalation" => Ok(Self::OperatorEscalation),
            "package_host" => Ok(Self::PackageHost),
            "pairing_stage" => Ok(Self::PairingStage),
            "payment" => Ok(Self::Payment),
            "platform_paths" => Ok(Self::PlatformPaths),
            "proof" => Ok(Self::Proof),
            "publish_stage" => Ok(Self::PublishStage),
            "publisher_proof" => Ok(Self::PublisherProof),
            "redirect" => Ok(Self::Redirect),
            "resolution_stage" => Ok(Self::ResolutionStage),
            "seed_host" => Ok(Self::SeedHost),
            "sidecar_stage" => Ok(Self::SidecarStage),
            "signature" => Ok(Self::Signature),
            "storage" => Ok(Self::Storage),
            "submission" => Ok(Self::Submission),
            "transport" => Ok(Self::Transport),
            "wallet" => Ok(Self::Wallet),
            _ => Err(ErrorPrimitiveValidationError::UnknownFamilySpelling {
                actual_byte_length: name.len(),
            }),
        }
    }
}

impl OrchestratorRecoveryAction {
    /// All `8` closed safe non-bypass recovery actions in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::FixPlanDocumentAndRetry,
        Self::CorrectMemberSettingsAndRetry,
        Self::RestoreServiceReachabilityAndRetry,
        Self::ResolveIncompatibleCompositionAndRetry,
        Self::InspectTriggeringStageAndRetryWithRecoveredInputs,
        Self::InspectObservedSettlementOutcome,
        Self::AwaitLapsedLeaseReconciliation,
        Self::EscalateToOperatorForReconciliation,
    ];

    /// Returns the canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixPlanDocumentAndRetry => "fix_plan_document_and_retry",
            Self::CorrectMemberSettingsAndRetry => "correct_member_settings_and_retry",
            Self::RestoreServiceReachabilityAndRetry => "restore_service_reachability_and_retry",
            Self::ResolveIncompatibleCompositionAndRetry => {
                "resolve_incompatible_composition_and_retry"
            }
            Self::InspectTriggeringStageAndRetryWithRecoveredInputs => {
                "inspect_triggering_stage_and_retry_with_recovered_inputs"
            }
            Self::InspectObservedSettlementOutcome => "inspect_observed_settlement_outcome",
            Self::AwaitLapsedLeaseReconciliation => "await_lapsed_lease_reconciliation",
            Self::EscalateToOperatorForReconciliation => "escalate_to_operator_for_reconciliation",
        }
    }
}

impl OrchestratorFailureDisposition {
    /// All `5` closed runtime failure dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
        Self::ReplayedFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
            Self::ReplayedFailure => "replayed_failure",
        }
    }

    /// Returns `true` iff this disposition permits recovering unconsumed single-use inputs from the triggering stage.
    #[must_use]
    pub const fn admits_triggering_stage_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure
            | Self::AmbiguousInFlightFailure
            | Self::ReplayedFailure => false,
        }
    }

    /// Returns `true` iff this disposition forbids returning any single-use inputs across the entire DAG.
    #[must_use]
    pub const fn forbids_all_single_use_recovery(self) -> bool {
        match self {
            Self::ReplayedFailure => true,
            Self::ValueRefusal
            | Self::PreEffectFailure
            | Self::SettledPostEffectFailure
            | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl RecoveredInputOrigin {
    /// All `2` closed recovered-input origin classifications in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::TriggeringStage, Self::UnexecutedDownstreamStage];

    /// Returns the canonical lowercase snake-case spelling for this recovered-input origin.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TriggeringStage => "triggering_stage",
            Self::UnexecutedDownstreamStage => "unexecuted_downstream_stage",
        }
    }
}

impl StageFinalityMode {
    /// All `3` closed stage finality classifications in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Resumable, Self::Terminal];

    /// Returns the canonical lowercase snake-case spelling for this stage finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
            Self::Terminal => "terminal",
        }
    }
}

impl ConfigurationSectionKind {
    /// All `8` closed plan-document section classifications in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::RootObject,
        Self::SchemaVersion,
        Self::Stages,
        Self::StageEntry,
        Self::StageParameters,
        Self::Edges,
        Self::EdgeEntry,
        Self::MemberSettings,
    ];

    /// Returns the canonical lowercase snake-case spelling for this configuration section kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootObject => "root_object",
            Self::SchemaVersion => "schema_version",
            Self::Stages => "stages",
            Self::StageEntry => "stage_entry",
            Self::StageParameters => "stage_parameters",
            Self::Edges => "edges",
            Self::EdgeEntry => "edge_entry",
            Self::MemberSettings => "member_settings",
        }
    }
}

impl ServiceDeclarationRefusalKind {
    /// All `4` closed pre-fold service-declaration refusal kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ReadSessionFailed,
        Self::CapabilityReadFailed,
        Self::DeclarationUnavailable,
        Self::MissingServiceDeclaration,
    ];

    /// Returns the canonical lowercase snake-case spelling for this service-declaration refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadSessionFailed => "read_session_failed",
            Self::CapabilityReadFailed => "capability_read_failed",
            Self::DeclarationUnavailable => "declaration_unavailable",
            Self::MissingServiceDeclaration => "missing_service_declaration",
        }
    }
}

impl MissingCompensableHandlerKind {
    /// All `3` closed missing compensable-handler classifications in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::Compensation,
        Self::Finalizer,
        Self::CompensationAndFinalizer,
    ];

    /// Returns the canonical lowercase snake-case spelling for this missing compensable-handler kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensation => "compensation",
            Self::Finalizer => "finalizer",
            Self::CompensationAndFinalizer => "compensation_and_finalizer",
        }
    }
}

impl StageId {
    /// Validates and constructs a bounded [`StageId`] (`1..=MAX_STAGE_ID_BYTE_LENGTH`, `[a-z][a-z0-9_-]*`).
    pub fn try_new(params: StageIdConstructorParams) -> StageIdReturn {
        if params.raw.is_empty() {
            return Err(ErrorPrimitiveValidationError::EmptyStageId);
        }
        if params.raw.len() > MAX_STAGE_ID_BYTE_LENGTH {
            return Err(ErrorPrimitiveValidationError::StageIdExceedsMaximum {
                actual_byte_length: params.raw.len(),
                max_byte_length: MAX_STAGE_ID_BYTE_LENGTH,
            });
        }
        let mut bytes = params.raw.bytes().enumerate();
        if let Some((_, first)) = bytes.next()
            && !first.is_ascii_lowercase()
        {
            return Err(ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 0,
                byte: first,
            });
        }
        for (byte_index, byte) in bytes {
            if !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-') {
                return Err(ErrorPrimitiveValidationError::InvalidStageIdByte { byte_index, byte });
            }
        }
        Ok(Self { raw: params.raw })
    }

    /// Borrows the validated canonical stage identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Display for StageId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl SlotName {
    /// Validates and constructs a bounded [`SlotName`] (`1..=MAX_SLOT_NAME_BYTE_LENGTH`, `[a-z][a-z0-9_]*`).
    pub fn try_new(params: SlotNameConstructorParams) -> SlotNameReturn {
        if params.raw.is_empty() {
            return Err(ErrorPrimitiveValidationError::EmptySlotName);
        }
        if params.raw.len() > MAX_SLOT_NAME_BYTE_LENGTH {
            return Err(ErrorPrimitiveValidationError::SlotNameExceedsMaximum {
                actual_byte_length: params.raw.len(),
                max_byte_length: MAX_SLOT_NAME_BYTE_LENGTH,
            });
        }
        let mut bytes = params.raw.bytes().enumerate();
        if let Some((_, first)) = bytes.next()
            && !first.is_ascii_lowercase()
        {
            return Err(ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 0,
                byte: first,
            });
        }
        for (byte_index, byte) in bytes {
            if !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_') {
                return Err(ErrorPrimitiveValidationError::InvalidSlotNameByte {
                    byte_index,
                    byte,
                });
            }
        }
        Ok(Self { raw: params.raw })
    }

    /// Borrows the validated canonical slot name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Display for SlotName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
