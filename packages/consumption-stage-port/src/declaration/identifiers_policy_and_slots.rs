//! Canonical `ALL` arrays, spellings, boundary admissions, and predicates for authorization decision, quorum outcome, device status, zeroization action, acquisition source, and input/output slot identifiers in [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::identifiers::admit_from_all;
use super::interface::{
    AcquisitionSourceKind, AcquisitionSourceKindAdmissionReturn, AuthorizationDecisionKind,
    AuthorizationDecisionKindAdmissionReturn, ConsumptionDeclarationDomain,
    ConsumptionDeclarationError, ConsumptionInputSlot, ConsumptionInputSlotAdmissionReturn,
    ConsumptionOutputSlot, ConsumptionOutputSlotAdmissionReturn, DeviceAuthorizationStatus,
    DeviceAuthorizationStatusAdmissionReturn, IntervalZeroizationAction,
    IntervalZeroizationActionAdmissionReturn, QuorumAgreementOutcome,
    QuorumAgreementOutcomeAdmissionReturn,
};

macro_rules! impl_try_from_str {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = ConsumptionDeclarationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }
    };
}

impl AuthorizationDecisionKind {
    /// All closed [`AuthorizationDecisionKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Authorized, Self::PendingSettlement, Self::Denied];

    /// Returns the distinct canonical lowercase snake-case spelling of this authorization decision.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::PendingSettlement => "pending_settlement",
            Self::Denied => "denied",
        }
    }

    /// Admits a boundary spelling into [`AuthorizationDecisionKind`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> AuthorizationDecisionKindAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::AuthorizationDecision,
            Self::name,
            name,
        )
    }

    /// Returns `true` solely when this decision authorizes decapsulation (`Authorized`).
    #[must_use]
    pub const fn permits_decapsulation(self) -> bool {
        match self {
            Self::Authorized => true,
            Self::PendingSettlement | Self::Denied => false,
        }
    }

    /// Returns `true` solely when this decision requires bounded exponential backoff retry (`PendingSettlement`).
    #[must_use]
    pub const fn requires_bounded_backoff_retry(self) -> bool {
        match self {
            Self::PendingSettlement => true,
            Self::Authorized | Self::Denied => false,
        }
    }

    /// Returns `true` solely when this decision is a terminal refusal (`Denied`).
    #[must_use]
    pub const fn is_terminal_refusal(self) -> bool {
        match self {
            Self::Denied => true,
            Self::Authorized | Self::PendingSettlement => false,
        }
    }
}
impl_try_from_str!(AuthorizationDecisionKind);

impl QuorumAgreementOutcome {
    /// All closed [`QuorumAgreementOutcome`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::QuorumAgreed,
        Self::DivergentStateAtCommonReference,
        Self::InsufficientFreshReachableNodes,
        Self::StaleViewExceedsTauSoft,
        Self::InvalidChainPqProof,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this quorum outcome.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QuorumAgreed => "quorum_agreed",
            Self::DivergentStateAtCommonReference => "divergent_state_at_common_reference",
            Self::InsufficientFreshReachableNodes => "insufficient_fresh_reachable_nodes",
            Self::StaleViewExceedsTauSoft => "stale_view_exceeds_tau_soft",
            Self::InvalidChainPqProof => "invalid_chain_pq_proof",
        }
    }

    /// Admits a boundary spelling into [`QuorumAgreementOutcome`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> QuorumAgreementOutcomeAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::QuorumOutcome,
            Self::name,
            name,
        )
    }

    /// Returns `true` solely when the 2-of-3 quorum view is admitted (`QuorumAgreed`, `XA-06`).
    #[must_use]
    pub const fn is_admitted_view(self) -> bool {
        match self {
            Self::QuorumAgreed => true,
            Self::DivergentStateAtCommonReference
            | Self::InsufficientFreshReachableNodes
            | Self::StaleViewExceedsTauSoft
            | Self::InvalidChainPqProof => false,
        }
    }
}
impl_try_from_str!(QuorumAgreementOutcome);

impl DeviceAuthorizationStatus {
    /// All closed [`DeviceAuthorizationStatus`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AdmittedWithinFreshnessWindow,
        Self::AssertionExceedsTauWallet,
        Self::AssertionMissing,
        Self::RevokedPurgeRequired,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this device authorization status.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdmittedWithinFreshnessWindow => "admitted_within_freshness_window",
            Self::AssertionExceedsTauWallet => "assertion_exceeds_tau_wallet",
            Self::AssertionMissing => "assertion_missing",
            Self::RevokedPurgeRequired => "revoked_purge_required",
        }
    }

    /// Admits a boundary spelling into [`DeviceAuthorizationStatus`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> DeviceAuthorizationStatusAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::DeviceStatus,
            Self::name,
            name,
        )
    }

    /// Returns `true` solely when the device assertion verified within `τ_wallet` (`AdmittedWithinFreshnessWindow`).
    #[must_use]
    pub const fn permits_attempt(self) -> bool {
        match self {
            Self::AdmittedWithinFreshnessWindow => true,
            Self::AssertionExceedsTauWallet
            | Self::AssertionMissing
            | Self::RevokedPurgeRequired => false,
        }
    }

    /// Returns `true` solely when local envelopes and envelope secrets must be purged immediately (`RevokedPurgeRequired`, `EC-04`).
    #[must_use]
    pub const fn requires_local_envelope_purge(self) -> bool {
        match self {
            Self::RevokedPurgeRequired => true,
            Self::AdmittedWithinFreshnessWindow
            | Self::AssertionExceedsTauWallet
            | Self::AssertionMissing => false,
        }
    }
}
impl_try_from_str!(DeviceAuthorizationStatus);

impl IntervalZeroizationAction {
    /// All closed [`IntervalZeroizationAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ContinueAttempts,
        Self::StopNewAttemptsRetainDecryptState,
        Self::DestroyDecryptMaterialRetainPersistentCustody,
        Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this zeroization action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ContinueAttempts => "continue_attempts",
            Self::StopNewAttemptsRetainDecryptState => "stop_new_attempts_retain_decrypt_state",
            Self::DestroyDecryptMaterialRetainPersistentCustody => {
                "destroy_decrypt_material_retain_persistent_custody"
            }
            Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice => {
                "purge_envelopes_and_decrypt_material_for_revoked_device"
            }
        }
    }

    /// Admits a boundary spelling into [`IntervalZeroizationAction`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> IntervalZeroizationActionAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::ZeroizationAction,
            Self::name,
            name,
        )
    }

    /// Resolves the deterministic zeroization action from observed outgoing transfer finality, declared stop tier, and device status (`EC-04`, `EC-08`, `CR-07`).
    #[must_use]
    pub const fn resolve_for_transfer_tier(
        observed_transfer_out_tier: Option<SettlementTierIdentifier>,
        declared_min_tier: SettlementTierIdentifier,
        device_status: DeviceAuthorizationStatus,
    ) -> Self {
        if device_status.requires_local_envelope_purge() {
            return Self::PurgeEnvelopesAndDecryptMaterialForRevokedDevice;
        }
        match observed_transfer_out_tier {
            Some(tier) => {
                if tier.satisfies_minimum(SettlementTierIdentifier::Hard) {
                    Self::DestroyDecryptMaterialRetainPersistentCustody
                } else if tier.satisfies_minimum(declared_min_tier) {
                    Self::StopNewAttemptsRetainDecryptState
                } else {
                    Self::ContinueAttempts
                }
            }
            None => Self::ContinueAttempts,
        }
    }
}
impl_try_from_str!(IntervalZeroizationAction);

impl AcquisitionSourceKind {
    /// All closed [`AcquisitionSourceKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::LocalStorage,
        Self::RemoteSwarmPeer,
        Self::MultiHomedCombined,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this acquisition source classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalStorage => "local_storage",
            Self::RemoteSwarmPeer => "remote_swarm_peer",
            Self::MultiHomedCombined => "multi_homed_combined",
        }
    }

    /// Admits a boundary spelling into [`AcquisitionSourceKind`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> AcquisitionSourceKindAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::AcquisitionSource,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(AcquisitionSourceKind);

impl ConsumptionInputSlot {
    /// All closed [`ConsumptionInputSlot`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 19] = [
        Self::HashCard,
        Self::CompatibilityStatement,
        Self::ReleaseCompatibilitySet,
        Self::PieceGeometry,
        Self::GroupIndex,
        Self::CiphertextSlice,
        Self::SidecarSlice,
        Self::MerkleRoot,
        Self::PlaintextOutboard,
        Self::VerificationSecret,
        Self::SwarmLocator,
        Self::AttemptContext,
        Self::ParameterSet,
        Self::Envelope,
        Self::EnvelopeSecretKey,
        Self::Credential,
        Self::SidecarEntry,
        Self::Capsule,
        Self::SingleUseDecryptInput,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this input slot identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HashCard => "hash_card",
            Self::CompatibilityStatement => "compatibility_statement",
            Self::ReleaseCompatibilitySet => "release_compatibility_set",
            Self::PieceGeometry => "piece_geometry",
            Self::GroupIndex => "group_index",
            Self::CiphertextSlice => "ciphertext_slice",
            Self::SidecarSlice => "sidecar_slice",
            Self::MerkleRoot => "merkle_root",
            Self::PlaintextOutboard => "plaintext_outboard",
            Self::VerificationSecret => "verification_secret",
            Self::SwarmLocator => "swarm_locator",
            Self::AttemptContext => "attempt_context",
            Self::ParameterSet => "parameter_set",
            Self::Envelope => "envelope",
            Self::EnvelopeSecretKey => "envelope_secret_key",
            Self::Credential => "credential",
            Self::SidecarEntry => "sidecar_entry",
            Self::Capsule => "capsule",
            Self::SingleUseDecryptInput => "single_use_decrypt_input",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionInputSlot`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionInputSlotAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::InputSlot,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionInputSlot);

impl ConsumptionOutputSlot {
    /// All closed [`ConsumptionOutputSlot`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::AttemptAuthorizationView,
        Self::DecryptedPlaintextSlice,
        Self::IntervalZeroizationReceipt,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this output slot identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AttemptAuthorizationView => "attempt_authorization_view",
            Self::DecryptedPlaintextSlice => "decrypted_plaintext_slice",
            Self::IntervalZeroizationReceipt => "interval_zeroization_receipt",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionOutputSlot`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionOutputSlotAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::OutputSlot,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionOutputSlot);
