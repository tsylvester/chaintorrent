//! Closed ledger/view policy identifier admissions, wire codes, and domain projections (`BaseCatalogPricingPolicy` through `ArchiveEnvelopeSourceKind`) for [`super`].

use protocol_products::delivery_statements::DeliveryPurpose;

use super::identifiers::impl_closed_u8_identifier;
use super::interface::{
    ArchiveEnvelopeSourceKind, ArchiveEnvelopeSourceKindAdmissionReturn, AuthorizationDecision,
    AuthorizationDecisionAdmissionReturn, AuthorizationDenialReason,
    AuthorizationDenialReasonAdmissionReturn, BFreezeContinuityPosture,
    BFreezeContinuityPostureAdmissionReturn, BaseCatalogPricingPolicy,
    BaseCatalogPricingPolicyAdmissionReturn, ChainIdentifier, ChainLedgerViewsDomain,
    EntitlementTransitionKind, EntitlementTransitionKindAdmissionReturn, GrantRequestStatus,
    GrantRequestStatusAdmissionReturn, ParameterSetLifecycleState,
    ParameterSetLifecycleStateAdmissionReturn, PaymentLockStatus, PaymentLockStatusAdmissionReturn,
    PqPairingPrecompileMode, PqPairingPrecompileModeAdmissionReturn, PqStarkVerifierPosture,
    PqStarkVerifierPostureAdmissionReturn, PqUtilityPrecompilePosture,
    PqUtilityPrecompilePostureAdmissionReturn, SponsorshipQuotaStatus,
    SponsorshipQuotaStatusAdmissionReturn,
};

impl_closed_u8_identifier!(
    BaseCatalogPricingPolicy,
    BaseCatalogPricingPolicyAdmissionReturn,
    ChainLedgerViewsDomain::BaseCatalogPricingPolicy,
    2,
    [
        (
            PublicPlaintextZeroPrice,
            "public_plaintext_zero_price",
            1_u8
        ),
        (ProjectDogfoodFlowProof, "project_dogfood_flow_proof", 2_u8),
    ]
);

impl_closed_u8_identifier!(
    PqPairingPrecompileMode,
    PqPairingPrecompileModeAdmissionReturn,
    ChainLedgerViewsDomain::PqPairingPrecompileMode,
    2,
    [
        (
            DisabledStandaloneClassical,
            "disabled_standalone_classical",
            1_u8
        ),
        (
            ConjunctiveAlternativeDOnly,
            "conjunctive_alternative_d_only",
            2_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    PqUtilityPrecompilePosture,
    PqUtilityPrecompilePostureAdmissionReturn,
    ChainLedgerViewsDomain::PqUtilityPrecompilePosture,
    3,
    [
        (PendingPreWorkGate, "pending_pre_work_gate", 1_u8),
        (RetainedQrvm512Adapted, "retained_qrvm_512_adapted", 2_u8),
        (RemovedFromGenesis, "removed_from_genesis", 3_u8),
    ]
);

impl_closed_u8_identifier!(
    PqStarkVerifierPosture,
    PqStarkVerifierPostureAdmissionReturn,
    ChainLedgerViewsDomain::PqStarkVerifierPosture,
    2,
    [
        (
            ReservedFutureSeamInactive,
            "reserved_future_seam_inactive",
            1_u8
        ),
        (ActiveHashBasedFriStark, "active_hash_based_fri_stark", 2_u8),
    ]
);

impl_closed_u8_identifier!(
    BFreezeContinuityPosture,
    BFreezeContinuityPostureAdmissionReturn,
    ChainLedgerViewsDomain::BFreezeContinuityPosture,
    2,
    [
        (PreCutoverBaseLive, "pre_cutover_base_live", 1_u8),
        (
            ImportedHardBFreezeSnapshot,
            "imported_hard_b_freeze_snapshot",
            2_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    AuthorizationDecision,
    AuthorizationDecisionAdmissionReturn,
    ChainLedgerViewsDomain::AuthorizationDecision,
    3,
    [
        (Authorized, "authorized", 1_u8),
        (PendingSettlement, "pending_settlement", 2_u8),
        (Denied, "denied", 3_u8),
    ]
);

impl AuthorizationDecision {
    /// Returns `true` solely on [`AuthorizationDecision::Authorized`] (`BS36`, `LC-04`, `LC-06`).
    #[must_use]
    pub const fn authorizes_decryption_attempt(self) -> bool {
        match self {
            Self::Authorized => true,
            Self::PendingSettlement | Self::Denied => false,
        }
    }
}

impl_closed_u8_identifier!(
    AuthorizationDenialReason,
    AuthorizationDenialReasonAdmissionReturn,
    ChainLedgerViewsDomain::AuthorizationDenialReason,
    9,
    [
        (AssetMismatch, "asset_mismatch", 1_u8),
        (
            DeploymentUnregisteredForAsset,
            "deployment_unregistered_for_asset",
            2_u8
        ),
        (UnknownEntitlement, "unknown_entitlement", 3_u8),
        (
            PrincipalNotCurrentHolder,
            "principal_not_current_holder",
            4_u8
        ),
        (HandshakeKeyNotAdmitted, "handshake_key_not_admitted", 5_u8),
        (
            StaleOrMismatchedInterval,
            "stale_or_mismatched_interval",
            6_u8
        ),
        (
            MissingRecordedIntervalEnvelope,
            "missing_recorded_interval_envelope",
            7_u8
        ),
        (
            OpenGrantRequestConfersZeroAuthority,
            "open_grant_request_confers_zero_authority",
            8_u8
        ),
        (LicenseWindowExpired, "license_window_expired", 9_u8),
    ]
);

impl_closed_u8_identifier!(
    ParameterSetLifecycleState,
    ParameterSetLifecycleStateAdmissionReturn,
    ChainLedgerViewsDomain::ParameterSetLifecycleState,
    2,
    [
        (Live, "live", 1_u8),
        (
            RetiredZeroLiveEntitlements,
            "retired_zero_live_entitlements",
            2_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    EntitlementTransitionKind,
    EntitlementTransitionKindAdmissionReturn,
    ChainLedgerViewsDomain::EntitlementTransitionKind,
    4,
    [
        (Mint, "mint_delivery", 1_u8),
        (HolderGrant, "holder_grant_delivery", 2_u8),
        (ResaleLock, "resale_lock_delivery", 3_u8),
        (ReplacementSet, "replacement_set_delivery", 4_u8),
    ]
);

impl EntitlementTransitionKind {
    /// Bijectively maps `self` onto [`DeliveryPurpose`] (`LC-05`, `LC-11`).
    #[must_use]
    pub const fn delivery_purpose(self) -> DeliveryPurpose {
        match self {
            Self::Mint => DeliveryPurpose::Mint,
            Self::HolderGrant => DeliveryPurpose::Grant,
            Self::ResaleLock => DeliveryPurpose::Resale,
            Self::ReplacementSet => DeliveryPurpose::Replacement,
        }
    }

    /// Bijectively maps [`DeliveryPurpose`] onto `Self` (`LC-05`, `LC-11`).
    #[must_use]
    pub const fn from_delivery_purpose(purpose: DeliveryPurpose) -> Self {
        match purpose {
            DeliveryPurpose::Mint => Self::Mint,
            DeliveryPurpose::Grant => Self::HolderGrant,
            DeliveryPurpose::Resale => Self::ResaleLock,
            DeliveryPurpose::Replacement => Self::ReplacementSet,
        }
    }
}

impl_closed_u8_identifier!(
    PaymentLockStatus,
    PaymentLockStatusAdmissionReturn,
    ChainLedgerViewsDomain::PaymentLockStatus,
    4,
    [
        (ActiveEscrowed, "active_escrowed", 1_u8),
        (ReleasedOnDelivery, "released_on_delivery", 2_u8),
        (RefundedAtExpiry, "refunded_at_expiry", 3_u8),
        (AutoRefundedAtBFreeze, "auto_refunded_at_b_freeze", 4_u8),
    ]
);

impl_closed_u8_identifier!(
    GrantRequestStatus,
    GrantRequestStatusAdmissionReturn,
    ChainLedgerViewsDomain::GrantRequestStatus,
    3,
    [
        (OpenZeroAuthority, "open_zero_authority", 1_u8),
        (FulfilledBySettledGrant, "fulfilled_by_settled_grant", 2_u8),
        (WithdrawnByRequester, "withdrawn_by_requester", 3_u8),
    ]
);

impl_closed_u8_identifier!(
    SponsorshipQuotaStatus,
    SponsorshipQuotaStatusAdmissionReturn,
    ChainLedgerViewsDomain::SponsorshipQuotaStatus,
    4,
    [
        (AdmittedWithinCap, "admitted_within_cap", 1_u8),
        (GlobalWindowExhausted, "global_window_exhausted", 2_u8),
        (LiabilityCeilingReached, "liability_ceiling_reached", 3_u8),
        (IdentityWindowExhausted, "identity_window_exhausted", 4_u8),
    ]
);

impl SponsorshipQuotaStatus {
    /// Returns `true` solely on [`SponsorshipQuotaStatus::AdmittedWithinCap`] (`LC-07`, `LC-10`).
    #[must_use]
    pub const fn is_admitted(self) -> bool {
        match self {
            Self::AdmittedWithinCap => true,
            Self::GlobalWindowExhausted
            | Self::LiabilityCeilingReached
            | Self::IdentityWindowExhausted => false,
        }
    }
}

impl_closed_u8_identifier!(
    ArchiveEnvelopeSourceKind,
    ArchiveEnvelopeSourceKindAdmissionReturn,
    ChainLedgerViewsDomain::ArchiveEnvelopeSourceKind,
    2,
    [
        (BaseCalldataOrEventLog, "base_calldata_or_event_log", 1_u8),
        (
            ChainPqSegregatedTxEnvelopeTree,
            "chain_pq_segregated_tx_envelope_tree",
            2_u8
        ),
    ]
);

impl ArchiveEnvelopeSourceKind {
    /// Projects the owning [`ChainIdentifier`] for this archive envelope source (`LC-05`, `LC-06`).
    #[must_use]
    pub const fn chain_identifier(self) -> ChainIdentifier {
        match self {
            Self::BaseCalldataOrEventLog => ChainIdentifier::Base,
            Self::ChainPqSegregatedTxEnvelopeTree => ChainIdentifier::ChainPq,
        }
    }
}
