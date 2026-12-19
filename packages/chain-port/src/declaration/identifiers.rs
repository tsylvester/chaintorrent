//! Closed wire-coded identifier admissions, `ChainInputSlot` single-use predicates, and `PricedSettlementTier` widening for [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    ChainCrashRepetitionPolicy, ChainCrashRepetitionPolicyAdmissionReturn, ChainCrossSlotRelation,
    ChainCrossSlotRelationAdmissionReturn, ChainDeclarationDomain,
    ChainDeclarationDomainAdmissionReturn, ChainEffectPosture, ChainEffectPostureAdmissionReturn,
    ChainFinalityMode, ChainFinalityModeAdmissionReturn, ChainInputSlot,
    ChainInputSlotAdmissionReturn, ChainOperation, ChainOperationAdmissionReturn, ChainOutputSlot,
    ChainOutputSlotAdmissionReturn, PricedSettlementTier, PricedSettlementTierAdmissionReturn,
};
use super::interface_error::{ChainDeclarationError, InternalAdmissionReturn};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainDeclarationDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $len:literal,
        [ $( ($variant:ident, $spelling:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $spelling, )+
                }
            }

            /// Admits boundary text into `Self`, refusing unrecognized spellings fail-closed.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into `Self`, refusing `0_u8` and unrecognized codes fail-closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ChainDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ChainDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_u8_identifier!(
    ChainDeclarationDomain,
    ChainDeclarationDomainAdmissionReturn,
    ChainDeclarationDomain::Domain,
    9,
    [
        (Domain, "domain", 1_u8),
        (Operation, "operation", 2_u8),
        (InputSlot, "input_slot", 3_u8),
        (OutputSlot, "output_slot", 4_u8),
        (CrossSlotRelation, "cross_slot_relation", 5_u8),
        (EffectPosture, "effect_posture", 6_u8),
        (FinalityMode, "finality_mode", 7_u8),
        (CrashRepetition, "crash_repetition", 8_u8),
        (PricedSettlementTier, "priced_settlement_tier", 9_u8),
    ]
);

impl_closed_u8_identifier!(
    ChainOperation,
    ChainOperationAdmissionReturn,
    ChainDeclarationDomain::Operation,
    13,
    [
        (ReadServiceDeclaration, "read_service_declaration", 1_u8),
        (
            CurrentSettlementReference,
            "current_settlement_reference",
            2_u8
        ),
        (InspectReferenceTier, "inspect_reference_tier", 3_u8),
        (EvaluateAuthorization, "evaluate_authorization", 4_u8),
        (
            EvaluateAuthorizationBatch,
            "evaluate_authorization_batch",
            5_u8
        ),
        (
            ReadDeploymentAndLocators,
            "read_deployment_and_locators",
            6_u8
        ),
        (
            ReadAssetSupplyAndParameterSets,
            "read_asset_supply_and_parameter_sets",
            7_u8
        ),
        (
            ReadEntitlementTransitionsAndLocks,
            "read_entitlement_transitions_and_locks",
            8_u8
        ),
        (ReadGrantRequestsBatch, "read_grant_requests_batch", 9_u8),
        (
            ReadAccountAndEnvelopeKeys,
            "read_account_and_envelope_keys",
            10_u8
        ),
        (
            VerifyStateAndEventProofs,
            "verify_state_and_event_proofs",
            11_u8
        ),
        (RecoverArchiveEnvelope, "recover_archive_envelope", 12_u8),
        (EstimateFeeAndResources, "estimate_fee_and_resources", 13_u8),
    ]
);

impl_closed_u8_identifier!(
    ChainInputSlot,
    ChainInputSlotAdmissionReturn,
    ChainDeclarationDomain::InputSlot,
    13,
    [
        (TargetSettlementTier, "target_settlement_tier", 1_u8),
        (ReferenceCheckpoint, "reference_checkpoint", 2_u8),
        (SingleAttemptContext, "single_attempt_context", 3_u8),
        (AttemptContextBatch, "attempt_context_batch", 4_u8),
        (AssetRootQuery, "asset_root_query", 5_u8),
        (AliasLookupQuery, "alias_lookup_query", 6_u8),
        (DeploymentLookup, "deployment_lookup", 7_u8),
        (EntitlementLookup, "entitlement_lookup", 8_u8),
        (GrantRequestFilter, "grant_request_filter", 9_u8),
        (AccountPrincipalQuery, "account_principal_query", 10_u8),
        (
            StateAndEventProofQuery,
            "state_and_event_proof_query",
            11_u8
        ),
        (ArchiveEnvelopeQuery, "archive_envelope_query", 12_u8),
        (
            ResourceEstimationTarget,
            "resource_estimation_target",
            13_u8
        ),
    ]
);

impl ChainInputSlot {
    /// Returns `true` solely on [`ChainInputSlot::ResourceEstimationTarget`] (`LC-07`, `LC-10`).
    #[must_use]
    pub const fn accepts_borrowed_single_use_inspection(self) -> bool {
        match self {
            Self::ResourceEstimationTarget => true,
            Self::TargetSettlementTier
            | Self::ReferenceCheckpoint
            | Self::SingleAttemptContext
            | Self::AttemptContextBatch
            | Self::AssetRootQuery
            | Self::AliasLookupQuery
            | Self::DeploymentLookup
            | Self::EntitlementLookup
            | Self::GrantRequestFilter
            | Self::AccountPrincipalQuery
            | Self::StateAndEventProofQuery
            | Self::ArchiveEnvelopeQuery => false,
        }
    }

    /// Returns `false` across all thirteen slots because read-only `chain-port` calls never consume `SingleUseWrapper` custody.
    #[must_use]
    pub const fn consumes_single_use_input(self) -> bool {
        match self {
            Self::TargetSettlementTier
            | Self::ReferenceCheckpoint
            | Self::SingleAttemptContext
            | Self::AttemptContextBatch
            | Self::AssetRootQuery
            | Self::AliasLookupQuery
            | Self::DeploymentLookup
            | Self::EntitlementLookup
            | Self::GrantRequestFilter
            | Self::AccountPrincipalQuery
            | Self::StateAndEventProofQuery
            | Self::ArchiveEnvelopeQuery
            | Self::ResourceEstimationTarget => false,
        }
    }
}

impl_closed_u8_identifier!(
    ChainOutputSlot,
    ChainOutputSlotAdmissionReturn,
    ChainDeclarationDomain::OutputSlot,
    13,
    [
        (
            ServiceDeclarationCapabilities,
            "service_declaration_capabilities",
            1_u8
        ),
        (CurrentReference, "current_reference", 2_u8),
        (InspectedReferenceStatus, "inspected_reference_status", 3_u8),
        (
            SingleAuthorizationEvaluation,
            "single_authorization_evaluation",
            4_u8
        ),
        (
            PaginatedAuthorizationBatch,
            "paginated_authorization_batch",
            5_u8
        ),
        (
            DeploymentAndLocatorsRecord,
            "deployment_and_locators_record",
            6_u8
        ),
        (
            AssetSupplyAndParameterSetsRecord,
            "asset_supply_and_parameter_sets_record",
            7_u8
        ),
        (
            EntitlementTransitionsAndLocksRecord,
            "entitlement_transitions_and_locks_record",
            8_u8
        ),
        (PaginatedGrantRequests, "paginated_grant_requests", 9_u8),
        (
            AccountAndEnvelopeKeysRecord,
            "account_and_envelope_keys_record",
            10_u8
        ),
        (
            VerifiedStateAndEventProofs,
            "verified_state_and_event_proofs",
            11_u8
        ),
        (RecoveredEnvelopeRecord, "recovered_envelope_record", 12_u8),
        (
            ResourceAndSponsorshipEstimate,
            "resource_and_sponsorship_estimate",
            13_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    ChainCrossSlotRelation,
    ChainCrossSlotRelationAdmissionReturn,
    ChainDeclarationDomain::CrossSlotRelation,
    9,
    [
        (
            HolderScopeContainsOperationAndTargets,
            "holder_scope_contains_operation_and_targets",
            1_u8
        ),
        (
            ChainFormsMatchesPrincipalAndEntitlementWidth,
            "chain_forms_matches_principal_and_entitlement_width",
            2_u8
        ),
        (
            PricedDeploymentRequiresSoftOrHigherTier,
            "priced_deployment_requires_soft_or_higher_tier",
            3_u8
        ),
        (
            BaseRestrictsToPublicOrProjectDogfoodPolicy,
            "base_restricts_to_public_or_project_dogfood_policy",
            4_u8
        ),
        (
            ChainPqDisablesStandaloneClassicalAndRequiresProofs,
            "chain_pq_disables_standalone_classical_and_requires_proofs",
            5_u8
        ),
        (
            AuthorizationPreservesCompleteAttemptContext,
            "authorization_preserves_complete_attempt_context",
            6_u8
        ),
        (
            EntitlementRemainsSingleAssetBound,
            "entitlement_remains_single_asset_bound",
            7_u8
        ),
        (
            DeploymentCoversEveryLiveParameterSetSidecar,
            "deployment_covers_every_live_parameter_set_sidecar",
            8_u8
        ),
        (
            RecoveredEnvelopeRestrictsToRecipientDeliveryRole,
            "recovered_envelope_restricts_to_recipient_delivery_role",
            9_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    ChainEffectPosture,
    ChainEffectPostureAdmissionReturn,
    ChainDeclarationDomain::EffectPosture,
    2,
    [
        (ReadOnlyExternalView, "read_only_external_view", 1_u8),
        (IrreversibleMutation, "irreversible_mutation", 2_u8),
    ]
);

impl_closed_u8_identifier!(
    ChainFinalityMode,
    ChainFinalityModeAdmissionReturn,
    ChainDeclarationDomain::FinalityMode,
    3,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8),
        (Terminal, "terminal", 3_u8),
    ]
);

impl_closed_u8_identifier!(
    ChainCrashRepetitionPolicy,
    ChainCrashRepetitionPolicyAdmissionReturn,
    ChainDeclarationDomain::CrashRepetition,
    2,
    [
        (IdempotentReadOnlyQuery, "idempotent_read_only_query", 1_u8),
        (NonIdempotentWrite, "non_idempotent_write", 2_u8),
    ]
);

impl_closed_u8_identifier!(
    PricedSettlementTier,
    PricedSettlementTierAdmissionReturn,
    ChainDeclarationDomain::PricedSettlementTier,
    3,
    [
        (Soft, "soft", 1_u8),
        (Hard, "hard", 2_u8),
        (Settled, "settled", 3_u8)
    ]
);

impl PricedSettlementTier {
    /// Total infallible widening into [`SettlementTierIdentifier`] (`LC-04`).
    #[must_use]
    pub const fn into_settlement_tier(self) -> SettlementTierIdentifier {
        match self {
            Self::Soft => SettlementTierIdentifier::Soft,
            Self::Hard => SettlementTierIdentifier::Hard,
            Self::Settled => SettlementTierIdentifier::Settled,
        }
    }
}
