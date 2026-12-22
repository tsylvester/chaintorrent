//! `ALL`, canonical spellings, nonzero wire codes, boundary admissions, and operation/finality/input-slot projections for all fifteen closed-set identifiers in [`super`].

use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface_error::ClaimStageDeclarationError;
use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrashRepetitionPolicyAdmissionReturn,
    ClaimStageCrossSlotRelation, ClaimStageCrossSlotRelationAdmissionReturn,
    ClaimStageDeclarationDomain, ClaimStageDeclarationDomainAdmissionReturn,
    ClaimStageFinalityMode, ClaimStageFinalityModeAdmissionReturn, ClaimStageIdentifier,
    ClaimStageIdentifierAdmissionReturn, ClaimStageInheritedProperty,
    ClaimStageInheritedPropertyAdmissionReturn, ClaimStageInnerCapability,
    ClaimStageInnerCapabilityAdmissionReturn, ClaimStageInputSlot,
    ClaimStageInputSlotAdmissionReturn, ClaimStageOperation, ClaimStageOperationAdmissionReturn,
    ClaimStageOutputSlot, ClaimStageOutputSlotAdmissionReturn, FirstFinderDependencyPolicy,
    FirstFinderDependencyPolicyAdmissionReturn, IssuanceHandoverPolicy,
    IssuanceHandoverPolicyAdmissionReturn, ParameterSetLifecycleAction,
    ParameterSetLifecycleActionAdmissionReturn, SidecarMutationPolicy,
    SidecarMutationPolicyAdmissionReturn, VerifierKeyStatusPolicy,
    VerifierKeyStatusPolicyAdmissionReturn,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ClaimStageDeclarationDomain,
    name: &str,
) -> Result<T, ClaimStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(ClaimStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_closed_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: ClaimStageDeclarationDomain,
    wire_code: u8,
) -> Result<T, ClaimStageDeclarationError> {
    for &variant in all {
        if wire_code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(ClaimStageDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:expr, $code:expr) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending [`Ord`] and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the distinct canonical lowercase snake-case spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling matching [`Self::ALL`] or fails closed with [`ClaimStageDeclarationError::UnknownIdentifierName`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_closed_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code matching [`Self::ALL`] or fails closed with [`ClaimStageDeclarationError::UnknownWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_closed_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ClaimStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ClaimStageDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    ClaimStageDeclarationDomain,
    ClaimStageDeclarationDomainAdmissionReturn,
    ClaimStageDeclarationDomain::DeclarationNamespace,
    15,
    [
        (DeclarationNamespace, "declaration_namespace", 1_u8),
        (Member, "member", 2_u8),
        (Operation, "operation", 3_u8),
        (Finality, "finality", 4_u8),
        (CrashRepetition, "crash_repetition", 5_u8),
        (FirstFinderDependency, "first_finder_dependency", 6_u8),
        (IssuanceHandover, "issuance_handover", 7_u8),
        (VerifierKeyStatus, "verifier_key_status", 8_u8),
        (SidecarMutation, "sidecar_mutation", 9_u8),
        (ParameterSetLifecycle, "parameter_set_lifecycle", 10_u8),
        (InputSlot, "input_slot", 11_u8),
        (OutputSlot, "output_slot", 12_u8),
        (CrossSlotRelation, "cross_slot_relation", 13_u8),
        (InnerCapability, "inner_capability", 14_u8),
        (InheritedProperty, "inherited_property", 15_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageIdentifier,
    ClaimStageIdentifierAdmissionReturn,
    ClaimStageDeclarationDomain::Member,
    1,
    [(EscrowClaim, "escrow_claim", 1_u8)]
);

impl_closed_identifier!(
    ClaimStageOperation,
    ClaimStageOperationAdmissionReturn,
    ClaimStageDeclarationDomain::Operation,
    5,
    [
        (ClaimEscrow, "claim_escrow", 1_u8),
        (AddSidecar, "add_sidecar", 2_u8),
        (PublishSuccessor, "publish_successor", 3_u8),
        (ReplaceCredential, "replace_credential", 4_u8),
        (RetireParameterSet, "retire_parameter_set", 5_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageFinalityMode,
    ClaimStageFinalityModeAdmissionReturn,
    ClaimStageDeclarationDomain::Finality,
    3,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8),
        (Terminal, "terminal", 3_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageCrashRepetitionPolicy,
    ClaimStageCrashRepetitionPolicyAdmissionReturn,
    ClaimStageDeclarationDomain::CrashRepetition,
    2,
    [
        (KeyFencedCustodyReplay, "key_fenced_custody_replay", 1_u8),
        (IdempotentFinalizerRetry, "idempotent_finalizer_retry", 2_u8),
    ]
);

impl_closed_identifier!(
    FirstFinderDependencyPolicy,
    FirstFinderDependencyPolicyAdmissionReturn,
    ClaimStageDeclarationDomain::FirstFinderDependency,
    1,
    [(Independent, "independent", 1_u8)]
);

impl_closed_identifier!(
    IssuanceHandoverPolicy,
    IssuanceHandoverPolicyAdmissionReturn,
    ClaimStageDeclarationDomain::IssuanceHandover,
    2,
    [
        (None, "none", 1_u8),
        (
            EncryptedWithCompatibilityProof,
            "encrypted_with_compatibility_proof",
            2_u8
        ),
    ]
);

impl_closed_identifier!(
    VerifierKeyStatusPolicy,
    VerifierKeyStatusPolicyAdmissionReturn,
    ClaimStageDeclarationDomain::VerifierKeyStatus,
    1,
    [(ActiveWithinWindow, "active_within_window", 1_u8)]
);

impl_closed_identifier!(
    SidecarMutationPolicy,
    SidecarMutationPolicyAdmissionReturn,
    ClaimStageDeclarationDomain::SidecarMutation,
    3,
    [
        (AppendForNewlyLiveSet, "append_for_newly_live_set", 1_u8),
        (FullLiveSetCoverage, "full_live_set_coverage", 2_u8),
        (Unchanged, "unchanged", 3_u8),
    ]
);

impl_closed_identifier!(
    ParameterSetLifecycleAction,
    ParameterSetLifecycleActionAdmissionReturn,
    ClaimStageDeclarationDomain::ParameterSetLifecycle,
    3,
    [
        (RegisterAndMarkLive, "register_and_mark_live", 1_u8),
        (PreserveLive, "preserve_live", 2_u8),
        (
            RetireWhenZeroLiveEntitlements,
            "retire_when_zero_live_entitlements",
            3_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStageInputSlot,
    ClaimStageInputSlotAdmissionReturn,
    ClaimStageDeclarationDomain::InputSlot,
    11,
    [
        (Voucher, "voucher", 1_u8),
        (Intent, "intent", 2_u8),
        (ClaimantParameterSet, "claimant_parameter_set", 3_u8),
        (ClaimantPqAnchor, "claimant_pq_anchor", 4_u8),
        (VerifierKey, "verifier_key", 5_u8),
        (EscrowHashCard, "escrow_hash_card", 6_u8),
        (HandoverSecret, "handover_secret", 7_u8),
        (HandoverProof, "handover_proof", 8_u8),
        (SidecarBundle, "sidecar_bundle", 9_u8),
        (SuccessorDeployment, "successor_deployment", 10_u8),
        (ReplacementDelivery, "replacement_delivery", 11_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageOutputSlot,
    ClaimStageOutputSlotAdmissionReturn,
    ClaimStageDeclarationDomain::OutputSlot,
    6,
    [
        (AuthorityReceipt, "authority_receipt", 1_u8),
        (HandoverAcceptance, "handover_acceptance", 2_u8),
        (AddedSidecar, "added_sidecar", 3_u8),
        (SuccessorHashCard, "successor_hash_card", 4_u8),
        (MigratedCredential, "migrated_credential", 5_u8),
        (RetiredParameterSet, "retired_parameter_set", 6_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageCrossSlotRelation,
    ClaimStageCrossSlotRelationAdmissionReturn,
    ClaimStageDeclarationDomain::CrossSlotRelation,
    11,
    [
        (
            VoucherMatchesClaimantParameterSet,
            "voucher_matches_claimant_parameter_set",
            1_u8
        ),
        (
            VoucherChainMatchesIntent,
            "voucher_chain_matches_intent",
            2_u8
        ),
        (ExplicitNonceAntiReplay, "explicit_nonce_anti_replay", 3_u8),
        (
            VerifierKeyActiveAndBound,
            "verifier_key_active_and_bound",
            4_u8
        ),
        (
            ClaimSetRootIsCtMerkle512,
            "claim_set_root_is_ct_merkle_512",
            5_u8
        ),
        (
            FirstFinderIndependentExecution,
            "first_finder_independent_execution",
            6_u8
        ),
        (HandoverPairedWithProof, "handover_paired_with_proof", 7_u8),
        (
            SidecarAdditionZeroReencryption,
            "sidecar_addition_zero_reencryption",
            8_u8
        ),
        (
            SuccessorCoversAllLiveSets,
            "successor_covers_all_live_sets",
            9_u8
        ),
        (
            ReplacementTargetsClaimantSet,
            "replacement_targets_claimant_set",
            10_u8
        ),
        (
            RetirementRequiresZeroEntitlements,
            "retirement_requires_zero_entitlements",
            11_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStageInnerCapability,
    ClaimStageInnerCapabilityAdmissionReturn,
    ClaimStageDeclarationDomain::InnerCapability,
    6,
    [
        (ChainLedger, "chain_ledger", 1_u8),
        (ClaimVerifier, "claim_verifier", 2_u8),
        (IntentSubmission, "intent_submission", 3_u8),
        (SidecarGate, "sidecar_gate", 4_u8),
        (IdempotencyStore, "idempotency_store", 5_u8),
        (DeliveryProver, "delivery_prover", 6_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageInheritedProperty,
    ClaimStageInheritedPropertyAdmissionReturn,
    ClaimStageDeclarationDomain::InheritedProperty,
    7,
    [
        (ChainAndPrincipalForm, "chain_and_principal_form", 1_u8),
        (
            ClaimantParameterSetDigest,
            "claimant_parameter_set_digest",
            2_u8
        ),
        (
            PlaintextRootAndGeometry,
            "plaintext_root_and_geometry",
            3_u8
        ),
        (UnchangedCiphertextRoot, "unchanged_ciphertext_root", 4_u8),
        (
            LiveParameterSetCoverage,
            "live_parameter_set_coverage",
            5_u8
        ),
        (
            EntitlementAndPostGenesisInterval,
            "entitlement_and_post_genesis_interval",
            6_u8
        ),
        (
            EscrowCredentialContinuity,
            "escrow_credential_continuity",
            7_u8
        ),
    ]
);

impl ClaimStageOperation {
    /// Maps each closed operation onto its primary signed-intent [`IntentActionKind`].
    #[must_use]
    pub const fn primary_intent_action(self) -> IntentActionKind {
        match self {
            Self::ClaimEscrow => IntentActionKind::ClaimEscrow,
            Self::AddSidecar => IntentActionKind::AddSidecar,
            Self::PublishSuccessor => IntentActionKind::RegisterDeployment,
            Self::ReplaceCredential => IntentActionKind::Replace,
            Self::RetireParameterSet => IntentActionKind::RetireParameterSet,
        }
    }

    /// Returns `true` solely on [`Self::ClaimEscrow`], which requires a `CT-CLAIM-VOUCHER-V1` voucher.
    #[must_use]
    pub const fn requires_claim_voucher(self) -> bool {
        match self {
            Self::ClaimEscrow => true,
            Self::AddSidecar
            | Self::PublishSuccessor
            | Self::ReplaceCredential
            | Self::RetireParameterSet => false,
        }
    }

    /// Returns `true` solely on [`Self::PublishSuccessor`], which requires complete sidecar coverage for all live parameter sets.
    #[must_use]
    pub const fn requires_all_live_sidecar_coverage(self) -> bool {
        match self {
            Self::PublishSuccessor => true,
            Self::ClaimEscrow
            | Self::AddSidecar
            | Self::ReplaceCredential
            | Self::RetireParameterSet => false,
        }
    }

    /// Returns `true` solely on [`Self::AddSidecar`], which appends sidecars onto live deployments without re-encryption (`LC-09`).
    #[must_use]
    pub const fn preserves_ciphertext_without_reencryption(self) -> bool {
        match self {
            Self::AddSidecar => true,
            Self::ClaimEscrow
            | Self::PublishSuccessor
            | Self::ReplaceCredential
            | Self::RetireParameterSet => false,
        }
    }

    /// Returns `true` solely on [`Self::ClaimEscrow`], which admits optional encrypted escrow issuance-secret handover (`CD-06`).
    #[must_use]
    pub const fn admits_optional_issuance_handover(self) -> bool {
        match self {
            Self::ClaimEscrow => true,
            Self::AddSidecar
            | Self::PublishSuccessor
            | Self::ReplaceCredential
            | Self::RetireParameterSet => false,
        }
    }
}

impl ClaimStageFinalityMode {
    /// Returns `true` solely on [`Self::Compensable`], which declares an idempotent finalizer and compensation.
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable | Self::Terminal => false,
        }
    }

    /// Returns `true` solely on [`Self::Compensable`], enforcing saga finality so post-effect refusal requires compensability.
    #[must_use]
    pub const fn permits_post_effect_refusal(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable | Self::Terminal => false,
        }
    }

    /// Returns `true` on [`Self::Resumable`] and [`Self::Terminal`], which must sit strictly downstream of refusal-capable stages.
    #[must_use]
    pub const fn requires_strictly_downstream_of_refusal_stages(self) -> bool {
        match self {
            Self::Compensable => false,
            Self::Resumable | Self::Terminal => true,
        }
    }
}

impl ClaimStageInputSlot {
    /// Returns `true` for move-only single-use custody input slots and `false` for public multi-use metadata slots.
    #[must_use]
    pub const fn is_single_use_slot(self) -> bool {
        match self {
            Self::Voucher
            | Self::Intent
            | Self::HandoverSecret
            | Self::SuccessorDeployment
            | Self::ReplacementDelivery => true,
            Self::ClaimantParameterSet
            | Self::ClaimantPqAnchor
            | Self::VerifierKey
            | Self::EscrowHashCard
            | Self::HandoverProof
            | Self::SidecarBundle => false,
        }
    }
}
