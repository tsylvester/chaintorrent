//! Canonical `ALL` arrays, total snake-case `name` projections, and boundary `try_from_name` / `TryFrom<&str>` admissions for domain, member, operation, lifecycle, inner-family, and cross-slot identifiers in [`super`].

use super::interface::{
    ConsumptionCrashRepetition, ConsumptionCrashRepetitionAdmissionReturn,
    ConsumptionCrossSlotRelation, ConsumptionCrossSlotRelationAdmissionReturn,
    ConsumptionDeclarationDomain, ConsumptionDeclarationDomainAdmissionReturn,
    ConsumptionDeclarationError, ConsumptionEffectClassification,
    ConsumptionEffectClassificationAdmissionReturn, ConsumptionInnerFamilyKind,
    ConsumptionInnerFamilyKindAdmissionReturn, ConsumptionOperationKind,
    ConsumptionOperationKindAdmissionReturn, ConsumptionPostAdmissionRefusal,
    ConsumptionPostAdmissionRefusalAdmissionReturn, ConsumptionStageIdentifier,
    ConsumptionStageIdentifierAdmissionReturn,
};

pub(super) fn admit_from_all<T: Copy>(
    all: &[T],
    domain: ConsumptionDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    candidate: &str,
) -> Result<T, ConsumptionDeclarationError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(ConsumptionDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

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

impl ConsumptionDeclarationDomain {
    /// All closed [`ConsumptionDeclarationDomain`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 15] = [
        Self::Domain,
        Self::Member,
        Self::Operation,
        Self::EffectClassification,
        Self::CrashRepetition,
        Self::PostAdmissionRefusal,
        Self::InnerFamily,
        Self::CrossSlotRelation,
        Self::AuthorizationDecision,
        Self::QuorumOutcome,
        Self::DeviceStatus,
        Self::ZeroizationAction,
        Self::AcquisitionSource,
        Self::InputSlot,
        Self::OutputSlot,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Member => "member",
            Self::Operation => "operation",
            Self::EffectClassification => "effect_classification",
            Self::CrashRepetition => "crash_repetition",
            Self::PostAdmissionRefusal => "post_admission_refusal",
            Self::InnerFamily => "inner_family",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::AuthorizationDecision => "authorization_decision",
            Self::QuorumOutcome => "quorum_outcome",
            Self::DeviceStatus => "device_status",
            Self::ZeroizationAction => "zeroization_action",
            Self::AcquisitionSource => "acquisition_source",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionDeclarationDomain`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionDeclarationDomainAdmissionReturn {
        admit_from_all(&Self::ALL, Self::Domain, Self::name, name)
    }
}
impl_try_from_str!(ConsumptionDeclarationDomain);

impl ConsumptionStageIdentifier {
    /// All closed [`ConsumptionStageIdentifier`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::ReadPath];

    /// Returns the distinct canonical lowercase snake-case spelling (`"read_path"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadPath => "read_path",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionStageIdentifier`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionStageIdentifierAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::Member,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionStageIdentifier);

impl ConsumptionOperationKind {
    /// All closed [`ConsumptionOperationKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::AuthorizeAttempt,
        Self::UnwrapCredentialAndDecryptGroup,
        Self::EvaluateIntervalZeroization,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthorizeAttempt => "authorize_attempt",
            Self::UnwrapCredentialAndDecryptGroup => "unwrap_credential_and_decrypt_group",
            Self::EvaluateIntervalZeroization => "evaluate_interval_zeroization",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionOperationKind`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionOperationKindAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::Operation,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionOperationKind);

impl ConsumptionEffectClassification {
    /// All closed [`ConsumptionEffectClassification`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::NonIrreversibleReadOnly];

    /// Returns the distinct canonical lowercase snake-case spelling (`"non_irreversible_read_only"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonIrreversibleReadOnly => "non_irreversible_read_only",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionEffectClassification`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionEffectClassificationAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::EffectClassification,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionEffectClassification);

impl ConsumptionCrashRepetition {
    /// All closed [`ConsumptionCrashRepetition`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::ReexecuteFromFreshStateView];

    /// Returns the distinct canonical lowercase snake-case spelling (`"reexecute_from_fresh_state_view"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReexecuteFromFreshStateView => "reexecute_from_fresh_state_view",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionCrashRepetition`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionCrashRepetitionAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::CrashRepetition,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionCrashRepetition);

impl ConsumptionPostAdmissionRefusal {
    /// All closed [`ConsumptionPostAdmissionRefusal`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::CanRefuseWithoutIrreversibleEffect];

    /// Returns the distinct canonical lowercase snake-case spelling (`"can_refuse_without_irreversible_effect"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanRefuseWithoutIrreversibleEffect => "can_refuse_without_irreversible_effect",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionPostAdmissionRefusal`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionPostAdmissionRefusalAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::PostAdmissionRefusal,
            Self::name,
            name,
        )
    }

    /// Structurally proves that no refusal on `consumption-stage-port` can follow its own irreversible side effect (`false`).
    #[must_use]
    pub const fn can_follow_own_irreversible_effect(self) -> bool {
        match self {
            Self::CanRefuseWithoutIrreversibleEffect => false,
        }
    }
}
impl_try_from_str!(ConsumptionPostAdmissionRefusal);

impl ConsumptionInnerFamilyKind {
    /// All closed [`ConsumptionInnerFamilyKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::ChainQuorumRead,
        Self::ClockFreshness,
        Self::DeviceSignature,
        Self::SidecarPreDecapsulation,
        Self::EnvelopeUnwrap,
        Self::CredentialKem,
        Self::KeyDerivation,
        Self::PayloadCipher,
        Self::MerkleHashing,
        Self::CustodyRead,
        Self::PlaintextCasCommit,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this inner family collaborator.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainQuorumRead => "chain_quorum_read",
            Self::ClockFreshness => "clock_freshness",
            Self::DeviceSignature => "device_signature",
            Self::SidecarPreDecapsulation => "sidecar_pre_decapsulation",
            Self::EnvelopeUnwrap => "envelope_unwrap",
            Self::CredentialKem => "credential_kem",
            Self::KeyDerivation => "key_derivation",
            Self::PayloadCipher => "payload_cipher",
            Self::MerkleHashing => "merkle_hashing",
            Self::CustodyRead => "custody_read",
            Self::PlaintextCasCommit => "plaintext_cas_commit",
        }
    }

    /// Admits a boundary spelling into [`ConsumptionInnerFamilyKind`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionInnerFamilyKindAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::InnerFamily,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionInnerFamilyKind);

impl ConsumptionCrossSlotRelation {
    /// All closed [`ConsumptionCrossSlotRelation`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::HashCardMatchesSuiteAndReleaseSet,
        Self::SidecarRootMatchesHashCardAndParameterSet,
        Self::PieceGeometryMatchesCounterLayoutAndExtent,
        Self::SwarmLocatorsShareAuthenticatedObjectRoot,
        Self::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
        Self::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
        Self::EnvelopeAndRecipientKeyMatchCredentialFormAndPrincipal,
        Self::CapsuleAndSidecarEntryMatchCredentialFormAndGroupIndex,
        Self::PlaintextOutboardMatchesRootAndDisclosureMode,
        Self::PlaintextMatchesOptionC1AssetRoot,
        Self::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HashCardMatchesSuiteAndReleaseSet => "hash_card_matches_suite_and_release_set",
            Self::SidecarRootMatchesHashCardAndParameterSet => {
                "sidecar_root_matches_hash_card_and_parameter_set"
            }
            Self::PieceGeometryMatchesCounterLayoutAndExtent => {
                "piece_geometry_matches_counter_layout_and_extent"
            }
            Self::SwarmLocatorsShareAuthenticatedObjectRoot => {
                "swarm_locators_share_authenticated_object_root"
            }
            Self::AttemptContextMatchesCredentialIntervalAndHandshakeKey => {
                "attempt_context_matches_credential_interval_and_handshake_key"
            }
            Self::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet => {
                "quorum_view_fresh_within_tau_soft_and_device_within_tau_wallet"
            }
            Self::EnvelopeAndRecipientKeyMatchCredentialFormAndPrincipal => {
                "envelope_and_recipient_key_match_credential_form_and_principal"
            }
            Self::CapsuleAndSidecarEntryMatchCredentialFormAndGroupIndex => {
                "capsule_and_sidecar_entry_match_credential_form_and_group_index"
            }
            Self::PlaintextOutboardMatchesRootAndDisclosureMode => {
                "plaintext_outboard_matches_root_and_disclosure_mode"
            }
            Self::PlaintextMatchesOptionC1AssetRoot => "plaintext_matches_option_c1_asset_root",
            Self::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier => {
                "decrypt_material_memory_only_and_zeroized_at_hard_tier"
            }
        }
    }

    /// Admits a boundary spelling into [`ConsumptionCrossSlotRelation`] or fails closed with [`ConsumptionDeclarationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> ConsumptionCrossSlotRelationAdmissionReturn {
        admit_from_all(
            &Self::ALL,
            ConsumptionDeclarationDomain::CrossSlotRelation,
            Self::name,
            name,
        )
    }
}
impl_try_from_str!(ConsumptionCrossSlotRelation);
