//! Closed identifier `ALL`, `name`, `try_from_name`, and `TryFrom<&str>` implementations for domain, set-kind, member, operation, slot, field, output-form, finality, and cross-slot identifiers in [`super`].

use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface::{
    CompensableRefusalProfile, CompensableRefusalProfileAdmissionReturn,
    IdentityStageCrashRepetitionBehavior, IdentityStageCrashRepetitionBehaviorAdmissionReturn,
    IdentityStageCrossSlotRelation, IdentityStageCrossSlotRelationAdmissionReturn,
    IdentityStageDeclarationDomain, IdentityStageDeclarationDomainAdmissionReturn,
    IdentityStageDeclarationError, IdentityStageDeclarationSetKind,
    IdentityStageDeclarationSetKindAdmissionReturn, IdentityStageFinalityMode,
    IdentityStageFinalityModeAdmissionReturn, IdentityStageIdentifier,
    IdentityStageIdentifierAdmissionReturn, IdentityStageInnerFamilySelection,
    IdentityStageInnerFamilySelectionAdmissionReturn, IdentityStageInputSlot,
    IdentityStageInputSlotAdmissionReturn, IdentityStageOperationKind,
    IdentityStageOperationKindAdmissionReturn, IdentityStageOutputField,
    IdentityStageOutputFieldAdmissionReturn, IdentityStageOutputFormDescriptor,
    IdentityStageOutputFormDescriptorAdmissionReturn, InternalAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IdentityStageDeclarationDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_of(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(IdentityStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

macro_rules! impl_closed_name_admission {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits canonical lowercase snake-case boundary text into this closed identifier.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IdentityStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

pub(super) use impl_closed_name_admission;

impl IdentityStageDeclarationDomain {
    /// Complete ordered array of all 20 closed [`IdentityStageDeclarationDomain`] variants.
    pub const ALL: [Self; 20] = [
        Self::Domain,
        Self::DeclarationSetKind,
        Self::MemberIdentifier,
        Self::OperationKind,
        Self::InputSlot,
        Self::OutputField,
        Self::OutputForm,
        Self::FinalityMode,
        Self::CompensableRefusalProfile,
        Self::CrashRepetitionBehavior,
        Self::InnerFamilySelection,
        Self::CrossSlotRelation,
        Self::CustodyCapability,
        Self::DeviceRole,
        Self::DevicePermission,
        Self::SigningOrigin,
        Self::SubmissionMode,
        Self::Q17gPairingChannelMode,
        Self::RecoveryMode,
        Self::LocalPurgeTarget,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DeclarationSetKind => "declaration_set_kind",
            Self::MemberIdentifier => "member_identifier",
            Self::OperationKind => "operation_kind",
            Self::InputSlot => "input_slot",
            Self::OutputField => "output_field",
            Self::OutputForm => "output_form",
            Self::FinalityMode => "finality_mode",
            Self::CompensableRefusalProfile => "compensable_refusal_profile",
            Self::CrashRepetitionBehavior => "crash_repetition_behavior",
            Self::InnerFamilySelection => "inner_family_selection",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::CustodyCapability => "custody_capability",
            Self::DeviceRole => "device_role",
            Self::DevicePermission => "device_permission",
            Self::SigningOrigin => "signing_origin",
            Self::SubmissionMode => "submission_mode",
            Self::Q17gPairingChannelMode => "q17g_pairing_channel_mode",
            Self::RecoveryMode => "recovery_mode",
            Self::LocalPurgeTarget => "local_purge_target",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageDeclarationDomain,
    IdentityStageDeclarationDomainAdmissionReturn,
    IdentityStageDeclarationDomain::Domain
);

impl IdentityStageDeclarationSetKind {
    /// Complete ordered array of all 17 closed [`IdentityStageDeclarationSetKind`] variants.
    pub const ALL: [Self; 17] = [
        Self::AcceptedOperations,
        Self::AcceptedChainForms,
        Self::AcceptedIntentForms,
        Self::AcceptedHandshakeForms,
        Self::AcceptedPqCommitmentForms,
        Self::AcceptedDidAnchorForms,
        Self::AcceptedRecipientEnvelopePublicKeyForms,
        Self::AcceptedRecipientPopForms,
        Self::AcceptedPairwisePublicKeyForms,
        Self::AcceptedPairwisePopForms,
        Self::AcceptedPairwiseWrapCoinsForms,
        Self::AcceptedSigningOrigins,
        Self::AcceptedDeviceRoles,
        Self::AcceptedCustodyCapabilities,
        Self::AcceptedSubmissionModes,
        Self::InnerFamilySelections,
        Self::RequiredCrossSlotRelations,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedOperations => "accepted_operations",
            Self::AcceptedChainForms => "accepted_chain_forms",
            Self::AcceptedIntentForms => "accepted_intent_forms",
            Self::AcceptedHandshakeForms => "accepted_handshake_forms",
            Self::AcceptedPqCommitmentForms => "accepted_pq_commitment_forms",
            Self::AcceptedDidAnchorForms => "accepted_did_anchor_forms",
            Self::AcceptedRecipientEnvelopePublicKeyForms => {
                "accepted_recipient_envelope_public_key_forms"
            }
            Self::AcceptedRecipientPopForms => "accepted_recipient_pop_forms",
            Self::AcceptedPairwisePublicKeyForms => "accepted_pairwise_public_key_forms",
            Self::AcceptedPairwisePopForms => "accepted_pairwise_pop_forms",
            Self::AcceptedPairwiseWrapCoinsForms => "accepted_pairwise_wrap_coins_forms",
            Self::AcceptedSigningOrigins => "accepted_signing_origins",
            Self::AcceptedDeviceRoles => "accepted_device_roles",
            Self::AcceptedCustodyCapabilities => "accepted_custody_capabilities",
            Self::AcceptedSubmissionModes => "accepted_submission_modes",
            Self::InnerFamilySelections => "inner_family_selections",
            Self::RequiredCrossSlotRelations => "required_cross_slot_relations",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageDeclarationSetKind,
    IdentityStageDeclarationSetKindAdmissionReturn,
    IdentityStageDeclarationDomain::DeclarationSetKind
);

impl IdentityStageIdentifier {
    /// Complete ordered array of all closed [`IdentityStageIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::AccountLifecycle];

    /// Total canonical lowercase snake-case boundary spelling (`"account_lifecycle"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AccountLifecycle => "account_lifecycle",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageIdentifier,
    IdentityStageIdentifierAdmissionReturn,
    IdentityStageDeclarationDomain::MemberIdentifier
);

impl IdentityStageOperationKind {
    /// Complete ordered array of all 11 closed [`IdentityStageOperationKind`] variants.
    pub const ALL: [Self; 11] = [
        Self::BindIdentity,
        Self::RegisterEnvelopeKeys,
        Self::RotatePqKeyCommitment,
        Self::CoordinateQ17gPairing,
        Self::AdmitDevice,
        Self::RescopeDevice,
        Self::RevokeDevice,
        Self::PurgeRevokedDeviceLocalState,
        Self::UpgradeCustodyInPlace,
        Self::RecoverIdentity,
        Self::RotateAuthority,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BindIdentity => "bind_identity",
            Self::RegisterEnvelopeKeys => "register_envelope_keys",
            Self::RotatePqKeyCommitment => "rotate_pq_key_commitment",
            Self::CoordinateQ17gPairing => "coordinate_q17g_pairing",
            Self::AdmitDevice => "admit_device",
            Self::RescopeDevice => "rescope_device",
            Self::RevokeDevice => "revoke_device",
            Self::PurgeRevokedDeviceLocalState => "purge_revoked_device_local_state",
            Self::UpgradeCustodyInPlace => "upgrade_custody_in_place",
            Self::RecoverIdentity => "recover_identity",
            Self::RotateAuthority => "rotate_authority",
        }
    }

    /// Maps on-chain intent-bearing operations to their unique [`IntentActionKind`], returning `None` for local/custody operations (`IW-01`, `IW-03`, `LC-13`, `X33`).
    #[must_use]
    pub const fn expected_intent_action(self) -> Option<IntentActionKind> {
        match self {
            Self::BindIdentity => Some(IntentActionKind::BindHandshakeKey),
            Self::RegisterEnvelopeKeys => Some(IntentActionKind::RegisterEnvelopeKeys),
            Self::RotatePqKeyCommitment => Some(IntentActionKind::RotatePqKeyCommitment),
            Self::AdmitDevice => Some(IntentActionKind::AdmitDevice),
            Self::RescopeDevice => Some(IntentActionKind::RescopeDevice),
            Self::RevokeDevice => Some(IntentActionKind::RevokeDevice),
            Self::RotateAuthority => Some(IntentActionKind::TransferAuthority),
            Self::CoordinateQ17gPairing
            | Self::PurgeRevokedDeviceLocalState
            | Self::UpgradeCustodyInPlace
            | Self::RecoverIdentity => None,
        }
    }

    /// Returns `true` for operations unconditionally restricted to [`super::IdentityDeviceRole::Root`] (`IW-05`, `LC-13`).
    #[must_use]
    pub const fn requires_root_authority(self) -> bool {
        match self {
            Self::BindIdentity
            | Self::RegisterEnvelopeKeys
            | Self::RotatePqKeyCommitment
            | Self::CoordinateQ17gPairing
            | Self::AdmitDevice
            | Self::RescopeDevice
            | Self::RevokeDevice
            | Self::UpgradeCustodyInPlace
            | Self::RotateAuthority => true,
            Self::PurgeRevokedDeviceLocalState | Self::RecoverIdentity => false,
        }
    }
}

impl_closed_name_admission!(
    IdentityStageOperationKind,
    IdentityStageOperationKindAdmissionReturn,
    IdentityStageDeclarationDomain::OperationKind
);

impl IdentityStageInputSlot {
    /// Complete ordered array of all 18 closed [`IdentityStageInputSlot`] variants.
    pub const ALL: [Self; 18] = [
        Self::Principal,
        Self::SuccessorPrincipal,
        Self::SignedIntent,
        Self::HandshakeKeyCommitment,
        Self::PqKeyCommitment,
        Self::DidDocumentAnchor,
        Self::EnvelopePublicKey,
        Self::PopStatement,
        Self::RecipientEnvelopeSecret,
        Self::PairwiseWrapCoins,
        Self::PresenceConfirmation,
        Self::CompatibilityStatement,
        Self::DeviceKeyCommitment,
        Self::RevocationStateView,
        Self::CustodySecret,
        Self::PreservedParameterSet,
        Self::PreservedSuite,
        Self::PreservedDeployment,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Principal => "principal",
            Self::SuccessorPrincipal => "successor_principal",
            Self::SignedIntent => "signed_intent",
            Self::HandshakeKeyCommitment => "handshake_key_commitment",
            Self::PqKeyCommitment => "pq_key_commitment",
            Self::DidDocumentAnchor => "did_document_anchor",
            Self::EnvelopePublicKey => "envelope_public_key",
            Self::PopStatement => "pop_statement",
            Self::RecipientEnvelopeSecret => "recipient_envelope_secret",
            Self::PairwiseWrapCoins => "pairwise_wrap_coins",
            Self::PresenceConfirmation => "presence_confirmation",
            Self::CompatibilityStatement => "compatibility_statement",
            Self::DeviceKeyCommitment => "device_key_commitment",
            Self::RevocationStateView => "revocation_state_view",
            Self::CustodySecret => "custody_secret",
            Self::PreservedParameterSet => "preserved_parameter_set",
            Self::PreservedSuite => "preserved_suite",
            Self::PreservedDeployment => "preserved_deployment",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageInputSlot,
    IdentityStageInputSlotAdmissionReturn,
    IdentityStageDeclarationDomain::InputSlot
);

impl IdentityStageOutputField {
    /// Complete ordered array of all 12 closed [`IdentityStageOutputField`] variants.
    pub const ALL: [Self; 12] = [
        Self::PrincipalForm,
        Self::HandshakeKeyCommitmentForm,
        Self::PqKeyCommitmentForm,
        Self::DidDocumentAnchorForm,
        Self::EnvelopePublicKeyForm,
        Self::PairwiseSyncEnvelopeForm,
        Self::DeviceKeyCommitmentForm,
        Self::PurgedLocalStateForm,
        Self::CustodyUpgradeReceiptForm,
        Self::PreservedParameterSetForm,
        Self::PreservedSuiteForm,
        Self::PreservedDeploymentForm,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalForm => "principal_form",
            Self::HandshakeKeyCommitmentForm => "handshake_key_commitment_form",
            Self::PqKeyCommitmentForm => "pq_key_commitment_form",
            Self::DidDocumentAnchorForm => "did_document_anchor_form",
            Self::EnvelopePublicKeyForm => "envelope_public_key_form",
            Self::PairwiseSyncEnvelopeForm => "pairwise_sync_envelope_form",
            Self::DeviceKeyCommitmentForm => "device_key_commitment_form",
            Self::PurgedLocalStateForm => "purged_local_state_form",
            Self::CustodyUpgradeReceiptForm => "custody_upgrade_receipt_form",
            Self::PreservedParameterSetForm => "preserved_parameter_set_form",
            Self::PreservedSuiteForm => "preserved_suite_form",
            Self::PreservedDeploymentForm => "preserved_deployment_form",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageOutputField,
    IdentityStageOutputFieldAdmissionReturn,
    IdentityStageDeclarationDomain::OutputField
);

impl IdentityStageOutputFormDescriptor {
    /// Complete ordered array of all 11 closed [`IdentityStageOutputFormDescriptor`] variants.
    pub const ALL: [Self; 11] = [
        Self::BoundIdentity,
        Self::RegisteredEnvelopeKeys,
        Self::RotatedPqKeyCommitment,
        Self::PairedReaderEnvelopeSync,
        Self::AdmittedDevice,
        Self::RescopedDevice,
        Self::RevokedDevice,
        Self::PurgedRevokedDevice,
        Self::UpgradedCustody,
        Self::RecoveredIdentity,
        Self::RotatedAuthority,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundIdentity => "bound_identity",
            Self::RegisteredEnvelopeKeys => "registered_envelope_keys",
            Self::RotatedPqKeyCommitment => "rotated_pq_key_commitment",
            Self::PairedReaderEnvelopeSync => "paired_reader_envelope_sync",
            Self::AdmittedDevice => "admitted_device",
            Self::RescopedDevice => "rescoped_device",
            Self::RevokedDevice => "revoked_device",
            Self::PurgedRevokedDevice => "purged_revoked_device",
            Self::UpgradedCustody => "upgraded_custody",
            Self::RecoveredIdentity => "recovered_identity",
            Self::RotatedAuthority => "rotated_authority",
        }
    }

    /// Projects the bijectively paired [`IdentityStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> IdentityStageOperationKind {
        match self {
            Self::BoundIdentity => IdentityStageOperationKind::BindIdentity,
            Self::RegisteredEnvelopeKeys => IdentityStageOperationKind::RegisterEnvelopeKeys,
            Self::RotatedPqKeyCommitment => IdentityStageOperationKind::RotatePqKeyCommitment,
            Self::PairedReaderEnvelopeSync => IdentityStageOperationKind::CoordinateQ17gPairing,
            Self::AdmittedDevice => IdentityStageOperationKind::AdmitDevice,
            Self::RescopedDevice => IdentityStageOperationKind::RescopeDevice,
            Self::RevokedDevice => IdentityStageOperationKind::RevokeDevice,
            Self::PurgedRevokedDevice => IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            Self::UpgradedCustody => IdentityStageOperationKind::UpgradeCustodyInPlace,
            Self::RecoveredIdentity => IdentityStageOperationKind::RecoverIdentity,
            Self::RotatedAuthority => IdentityStageOperationKind::RotateAuthority,
        }
    }

    /// Projects the bijectively paired [`IdentityStageOutputFormDescriptor`] from `operation`.
    #[must_use]
    pub const fn from_operation_kind(operation: IdentityStageOperationKind) -> Self {
        match operation {
            IdentityStageOperationKind::BindIdentity => Self::BoundIdentity,
            IdentityStageOperationKind::RegisterEnvelopeKeys => Self::RegisteredEnvelopeKeys,
            IdentityStageOperationKind::RotatePqKeyCommitment => Self::RotatedPqKeyCommitment,
            IdentityStageOperationKind::CoordinateQ17gPairing => Self::PairedReaderEnvelopeSync,
            IdentityStageOperationKind::AdmitDevice => Self::AdmittedDevice,
            IdentityStageOperationKind::RescopeDevice => Self::RescopedDevice,
            IdentityStageOperationKind::RevokeDevice => Self::RevokedDevice,
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState => Self::PurgedRevokedDevice,
            IdentityStageOperationKind::UpgradeCustodyInPlace => Self::UpgradedCustody,
            IdentityStageOperationKind::RecoverIdentity => Self::RecoveredIdentity,
            IdentityStageOperationKind::RotateAuthority => Self::RotatedAuthority,
        }
    }
}

impl_closed_name_admission!(
    IdentityStageOutputFormDescriptor,
    IdentityStageOutputFormDescriptorAdmissionReturn,
    IdentityStageDeclarationDomain::OutputForm
);

impl IdentityStageFinalityMode {
    /// Complete ordered array of all 3 closed [`IdentityStageFinalityMode`] variants.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Terminal, Self::Resumable];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Terminal => "terminal",
            Self::Resumable => "resumable",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageFinalityMode,
    IdentityStageFinalityModeAdmissionReturn,
    IdentityStageDeclarationDomain::FinalityMode
);

impl CompensableRefusalProfile {
    /// Complete ordered array of all 3 closed [`CompensableRefusalProfile`] variants.
    pub const ALL: [Self; 3] = [
        Self::NoPostAdmissionRefusal,
        Self::RefusesBeforeOwnEffectOnly,
        Self::RefusesAfterOwnEffect,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoPostAdmissionRefusal => "no_post_admission_refusal",
            Self::RefusesBeforeOwnEffectOnly => "refuses_before_own_effect_only",
            Self::RefusesAfterOwnEffect => "refuses_after_own_effect",
        }
    }
}

impl_closed_name_admission!(
    CompensableRefusalProfile,
    CompensableRefusalProfileAdmissionReturn,
    IdentityStageDeclarationDomain::CompensableRefusalProfile
);

impl IdentityStageCrashRepetitionBehavior {
    /// Complete ordered array of both closed [`IdentityStageCrashRepetitionBehavior`] variants.
    pub const ALL: [Self; 2] = [
        Self::DeduplicatedByServiceIdentity,
        Self::MayRepeatAfterCrash,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedByServiceIdentity => "deduplicated_by_service_identity",
            Self::MayRepeatAfterCrash => "may_repeat_after_crash",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageCrashRepetitionBehavior,
    IdentityStageCrashRepetitionBehaviorAdmissionReturn,
    IdentityStageDeclarationDomain::CrashRepetitionBehavior
);

impl IdentityStageInnerFamilySelection {
    /// Complete ordered array of all 8 closed [`IdentityStageInnerFamilySelection`] variants.
    pub const ALL: [Self; 8] = [
        Self::Custody,
        Self::PairingStage,
        Self::Wallet,
        Self::Identity,
        Self::Chain,
        Self::Submission,
        Self::IdempotencyStore,
        Self::AtRestCipher,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Custody => "custody",
            Self::PairingStage => "pairing_stage",
            Self::Wallet => "wallet",
            Self::Identity => "identity",
            Self::Chain => "chain",
            Self::Submission => "submission",
            Self::IdempotencyStore => "idempotency_store",
            Self::AtRestCipher => "at_rest_cipher",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageInnerFamilySelection,
    IdentityStageInnerFamilySelectionAdmissionReturn,
    IdentityStageDeclarationDomain::InnerFamilySelection
);

impl IdentityStageCrossSlotRelation {
    /// Complete ordered array of all 8 closed [`IdentityStageCrossSlotRelation`] variants.
    pub const ALL: [Self; 8] = [
        Self::PrincipalMatchesChainForms,
        Self::SignedIntentMatchesChainAndAction,
        Self::EnvelopeKeyDisjointFromWalletKey,
        Self::PopMatchesEnvelopePublicKeyAndPrincipal,
        Self::PqRotationSignedByExistingMlDsa87Anchor,
        Self::PairwiseWrapCoinsMatchPairwiseEnvelopeForm,
        Self::AuthorityRotationPreservesParameterSetAndAssetBinding,
        Self::RevokedDevicePurgeMatchesStateViewDevice,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalMatchesChainForms => "principal_matches_chain_forms",
            Self::SignedIntentMatchesChainAndAction => "signed_intent_matches_chain_and_action",
            Self::EnvelopeKeyDisjointFromWalletKey => "envelope_key_disjoint_from_wallet_key",
            Self::PopMatchesEnvelopePublicKeyAndPrincipal => {
                "pop_matches_envelope_public_key_and_principal"
            }
            Self::PqRotationSignedByExistingMlDsa87Anchor => {
                "pq_rotation_signed_by_existing_ml_dsa_87_anchor"
            }
            Self::PairwiseWrapCoinsMatchPairwiseEnvelopeForm => {
                "pairwise_wrap_coins_match_pairwise_envelope_form"
            }
            Self::AuthorityRotationPreservesParameterSetAndAssetBinding => {
                "authority_rotation_preserves_parameter_set_and_asset_binding"
            }
            Self::RevokedDevicePurgeMatchesStateViewDevice => {
                "revoked_device_purge_matches_state_view_device"
            }
        }
    }
}

impl_closed_name_admission!(
    IdentityStageCrossSlotRelation,
    IdentityStageCrossSlotRelationAdmissionReturn,
    IdentityStageDeclarationDomain::CrossSlotRelation
);
