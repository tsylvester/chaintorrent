//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for move-only custody carriers, recovery arm payloads, and static member declarations in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_receipt, build_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_secret_key_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    CommitRevealRootWrapRecovery, ConsumedPairingDecapsulationKey, HedgedCoinsRecovery,
    PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingEffectPosture, PairingInnerCollaborator,
    PairingKemSuite, PairingPostAdmissionFailurePosture, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingSlotRelation, PairingStageDeclaration,
    PairingStageDeclarationConstructorParams, PairingStageDeclarationError, PairingStageIdentifier,
    Q17gCommitRevealCoverage, Q17gDeclarationParams, Q17gKemSuiteCoverage, QrRootWrapRecovery,
    ReaderUnwrapRecovery, RecipientDeliverySecretForm, SingleUsePairingDecapsulationKey,
    SingleUsePairingDecapsulationKeyCommitError, SingleUsePairingDecapsulationKeyConstructorParams,
    VerifiedAdmissionSettlementTier,
};

const EPHEMERAL_PAIRING_GUARD_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
    },
};

const PRESENCE_NONCE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::PublicUnscoped {
    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
    declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
};

fn build_ephemeral_pairing_single_use_wrapper() -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(EPHEMERAL_PAIRING_GUARD_FORM),
        material: None,
    })
}

fn build_presence_nonce_single_use_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(PRESENCE_NONCE_FORM),
        material: None,
    })
}

/// Optional field overrides for [`build_single_use_pairing_decapsulation_key_constructor_params`] and [`build_single_use_pairing_decapsulation_key`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement `MemoryOnly` pairwise `dk_pair` [`EnvelopeSecretKeyProduct`].
    pub secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement `32`-byte `Unscoped` `EphemeralPairingSecret` [`SingleUseWrapper`].
    pub session_guard: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`SingleUsePairingDecapsulationKeyConstructorParams`].
#[must_use]
pub fn build_single_use_pairing_decapsulation_key_constructor_params(
    overrides: SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
) -> SingleUsePairingDecapsulationKeyConstructorParams {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    let secret_key = overrides.secret_key.unwrap_or_else(|| {
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(kem_suite.ephemeral_secret_key_form()),
            view: None,
        })
    });
    let session_guard = overrides
        .session_guard
        .unwrap_or_else(build_ephemeral_pairing_single_use_wrapper);
    SingleUsePairingDecapsulationKeyConstructorParams {
        kem_suite,
        secret_key,
        session_guard,
    }
}

/// Builds a real move-only [`SingleUsePairingDecapsulationKey`] via [`SingleUsePairingDecapsulationKey::try_new`].
#[must_use]
pub fn build_single_use_pairing_decapsulation_key(
    overrides: SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
) -> SingleUsePairingDecapsulationKey {
    SingleUsePairingDecapsulationKey::try_new(
        build_single_use_pairing_decapsulation_key_constructor_params(overrides),
    )
    .expect("built SingleUsePairingDecapsulationKeyConstructorParams satisfy pairwise key and guard invariants")
}

/// Optional field overrides for [`build_consumed_pairing_decapsulation_key`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConsumedPairingDecapsulationKeyOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement `MemoryOnly` pairwise `dk_pair` [`EnvelopeSecretKeyProduct`].
    pub secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`ConsumedPairingDecapsulationKey`].
#[must_use]
pub fn build_consumed_pairing_decapsulation_key(
    overrides: ConsumedPairingDecapsulationKeyOverrides,
) -> ConsumedPairingDecapsulationKey {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    let secret_key = overrides.secret_key.unwrap_or_else(|| {
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(kem_suite.ephemeral_secret_key_form()),
            view: None,
        })
    });
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(EPHEMERAL_PAIRING_GUARD_FORM),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        })
    });
    ConsumedPairingDecapsulationKey {
        kem_suite,
        secret_key,
        commit_receipt,
    }
}

/// Optional field overrides for [`build_single_use_pairing_decapsulation_key_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUsePairingDecapsulationKeyCommitErrorOverrides {
    /// Optional replacement [`PairingStageDeclarationError`] refusal reason.
    pub reason: Option<PairingStageDeclarationError>,
    /// Optional replacement unconsumed [`SingleUsePairingDecapsulationKey`].
    pub unconsumed: Option<SingleUsePairingDecapsulationKey>,
}

/// Builds a valid move-only [`SingleUsePairingDecapsulationKeyCommitError`].
#[must_use]
pub fn build_single_use_pairing_decapsulation_key_commit_error(
    overrides: SingleUsePairingDecapsulationKeyCommitErrorOverrides,
) -> SingleUsePairingDecapsulationKeyCommitError {
    let reason = overrides
        .reason
        .unwrap_or(PairingStageDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::EphemeralPairingSecret,
                },
            ),
        ));
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_pairing_decapsulation_key(
            SingleUsePairingDecapsulationKeyConstructorParamsOverrides::default(),
        )
    });
    SingleUsePairingDecapsulationKeyCommitError {
        reason: Box::new(reason),
        unconsumed: Box::new(unconsumed),
    }
}

/// Optional field overrides for [`build_hedged_coins_recovery`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HedgedCoinsRecoveryOverrides {
    /// Optional replacement pairwise hedged [`WrapCoinsProduct`].
    pub hedged_wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds a valid move-only [`HedgedCoinsRecovery`].
#[must_use]
pub fn build_hedged_coins_recovery(overrides: HedgedCoinsRecoveryOverrides) -> HedgedCoinsRecovery {
    HedgedCoinsRecovery {
        hedged_wrap_coins: overrides.hedged_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_qr_root_wrap_recovery`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct QrRootWrapRecoveryOverrides {
    /// Optional replacement pairwise hedged [`WrapCoinsProduct`].
    pub hedged_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement `XA-02` presence-confirmation nonce [`SingleUseWrapper`].
    pub local_presence_nonce: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`QrRootWrapRecovery`].
#[must_use]
pub fn build_qr_root_wrap_recovery(overrides: QrRootWrapRecoveryOverrides) -> QrRootWrapRecovery {
    QrRootWrapRecovery {
        hedged_wrap_coins: overrides.hedged_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
        local_presence_nonce: overrides
            .local_presence_nonce
            .unwrap_or_else(build_presence_nonce_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_commit_reveal_root_wrap_recovery`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommitRevealRootWrapRecoveryOverrides {
    /// Optional replacement pre-established session-key [`SingleUseWrapper`].
    pub pre_established_session_key: Option<SingleUseWrapper>,
    /// Optional replacement commit-reveal `r_R` token [`SingleUseWrapper`].
    pub commit_reveal_token: Option<SingleUseWrapper>,
    /// Optional replacement `XA-02` presence-confirmation nonce [`SingleUseWrapper`].
    pub local_presence_nonce: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`CommitRevealRootWrapRecovery`].
#[must_use]
pub fn build_commit_reveal_root_wrap_recovery(
    overrides: CommitRevealRootWrapRecoveryOverrides,
) -> CommitRevealRootWrapRecovery {
    CommitRevealRootWrapRecovery {
        pre_established_session_key: overrides
            .pre_established_session_key
            .unwrap_or_else(build_ephemeral_pairing_single_use_wrapper),
        commit_reveal_token: overrides
            .commit_reveal_token
            .unwrap_or_else(build_ephemeral_pairing_single_use_wrapper),
        local_presence_nonce: overrides
            .local_presence_nonce
            .unwrap_or_else(build_presence_nonce_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_reader_unwrap_recovery`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReaderUnwrapRecoveryOverrides {
    /// Optional replacement move-only [`SingleUsePairingDecapsulationKey`].
    pub ephemeral_decapsulation_key: Option<SingleUsePairingDecapsulationKey>,
    /// Optional replacement `XA-02` presence-confirmation nonce [`SingleUseWrapper`].
    pub local_presence_nonce: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`ReaderUnwrapRecovery`].
#[must_use]
pub fn build_reader_unwrap_recovery(
    overrides: ReaderUnwrapRecoveryOverrides,
) -> ReaderUnwrapRecovery {
    ReaderUnwrapRecovery {
        ephemeral_decapsulation_key: overrides.ephemeral_decapsulation_key.unwrap_or_else(|| {
            build_single_use_pairing_decapsulation_key(
                SingleUsePairingDecapsulationKeyConstructorParamsOverrides::default(),
            )
        }),
        local_presence_nonce: overrides
            .local_presence_nonce
            .unwrap_or_else(build_presence_nonce_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_q17g_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Q17gDeclarationParamsOverrides {
    /// Optional replacement [`Q17gKemSuiteCoverage`].
    pub kem_suite_coverage: Option<Q17gKemSuiteCoverage>,
    /// Optional replacement [`Q17gCommitRevealCoverage`].
    pub commit_reveal_coverage: Option<Q17gCommitRevealCoverage>,
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub chain_stage_coverage: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement [`VerifiedAdmissionSettlementTier`].
    pub minimum_admission_tier: Option<VerifiedAdmissionSettlementTier>,
}

/// Builds valid [`Q17gDeclarationParams`].
#[must_use]
pub fn build_q17g_declaration_params(
    overrides: Q17gDeclarationParamsOverrides,
) -> Q17gDeclarationParams {
    Q17gDeclarationParams {
        kem_suite_coverage: overrides
            .kem_suite_coverage
            .unwrap_or(Q17gKemSuiteCoverage::BothTargetAndHybridFloor),
        commit_reveal_coverage: overrides
            .commit_reveal_coverage
            .unwrap_or(Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal),
        chain_stage_coverage: overrides
            .chain_stage_coverage
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        minimum_admission_tier: overrides
            .minimum_admission_tier
            .unwrap_or(VerifiedAdmissionSettlementTier::Soft),
    }
}

/// Optional field overrides for [`build_pairing_stage_declaration_constructor_params`] and [`build_pairing_stage_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageDeclarationConstructorParamsOverrides {
    /// Optional replacement [`PairingStageIdentifier`].
    pub identifier: Option<PairingStageIdentifier>,
    /// Optional replacement accepted `Q17g` KEM suites set.
    pub accepted_kem_suites: Option<BTreeSet<PairingKemSuite>>,
    /// Optional replacement accepted commit-reveal forms set.
    pub accepted_commit_reveal_forms: Option<BTreeSet<PairingCommitRevealFormDescriptor>>,
    /// Optional replacement accepted `XA-02` confirmation forms set.
    pub accepted_sas_confirmation_forms: Option<BTreeSet<PairingSasConfirmationFormDescriptor>>,
    /// Optional replacement accepted session transform forms set.
    pub accepted_session_forms: Option<BTreeSet<PairingSessionFormDescriptor>>,
    /// Optional replacement accepted chain forms set.
    pub accepted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement accepted `ML-DSA-87` anchor forms set.
    pub accepted_pq_anchor_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted recipient delivery secret forms set.
    pub accepted_recipient_secret_forms: Option<BTreeSet<RecipientDeliverySecretForm>>,
    /// Optional replacement required device signer [`SignatureSchemeId`].
    pub required_signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement required [`SuiteKdfIdentifier`].
    pub required_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement required [`ReplayKeyingModeIdentifier`].
    pub required_replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement minimum [`VerifiedAdmissionSettlementTier`].
    pub minimum_admission_tier: Option<VerifiedAdmissionSettlementTier>,
    /// Optional replacement required [`PairingSlotRelation`] set.
    pub required_slot_relations: Option<BTreeSet<PairingSlotRelation>>,
    /// Optional replacement declared [`PairingInnerCollaborator`] set.
    pub declared_inner_collaborators: Option<BTreeSet<PairingInnerCollaborator>>,
    /// Optional replacement [`PairingEffectPosture`].
    pub effect_posture: Option<PairingEffectPosture>,
    /// Optional replacement [`PairingPostAdmissionFailurePosture`].
    pub failure_posture: Option<PairingPostAdmissionFailurePosture>,
}

/// Builds valid [`PairingStageDeclarationConstructorParams`].
#[must_use]
pub fn build_pairing_stage_declaration_constructor_params(
    overrides: PairingStageDeclarationConstructorParamsOverrides,
) -> PairingStageDeclarationConstructorParams {
    PairingStageDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(PairingStageIdentifier::Q17g),
        accepted_kem_suites: overrides
            .accepted_kem_suites
            .unwrap_or_else(|| BTreeSet::from(PairingKemSuite::ALL)),
        accepted_commit_reveal_forms: overrides
            .accepted_commit_reveal_forms
            .unwrap_or_else(|| BTreeSet::from(PairingCommitRevealFormDescriptor::ALL)),
        accepted_sas_confirmation_forms: overrides
            .accepted_sas_confirmation_forms
            .unwrap_or_else(|| BTreeSet::from(PairingSasConfirmationFormDescriptor::ALL)),
        accepted_session_forms: overrides
            .accepted_session_forms
            .unwrap_or_else(|| BTreeSet::from(PairingSessionFormDescriptor::ALL)),
        accepted_chain_forms: overrides
            .accepted_chain_forms
            .unwrap_or_else(|| BTreeSet::from(SuiteChainFormsIdentifier::ALL)),
        accepted_pq_anchor_forms: overrides
            .accepted_pq_anchor_forms
            .unwrap_or_else(|| BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL)),
        accepted_recipient_secret_forms: overrides
            .accepted_recipient_secret_forms
            .unwrap_or_else(|| BTreeSet::from(RecipientDeliverySecretForm::ALL)),
        required_signer_scheme: overrides
            .required_signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        required_kdf: overrides
            .required_kdf
            .unwrap_or(SuiteKdfIdentifier::Kmac256),
        required_replay_keying_mode: overrides
            .required_replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        minimum_admission_tier: overrides
            .minimum_admission_tier
            .unwrap_or(VerifiedAdmissionSettlementTier::Soft),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| BTreeSet::from(PairingSlotRelation::ALL)),
        declared_inner_collaborators: overrides
            .declared_inner_collaborators
            .unwrap_or_else(|| BTreeSet::from(PairingInnerCollaborator::ALL)),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(PairingEffectPosture::NonIrreversibleInProcess),
        failure_posture: overrides
            .failure_posture
            .unwrap_or(PairingPostAdmissionFailurePosture::RuntimeRefusalWithoutIrreversibleEffect),
    }
}

/// Builds a real validated [`PairingStageDeclaration`] via [`PairingStageDeclaration::try_new`].
#[must_use]
pub fn build_pairing_stage_declaration(
    overrides: PairingStageDeclarationConstructorParamsOverrides,
) -> PairingStageDeclaration {
    PairingStageDeclaration::try_new(build_pairing_stage_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built PairingStageDeclarationConstructorParams satisfy all Q17g declaration invariants",
    )
}
