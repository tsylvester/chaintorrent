//! [`PairingStageDeclaration`] validation, infallible `Q17g` constructor, getters, and [`PairingStageDeclarationError`] `Display` and `std::error::Error` implementations for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    MIN_PAIRING_SESSION_NONCE, PairingCommitRevealFormDescriptor, PairingEffectPosture,
    PairingInnerCollaborator, PairingKemSuite, PairingPostAdmissionFailurePosture,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingSlotRelation,
    PairingStageDeclaration, PairingStageDeclarationConstructorParams,
    PairingStageDeclarationError, PairingStageDeclarationReturn, PairingStageIdentifier,
    Q17gDeclarationParams, RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

impl PairingStageDeclaration {
    /// Boundary-validates and constructs a non-irreversible [`PairingStageDeclaration`].
    pub fn try_new(
        params: PairingStageDeclarationConstructorParams,
    ) -> PairingStageDeclarationReturn {
        if params.accepted_kem_suites.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedKemSuites);
        }
        if params.accepted_commit_reveal_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedCommitRevealForms);
        }
        if params.accepted_sas_confirmation_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedSasConfirmationForms);
        }
        if params.accepted_session_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedSessionForms);
        }
        if params.accepted_chain_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedChainForms);
        }
        if params.accepted_pq_anchor_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedPqAnchorForms);
        }
        if params.accepted_recipient_secret_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptyAcceptedRecipientSecretForms);
        }
        if params.required_signer_scheme != SignatureSchemeId::MlDsa87 {
            return Err(PairingStageDeclarationError::NonMlDsa87DeviceSignerScheme {
                actual_scheme: params.required_signer_scheme,
            });
        }
        if params.required_kdf != SuiteKdfIdentifier::Kmac256 {
            return Err(PairingStageDeclarationError::NonPostQuantumPairingKdf {
                actual_kdf: params.required_kdf,
            });
        }
        if params.required_replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(
                PairingStageDeclarationError::UnsupportedPairingReplayKeyingMode {
                    actual_mode: params.required_replay_keying_mode,
                },
            );
        }
        for &secret_form in &params.accepted_recipient_secret_forms {
            let admitted_on_some_chain = params
                .accepted_chain_forms
                .iter()
                .any(|chain| chain.admits_capability_choice(secret_form.capability_choice()));
            if !admitted_on_some_chain {
                return Err(
                    PairingStageDeclarationError::RecipientSecretFormDisallowedOnChain {
                        chain_forms: SuiteChainFormsIdentifier::ChainPq,
                        secret_form,
                    },
                );
            }
        }
        for relation in PairingSlotRelation::ALL {
            if !params.required_slot_relations.contains(&relation) {
                return Err(
                    PairingStageDeclarationError::MissingRequiredPairingSlotRelation {
                        missing_relation: relation,
                    },
                );
            }
        }
        for collaborator in PairingInnerCollaborator::ALL {
            if !params.declared_inner_collaborators.contains(&collaborator) {
                return Err(
                    PairingStageDeclarationError::MissingRequiredInnerCollaborator {
                        missing_collaborator: collaborator,
                    },
                );
            }
        }
        Ok(Self {
            identifier: params.identifier,
            accepted_kem_suites: params.accepted_kem_suites,
            accepted_commit_reveal_forms: params.accepted_commit_reveal_forms,
            accepted_sas_confirmation_forms: params.accepted_sas_confirmation_forms,
            accepted_session_forms: params.accepted_session_forms,
            accepted_chain_forms: params.accepted_chain_forms,
            accepted_pq_anchor_forms: params.accepted_pq_anchor_forms,
            accepted_recipient_secret_forms: params.accepted_recipient_secret_forms,
            required_signer_scheme: params.required_signer_scheme,
            required_kdf: params.required_kdf,
            required_replay_keying_mode: params.required_replay_keying_mode,
            minimum_admission_tier: params.minimum_admission_tier,
            required_slot_relations: params.required_slot_relations,
            declared_inner_collaborators: params.declared_inner_collaborators,
            effect_posture: params.effect_posture,
            failure_posture: params.failure_posture,
        })
    }

    /// Infallibly constructs a valid `Q17g` [`PairingStageDeclaration`] from narrowed coverage profiles with zero runtime checks or panics.
    #[must_use]
    pub fn new_q17g(params: Q17gDeclarationParams) -> Self {
        let (accepted_chain_forms, accepted_recipient_secret_forms) =
            match params.chain_stage_coverage {
                ReleaseCompatibilitySetFormDescriptor::DualStage => (
                    BTreeSet::from([
                        SuiteChainFormsIdentifier::Evm,
                        SuiteChainFormsIdentifier::ChainPq,
                    ]),
                    BTreeSet::from(RecipientDeliverySecretForm::ALL),
                ),
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => (
                    BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
                    BTreeSet::from([
                        RecipientDeliverySecretForm::ModuleLweCat5,
                        RecipientDeliverySecretForm::AlternativeDDual,
                        RecipientDeliverySecretForm::ModuleLweCat3,
                    ]),
                ),
            };
        Self {
            identifier: PairingStageIdentifier::Q17g,
            accepted_kem_suites: params.kem_suite_coverage.accepted_kem_suites(),
            accepted_commit_reveal_forms: params
                .commit_reveal_coverage
                .accepted_commit_reveal_forms(),
            accepted_sas_confirmation_forms: params
                .commit_reveal_coverage
                .accepted_sas_confirmation_forms(),
            accepted_session_forms: params.commit_reveal_coverage.accepted_session_forms(),
            accepted_chain_forms,
            accepted_pq_anchor_forms: BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL),
            accepted_recipient_secret_forms,
            required_signer_scheme: SignatureSchemeId::MlDsa87,
            required_kdf: SuiteKdfIdentifier::Kmac256,
            required_replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            minimum_admission_tier: params.minimum_admission_tier,
            required_slot_relations: BTreeSet::from(PairingSlotRelation::ALL),
            declared_inner_collaborators: BTreeSet::from(PairingInnerCollaborator::ALL),
            effect_posture: PairingEffectPosture::NonIrreversibleInProcess,
            failure_posture:
                PairingPostAdmissionFailurePosture::RuntimeRefusalWithoutIrreversibleEffect,
        }
    }

    /// Returns the declared [`PairingStageIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> PairingStageIdentifier {
        self.identifier
    }

    /// Borrows the accepted [`PairingKemSuite`] set.
    #[must_use]
    pub fn accepted_kem_suites(&self) -> &BTreeSet<PairingKemSuite> {
        &self.accepted_kem_suites
    }

    /// Borrows the accepted [`PairingCommitRevealFormDescriptor`] set.
    #[must_use]
    pub fn accepted_commit_reveal_forms(&self) -> &BTreeSet<PairingCommitRevealFormDescriptor> {
        &self.accepted_commit_reveal_forms
    }

    /// Borrows the accepted [`PairingSasConfirmationFormDescriptor`] set.
    #[must_use]
    pub fn accepted_sas_confirmation_forms(
        &self,
    ) -> &BTreeSet<PairingSasConfirmationFormDescriptor> {
        &self.accepted_sas_confirmation_forms
    }

    /// Borrows the accepted [`PairingSessionFormDescriptor`] set.
    #[must_use]
    pub fn accepted_session_forms(&self) -> &BTreeSet<PairingSessionFormDescriptor> {
        &self.accepted_session_forms
    }

    /// Borrows the accepted [`SuiteChainFormsIdentifier`] set.
    #[must_use]
    pub fn accepted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.accepted_chain_forms
    }

    /// Borrows the accepted [`PqKeyCommitmentFormDescriptor`] set.
    #[must_use]
    pub fn accepted_pq_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.accepted_pq_anchor_forms
    }

    /// Borrows the accepted [`RecipientDeliverySecretForm`] set.
    #[must_use]
    pub fn accepted_recipient_secret_forms(&self) -> &BTreeSet<RecipientDeliverySecretForm> {
        &self.accepted_recipient_secret_forms
    }

    /// Returns the mandatory device signer [`SignatureSchemeId`].
    #[must_use]
    pub const fn required_signer_scheme(&self) -> SignatureSchemeId {
        self.required_signer_scheme
    }

    /// Returns the mandatory session [`SuiteKdfIdentifier`].
    #[must_use]
    pub const fn required_kdf(&self) -> SuiteKdfIdentifier {
        self.required_kdf
    }

    /// Returns the mandatory [`ReplayKeyingModeIdentifier`].
    #[must_use]
    pub const fn required_replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        self.required_replay_keying_mode
    }

    /// Returns the minimum required [`VerifiedAdmissionSettlementTier`].
    #[must_use]
    pub const fn minimum_admission_tier(&self) -> VerifiedAdmissionSettlementTier {
        self.minimum_admission_tier
    }

    /// Borrows the mandatory [`PairingSlotRelation`] set.
    #[must_use]
    pub fn required_slot_relations(&self) -> &BTreeSet<PairingSlotRelation> {
        &self.required_slot_relations
    }

    /// Borrows the declared [`PairingInnerCollaborator`] set.
    #[must_use]
    pub fn declared_inner_collaborators(&self) -> &BTreeSet<PairingInnerCollaborator> {
        &self.declared_inner_collaborators
    }

    /// Returns the declared non-irreversible [`PairingEffectPosture`].
    #[must_use]
    pub const fn effect_posture(&self) -> PairingEffectPosture {
        self.effect_posture
    }

    /// Returns the declared [`PairingPostAdmissionFailurePosture`].
    #[must_use]
    pub const fn failure_posture(&self) -> PairingPostAdmissionFailurePosture {
        self.failure_posture
    }
}

impl Display for PairingStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper refusal: {inner}"),
            Self::IdempotencyPrimitives(inner) => {
                write!(f, "idempotency primitives refusal: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized pairing declaration spelling \"{unrecognized_name}\" in domain {}",
                domain.name()
            ),
            Self::NonPairwiseEnvelopeAlgebra { actual_algebra } => write!(
                f,
                "envelope algebra {} is not a Q17g pairwise device-pairing algebra",
                actual_algebra.name()
            ),
            Self::PairwiseEphemeralKeyForbiddenInSyncBundle { actual_form } => write!(
                f,
                "memory-only pairwise decapsulation key form {} is forbidden inside synced recipient secret bundles",
                actual_form.name()
            ),
            Self::UnverifiedAdmissionSettlementTier { actual_tier } => write!(
                f,
                "settlement tier {} is unconfirmed and cannot authorize pairing secret sync",
                actual_tier.name()
            ),
            Self::ZeroParameterSetDigest => f.write_str(
                "synced recipient secret slot key parameter_set_digest_bytes must be non-zero",
            ),
            Self::ZeroAdmissionTransactionDigest => {
                f.write_str("pairing transcript admission_tx_digest must be non-zero")
            }
            Self::ZeroExplicitSessionNonce => write!(
                f,
                "pairing transcript explicit_session_nonce must be at least {MIN_PAIRING_SESSION_NONCE}"
            ),
            Self::EphemeralDecapsulationKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "ephemeral decapsulation key form {} does not match expected pairwise suite form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::DecapsulationSessionGuardFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "decapsulation session guard form {actual_form} does not match expected form {expected_form}"
            ),
            Self::IncompatibleSessionAndCommitRevealForms {
                session_form,
                commit_reveal_form,
            } => write!(
                f,
                "pairing session form {} does not admit commit-reveal form {}",
                session_form.name(),
                commit_reveal_form.name()
            ),
            Self::IncompatibleSasAndCommitRevealForms {
                sas_confirmation_form,
                commit_reveal_form,
            } => write!(
                f,
                "SAS confirmation form {} does not admit commit-reveal form {}",
                sas_confirmation_form.name(),
                commit_reveal_form.name()
            ),
            Self::EmptySyncedRecipientSecretForms => {
                f.write_str("pairing plan synced_recipient_secret_forms must be non-empty")
            }
            Self::RecipientSecretFormDisallowedOnChain {
                chain_forms,
                secret_form,
            } => write!(
                f,
                "recipient delivery secret form {} is disallowed on chain family {}",
                secret_form.name(),
                chain_forms.name()
            ),
            Self::EmptyAcceptedKemSuites => {
                f.write_str("pairing declaration accepted_kem_suites must be non-empty")
            }
            Self::EmptyAcceptedCommitRevealForms => {
                f.write_str("pairing declaration accepted_commit_reveal_forms must be non-empty")
            }
            Self::EmptyAcceptedSasConfirmationForms => {
                f.write_str("pairing declaration accepted_sas_confirmation_forms must be non-empty")
            }
            Self::EmptyAcceptedSessionForms => {
                f.write_str("pairing declaration accepted_session_forms must be non-empty")
            }
            Self::EmptyAcceptedChainForms => {
                f.write_str("pairing declaration accepted_chain_forms must be non-empty")
            }
            Self::EmptyAcceptedPqAnchorForms => {
                f.write_str("pairing declaration accepted_pq_anchor_forms must be non-empty")
            }
            Self::EmptyAcceptedRecipientSecretForms => {
                f.write_str("pairing declaration accepted_recipient_secret_forms must be non-empty")
            }
            Self::NonMlDsa87DeviceSignerScheme { actual_scheme } => write!(
                f,
                "pairing declaration requires ml_dsa_87 device signer scheme, got {}",
                actual_scheme.name()
            ),
            Self::NonPostQuantumPairingKdf { actual_kdf } => write!(
                f,
                "pairing declaration requires post-quantum kmac256 KDF, got {}",
                actual_kdf.name()
            ),
            Self::UnsupportedPairingReplayKeyingMode { actual_mode } => write!(
                f,
                "pairing declaration requires intent_counter replay keying mode, got {}",
                actual_mode.name()
            ),
            Self::MissingRequiredPairingSlotRelation { missing_relation } => write!(
                f,
                "pairing declaration omits required cross-slot security relation {}",
                missing_relation.name()
            ),
            Self::MissingRequiredInnerCollaborator {
                missing_collaborator,
            } => write!(
                f,
                "pairing declaration omits required inner collaborator {}",
                missing_collaborator.name()
            ),
        }
    }
}

impl Error for PairingStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitives(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::NonPairwiseEnvelopeAlgebra { .. }
            | Self::PairwiseEphemeralKeyForbiddenInSyncBundle { .. }
            | Self::UnverifiedAdmissionSettlementTier { .. }
            | Self::ZeroParameterSetDigest
            | Self::ZeroAdmissionTransactionDigest
            | Self::ZeroExplicitSessionNonce
            | Self::EphemeralDecapsulationKeyFormMismatch { .. }
            | Self::DecapsulationSessionGuardFormMismatch { .. }
            | Self::IncompatibleSessionAndCommitRevealForms { .. }
            | Self::IncompatibleSasAndCommitRevealForms { .. }
            | Self::EmptySyncedRecipientSecretForms
            | Self::RecipientSecretFormDisallowedOnChain { .. }
            | Self::EmptyAcceptedKemSuites
            | Self::EmptyAcceptedCommitRevealForms
            | Self::EmptyAcceptedSasConfirmationForms
            | Self::EmptyAcceptedSessionForms
            | Self::EmptyAcceptedChainForms
            | Self::EmptyAcceptedPqAnchorForms
            | Self::EmptyAcceptedRecipientSecretForms
            | Self::NonMlDsa87DeviceSignerScheme { .. }
            | Self::NonPostQuantumPairingKdf { .. }
            | Self::UnsupportedPairingReplayKeyingMode { .. }
            | Self::MissingRequiredPairingSlotRelation { .. }
            | Self::MissingRequiredInnerCollaborator { .. } => None,
        }
    }
}
