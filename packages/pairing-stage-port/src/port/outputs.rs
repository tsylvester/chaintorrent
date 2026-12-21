//! Validated stage output constructors, typed accessors, `into_parts` decompositions, and [`PairingStageOutput`] projections for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    MAX_SYNCED_RECIPIENT_SECRET_FORMS, MIN_SYNCED_RECIPIENT_SECRET_FORMS, PAIRING_COMMITMENT_BYTES,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingKemSuite,
    PairingOutputSlot, PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    RecipientDeliverySecretForm, SingleUsePairingDecapsulationKey, SyncedEnvelopeSecretSlotKey,
    SyncedEnvelopeSecretSlotKeyConstructorParams,
};

use super::interface::{
    IssuedRootChallengeOutput, IssuedRootChallengeOutputConstructorParams,
    IssuedRootChallengeOutputParts, IssuedRootChallengeOutputReturn,
    PairingBootstrapCommitmentArtifact, PairingOutputKind, PairingPortValidationError,
    PairingStageOutput, PairwiseKemChallengeCiphertext, PreparedReaderBootstrapOutput,
    PreparedReaderBootstrapOutputConstructorParams, PreparedReaderBootstrapOutputParts,
    PreparedReaderBootstrapOutputReturn, SyncedReaderSecretsOutput,
    SyncedReaderSecretsOutputConstructorParams, SyncedReaderSecretsOutputReturn,
    SyncedRecipientSecretEntry, WrappedSecretsOutput, WrappedSecretsOutputConstructorParams,
    WrappedSecretsOutputReturn,
};

const fn is_admitted_pre_established_session_key_form(form: SingleUseFormDescriptor) -> bool {
    match form {
        SingleUseFormDescriptor::Unscoped { secret_form } => match secret_form {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
            | SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length,
            } => {
                declared_byte_length == PAIRING_RANDOMNESS_TOKEN_BYTES
                    || declared_byte_length == PAIRING_COMMITMENT_BYTES
            }
            SecretFormDescriptor::IdentitySigningKey { .. }
            | SecretFormDescriptor::PostQuantumAnchorKey { .. }
            | SecretFormDescriptor::RecipientEnvelopeSecret { .. }
            | SecretFormDescriptor::IssuanceSecret { .. }
            | SecretFormDescriptor::HolderSeed { .. }
            | SecretFormDescriptor::PublisherDerivationSeed { .. }
            | SecretFormDescriptor::WrappingKey { .. }
            | SecretFormDescriptor::DecryptedCredential { .. }
            | SecretFormDescriptor::PieceGroupKey { .. }
            | SecretFormDescriptor::VerificationSecret { .. }
            | SecretFormDescriptor::CipherState { .. }
            | SecretFormDescriptor::TrapdoorSetupIntermediate { .. }
            | SecretFormDescriptor::ProtocolWitness { .. }
            | SecretFormDescriptor::EntropyDraw { .. } => false,
        },
        SingleUseFormDescriptor::AssetScoped { .. }
        | SingleUseFormDescriptor::EntitlementScoped { .. }
        | SingleUseFormDescriptor::PublicUnscoped { .. } => false,
    }
}

impl PreparedReaderBootstrapOutput {
    /// Validates `reader_ephemeral_public_key` suite alignment with `kem_suite`, dropping move-only secrets immediately on refusal (`IW-05`).
    pub fn try_new(
        params: PreparedReaderBootstrapOutputConstructorParams,
    ) -> PreparedReaderBootstrapOutputReturn {
        let expected_form = params.kem_suite.ephemeral_public_key_form();
        let actual_form = params.reader_ephemeral_public_key.form_descriptor();
        if actual_form != expected_form {
            return Err(
                PairingPortValidationError::EphemeralPublicKeySuiteMismatch {
                    kem_suite: params.kem_suite,
                    expected_form,
                    actual_form,
                },
            );
        }
        Ok(Self {
            kem_suite: params.kem_suite,
            reader_ephemeral_public_key: params.reader_ephemeral_public_key,
            ephemeral_decapsulation_key: params.ephemeral_decapsulation_key,
            bootstrap_artifact: params.bootstrap_artifact,
        })
    }

    /// Returns the bound [`PairingKemSuite`].
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Borrows the validated reader ephemeral `ek_pair` public-key product.
    #[must_use]
    pub const fn reader_ephemeral_public_key(&self) -> &EnvelopePublicKeyProduct {
        &self.reader_ephemeral_public_key
    }

    /// Borrows the move-only single-use reader `dk_pair` decapsulation key.
    #[must_use]
    pub const fn ephemeral_decapsulation_key(&self) -> &SingleUsePairingDecapsulationKey {
        &self.ephemeral_decapsulation_key
    }

    /// Borrows the validated `Q17g` reader bootstrap commitment artifact.
    #[must_use]
    pub const fn bootstrap_artifact(&self) -> &PairingBootstrapCommitmentArtifact {
        &self.bootstrap_artifact
    }

    /// Consumes `self` and moves all four fields out intact into [`PreparedReaderBootstrapOutputParts`].
    #[must_use]
    pub fn into_parts(self) -> PreparedReaderBootstrapOutputParts {
        PreparedReaderBootstrapOutputParts {
            kem_suite: self.kem_suite,
            reader_ephemeral_public_key: self.reader_ephemeral_public_key,
            ephemeral_decapsulation_key: self.ephemeral_decapsulation_key,
            bootstrap_artifact: self.bootstrap_artifact,
        }
    }
}

impl IssuedRootChallengeOutput {
    /// Validates post-quantum root commitment, challenge ciphertext suite, non-zero `r_I`, and `Unscoped` `MemoryOnly` `32`/`64`-byte session-key form.
    pub fn try_new(
        params: IssuedRootChallengeOutputConstructorParams,
    ) -> IssuedRootChallengeOutputReturn {
        let actual_root_form = params.root_device_commitment.form_descriptor();
        if actual_root_form != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake {
            return Err(
                PairingPortValidationError::NonPqOrHybridRootDeviceCommitment {
                    actual_form: actual_root_form,
                },
            );
        }
        let actual_suite = params.challenge_ciphertext.kem_suite();
        if actual_suite != params.kem_suite {
            return Err(
                PairingPortValidationError::ChallengeCiphertextSuiteMismatch {
                    expected_suite: params.kem_suite,
                    actual_suite,
                },
            );
        }
        if params.root_challenge_randomness_r_i == [0_u8; PAIRING_RANDOMNESS_TOKEN_BYTES] {
            return Err(PairingPortValidationError::ZeroRootChallengeRandomness);
        }
        let actual_session_key_form = params.pre_established_session_key.form_descriptor();
        if !is_admitted_pre_established_session_key_form(actual_session_key_form) {
            return Err(
                PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
                    actual_form: actual_session_key_form,
                },
            );
        }
        Ok(Self {
            kem_suite: params.kem_suite,
            root_device_commitment: params.root_device_commitment,
            challenge_ciphertext: Box::new(params.challenge_ciphertext),
            root_challenge_randomness_r_i: params.root_challenge_randomness_r_i,
            pre_established_session_key: params.pre_established_session_key,
        })
    }

    /// Returns the bound [`PairingKemSuite`].
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Borrows the validated post-quantum/hybrid root device commitment.
    #[must_use]
    pub const fn root_device_commitment(&self) -> &HandshakeKeyCommitment {
        &self.root_device_commitment
    }

    /// Borrows the validated `0x0042`/`0x0051` KEM challenge ciphertext.
    #[must_use]
    pub fn challenge_ciphertext(&self) -> &PairwiseKemChallengeCiphertext {
        &self.challenge_ciphertext
    }

    /// Borrows the validated non-zero `32`-byte root challenge randomness `r_I`.
    #[must_use]
    pub const fn root_challenge_randomness_r_i(&self) -> &[u8; PAIRING_RANDOMNESS_TOKEN_BYTES] {
        &self.root_challenge_randomness_r_i
    }

    /// Borrows the move-only single-use pre-established session key.
    #[must_use]
    pub const fn pre_established_session_key(&self) -> &SingleUseWrapper {
        &self.pre_established_session_key
    }

    /// Consumes `self` and moves all five fields out intact into [`IssuedRootChallengeOutputParts`].
    #[must_use]
    pub fn into_parts(self) -> IssuedRootChallengeOutputParts {
        IssuedRootChallengeOutputParts {
            kem_suite: self.kem_suite,
            root_device_commitment: self.root_device_commitment,
            challenge_ciphertext: *self.challenge_ciphertext,
            root_challenge_randomness_r_i: self.root_challenge_randomness_r_i,
            pre_established_session_key: self.pre_established_session_key,
        }
    }
}

impl WrappedSecretsOutput {
    /// Validates `XA-02` SAS/bootstrap compatibility, post-quantum root commitment, non-zero SAS digest, pairwise sync envelope suite, and `1..=5` slot cardinality.
    pub fn try_new(params: WrappedSecretsOutputConstructorParams) -> WrappedSecretsOutputReturn {
        if !params
            .sas_confirmation_form
            .admits_commit_reveal_form(params.commit_reveal_form)
        {
            return Err(
                PairingPortValidationError::IncompatibleOutputSasAndCommitRevealForms {
                    sas_confirmation_form: params.sas_confirmation_form,
                    commit_reveal_form: params.commit_reveal_form,
                },
            );
        }
        let actual_root_form = params.root_device_commitment.form_descriptor();
        if actual_root_form != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake {
            return Err(
                PairingPortValidationError::NonPqOrHybridRootDeviceCommitment {
                    actual_form: actual_root_form,
                },
            );
        }
        if params.sas_transcript_digest == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingPortValidationError::ZeroSasTranscriptDigest);
        }
        let expected_envelope_form = params.kem_suite.pairwise_sync_envelope_form();
        let actual_envelope_form = params.pairwise_sync_envelope.form_descriptor();
        if actual_envelope_form != expected_envelope_form {
            return Err(
                PairingPortValidationError::PairwiseSyncEnvelopeSuiteMismatch {
                    kem_suite: params.kem_suite,
                    expected_form: expected_envelope_form,
                    actual_form: actual_envelope_form,
                },
            );
        }
        let slot_count = params.synced_slot_keys.len();
        if slot_count < MIN_SYNCED_RECIPIENT_SECRET_FORMS {
            return Err(PairingPortValidationError::EmptySyncedSecretSlots);
        }
        if slot_count > MAX_SYNCED_RECIPIENT_SECRET_FORMS {
            return Err(
                PairingPortValidationError::SyncedSecretSlotCountExceedsMaximum {
                    actual_count: slot_count,
                    max_count: MAX_SYNCED_RECIPIENT_SECRET_FORMS,
                },
            );
        }
        Ok(Self {
            kem_suite: params.kem_suite,
            commit_reveal_form: params.commit_reveal_form,
            sas_confirmation_form: params.sas_confirmation_form,
            root_device_commitment: params.root_device_commitment,
            sas_transcript_digest: params.sas_transcript_digest,
            pairwise_sync_envelope: params.pairwise_sync_envelope,
            synced_slot_keys: params.synced_slot_keys,
        })
    }

    /// Returns the bound [`PairingKemSuite`].
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Returns the bound [`PairingCommitRevealFormDescriptor`].
    #[must_use]
    pub const fn commit_reveal_form(&self) -> PairingCommitRevealFormDescriptor {
        self.commit_reveal_form
    }

    /// Returns the bound [`PairingSasConfirmationFormDescriptor`].
    #[must_use]
    pub const fn sas_confirmation_form(&self) -> PairingSasConfirmationFormDescriptor {
        self.sas_confirmation_form
    }

    /// Borrows the validated post-quantum/hybrid root device commitment.
    #[must_use]
    pub const fn root_device_commitment(&self) -> &HandshakeKeyCommitment {
        &self.root_device_commitment
    }

    /// Borrows the validated non-zero `64`-byte SAS transcript digest.
    #[must_use]
    pub const fn sas_transcript_digest(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.sas_transcript_digest
    }

    /// Borrows the validated pairwise secret-sync [`EnvelopeProduct`].
    #[must_use]
    pub const fn pairwise_sync_envelope(&self) -> &EnvelopeProduct {
        &self.pairwise_sync_envelope
    }

    /// Borrows the validated non-empty set of synced recipient-secret slot keys.
    #[must_use]
    pub const fn synced_slot_keys(&self) -> &BTreeSet<SyncedEnvelopeSecretSlotKey> {
        &self.synced_slot_keys
    }
}

impl SyncedReaderSecretsOutput {
    /// Validates principal-chain alignment, non-zero SAS digest, `1..=5` cardinality, `CustodyProtected` recipient secret forms, `CredentialForm` and chain compatibility, and map-key alignment (`IW-05`).
    pub fn try_new(
        params: SyncedReaderSecretsOutputConstructorParams,
    ) -> SyncedReaderSecretsOutputReturn {
        let expected_principal_form = params.chain_forms.principal_form();
        let actual_principal_form = params.principal_id.form_descriptor();
        if actual_principal_form != expected_principal_form {
            return Err(PairingPortValidationError::PrincipalChainFormMismatch {
                chain_forms: params.chain_forms,
                expected_form: expected_principal_form,
                actual_form: actual_principal_form,
            });
        }
        if params.verified_sas_transcript_digest == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingPortValidationError::ZeroSasTranscriptDigest);
        }
        let slot_count = params.synced_recipient_secrets.len();
        if slot_count < MIN_SYNCED_RECIPIENT_SECRET_FORMS {
            return Err(PairingPortValidationError::EmptySyncedSecretSlots);
        }
        if slot_count > MAX_SYNCED_RECIPIENT_SECRET_FORMS {
            return Err(
                PairingPortValidationError::SyncedSecretSlotCountExceedsMaximum {
                    actual_count: slot_count,
                    max_count: MAX_SYNCED_RECIPIENT_SECRET_FORMS,
                },
            );
        }
        for (map_key, entry) in &params.synced_recipient_secrets {
            let secret_form = RecipientDeliverySecretForm::try_from_envelope_secret_key_form(
                entry.secret_key.form_descriptor(),
            )
            .map_err(PairingPortValidationError::Declaration)?;
            let digest_view = entry
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(PairingPortValidationError::DeploymentIdentity)?;
            let entry_key = SyncedEnvelopeSecretSlotKey::try_new(
                SyncedEnvelopeSecretSlotKeyConstructorParams {
                    secret_form,
                    parameter_set_digest_bytes: digest_view.bytes,
                },
            )
            .map_err(PairingPortValidationError::Declaration)?;
            if !secret_form.admits_credential_form(entry.credential_form) {
                return Err(
                    PairingPortValidationError::IncompatibleSyncedSecretCredentialForm {
                        secret_form,
                        credential_form: entry.credential_form,
                    },
                );
            }
            let capability_choice = secret_form.capability_choice();
            if !params
                .chain_forms
                .admits_capability_choice(capability_choice)
            {
                return Err(PairingPortValidationError::SyncedSecretDisallowedOnChain {
                    chain_forms: params.chain_forms,
                    secret_form,
                    capability_choice,
                });
            }
            if entry_key != *map_key {
                return Err(PairingPortValidationError::SyncedSecretSlotKeyMismatch {
                    map_key: Box::new(*map_key),
                    entry_key: Box::new(entry_key),
                });
            }
        }
        Ok(Self {
            chain_forms: params.chain_forms,
            principal_id: params.principal_id,
            verified_sas_transcript_digest: params.verified_sas_transcript_digest,
            synced_recipient_secrets: params.synced_recipient_secrets,
        })
    }

    /// Returns the bound [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Borrows the validated [`PrincipalId`].
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Borrows the validated non-zero `64`-byte verified SAS transcript digest.
    #[must_use]
    pub const fn verified_sas_transcript_digest(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.verified_sas_transcript_digest
    }

    /// Borrows the validated map of `CustodyProtected` synced recipient envelope secrets.
    #[must_use]
    pub const fn synced_recipient_secrets(
        &self,
    ) -> &BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry> {
        &self.synced_recipient_secrets
    }
}

impl PairingStageOutput {
    /// Classifies `self` into [`PairingOutputKind`] without consuming or cloning carried secret wrappers.
    #[must_use]
    pub const fn kind(&self) -> PairingOutputKind {
        match self {
            Self::PreparedBootstrap(_) => PairingOutputKind::PreparedBootstrap,
            Self::IssuedChallenge(_) => PairingOutputKind::IssuedChallenge,
            Self::WrappedSecrets(_) => PairingOutputKind::WrappedSecrets,
            Self::SyncedSecrets(_) => PairingOutputKind::SyncedSecrets,
        }
    }

    /// Projects the matching [`PairingSessionFormDescriptor`] for `self`.
    #[must_use]
    pub const fn session_form(&self) -> PairingSessionFormDescriptor {
        self.kind().session_form()
    }

    /// Projects the matching [`PairingOutputSlot`] for `self`.
    #[must_use]
    pub const fn output_slot(&self) -> PairingOutputSlot {
        self.kind().output_slot()
    }
}
