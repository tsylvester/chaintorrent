//! Secret-free form-descriptor-only `Debug` and `Display` diagnostics for [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactParts,
    CommitRevealWrapBootstrapInput, IssuedRootChallengeOutput, IssuedRootChallengeOutputParts,
    PairingBootstrapCommitmentArtifact, PairingStageInput, PairingStageOutput, PairingStagePayload,
    PreparedReaderBootstrapOutput, PreparedReaderBootstrapOutputParts, Qr512WrapBootstrapInput,
    ReaderBootstrapInput, ReaderUnwrapSecretsInput, RootChallengeInput, RootWrapBootstrapInput,
    RootWrapSecretsInput, SyncedReaderSecretsOutput, SyncedRecipientSecretEntry,
};

impl Debug for CommitRevealBootstrapArtifactParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitRevealBootstrapArtifactParts")
            .field(
                "pre_commitment_cmt_r_bytes",
                &self.pre_commitment_cmt_r.len(),
            )
            .field("commit_reveal_token_r_r", &self.commit_reveal_token_r_r)
            .finish()
    }
}

impl Display for CommitRevealBootstrapArtifactParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CommitRevealBootstrapArtifactParts(cmt_r_bytes={}, r_r={})",
            self.pre_commitment_cmt_r.len(),
            self.commit_reveal_token_r_r
        )
    }
}

impl Debug for CommitRevealBootstrapArtifact {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitRevealBootstrapArtifact")
            .field(
                "pre_commitment_cmt_r_bytes",
                &self.pre_commitment_cmt_r.len(),
            )
            .field("commit_reveal_token_r_r", &self.commit_reveal_token_r_r)
            .finish()
    }
}

impl Display for CommitRevealBootstrapArtifact {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CommitRevealBootstrapArtifact(cmt_r_bytes={}, r_r={})",
            self.pre_commitment_cmt_r.len(),
            self.commit_reveal_token_r_r
        )
    }
}

impl Debug for PairingBootstrapCommitmentArtifact {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScannedQr512(qr) => f
                .debug_tuple("PairingBootstrapCommitmentArtifact::ScannedQr512")
                .field(&qr.qr_commitment().len())
                .finish(),
            Self::PreEncapsulationCommitReveal(cr) => f
                .debug_tuple("PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal")
                .field(cr)
                .finish(),
        }
    }
}

impl Display for PairingBootstrapCommitmentArtifact {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScannedQr512(qr) => write!(
                f,
                "PairingBootstrapCommitmentArtifact(form={}, commitment_bytes={})",
                self.commit_reveal_form().name(),
                qr.qr_commitment().len()
            ),
            Self::PreEncapsulationCommitReveal(cr) => {
                write!(f, "PairingBootstrapCommitmentArtifact({cr})")
            }
        }
    }
}

impl Debug for SyncedRecipientSecretEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedRecipientSecretEntry")
            .field(
                "parameter_set_digest_form",
                &self.parameter_set_digest.form_descriptor().name(),
            )
            .field("credential_form", &self.credential_form.name())
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

impl Display for SyncedRecipientSecretEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SyncedRecipientSecretEntry(digest_form={}, credential_form={}, secret_key={})",
            self.parameter_set_digest.form_descriptor().name(),
            self.credential_form.name(),
            self.secret_key
        )
    }
}

impl Display for ReaderBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReaderBootstrapInput(suite={}, commit_reveal={}, sas={}, principal_form={}, pq_anchor_form={}, reader_device_form={})",
            self.kem_suite.name(),
            self.commit_reveal_form.name(),
            self.sas_confirmation_form.name(),
            self.principal_id.form_descriptor().name(),
            self.identity_pq_anchor.form_descriptor().name(),
            self.reader_device_commitment.form_descriptor().name(),
        )
    }
}

impl Debug for RootChallengeInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootChallengeInput")
            .field("kem_suite", &self.kem_suite.name())
            .field("sas_confirmation_form", &self.sas_confirmation_form.name())
            .field(
                "principal_form",
                &self.principal_id.form_descriptor().name(),
            )
            .field(
                "pq_anchor_form",
                &self.identity_pq_anchor.form_descriptor().name(),
            )
            .field(
                "reader_device_form",
                &self.reader_device_commitment.form_descriptor().name(),
            )
            .field(
                "root_device_form",
                &self.root_device_commitment.form_descriptor().name(),
            )
            .field(
                "reader_ephemeral_public_key_form",
                &self.reader_ephemeral_public_key.form_descriptor().name(),
            )
            .field(
                "device_binding_pop_form",
                &self.device_binding_pop.form_descriptor().name(),
            )
            .field("root_static_hedge_salt", &self.root_static_hedge_salt)
            .field("hedged_wrap_coins", &self.hedged_wrap_coins)
            .finish()
    }
}

impl Display for RootChallengeInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RootChallengeInput(suite={}, sas={}, salt={}, coins={})",
            self.kem_suite.name(),
            self.sas_confirmation_form.name(),
            self.root_static_hedge_salt,
            self.hedged_wrap_coins,
        )
    }
}

impl Debug for Qr512WrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Qr512WrapBootstrapInput")
            .field(
                "scanned_qr_commitment_bytes",
                &self.scanned_qr_commitment.len(),
            )
            .field("root_static_hedge_salt", &self.root_static_hedge_salt)
            .field("hedged_wrap_coins", &self.hedged_wrap_coins)
            .finish()
    }
}

impl Display for Qr512WrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Qr512WrapBootstrapInput(qr_bytes={}, salt={}, coins={})",
            self.scanned_qr_commitment.len(),
            self.root_static_hedge_salt,
            self.hedged_wrap_coins,
        )
    }
}

impl Debug for CommitRevealWrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitRevealWrapBootstrapInput")
            .field(
                "reader_pre_commitment_bytes",
                &self.reader_pre_commitment.len(),
            )
            .field(
                "root_challenge_randomness_bytes",
                &self.root_challenge_randomness.len(),
            )
            .field(
                "challenge_ciphertext_suite",
                &self.challenge_ciphertext.kem_suite().name(),
            )
            .field(
                "pre_established_session_key",
                &self.pre_established_session_key,
            )
            .field("commit_reveal_token", &self.commit_reveal_token)
            .finish()
    }
}

impl Display for CommitRevealWrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CommitRevealWrapBootstrapInput(suite={}, session_key={}, reveal_token={})",
            self.challenge_ciphertext.kem_suite().name(),
            self.pre_established_session_key,
            self.commit_reveal_token,
        )
    }
}

impl Debug for RootWrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Qr512Direct(qr) => f
                .debug_tuple("RootWrapBootstrapInput::Qr512Direct")
                .field(qr)
                .finish(),
            Self::CommitRevealSession(session) => f
                .debug_tuple("RootWrapBootstrapInput::CommitRevealSession")
                .field(session)
                .finish(),
        }
    }
}

impl Display for RootWrapBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Qr512Direct(qr) => write!(f, "RootWrapBootstrapInput({qr})"),
            Self::CommitRevealSession(session) => write!(f, "RootWrapBootstrapInput({session})"),
        }
    }
}

impl Debug for RootWrapSecretsInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootWrapSecretsInput")
            .field("kem_suite", &self.kem_suite.name())
            .field("sas_confirmation_form", &self.sas_confirmation_form.name())
            .field(
                "principal_form",
                &self.principal_id.form_descriptor().name(),
            )
            .field("local_presence_nonce", &self.local_presence_nonce)
            .field(
                "recipient_secrets_bundle_count",
                &self.recipient_secrets_bundle.len(),
            )
            .field("bootstrap", &self.bootstrap)
            .finish()
    }
}

impl Display for RootWrapSecretsInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RootWrapSecretsInput(suite={}, sas={}, presence={}, secret_slots={}, bootstrap={})",
            self.kem_suite.name(),
            self.sas_confirmation_form.name(),
            self.local_presence_nonce,
            self.recipient_secrets_bundle.len(),
            self.bootstrap,
        )
    }
}

impl Debug for ReaderUnwrapSecretsInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReaderUnwrapSecretsInput")
            .field("kem_suite", &self.kem_suite.name())
            .field("commit_reveal_form", &self.commit_reveal_form.name())
            .field("sas_confirmation_form", &self.sas_confirmation_form.name())
            .field(
                "principal_form",
                &self.principal_id.form_descriptor().name(),
            )
            .field(
                "ephemeral_decapsulation_key",
                &self.ephemeral_decapsulation_key,
            )
            .field("local_presence_nonce", &self.local_presence_nonce)
            .field(
                "pairwise_sync_envelope_form",
                &self.pairwise_sync_envelope.form_descriptor().name(),
            )
            .finish()
    }
}

impl Display for ReaderUnwrapSecretsInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReaderUnwrapSecretsInput(suite={}, commit_reveal={}, sas={}, dk={}, presence={}, envelope_form={})",
            self.kem_suite.name(),
            self.commit_reveal_form.name(),
            self.sas_confirmation_form.name(),
            self.ephemeral_decapsulation_key,
            self.local_presence_nonce,
            self.pairwise_sync_envelope.form_descriptor().name(),
        )
    }
}

impl Debug for PairingStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::BootstrapPrepare(v) => f
                .debug_tuple("PairingStageInput::BootstrapPrepare")
                .field(v)
                .finish(),
            Self::ChallengeEncapsulate(v) => f
                .debug_tuple("PairingStageInput::ChallengeEncapsulate")
                .field(v)
                .finish(),
            Self::ConfirmAndWrap(v) => f
                .debug_tuple("PairingStageInput::ConfirmAndWrap")
                .field(v)
                .finish(),
            Self::VerifyAndUnwrap(v) => f
                .debug_tuple("PairingStageInput::VerifyAndUnwrap")
                .field(v)
                .finish(),
        }
    }
}

impl Display for PairingStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::BootstrapPrepare(v) => write!(f, "PairingStageInput({v})"),
            Self::ChallengeEncapsulate(v) => write!(f, "PairingStageInput({v})"),
            Self::ConfirmAndWrap(v) => write!(f, "PairingStageInput({v})"),
            Self::VerifyAndUnwrap(v) => write!(f, "PairingStageInput({v})"),
        }
    }
}

impl Debug for PairingStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStagePayload")
            .field("metadata", &self.metadata)
            .field("transcript_context", &self.transcript_context)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for PairingStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PairingStagePayload(session_form={}, kdf={}, tier={}, input={})",
            self.input.session_form().name(),
            self.metadata.requested_session_kdf.name(),
            self.metadata.observed_admission_settlement_tier.name(),
            self.input,
        )
    }
}

impl Debug for PreparedReaderBootstrapOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReaderBootstrapOutputParts")
            .field("kem_suite", &self.kem_suite.name())
            .field(
                "reader_ephemeral_public_key_form",
                &self.reader_ephemeral_public_key.form_descriptor().name(),
            )
            .field(
                "ephemeral_decapsulation_key",
                &self.ephemeral_decapsulation_key,
            )
            .field("bootstrap_artifact", &self.bootstrap_artifact)
            .finish()
    }
}

impl Display for PreparedReaderBootstrapOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreparedReaderBootstrapOutputParts(suite={}, dk={}, artifact={})",
            self.kem_suite.name(),
            self.ephemeral_decapsulation_key,
            self.bootstrap_artifact,
        )
    }
}

impl Debug for PreparedReaderBootstrapOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReaderBootstrapOutput")
            .field("kem_suite", &self.kem_suite.name())
            .field(
                "reader_ephemeral_public_key_form",
                &self.reader_ephemeral_public_key.form_descriptor().name(),
            )
            .field(
                "ephemeral_decapsulation_key",
                &self.ephemeral_decapsulation_key,
            )
            .field("bootstrap_artifact", &self.bootstrap_artifact)
            .finish()
    }
}

impl Display for PreparedReaderBootstrapOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreparedReaderBootstrapOutput(suite={}, dk={}, artifact={})",
            self.kem_suite.name(),
            self.ephemeral_decapsulation_key,
            self.bootstrap_artifact,
        )
    }
}

impl Debug for IssuedRootChallengeOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRootChallengeOutputParts")
            .field("kem_suite", &self.kem_suite.name())
            .field(
                "root_device_form",
                &self.root_device_commitment.form_descriptor().name(),
            )
            .field(
                "challenge_ciphertext_suite",
                &self.challenge_ciphertext.kem_suite().name(),
            )
            .field(
                "pre_established_session_key",
                &self.pre_established_session_key,
            )
            .finish()
    }
}

impl Display for IssuedRootChallengeOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IssuedRootChallengeOutputParts(suite={}, session_key={})",
            self.kem_suite.name(),
            self.pre_established_session_key,
        )
    }
}

impl Debug for IssuedRootChallengeOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRootChallengeOutput")
            .field("kem_suite", &self.kem_suite.name())
            .field(
                "root_device_form",
                &self.root_device_commitment.form_descriptor().name(),
            )
            .field(
                "challenge_ciphertext_suite",
                &self.challenge_ciphertext.kem_suite().name(),
            )
            .field(
                "pre_established_session_key",
                &self.pre_established_session_key,
            )
            .finish()
    }
}

impl Display for IssuedRootChallengeOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IssuedRootChallengeOutput(suite={}, session_key={})",
            self.kem_suite.name(),
            self.pre_established_session_key,
        )
    }
}

impl Debug for SyncedReaderSecretsOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedReaderSecretsOutput")
            .field("chain_forms", &self.chain_forms.name())
            .field(
                "principal_form",
                &self.principal_id.form_descriptor().name(),
            )
            .field(
                "synced_recipient_secrets_count",
                &self.synced_recipient_secrets.len(),
            )
            .finish()
    }
}

impl Display for SyncedReaderSecretsOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SyncedReaderSecretsOutput(chain={}, principal_form={}, secret_slots={})",
            self.chain_forms.name(),
            self.principal_id.form_descriptor().name(),
            self.synced_recipient_secrets.len(),
        )
    }
}

impl Debug for PairingStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreparedBootstrap(v) => f
                .debug_tuple("PairingStageOutput::PreparedBootstrap")
                .field(v)
                .finish(),
            Self::IssuedChallenge(v) => f
                .debug_tuple("PairingStageOutput::IssuedChallenge")
                .field(v)
                .finish(),
            Self::WrappedSecrets(v) => f
                .debug_tuple("PairingStageOutput::WrappedSecrets")
                .field(v)
                .finish(),
            Self::SyncedSecrets(v) => f
                .debug_tuple("PairingStageOutput::SyncedSecrets")
                .field(v)
                .finish(),
        }
    }
}

impl Display for PairingStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreparedBootstrap(v) => write!(f, "PairingStageOutput({v})"),
            Self::IssuedChallenge(v) => write!(f, "PairingStageOutput({v})"),
            Self::WrappedSecrets(v) => write!(
                f,
                "PairingStageOutput(kind={}, suite={}, slots={})",
                self.kind().name(),
                v.kem_suite().name(),
                v.synced_slot_keys().len(),
            ),
            Self::SyncedSecrets(v) => write!(f, "PairingStageOutput({v})"),
        }
    }
}
