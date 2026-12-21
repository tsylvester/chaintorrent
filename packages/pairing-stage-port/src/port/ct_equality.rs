//! Test-configuration (`#[cfg(any(test, feature = "test-support"))]`) `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` implementations across all move-only and secret-bearing port carriers in [`super`].

use std::collections::BTreeMap;

use subtle::{Choice, ConstantTimeEq};

use crate::declaration::SyncedEnvelopeSecretSlotKey;

use super::interface::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactParts,
    CommitRevealWrapBootstrapInput, IssuedRootChallengeOutput, IssuedRootChallengeOutputParts,
    PairingBootstrapCommitmentArtifact, PairingStageInput, PairingStageOutput, PairingStagePayload,
    PreparedReaderBootstrapOutput, PreparedReaderBootstrapOutputParts, Qr512WrapBootstrapInput,
    ReaderBootstrapInput, ReaderUnwrapSecretsInput, RootChallengeInput, RootWrapBootstrapInput,
    RootWrapSecretsInput, SyncedReaderSecretsOutput, SyncedRecipientSecretEntry,
};

fn ct_eq_bool(equal: bool) -> Choice {
    Choice::from(u8::from(equal))
}

fn ct_eq_secret_entry_map(
    lhs: &BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
    rhs: &BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
) -> Choice {
    let mut acc = ct_eq_bool(lhs.len() == rhs.len());
    for ((k_l, v_l), (k_r, v_r)) in lhs.iter().zip(rhs.iter()) {
        acc &= ct_eq_bool(k_l == k_r) & v_l.ct_eq(v_r);
    }
    acc
}

impl ConstantTimeEq for CommitRevealBootstrapArtifactParts {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(self.pre_commitment_cmt_r == other.pre_commitment_cmt_r)
            & self
                .commit_reveal_token_r_r
                .ct_eq(&other.commit_reveal_token_r_r)
    }
}

impl PartialEq for CommitRevealBootstrapArtifactParts {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CommitRevealBootstrapArtifactParts {}

impl ConstantTimeEq for CommitRevealBootstrapArtifact {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(self.pre_commitment_cmt_r == other.pre_commitment_cmt_r)
            & self
                .commit_reveal_token_r_r
                .ct_eq(&other.commit_reveal_token_r_r)
    }
}

impl PartialEq for CommitRevealBootstrapArtifact {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CommitRevealBootstrapArtifact {}

impl ConstantTimeEq for PairingBootstrapCommitmentArtifact {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::ScannedQr512(a), Self::ScannedQr512(b)) => ct_eq_bool(a == b),
            (Self::PreEncapsulationCommitReveal(a), Self::PreEncapsulationCommitReveal(b)) => {
                a.ct_eq(b)
            }
            (Self::ScannedQr512(_), Self::PreEncapsulationCommitReveal(_))
            | (Self::PreEncapsulationCommitReveal(_), Self::ScannedQr512(_)) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for PairingBootstrapCommitmentArtifact {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PairingBootstrapCommitmentArtifact {}

impl ConstantTimeEq for SyncedRecipientSecretEntry {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.parameter_set_digest == other.parameter_set_digest
                && self.credential_form == other.credential_form,
        ) & self.secret_key.ct_eq(&other.secret_key)
    }
}

impl PartialEq for SyncedRecipientSecretEntry {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SyncedRecipientSecretEntry {}

impl ConstantTimeEq for ReaderBootstrapInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(self == other)
    }
}

impl ConstantTimeEq for RootChallengeInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.sas_confirmation_form == other.sas_confirmation_form
                && self.principal_id == other.principal_id
                && self.identity_pq_anchor == other.identity_pq_anchor
                && self.reader_device_commitment == other.reader_device_commitment
                && self.root_device_commitment == other.root_device_commitment
                && self.reader_pre_commitment == other.reader_pre_commitment
                && self.reader_ephemeral_public_key == other.reader_ephemeral_public_key
                && self.device_binding_pop == other.device_binding_pop,
        ) & self
            .root_static_hedge_salt
            .ct_eq(&other.root_static_hedge_salt)
            & self.hedged_wrap_coins.ct_eq(&other.hedged_wrap_coins)
    }
}

impl PartialEq for RootChallengeInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RootChallengeInput {}

impl ConstantTimeEq for Qr512WrapBootstrapInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(self.scanned_qr_commitment == other.scanned_qr_commitment)
            & self
                .root_static_hedge_salt
                .ct_eq(&other.root_static_hedge_salt)
            & self.hedged_wrap_coins.ct_eq(&other.hedged_wrap_coins)
    }
}

impl PartialEq for Qr512WrapBootstrapInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for Qr512WrapBootstrapInput {}

impl ConstantTimeEq for CommitRevealWrapBootstrapInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.reader_pre_commitment == other.reader_pre_commitment
                && self.root_challenge_randomness == other.root_challenge_randomness
                && self.challenge_ciphertext == other.challenge_ciphertext,
        ) & self
            .pre_established_session_key
            .ct_eq(&other.pre_established_session_key)
            & self.commit_reveal_token.ct_eq(&other.commit_reveal_token)
    }
}

impl PartialEq for CommitRevealWrapBootstrapInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CommitRevealWrapBootstrapInput {}

impl ConstantTimeEq for RootWrapBootstrapInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::Qr512Direct(a), Self::Qr512Direct(b)) => a.ct_eq(b),
            (Self::CommitRevealSession(a), Self::CommitRevealSession(b)) => a.ct_eq(b),
            (Self::Qr512Direct(_), Self::CommitRevealSession(_))
            | (Self::CommitRevealSession(_), Self::Qr512Direct(_)) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for RootWrapBootstrapInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RootWrapBootstrapInput {}

impl ConstantTimeEq for RootWrapSecretsInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.sas_confirmation_form == other.sas_confirmation_form
                && self.principal_id == other.principal_id
                && self.identity_pq_anchor == other.identity_pq_anchor
                && self.reader_device_commitment == other.reader_device_commitment
                && self.root_device_commitment == other.root_device_commitment
                && self.reader_ephemeral_public_key == other.reader_ephemeral_public_key
                && self.device_binding_pop == other.device_binding_pop,
        ) & self.local_presence_nonce.ct_eq(&other.local_presence_nonce)
            & ct_eq_secret_entry_map(
                &self.recipient_secrets_bundle,
                &other.recipient_secrets_bundle,
            )
            & self.bootstrap.ct_eq(&other.bootstrap)
    }
}

impl PartialEq for RootWrapSecretsInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RootWrapSecretsInput {}

impl ConstantTimeEq for ReaderUnwrapSecretsInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.commit_reveal_form == other.commit_reveal_form
                && self.sas_confirmation_form == other.sas_confirmation_form
                && self.principal_id == other.principal_id
                && self.identity_pq_anchor == other.identity_pq_anchor
                && self.reader_device_commitment == other.reader_device_commitment
                && self.root_device_commitment == other.root_device_commitment
                && self.reader_ephemeral_public_key == other.reader_ephemeral_public_key
                && self.device_binding_pop == other.device_binding_pop
                && self.expected_sas_transcript_digest == other.expected_sas_transcript_digest
                && self.pairwise_sync_envelope == other.pairwise_sync_envelope,
        ) & self
            .ephemeral_decapsulation_key
            .ct_eq(&other.ephemeral_decapsulation_key)
            & self.local_presence_nonce.ct_eq(&other.local_presence_nonce)
    }
}

impl PartialEq for ReaderUnwrapSecretsInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ReaderUnwrapSecretsInput {}

impl ConstantTimeEq for PairingStageInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::BootstrapPrepare(a), Self::BootstrapPrepare(b)) => a.ct_eq(b),
            (Self::ChallengeEncapsulate(a), Self::ChallengeEncapsulate(b)) => a.ct_eq(b),
            (Self::ConfirmAndWrap(a), Self::ConfirmAndWrap(b)) => a.ct_eq(b),
            (Self::VerifyAndUnwrap(a), Self::VerifyAndUnwrap(b)) => a.ct_eq(b),
            (
                Self::BootstrapPrepare(_),
                Self::ChallengeEncapsulate(_) | Self::ConfirmAndWrap(_) | Self::VerifyAndUnwrap(_),
            )
            | (
                Self::ChallengeEncapsulate(_),
                Self::BootstrapPrepare(_) | Self::ConfirmAndWrap(_) | Self::VerifyAndUnwrap(_),
            )
            | (
                Self::ConfirmAndWrap(_),
                Self::BootstrapPrepare(_)
                | Self::ChallengeEncapsulate(_)
                | Self::VerifyAndUnwrap(_),
            )
            | (
                Self::VerifyAndUnwrap(_),
                Self::BootstrapPrepare(_) | Self::ChallengeEncapsulate(_) | Self::ConfirmAndWrap(_),
            ) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for PairingStageInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PairingStageInput {}

impl ConstantTimeEq for PairingStagePayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.metadata == other.metadata && self.transcript_context == other.transcript_context,
        ) & self.input.ct_eq(&other.input)
    }
}

impl PartialEq for PairingStagePayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PairingStagePayload {}

impl ConstantTimeEq for PreparedReaderBootstrapOutputParts {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.reader_ephemeral_public_key == other.reader_ephemeral_public_key,
        ) & self
            .ephemeral_decapsulation_key
            .ct_eq(&other.ephemeral_decapsulation_key)
            & self.bootstrap_artifact.ct_eq(&other.bootstrap_artifact)
    }
}

impl PartialEq for PreparedReaderBootstrapOutputParts {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PreparedReaderBootstrapOutputParts {}

impl ConstantTimeEq for PreparedReaderBootstrapOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.reader_ephemeral_public_key == other.reader_ephemeral_public_key,
        ) & self
            .ephemeral_decapsulation_key
            .ct_eq(&other.ephemeral_decapsulation_key)
            & self.bootstrap_artifact.ct_eq(&other.bootstrap_artifact)
    }
}

impl PartialEq for PreparedReaderBootstrapOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PreparedReaderBootstrapOutput {}

impl ConstantTimeEq for IssuedRootChallengeOutputParts {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.root_device_commitment == other.root_device_commitment
                && self.challenge_ciphertext == other.challenge_ciphertext
                && self.root_challenge_randomness_r_i == other.root_challenge_randomness_r_i,
        ) & self
            .pre_established_session_key
            .ct_eq(&other.pre_established_session_key)
    }
}

impl PartialEq for IssuedRootChallengeOutputParts {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IssuedRootChallengeOutputParts {}

impl ConstantTimeEq for IssuedRootChallengeOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.kem_suite == other.kem_suite
                && self.root_device_commitment == other.root_device_commitment
                && self.challenge_ciphertext == other.challenge_ciphertext
                && self.root_challenge_randomness_r_i == other.root_challenge_randomness_r_i,
        ) & self
            .pre_established_session_key
            .ct_eq(&other.pre_established_session_key)
    }
}

impl PartialEq for IssuedRootChallengeOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IssuedRootChallengeOutput {}

impl ConstantTimeEq for SyncedReaderSecretsOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_bool(
            self.chain_forms == other.chain_forms
                && self.principal_id == other.principal_id
                && self.verified_sas_transcript_digest == other.verified_sas_transcript_digest,
        ) & ct_eq_secret_entry_map(
            &self.synced_recipient_secrets,
            &other.synced_recipient_secrets,
        )
    }
}

impl PartialEq for SyncedReaderSecretsOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SyncedReaderSecretsOutput {}

impl ConstantTimeEq for PairingStageOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::PreparedBootstrap(a), Self::PreparedBootstrap(b)) => a.ct_eq(b),
            (Self::IssuedChallenge(a), Self::IssuedChallenge(b)) => a.ct_eq(b),
            (Self::WrappedSecrets(a), Self::WrappedSecrets(b)) => ct_eq_bool(a == b),
            (Self::SyncedSecrets(a), Self::SyncedSecrets(b)) => a.ct_eq(b),
            (
                Self::PreparedBootstrap(_),
                Self::IssuedChallenge(_) | Self::WrappedSecrets(_) | Self::SyncedSecrets(_),
            )
            | (
                Self::IssuedChallenge(_),
                Self::PreparedBootstrap(_) | Self::WrappedSecrets(_) | Self::SyncedSecrets(_),
            )
            | (
                Self::WrappedSecrets(_),
                Self::PreparedBootstrap(_) | Self::IssuedChallenge(_) | Self::SyncedSecrets(_),
            )
            | (
                Self::SyncedSecrets(_),
                Self::PreparedBootstrap(_) | Self::IssuedChallenge(_) | Self::WrappedSecrets(_),
            ) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for PairingStageOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PairingStageOutput {}
