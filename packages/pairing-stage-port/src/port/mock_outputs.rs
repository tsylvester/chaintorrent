//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for all validated stage output objects and decomposed `*Parts` records in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product,
};
use protocol_products::key_commitment::HandshakeKeyCommitment;

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingKemSuite, PairingSasConfirmationFormDescriptor, SingleUsePairingDecapsulationKey,
    SingleUsePairingDecapsulationKeyConstructorParamsOverrides, SyncedEnvelopeSecretSlotKey,
    build_single_use_pairing_decapsulation_key,
};

use super::interface::{
    IssuedRootChallengeOutput, IssuedRootChallengeOutputConstructorParams,
    IssuedRootChallengeOutputParts, PairingBootstrapCommitmentArtifact,
    PairwiseKemChallengeCiphertext, PreparedReaderBootstrapOutput,
    PreparedReaderBootstrapOutputConstructorParams, PreparedReaderBootstrapOutputParts,
    SyncedReaderSecretsOutput, SyncedReaderSecretsOutputConstructorParams,
    SyncedRecipientSecretEntry, WrappedSecretsOutput, WrappedSecretsOutputConstructorParams,
};
use super::mock::{
    build_commit_reveal_bootstrap_artifact, build_default_ephemeral_single_use_wrapper,
    build_ml_kem_1024_challenge_ciphertext, build_ml_kem_1024_p384_challenge_ciphertext,
};
use super::mock_inputs_outputs::{
    DEFAULT_ROOT_CHALLENGE_RANDOMNESS_BYTE, DEFAULT_ROOT_COMMITMENT_BYTE,
    DEFAULT_SAS_TRANSCRIPT_DIGEST_BYTE, default_pq_handshake_commitment,
    default_synced_recipient_secrets_map, default_synced_slot_key,
};

/// Optional field overrides for [`build_prepared_reader_bootstrap_output_constructor_params`] and [`build_prepared_reader_bootstrap_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreparedReaderBootstrapOutputConstructorParamsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement reader ephemeral [`EnvelopePublicKeyProduct`].
    pub reader_ephemeral_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement move-only [`SingleUsePairingDecapsulationKey`].
    pub ephemeral_decapsulation_key: Option<SingleUsePairingDecapsulationKey>,
    /// Optional replacement move-only [`PairingBootstrapCommitmentArtifact`].
    pub bootstrap_artifact: Option<PairingBootstrapCommitmentArtifact>,
}

/// Builds valid move-only [`PreparedReaderBootstrapOutputConstructorParams`].
#[must_use]
pub fn build_prepared_reader_bootstrap_output_constructor_params(
    overrides: PreparedReaderBootstrapOutputConstructorParamsOverrides,
) -> PreparedReaderBootstrapOutputConstructorParams {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    PreparedReaderBootstrapOutputConstructorParams {
        kem_suite,
        reader_ephemeral_public_key: overrides.reader_ephemeral_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.ephemeral_public_key_form()),
                view: None,
            })
        }),
        ephemeral_decapsulation_key: overrides.ephemeral_decapsulation_key.unwrap_or_else(|| {
            build_single_use_pairing_decapsulation_key(
                SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
                    kem_suite: Some(kem_suite),
                    ..Default::default()
                },
            )
        }),
        bootstrap_artifact: overrides.bootstrap_artifact.unwrap_or_else(|| {
            PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
                build_commit_reveal_bootstrap_artifact(Default::default()),
            )
        }),
    }
}

/// Builds a real validated move-only [`PreparedReaderBootstrapOutput`] via [`PreparedReaderBootstrapOutput::try_new`].
#[must_use]
pub fn build_prepared_reader_bootstrap_output(
    overrides: PreparedReaderBootstrapOutputConstructorParamsOverrides,
) -> PreparedReaderBootstrapOutput {
    PreparedReaderBootstrapOutput::try_new(
        build_prepared_reader_bootstrap_output_constructor_params(overrides),
    )
    .expect(
        "built PreparedReaderBootstrapOutputConstructorParams satisfy suite alignment invariants",
    )
}

/// Optional field overrides for [`build_prepared_reader_bootstrap_output_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreparedReaderBootstrapOutputPartsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement reader ephemeral [`EnvelopePublicKeyProduct`].
    pub reader_ephemeral_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement move-only [`SingleUsePairingDecapsulationKey`].
    pub ephemeral_decapsulation_key: Option<SingleUsePairingDecapsulationKey>,
    /// Optional replacement move-only [`PairingBootstrapCommitmentArtifact`].
    pub bootstrap_artifact: Option<PairingBootstrapCommitmentArtifact>,
}

/// Builds valid move-only [`PreparedReaderBootstrapOutputParts`].
#[must_use]
pub fn build_prepared_reader_bootstrap_output_parts(
    overrides: PreparedReaderBootstrapOutputPartsOverrides,
) -> PreparedReaderBootstrapOutputParts {
    let params = build_prepared_reader_bootstrap_output_constructor_params(
        PreparedReaderBootstrapOutputConstructorParamsOverrides {
            kem_suite: overrides.kem_suite,
            reader_ephemeral_public_key: overrides.reader_ephemeral_public_key,
            ephemeral_decapsulation_key: overrides.ephemeral_decapsulation_key,
            bootstrap_artifact: overrides.bootstrap_artifact,
        },
    );
    PreparedReaderBootstrapOutputParts {
        kem_suite: params.kem_suite,
        reader_ephemeral_public_key: params.reader_ephemeral_public_key,
        ephemeral_decapsulation_key: params.ephemeral_decapsulation_key,
        bootstrap_artifact: params.bootstrap_artifact,
    }
}

/// Optional field overrides for [`build_issued_root_challenge_output_constructor_params`] and [`build_issued_root_challenge_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuedRootChallengeOutputConstructorParamsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PairwiseKemChallengeCiphertext`].
    pub challenge_ciphertext: Option<PairwiseKemChallengeCiphertext>,
    /// Optional replacement `32`-byte root challenge randomness `r_I`.
    pub root_challenge_randomness_r_i: Option<[u8; PAIRING_RANDOMNESS_TOKEN_BYTES]>,
    /// Optional replacement move-only pre-established session key [`SingleUseWrapper`].
    pub pre_established_session_key: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`IssuedRootChallengeOutputConstructorParams`].
#[must_use]
pub fn build_issued_root_challenge_output_constructor_params(
    overrides: IssuedRootChallengeOutputConstructorParamsOverrides,
) -> IssuedRootChallengeOutputConstructorParams {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    let challenge_ciphertext = overrides
        .challenge_ciphertext
        .unwrap_or_else(|| match kem_suite {
            PairingKemSuite::PureMlKem1024 => PairwiseKemChallengeCiphertext::PureMlKem1024(
                build_ml_kem_1024_challenge_ciphertext(Default::default()),
            ),
            PairingKemSuite::HybridMlKem1024P384 => {
                PairwiseKemChallengeCiphertext::HybridMlKem1024P384(
                    build_ml_kem_1024_p384_challenge_ciphertext(Default::default()),
                )
            }
        });
    IssuedRootChallengeOutputConstructorParams {
        kem_suite,
        root_device_commitment: overrides
            .root_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_ROOT_COMMITMENT_BYTE)),
        challenge_ciphertext,
        root_challenge_randomness_r_i: overrides
            .root_challenge_randomness_r_i
            .unwrap_or([DEFAULT_ROOT_CHALLENGE_RANDOMNESS_BYTE; PAIRING_RANDOMNESS_TOKEN_BYTES]),
        pre_established_session_key: overrides
            .pre_established_session_key
            .unwrap_or_else(build_default_ephemeral_single_use_wrapper),
    }
}

/// Builds a real validated move-only [`IssuedRootChallengeOutput`] via [`IssuedRootChallengeOutput::try_new`].
#[must_use]
pub fn build_issued_root_challenge_output(
    overrides: IssuedRootChallengeOutputConstructorParamsOverrides,
) -> IssuedRootChallengeOutput {
    IssuedRootChallengeOutput::try_new(build_issued_root_challenge_output_constructor_params(
        overrides,
    ))
    .expect("built IssuedRootChallengeOutputConstructorParams satisfy challenge output invariants")
}

/// Optional field overrides for [`build_issued_root_challenge_output_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuedRootChallengeOutputPartsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PairwiseKemChallengeCiphertext`].
    pub challenge_ciphertext: Option<PairwiseKemChallengeCiphertext>,
    /// Optional replacement `32`-byte root challenge randomness `r_I`.
    pub root_challenge_randomness_r_i: Option<[u8; PAIRING_RANDOMNESS_TOKEN_BYTES]>,
    /// Optional replacement move-only pre-established session key [`SingleUseWrapper`].
    pub pre_established_session_key: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`IssuedRootChallengeOutputParts`].
#[must_use]
pub fn build_issued_root_challenge_output_parts(
    overrides: IssuedRootChallengeOutputPartsOverrides,
) -> IssuedRootChallengeOutputParts {
    let params = build_issued_root_challenge_output_constructor_params(
        IssuedRootChallengeOutputConstructorParamsOverrides {
            kem_suite: overrides.kem_suite,
            root_device_commitment: overrides.root_device_commitment,
            challenge_ciphertext: overrides.challenge_ciphertext,
            root_challenge_randomness_r_i: overrides.root_challenge_randomness_r_i,
            pre_established_session_key: overrides.pre_established_session_key,
        },
    );
    IssuedRootChallengeOutputParts {
        kem_suite: params.kem_suite,
        root_device_commitment: params.root_device_commitment,
        challenge_ciphertext: params.challenge_ciphertext,
        root_challenge_randomness_r_i: params.root_challenge_randomness_r_i,
        pre_established_session_key: params.pre_established_session_key,
    }
}

/// Optional field overrides for [`build_wrapped_secrets_output_constructor_params`] and [`build_wrapped_secrets_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WrappedSecretsOutputConstructorParamsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte SAS transcript digest.
    pub sas_transcript_digest: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement pairwise sync [`EnvelopeProduct`].
    pub pairwise_sync_envelope: Option<EnvelopeProduct>,
    /// Optional replacement synced slot keys set.
    pub synced_slot_keys: Option<BTreeSet<SyncedEnvelopeSecretSlotKey>>,
}

/// Builds valid [`WrappedSecretsOutputConstructorParams`].
#[must_use]
pub fn build_wrapped_secrets_output_constructor_params(
    overrides: WrappedSecretsOutputConstructorParamsOverrides,
) -> WrappedSecretsOutputConstructorParams {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    WrappedSecretsOutputConstructorParams {
        kem_suite,
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        root_device_commitment: overrides
            .root_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_ROOT_COMMITMENT_BYTE)),
        sas_transcript_digest: overrides
            .sas_transcript_digest
            .unwrap_or([DEFAULT_SAS_TRANSCRIPT_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES]),
        pairwise_sync_envelope: overrides.pairwise_sync_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.pairwise_sync_envelope_form()),
                view: None,
            })
        }),
        synced_slot_keys: overrides
            .synced_slot_keys
            .unwrap_or_else(|| BTreeSet::from([default_synced_slot_key()])),
    }
}

/// Builds a real validated [`WrappedSecretsOutput`] via [`WrappedSecretsOutput::try_new`].
#[must_use]
pub fn build_wrapped_secrets_output(
    overrides: WrappedSecretsOutputConstructorParamsOverrides,
) -> WrappedSecretsOutput {
    WrappedSecretsOutput::try_new(build_wrapped_secrets_output_constructor_params(overrides))
        .expect(
            "built WrappedSecretsOutputConstructorParams satisfy wrapped secrets output invariants",
        )
}

/// Optional field overrides for [`build_synced_reader_secrets_output_constructor_params`] and [`build_synced_reader_secrets_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncedReaderSecretsOutputConstructorParamsOverrides {
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `64`-byte verified SAS transcript digest.
    pub verified_sas_transcript_digest: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement synced recipient secrets bundle map.
    pub synced_recipient_secrets:
        Option<BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>>,
}

/// Builds valid [`SyncedReaderSecretsOutputConstructorParams`].
#[must_use]
pub fn build_synced_reader_secrets_output_constructor_params(
    overrides: SyncedReaderSecretsOutputConstructorParamsOverrides,
) -> SyncedReaderSecretsOutputConstructorParams {
    let chain_forms = overrides
        .chain_forms
        .unwrap_or(SuiteChainFormsIdentifier::ChainPq);
    let principal_id = overrides.principal_id.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(chain_forms.principal_form()),
            view: None,
        })
    });
    SyncedReaderSecretsOutputConstructorParams {
        chain_forms,
        principal_id,
        verified_sas_transcript_digest: overrides
            .verified_sas_transcript_digest
            .unwrap_or([DEFAULT_SAS_TRANSCRIPT_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES]),
        synced_recipient_secrets: overrides
            .synced_recipient_secrets
            .unwrap_or_else(default_synced_recipient_secrets_map),
    }
}

/// Builds a real validated [`SyncedReaderSecretsOutput`] via [`SyncedReaderSecretsOutput::try_new`].
#[must_use]
pub fn build_synced_reader_secrets_output(
    overrides: SyncedReaderSecretsOutputConstructorParamsOverrides,
) -> SyncedReaderSecretsOutput {
    SyncedReaderSecretsOutput::try_new(build_synced_reader_secrets_output_constructor_params(
        overrides,
    ))
    .expect("built SyncedReaderSecretsOutputConstructorParams satisfy synced reader secrets output invariants")
}
