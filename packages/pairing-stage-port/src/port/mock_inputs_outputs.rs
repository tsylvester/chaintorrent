//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for all [`super::PairingStageInput`] arm payloads in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, PopStatementProduct,
    PopStatementProductConstructorParamsOverrides, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
    build_handshake_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingKemSuite, PairingSasConfirmationFormDescriptor, RecipientDeliverySecretForm,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
    build_single_use_pairing_decapsulation_key, build_synced_envelope_secret_slot_key,
};

use super::interface::{
    CommitRevealWrapBootstrapInput, PairwiseKemChallengeCiphertext, Qr512WrapBootstrapInput,
    ReaderBootstrapInput, ReaderUnwrapSecretsInput, RootChallengeInput, RootWrapBootstrapInput,
    RootWrapSecretsInput, SyncedRecipientSecretEntry,
};
use super::mock::{
    DEFAULT_PRE_COMMITMENT_CMT_R_BYTE, DEFAULT_QR_COMMITMENT_BYTE,
    DEFAULT_SYNCED_PARAM_DIGEST_BYTE, build_default_ephemeral_single_use_wrapper,
    build_default_presence_nonce_wrapper, build_default_root_static_hedge_salt,
    build_ml_kem_1024_challenge_ciphertext, build_synced_recipient_secret_entry,
};

const DEFAULT_READER_COMMITMENT_BYTE: u8 = 0x71_u8;
pub(super) const DEFAULT_ROOT_COMMITMENT_BYTE: u8 = 0x72_u8;
pub(super) const DEFAULT_ROOT_CHALLENGE_RANDOMNESS_BYTE: u8 = 0x73_u8;
pub(super) const DEFAULT_SAS_TRANSCRIPT_DIGEST_BYTE: u8 = 0x74_u8;

fn default_protocol_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    })
}

pub(super) fn default_pq_handshake_commitment(fill_byte: u8) -> HandshakeKeyCommitment {
    build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                scheme_id: None,
                commitment: Some([fill_byte; PAIRING_COMMITMENT_BYTES]),
            },
        )),
    })
}

pub(super) fn default_synced_slot_key() -> SyncedEnvelopeSecretSlotKey {
    build_synced_envelope_secret_slot_key(SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
        secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
        parameter_set_digest_bytes: Some(
            [DEFAULT_SYNCED_PARAM_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES],
        ),
    })
}

pub(super) fn default_synced_recipient_secrets_map()
-> BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry> {
    BTreeMap::from([(
        default_synced_slot_key(),
        build_synced_recipient_secret_entry(Default::default()),
    )])
}

/// Optional field overrides for [`build_reader_bootstrap_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReaderBootstrapInputOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub identity_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement reader [`HandshakeKeyCommitment`].
    pub reader_device_commitment: Option<HandshakeKeyCommitment>,
}

/// Builds a valid [`ReaderBootstrapInput`].
#[must_use]
pub fn build_reader_bootstrap_input(
    overrides: ReaderBootstrapInputOverrides,
) -> ReaderBootstrapInput {
    ReaderBootstrapInput {
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_id: overrides
            .principal_id
            .unwrap_or_else(default_protocol_principal),
        identity_pq_anchor: overrides.identity_pq_anchor.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        reader_device_commitment: overrides
            .reader_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTE)),
    }
}

/// Optional field overrides for [`build_root_challenge_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RootChallengeInputOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub identity_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement reader [`HandshakeKeyCommitment`].
    pub reader_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte reader pre-commitment `cmt_R`.
    pub reader_pre_commitment: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement reader ephemeral [`EnvelopePublicKeyProduct`].
    pub reader_ephemeral_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub device_binding_pop: Option<PopStatementProduct>,
    /// Optional replacement root static hedge salt [`SecretWrapper`].
    pub root_static_hedge_salt: Option<SecretWrapper>,
    /// Optional replacement move-only hedged [`WrapCoinsProduct`].
    pub hedged_wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds a valid move-only [`RootChallengeInput`].
#[must_use]
pub fn build_root_challenge_input(overrides: RootChallengeInputOverrides) -> RootChallengeInput {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    RootChallengeInput {
        kem_suite,
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_id: overrides
            .principal_id
            .unwrap_or_else(default_protocol_principal),
        identity_pq_anchor: overrides.identity_pq_anchor.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        reader_device_commitment: overrides
            .reader_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTE)),
        root_device_commitment: overrides
            .root_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_ROOT_COMMITMENT_BYTE)),
        reader_pre_commitment: overrides
            .reader_pre_commitment
            .unwrap_or([DEFAULT_PRE_COMMITMENT_CMT_R_BYTE; PAIRING_COMMITMENT_BYTES]),
        reader_ephemeral_public_key: overrides.reader_ephemeral_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.ephemeral_public_key_form()),
                view: None,
            })
        }),
        device_binding_pop: overrides.device_binding_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.device_binding_pop_form()),
                view: None,
            })
        }),
        root_static_hedge_salt: overrides
            .root_static_hedge_salt
            .unwrap_or_else(build_default_root_static_hedge_salt),
        hedged_wrap_coins: overrides.hedged_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.hedged_wrap_coins_form()),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_qr512_wrap_bootstrap_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Qr512WrapBootstrapInputOverrides {
    /// Optional replacement `64`-byte scanned QR commitment array.
    pub scanned_qr_commitment: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement root static hedge salt [`SecretWrapper`].
    pub root_static_hedge_salt: Option<SecretWrapper>,
    /// Optional replacement move-only hedged [`WrapCoinsProduct`].
    pub hedged_wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds a valid move-only [`Qr512WrapBootstrapInput`].
#[must_use]
pub fn build_qr512_wrap_bootstrap_input(
    overrides: Qr512WrapBootstrapInputOverrides,
) -> Qr512WrapBootstrapInput {
    Qr512WrapBootstrapInput {
        scanned_qr_commitment: overrides
            .scanned_qr_commitment
            .unwrap_or([DEFAULT_QR_COMMITMENT_BYTE; PAIRING_COMMITMENT_BYTES]),
        root_static_hedge_salt: overrides
            .root_static_hedge_salt
            .unwrap_or_else(build_default_root_static_hedge_salt),
        hedged_wrap_coins: overrides.hedged_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(PairingKemSuite::PureMlKem1024.hedged_wrap_coins_form()),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_commit_reveal_wrap_bootstrap_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommitRevealWrapBootstrapInputOverrides {
    /// Optional replacement `64`-byte reader pre-commitment `cmt_R`.
    pub reader_pre_commitment: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement `32`-byte root challenge randomness `r_I`.
    pub root_challenge_randomness: Option<[u8; PAIRING_RANDOMNESS_TOKEN_BYTES]>,
    /// Optional replacement [`PairwiseKemChallengeCiphertext`].
    pub challenge_ciphertext: Option<PairwiseKemChallengeCiphertext>,
    /// Optional replacement move-only pre-established session key [`SingleUseWrapper`].
    pub pre_established_session_key: Option<SingleUseWrapper>,
    /// Optional replacement move-only commit-then-reveal `r_R` [`SingleUseWrapper`].
    pub commit_reveal_token: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`CommitRevealWrapBootstrapInput`].
#[must_use]
pub fn build_commit_reveal_wrap_bootstrap_input(
    overrides: CommitRevealWrapBootstrapInputOverrides,
) -> CommitRevealWrapBootstrapInput {
    CommitRevealWrapBootstrapInput {
        reader_pre_commitment: overrides
            .reader_pre_commitment
            .unwrap_or([DEFAULT_PRE_COMMITMENT_CMT_R_BYTE; PAIRING_COMMITMENT_BYTES]),
        root_challenge_randomness: overrides
            .root_challenge_randomness
            .unwrap_or([DEFAULT_ROOT_CHALLENGE_RANDOMNESS_BYTE; PAIRING_RANDOMNESS_TOKEN_BYTES]),
        challenge_ciphertext: overrides.challenge_ciphertext.unwrap_or_else(|| {
            PairwiseKemChallengeCiphertext::PureMlKem1024(build_ml_kem_1024_challenge_ciphertext(
                Default::default(),
            ))
        }),
        pre_established_session_key: overrides
            .pre_established_session_key
            .unwrap_or_else(build_default_ephemeral_single_use_wrapper),
        commit_reveal_token: overrides
            .commit_reveal_token
            .unwrap_or_else(build_default_ephemeral_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_root_wrap_secrets_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RootWrapSecretsInputOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub identity_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement reader [`HandshakeKeyCommitment`].
    pub reader_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement reader ephemeral [`EnvelopePublicKeyProduct`].
    pub reader_ephemeral_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub device_binding_pop: Option<PopStatementProduct>,
    /// Optional replacement `XA-02` presence confirmation nonce [`SingleUseWrapper`].
    pub local_presence_nonce: Option<SingleUseWrapper>,
    /// Optional replacement synced recipient secrets bundle map.
    pub recipient_secrets_bundle:
        Option<BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>>,
    /// Optional replacement move-only [`RootWrapBootstrapInput`].
    pub bootstrap: Option<RootWrapBootstrapInput>,
}

/// Builds a valid move-only [`RootWrapSecretsInput`] defaulting to `CommitRevealSession`.
#[must_use]
pub fn build_root_wrap_secrets_input(
    overrides: RootWrapSecretsInputOverrides,
) -> RootWrapSecretsInput {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    RootWrapSecretsInput {
        kem_suite,
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_id: overrides
            .principal_id
            .unwrap_or_else(default_protocol_principal),
        identity_pq_anchor: overrides.identity_pq_anchor.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        reader_device_commitment: overrides
            .reader_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTE)),
        root_device_commitment: overrides
            .root_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_ROOT_COMMITMENT_BYTE)),
        reader_ephemeral_public_key: overrides.reader_ephemeral_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.ephemeral_public_key_form()),
                view: None,
            })
        }),
        device_binding_pop: overrides.device_binding_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.device_binding_pop_form()),
                view: None,
            })
        }),
        local_presence_nonce: overrides
            .local_presence_nonce
            .unwrap_or_else(build_default_presence_nonce_wrapper),
        recipient_secrets_bundle: overrides
            .recipient_secrets_bundle
            .unwrap_or_else(default_synced_recipient_secrets_map),
        bootstrap: overrides.bootstrap.unwrap_or_else(|| {
            RootWrapBootstrapInput::CommitRevealSession(Box::new(
                build_commit_reveal_wrap_bootstrap_input(Default::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_reader_unwrap_secrets_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReaderUnwrapSecretsInputOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub identity_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement reader [`HandshakeKeyCommitment`].
    pub reader_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement root [`HandshakeKeyCommitment`].
    pub root_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement reader ephemeral [`EnvelopePublicKeyProduct`].
    pub reader_ephemeral_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub device_binding_pop: Option<PopStatementProduct>,
    /// Optional replacement `64`-byte expected SAS transcript digest.
    pub expected_sas_transcript_digest: Option<[u8; PAIRING_COMMITMENT_BYTES]>,
    /// Optional replacement move-only [`SingleUsePairingDecapsulationKey`].
    pub ephemeral_decapsulation_key: Option<SingleUsePairingDecapsulationKey>,
    /// Optional replacement `XA-02` presence confirmation nonce [`SingleUseWrapper`].
    pub local_presence_nonce: Option<SingleUseWrapper>,
    /// Optional replacement pairwise sync [`EnvelopeProduct`].
    pub pairwise_sync_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid move-only [`ReaderUnwrapSecretsInput`].
#[must_use]
pub fn build_reader_unwrap_secrets_input(
    overrides: ReaderUnwrapSecretsInputOverrides,
) -> ReaderUnwrapSecretsInput {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    ReaderUnwrapSecretsInput {
        kem_suite,
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        principal_id: overrides
            .principal_id
            .unwrap_or_else(default_protocol_principal),
        identity_pq_anchor: overrides.identity_pq_anchor.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        reader_device_commitment: overrides
            .reader_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTE)),
        root_device_commitment: overrides
            .root_device_commitment
            .unwrap_or_else(|| default_pq_handshake_commitment(DEFAULT_ROOT_COMMITMENT_BYTE)),
        reader_ephemeral_public_key: overrides.reader_ephemeral_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.ephemeral_public_key_form()),
                view: None,
            })
        }),
        device_binding_pop: overrides.device_binding_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.device_binding_pop_form()),
                view: None,
            })
        }),
        expected_sas_transcript_digest: overrides
            .expected_sas_transcript_digest
            .unwrap_or([DEFAULT_SAS_TRANSCRIPT_DIGEST_BYTE; PAIRING_COMMITMENT_BYTES]),
        ephemeral_decapsulation_key: overrides.ephemeral_decapsulation_key.unwrap_or_else(|| {
            build_single_use_pairing_decapsulation_key(
                SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
                    kem_suite: Some(kem_suite),
                    ..Default::default()
                },
            )
        }),
        local_presence_nonce: overrides
            .local_presence_nonce
            .unwrap_or_else(build_default_presence_nonce_wrapper),
        pairwise_sync_envelope: overrides.pairwise_sync_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(kem_suite.pairwise_sync_envelope_form()),
                view: None,
            })
        }),
    }
}
