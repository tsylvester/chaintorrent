//! Private `#[cfg(test)]` output-synthesis helper builders for [`super::test::InMemoryPairingStagePort`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_NONCE_BYTES, EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeView,
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    MlKem1024P384PairwiseEnvelopeView, MlKem1024PairwiseEnvelopeView, SEC1_UNCOMPRESSED_POINT_TAG,
};
use protocol_products::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, HandshakeKeyCommitment,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingKemSuite,
    PairingStagePlanParams, SyncedEnvelopeSecretSlotKey,
    SyncedEnvelopeSecretSlotKeyConstructorParams,
};
use crate::port::SyncedRecipientSecretEntry;

pub(super) fn compute_test_sas_digest(
    admission_tx_digest: &[u8; PAIRING_COMMITMENT_BYTES],
    nonce: u64,
) -> [u8; PAIRING_COMMITMENT_BYTES] {
    let mut out = *admission_tx_digest;
    let nonce_bytes = nonce.to_be_bytes();
    for (idx, b) in nonce_bytes.iter().enumerate() {
        out[idx] ^= *b;
    }
    if out == [0_u8; PAIRING_COMMITMENT_BYTES] {
        out[0] = 0x74_u8;
    }
    out
}

pub(super) fn valid_mlkem_ek_bytes() -> Vec<u8> {
    vec![0x01_u8; 1_568]
}

pub(super) fn valid_p384_sec1_bytes() -> [u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES] {
    let mut bytes = [0x22_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    bytes[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    bytes
}

pub(super) fn make_ephemeral_single_use(fill: u8) -> SingleUseWrapper {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
        secret_bytes: vec![fill; PAIRING_RANDOMNESS_TOKEN_BYTES],
    })
    .expect("valid ephemeral secret");
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
            },
        },
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("valid single-use wrapper")
}

pub(super) fn pq_anchor_from_handshake(
    handshake: &HandshakeKeyCommitment,
    fallback_byte: u8,
) -> PqKeyCommitment {
    let commitment = handshake
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
        .map(|v| v.commitment)
        .unwrap_or([fallback_byte; BYTES64_IDENTIFIER_BYTES]);
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment,
        }),
    })
    .expect("valid InitialMlDsa87Anchor")
}

pub(super) fn build_valid_pairwise_envelope(
    suite: PairingKemSuite,
    root_pq: PqKeyCommitment,
    reader_pq: PqKeyCommitment,
    transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
) -> EnvelopeProduct {
    let view = match suite {
        PairingKemSuite::PureMlKem1024 => {
            EnvelopeView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView {
                root_pq_key_commitment: root_pq,
                reader_pq_key_commitment: reader_pq,
                transcript_digest,
                mlkem_ciphertext_ct: vec![0x9A_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                aes_gcm_nonce: [0xBC_u8; AES_256_GCM_NONCE_BYTES],
                wrapped_envelope_secrets_ciphertext: vec![
                    0xDE_u8;
                    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
                ],
            })
        }
        PairingKemSuite::HybridMlKem1024P384 => {
            EnvelopeView::MlKem1024P384PairwiseSecretSync(MlKem1024P384PairwiseEnvelopeView {
                root_pq_key_commitment: root_pq,
                reader_pq_key_commitment: reader_pq,
                transcript_digest,
                mlkem_ciphertext_ct: vec![0x9A_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                p384_ephemeral_public_key_sec1: valid_p384_sec1_bytes().to_vec(),
                aes_gcm_nonce: [0xBC_u8; AES_256_GCM_NONCE_BYTES],
                wrapped_envelope_secrets_ciphertext: vec![
                    0xDE_u8;
                    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
                ],
            })
        }
    };
    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: suite.pairwise_sync_envelope_form(),
        view,
    })
    .expect("valid pairwise EnvelopeProduct")
}

pub(super) fn build_corrupted_pairwise_envelope(suite: PairingKemSuite) -> EnvelopeProduct {
    let mut runner = proptest::test_runner::TestRunner::new_with_rng(
        proptest::test_runner::Config::default(),
        proptest::test_runner::TestRng::from_seed(
            proptest::test_runner::RngAlgorithm::ChaCha,
            &[0x19_u8; 32],
        ),
    );
    let strategy = protocol_products::envelope_and_pop_forms::arb_malformed_envelope_product(
        suite.pairwise_sync_envelope_form(),
    );
    use proptest::strategy::{Strategy, ValueTree};
    strategy
        .new_tree(&mut runner)
        .expect("malformed envelope tree")
        .current()
}

pub(super) fn build_fallback_synced_secrets_for_plan(
    plan_params: &PairingStagePlanParams,
) -> BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry> {
    let mut map = BTreeMap::new();
    for (idx, &secret_form) in plan_params
        .synced_recipient_secret_forms()
        .iter()
        .enumerate()
    {
        let byte = u8::try_from(idx.saturating_add(0x51)).unwrap_or(0x51);
        let digest_bytes = [byte; PAIRING_COMMITMENT_BYTES];
        let key =
            SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
                secret_form,
                parameter_set_digest_bytes: digest_bytes,
            })
            .expect("valid slot key");
        let digest = protocol_products::deployment_identity::build_parameter_set_digest(
            protocol_products::deployment_identity::ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(
                    protocol_products::deployment_identity::ParameterSetDigestView {
                        bytes: digest_bytes,
                    },
                ),
            },
        );
        let sk = protocol_products::envelope_and_pop_forms::build_envelope_secret_key_product(
            protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(secret_form.into_envelope_secret_key_form()),
                view: None,
            },
        );
        map.insert(
            key,
            SyncedRecipientSecretEntry {
                parameter_set_digest: digest,
                credential_form: super::contract_shared::default_credential_form_for_secret(
                    secret_form,
                ),
                secret_key: sk,
            },
        );
    }
    map
}

pub(super) fn build_mismatched_synced_secrets_for_plan(
    plan_params: &PairingStagePlanParams,
) -> BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry> {
    let mut map = BTreeMap::new();
    let secret_form = *plan_params
        .synced_recipient_secret_forms()
        .iter()
        .next()
        .expect("non-empty secret forms");
    let digest_bytes = [0xEE_u8; PAIRING_COMMITMENT_BYTES];
    let key = SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
        secret_form,
        parameter_set_digest_bytes: digest_bytes,
    })
    .expect("valid slot key");
    let digest = protocol_products::deployment_identity::build_parameter_set_digest(
        protocol_products::deployment_identity::ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(
                protocol_products::deployment_identity::ParameterSetDigestView {
                    bytes: digest_bytes,
                },
            ),
        },
    );
    let sk = protocol_products::envelope_and_pop_forms::build_envelope_secret_key_product(
        protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(secret_form.into_envelope_secret_key_form()),
            view: None,
        },
    );
    map.insert(
        key,
        SyncedRecipientSecretEntry {
            parameter_set_digest: digest,
            credential_form: super::contract_shared::default_credential_form_for_secret(
                secret_form,
            ),
            secret_key: sk,
        },
    );
    map
}
