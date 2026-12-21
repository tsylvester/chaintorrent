//! Shrinking malformed-encoding sample generators and payload mutators across all `9` [`PairingMalformedProductSlot`]s for [`super::contract_consumer`].

use proptest::prelude::{BoxedStrategy, Strategy};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    PrincipalId, arb_malformed_parameter_set_digest, arb_malformed_principal_id,
    arb_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
    WrapCoinsProduct, arb_envelope_secret_key_product_for_form, arb_malformed_envelope_product,
    arb_malformed_envelope_public_key_product, arb_malformed_envelope_secret_key_product,
    arb_malformed_pop_statement_product, arb_malformed_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PairingStagePlanParams, RecipientDeliverySecretForm,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParams,
};
use crate::port::{
    PairingStageInput, PairingStagePayload, RootWrapBootstrapInput, SyncedRecipientSecretEntry,
};

use super::contract_shared::{
    SessionSeedBundle, advance_shrink_trace, arb_session_seed_bundle,
    default_credential_form_for_secret, materialize_strategy_sample,
};
use super::interface_contract::{PAIRING_CONTRACT_SEED_BYTES, PairingMalformedProductSlot};

#[derive(Debug)]
pub(super) enum MalformedProductSample {
    Principal(PrincipalId),
    IdentityPqAnchor(PqKeyCommitment),
    ReaderCommitment(HandshakeKeyCommitment),
    RootCommitment(HandshakeKeyCommitment),
    EphemeralPublicKey(EnvelopePublicKeyProduct),
    DeviceBindingPop(PopStatementProduct),
    HedgedWrapCoins(WrapCoinsProduct),
    PairwiseEnvelope(EnvelopeProduct),
    RecipientBundleEntry {
        digest: ParameterSetDigest,
        secret_key: EnvelopeSecretKeyProduct,
        corrupt_digest: bool,
    },
}

pub(super) struct MalformedShrinkStep {
    pub(super) step_dir: bool,
    pub(super) bundle: SessionSeedBundle,
    pub(super) sample: MalformedProductSample,
}

fn arb_malformed_slot_bundle(
    plan_params: &PairingStagePlanParams,
    slot: PairingMalformedProductSlot,
) -> BoxedStrategy<(SessionSeedBundle, MalformedProductSample)> {
    let base = arb_session_seed_bundle(plan_params);
    let suite = plan_params.kem_suite();
    let malformed: BoxedStrategy<MalformedProductSample> = match slot {
        PairingMalformedProductSlot::Principal => {
            arb_malformed_principal_id(plan_params.chain_forms().principal_form())
                .prop_map(MalformedProductSample::Principal)
                .boxed()
        }
        PairingMalformedProductSlot::IdentityPqAnchor => {
            arb_malformed_pq_key_commitment(plan_params.pq_anchor_form())
                .prop_map(MalformedProductSample::IdentityPqAnchor)
                .boxed()
        }
        PairingMalformedProductSlot::ReaderCommitment => arb_malformed_handshake_key_commitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        )
        .prop_map(MalformedProductSample::ReaderCommitment)
        .boxed(),
        PairingMalformedProductSlot::RootCommitment => arb_malformed_handshake_key_commitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        )
        .prop_map(MalformedProductSample::RootCommitment)
        .boxed(),
        PairingMalformedProductSlot::EphemeralPublicKey => {
            arb_malformed_envelope_public_key_product(suite.ephemeral_public_key_form())
                .prop_map(MalformedProductSample::EphemeralPublicKey)
                .boxed()
        }
        PairingMalformedProductSlot::DeviceBindingPop => {
            arb_malformed_pop_statement_product(suite.device_binding_pop_form())
                .prop_map(MalformedProductSample::DeviceBindingPop)
                .boxed()
        }
        PairingMalformedProductSlot::HedgedWrapCoins => {
            arb_malformed_wrap_coins_product(suite.hedged_wrap_coins_form())
                .prop_map(MalformedProductSample::HedgedWrapCoins)
                .boxed()
        }
        PairingMalformedProductSlot::PairwiseEnvelope => {
            arb_malformed_envelope_product(suite.pairwise_sync_envelope_form())
                .prop_map(MalformedProductSample::PairwiseEnvelope)
                .boxed()
        }
        PairingMalformedProductSlot::RecipientBundleEntry => {
            let secret_form = plan_params
                .synced_recipient_secret_forms()
                .iter()
                .next()
                .copied()
                .unwrap_or(RecipientDeliverySecretForm::ModuleLweCat5);
            let sk_form = secret_form.into_envelope_secret_key_form();
            (
                arb_malformed_parameter_set_digest(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                ),
                arb_parameter_set_digest(),
                arb_malformed_envelope_secret_key_product(sk_form),
                arb_envelope_secret_key_product_for_form(sk_form),
                proptest::prelude::any::<bool>(),
            )
                .prop_map(|(bad_dig, ok_dig, bad_sk, ok_sk, corrupt_digest)| {
                    if corrupt_digest {
                        MalformedProductSample::RecipientBundleEntry {
                            digest: bad_dig,
                            secret_key: ok_sk,
                            corrupt_digest: true,
                        }
                    } else {
                        MalformedProductSample::RecipientBundleEntry {
                            digest: ok_dig,
                            secret_key: bad_sk,
                            corrupt_digest: false,
                        }
                    }
                })
                .boxed()
        }
    };
    (base, malformed).boxed()
}

pub(super) fn materialize_malformed_slot_bundle(
    plan_params: &PairingStagePlanParams,
    slot: PairingMalformedProductSlot,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    shrink_trace: &[bool],
) -> Result<(SessionSeedBundle, MalformedProductSample), String> {
    let strategy = arb_malformed_slot_bundle(plan_params, slot);
    materialize_strategy_sample(&strategy, case_seed, shrink_trace)
}

pub(super) fn advance_malformed_slot_bundle_shrink(
    plan_params: &PairingStagePlanParams,
    slot: PairingMalformedProductSlot,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    current_trace: &[bool],
    try_simplify: bool,
) -> Result<Option<MalformedShrinkStep>, String> {
    let strategy = arb_malformed_slot_bundle(plan_params, slot);
    let next = advance_shrink_trace(&strategy, case_seed, current_trace, try_simplify)?;
    Ok(
        next.map(|(step_dir, (bundle, sample))| MalformedShrinkStep {
            step_dir,
            bundle,
            sample,
        }),
    )
}

pub(super) fn apply_malformed_sample_to_payload(
    plan_params: &PairingStagePlanParams,
    payload: &mut PairingStagePayload,
    sample: MalformedProductSample,
) -> Result<bool, String> {
    match sample {
        MalformedProductSample::Principal(bad) => {
            match &mut payload.input {
                PairingStageInput::BootstrapPrepare(b) => b.principal_id = bad,
                PairingStageInput::ChallengeEncapsulate(c) => c.principal_id = bad,
                PairingStageInput::ConfirmAndWrap(w) => w.principal_id = bad,
                PairingStageInput::VerifyAndUnwrap(u) => u.principal_id = bad,
            }
            Ok(true)
        }
        MalformedProductSample::IdentityPqAnchor(bad) => {
            match &mut payload.input {
                PairingStageInput::BootstrapPrepare(b) => b.identity_pq_anchor = bad,
                PairingStageInput::ChallengeEncapsulate(c) => c.identity_pq_anchor = bad,
                PairingStageInput::ConfirmAndWrap(w) => w.identity_pq_anchor = bad,
                PairingStageInput::VerifyAndUnwrap(u) => u.identity_pq_anchor = bad,
            }
            Ok(true)
        }
        MalformedProductSample::ReaderCommitment(bad) => {
            match &mut payload.input {
                PairingStageInput::BootstrapPrepare(b) => b.reader_device_commitment = bad,
                PairingStageInput::ChallengeEncapsulate(c) => c.reader_device_commitment = bad,
                PairingStageInput::ConfirmAndWrap(w) => w.reader_device_commitment = bad,
                PairingStageInput::VerifyAndUnwrap(u) => u.reader_device_commitment = bad,
            }
            Ok(true)
        }
        MalformedProductSample::RootCommitment(bad) => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.root_device_commitment = bad;
                Ok(true)
            }
            PairingStageInput::ConfirmAndWrap(w) => {
                w.root_device_commitment = bad;
                Ok(true)
            }
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.root_device_commitment = bad;
                Ok(true)
            }
            PairingStageInput::BootstrapPrepare(_) => Ok(false),
        },
        MalformedProductSample::EphemeralPublicKey(bad) => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.reader_ephemeral_public_key = bad;
                Ok(true)
            }
            PairingStageInput::ConfirmAndWrap(w) => {
                w.reader_ephemeral_public_key = bad;
                Ok(true)
            }
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.reader_ephemeral_public_key = bad;
                Ok(true)
            }
            PairingStageInput::BootstrapPrepare(_) => Ok(false),
        },
        MalformedProductSample::DeviceBindingPop(bad) => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.device_binding_pop = bad;
                Ok(true)
            }
            PairingStageInput::ConfirmAndWrap(w) => {
                w.device_binding_pop = bad;
                Ok(true)
            }
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.device_binding_pop = bad;
                Ok(true)
            }
            PairingStageInput::BootstrapPrepare(_) => Ok(false),
        },
        MalformedProductSample::HedgedWrapCoins(bad) => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.hedged_wrap_coins = bad;
                Ok(true)
            }
            PairingStageInput::ConfirmAndWrap(w) => match &mut w.bootstrap {
                RootWrapBootstrapInput::Qr512Direct(qr) => {
                    qr.hedged_wrap_coins = bad;
                    Ok(true)
                }
                RootWrapBootstrapInput::CommitRevealSession(_) => Ok(false),
            },
            PairingStageInput::BootstrapPrepare(_) | PairingStageInput::VerifyAndUnwrap(_) => {
                Ok(false)
            }
        },
        MalformedProductSample::PairwiseEnvelope(bad) => match &mut payload.input {
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.pairwise_sync_envelope = bad;
                Ok(true)
            }
            PairingStageInput::BootstrapPrepare(_)
            | PairingStageInput::ChallengeEncapsulate(_)
            | PairingStageInput::ConfirmAndWrap(_) => Ok(false),
        },
        MalformedProductSample::RecipientBundleEntry {
            digest,
            secret_key,
            corrupt_digest,
        } => {
            let PairingStageInput::ConfirmAndWrap(w) = &mut payload.input else {
                return Ok(false);
            };
            let secret_form = plan_params
                .synced_recipient_secret_forms()
                .iter()
                .next()
                .copied()
                .unwrap_or(RecipientDeliverySecretForm::ModuleLweCat5);
            let slot_key = if corrupt_digest {
                SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
                    secret_form,
                    parameter_set_digest_bytes: [0x6F_u8; PAIRING_COMMITMENT_BYTES],
                })
                .map_err(|err| format!("slot_key construction failed: {err}"))?
            } else {
                let view = digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(|err| format!("digest decode failed: {err}"))?;
                SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
                    secret_form,
                    parameter_set_digest_bytes: view.bytes,
                })
                .map_err(|err| format!("slot_key construction failed: {err}"))?
            };
            w.recipient_secrets_bundle.clear();
            w.recipient_secrets_bundle.insert(
                slot_key,
                SyncedRecipientSecretEntry {
                    parameter_set_digest: digest,
                    credential_form: default_credential_form_for_secret(secret_form),
                    secret_key,
                },
            );
            Ok(true)
        }
    }
}
