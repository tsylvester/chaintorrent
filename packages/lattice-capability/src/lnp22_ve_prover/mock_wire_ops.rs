//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`] transcript serialization,
//! deserialization, and boundary proof-product assembly operations.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveTransferProofView,
    DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    Lnp22VeProofView, SCHNORR_MINT_SCALAR_COUNT, SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView, build_parameter_set_digest,
};

use crate::abdlop_commitment::{
    E84_QROM_STAGE_COUNT, QromChainingDigest, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::mlwe_envelope_pop::{
    IMlweEnvelopePopCapability, MlweEnvelopeParameterSet, MlweSampledWrapCoins,
    MlweSampledWrapCoinsConstructorParams, PackWrapCoinsParams, PackWrapCoinsPayload,
    build_default_mlwe_envelope_pop_engine,
};

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::Lnp22VeProofTranscript;
use super::interface_ops::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    AssembleDeliveryProofProductSuccessReturn, DecodeProofTranscriptParams,
    DecodeProofTranscriptPayload, DecodeProofTranscriptSuccessReturn, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, EncodeProofTranscriptSuccessReturn, ILnp22VeProverCapability,
    ProveUnchainedDeliveryParams, ProveUnchainedDeliveryPayload,
    ProveUnchainedDeliverySuccessReturn,
};
use super::mock::{
    Lnp22VeParameterSetConstructorParamsOverrides, build_lnp22_ve_parameter_set,
    cached_default_cat3_regime_b_fixture,
};
use super::mock_containers::{
    Lnp22VeProofTranscriptConstructorParamsOverrides, build_default_lnp22_ve_prover_engine,
    build_lnp22_ve_proof_transcript,
};
use super::mock_seeded::{
    Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliveryFixtureParams, Lnp22VeSeededDeliverySetup,
    Lnp22VeSeededDeliveryWithSingleUse, Lnp22VeSeededSingleUseInputs,
};
use super::mock_seeded_helpers::{PlantedC12Bundle, make_const_signed_poly};
use super::mock_seeded_products::{
    build_fixture_witness_and_wrap_coins_products, resolve_credential_form,
};

/// Optional field overrides for [`build_encode_proof_transcript_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeProofTranscriptParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`EncodeProofTranscriptParams`].
pub fn build_encode_proof_transcript_params(
    overrides: EncodeProofTranscriptParamsOverrides,
) -> EncodeProofTranscriptParams {
    EncodeProofTranscriptParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_encode_proof_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeProofTranscriptPayloadOverrides;

/// Builds valid [`EncodeProofTranscriptPayload`], handing borrowed `transcript` ahead of `overrides`.
pub fn build_encode_proof_transcript_payload<'a>(
    transcript: &'a Lnp22VeProofTranscript,
    _overrides: EncodeProofTranscriptPayloadOverrides,
) -> EncodeProofTranscriptPayload<'a> {
    EncodeProofTranscriptPayload { transcript }
}

/// Optional field overrides for [`build_encode_proof_transcript_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeProofTranscriptSuccessReturnOverrides {
    /// Optional replacement `commitment_and_opening_bytes`.
    pub commitment_and_opening_bytes: Option<Vec<u8>>,
}

/// Builds valid [`EncodeProofTranscriptSuccessReturn`].
pub fn build_encode_proof_transcript_success_return(
    overrides: EncodeProofTranscriptSuccessReturnOverrides,
) -> EncodeProofTranscriptSuccessReturn {
    EncodeProofTranscriptSuccessReturn {
        commitment_and_opening_bytes: overrides.commitment_and_opening_bytes.unwrap_or_else(|| {
            cached_default_cat3_regime_b_fixture()
                .transcript
                .commitment_and_opening_bytes()
                .to_vec()
        }),
    }
}

/// Optional field overrides for [`build_decode_proof_transcript_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeProofTranscriptParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
}

/// Builds valid [`DecodeProofTranscriptParams`].
pub fn build_decode_proof_transcript_params(
    overrides: DecodeProofTranscriptParamsOverrides,
) -> DecodeProofTranscriptParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
    });
    let verifier_form = overrides
        .verifier_form
        .unwrap_or_else(|| parameters.primary_verifier_form());
    DecodeProofTranscriptParams {
        parameters,
        verifier_form,
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
    }
}

/// Optional field overrides for [`build_decode_proof_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeProofTranscriptPayloadOverrides {
    /// Optional replacement `round_challenge_digests`.
    pub round_challenge_digests: Option<[QromChainingDigest; E84_QROM_STAGE_COUNT]>,
}

/// Builds valid [`DecodeProofTranscriptPayload`], handing borrowed `commitment_and_opening_bytes` ahead of `overrides`.
pub fn build_decode_proof_transcript_payload<'a>(
    commitment_and_opening_bytes: &'a [u8],
    overrides: DecodeProofTranscriptPayloadOverrides,
) -> DecodeProofTranscriptPayload<'a> {
    DecodeProofTranscriptPayload {
        round_challenge_digests: overrides.round_challenge_digests.unwrap_or_else(|| {
            *cached_default_cat3_regime_b_fixture()
                .transcript
                .round_challenge_digests()
        }),
        commitment_and_opening_bytes,
    }
}

/// Optional field overrides for [`build_decode_proof_transcript_success_return`].
#[derive(Clone, Debug, Default)]
pub struct DecodeProofTranscriptSuccessReturnOverrides {
    /// Optional replacement `transcript`.
    pub transcript: Option<Lnp22VeProofTranscript>,
}

/// Builds valid [`DecodeProofTranscriptSuccessReturn`].
pub fn build_decode_proof_transcript_success_return(
    overrides: DecodeProofTranscriptSuccessReturnOverrides,
) -> DecodeProofTranscriptSuccessReturn {
    DecodeProofTranscriptSuccessReturn {
        transcript: overrides.transcript.unwrap_or_else(|| {
            build_lnp22_ve_proof_transcript(
                Lnp22VeProofTranscriptConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_assemble_delivery_proof_product_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssembleDeliveryProofProductParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`AssembleDeliveryProofProductParams`].
pub fn build_assemble_delivery_proof_product_params(
    overrides: AssembleDeliveryProofProductParamsOverrides,
) -> AssembleDeliveryProofProductParams {
    AssembleDeliveryProofProductParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_assemble_delivery_proof_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AssembleDeliveryProofProductPayloadOverrides;

/// Builds valid [`AssembleDeliveryProofProductPayload`], handing borrowed `statement_product` and `transcript` ahead of `overrides`.
pub fn build_assemble_delivery_proof_product_payload<'a>(
    statement_product: &'a DeliveryStatementProduct,
    transcript: &'a Lnp22VeProofTranscript,
    _overrides: AssembleDeliveryProofProductPayloadOverrides,
) -> AssembleDeliveryProofProductPayload<'a> {
    AssembleDeliveryProofProductPayload {
        statement_product,
        transcript,
    }
}

/// Optional field overrides for [`build_assemble_delivery_proof_product_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssembleDeliveryProofProductSuccessReturnOverrides {
    /// Optional replacement `delivery_proof_product`.
    pub delivery_proof_product: Option<DeliveryProofProduct>,
}

/// Builds valid [`AssembleDeliveryProofProductSuccessReturn`].
pub fn build_assemble_delivery_proof_product_success_return(
    overrides: AssembleDeliveryProofProductSuccessReturnOverrides,
) -> AssembleDeliveryProofProductSuccessReturn {
    AssembleDeliveryProofProductSuccessReturn {
        delivery_proof_product: overrides.delivery_proof_product.unwrap_or_else(|| {
            cached_default_cat3_regime_b_fixture()
                .delivery_proof_product
                .clone()
        }),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ProvingNonceCacheKey {
    params: Lnp22VeSeededDeliveryFixtureParams,
    use_planted_bezout: bool,
}

static PROVING_NONCE_CACHE: OnceLock<Mutex<BTreeMap<ProvingNonceCacheKey, u64>>> = OnceLock::new();

pub(super) fn build_sparse_seeded_wrap_coins(
    mlwe_params: &MlweEnvelopeParameterSet,
    seed_byte: u8,
) -> MlweSampledWrapCoins {
    let nu_env = mlwe_params.nu_env();
    let e_rest_len = mlwe_params.e_rest_len();
    let zero = make_const_signed_poly(0, 0);
    let one = make_const_signed_poly(1, 0);
    let s_eph = vec![zero.clone(); nu_env];
    let mut r_kem_0 = vec![zero.clone(); nu_env];
    r_kem_0[0] = one.clone();
    let e_kem_0 = vec![zero.clone(); nu_env];
    let e_kem_1 = zero.clone();
    let mut e_str = vec![zero; e_rest_len];
    e_str[usize::from(seed_byte & 1).min(e_rest_len.saturating_sub(1))] = one;
    MlweSampledWrapCoins::try_new(MlweSampledWrapCoinsConstructorParams {
        parameters: mlwe_params.clone(),
        s_eph,
        r_kem_0,
        e_kem_0,
        e_kem_1,
        e_str,
    })
    .expect("sparse MlweSampledWrapCoins valid")
}

pub(super) fn build_single_use_inputs_for_planted(
    params: Lnp22VeSeededDeliveryFixtureParams,
    parameter_set: &Lnp22VeParameterSet,
    planted: &PlantedC12Bundle,
) -> Lnp22VeSeededSingleUseInputs {
    let is_alt_d = params.verifier_form.is_conjunctive_hybrid();
    let credential_form = resolve_credential_form(parameter_set, is_alt_d);
    let pp_digest_bytes = *planted.c12_public_parameters.pp_binding_digest();
    let param_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        view: Some(ParameterSetDigestView {
            bytes: pp_digest_bytes,
        }),
    });
    let mlwe_params = MlweEnvelopeParameterSet::from_preset(params.preset.mlwe_parameter_preset())
        .expect("matching MlweEnvelopeParameterSet preset valid");
    let mlwe_eng = build_default_mlwe_envelope_pop_engine();
    let wrap_coins = build_sparse_seeded_wrap_coins(&mlwe_params, params.seed[0]);
    let packed_coins = mlwe_eng
        .pack_wrap_coins(
            PackWrapCoinsParams {
                parameters: mlwe_params,
            },
            PackWrapCoinsPayload {
                wrap_coins: &wrap_coins,
            },
        )
        .expect("pack_wrap_coins succeeds")
        .lattice_wrap_coins;
    let built_products = build_fixture_witness_and_wrap_coins_products(
        is_alt_d,
        credential_form,
        params.purpose.witness_origin(),
        param_digest,
        planted,
        packed_coins,
    );
    let proving_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let proving_seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(proving_secret_form),
        secret_bytes: Some(params.seed.to_vec()),
    });
    let proving_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: proving_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(proving_seed_wrapper)),
    });
    Lnp22VeSeededSingleUseInputs {
        witness_product: built_products.witness_product,
        wrap_coins_product: built_products.wrap_coins_product,
        proving_coin,
    }
}

fn build_alt_d_delivery_proof_product(
    statement_form: DeliveryStatementFormDescriptor,
    verifier_form: VerifierForm,
    purpose: DeliveryPurpose,
    shared_t3_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    proof_view: Lnp22VeProofView,
) -> DeliveryProofProduct {
    let proof_form = statement_form.expected_proof_form();
    let mint_view = |pv: Lnp22VeProofView| AlternativeDConjunctiveMintProofView {
        verifier_form,
        purpose,
        shared_t3_context_digest: shared_t3_digest,
        schnorr_scalars: [[0x07_u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
        round_challenge_digests: pv.round_challenge_digests,
        abdlop_commitment_and_opening_bytes: pv.abdlop_commitment_and_opening_bytes,
    };
    let transfer_view = |pv: Lnp22VeProofView| AlternativeDConjunctiveTransferProofView {
        verifier_form,
        purpose,
        shared_t3_context_digest: shared_t3_digest,
        schnorr_scalars: [[0x07_u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
        round_challenge_digests: pv.round_challenge_digests,
        abdlop_commitment_and_opening_bytes: pv.abdlop_commitment_and_opening_bytes,
    };
    let view = match proof_form {
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(mint_view(proof_view))
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeAMint(mint_view(proof_view))
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(transfer_view(proof_view))
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(transfer_view(proof_view))
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectMint
        | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            DeliveryProofView::Lnp22VeCat5RegimeB(proof_view)
        }
    };
    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: proof_form,
        view,
    })
    .expect("AltD DeliveryProofProduct valid")
}

pub(super) fn prove_and_assemble_seeded_fixture(
    params: Lnp22VeSeededDeliveryFixtureParams,
    use_planted_bezout: bool,
    setup: Lnp22VeSeededDeliverySetup,
    su_inputs: Lnp22VeSeededSingleUseInputs,
) -> Lnp22VeSeededDeliveryWithSingleUse {
    let proving_seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(params.seed.to_vec()),
    });
    let prover = build_default_lnp22_ve_prover_engine();
    let mut transcript_context = setup.transcript_context.clone();
    let base_ctx = setup.transcript_context;
    let nonce_cache = PROVING_NONCE_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let nonce_key = ProvingNonceCacheKey {
        params,
        use_planted_bezout,
    };
    let first_nonce = nonce_cache
        .lock()
        .ok()
        .and_then(|guard| guard.get(&nonce_key).copied())
        .unwrap_or(0);
    let mut proved_res: Result<ProveUnchainedDeliverySuccessReturn, Lnp22VeProverError> =
        Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 4_096 });
    for nonce in first_nonce..4_096_u64 {
        let mut cand_ctx = base_ctx.clone();
        if nonce > 0 {
            cand_ctx.extend_from_slice(&nonce.to_le_bytes());
        }
        match prover.prove_unchained_delivery(
            ProveUnchainedDeliveryParams {
                parameters: setup.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters: &setup.public_parameters,
                prepared_statement: &setup.prepared_statement,
                witness: &setup.witness,
                proving_seed: &proving_seed_wrapper,
                transcript_context: &cand_ctx,
            },
        ) {
            Ok(ok) => {
                transcript_context = cand_ctx;
                proved_res = Ok(ok);
                if let Ok(mut guard) = nonce_cache.lock() {
                    guard.insert(nonce_key, nonce);
                }
                break;
            }
            Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }) => continue,
            Err(err) => {
                proved_res = Err(err);
                break;
            }
        }
    }
    let proved = proved_res.expect("seeded prove_unchained_delivery succeeds");
    let delivery_proof_product = if setup.is_alt_d {
        build_alt_d_delivery_proof_product(
            setup.statement_form,
            params.verifier_form,
            params.purpose,
            setup.shared_t3_digest,
            proved.proof_view,
        )
    } else {
        prover
            .assemble_delivery_proof_product(
                AssembleDeliveryProofProductParams {
                    parameters: setup.parameter_set.clone(),
                },
                AssembleDeliveryProofProductPayload {
                    statement_product: &setup.statement_product,
                    transcript: &proved.transcript,
                },
            )
            .expect("pure-PQ assemble_delivery_proof_product succeeds")
            .delivery_proof_product
    };
    Lnp22VeSeededDeliveryWithSingleUse {
        fixture: Lnp22VeSeededDeliveryFixture {
            preset: setup.preset,
            parameter_set: setup.parameter_set,
            c12_public_parameters: setup.c12_public_parameters,
            parameter_set_product: setup.parameter_set_product,
            public_parameters: setup.public_parameters,
            statement_product: setup.statement_product,
            prepared_statement: setup.prepared_statement,
            witness: setup.witness,
            transcript: proved.transcript,
            delivery_proof_product,
            transcript_context,
        },
        single_use_inputs: su_inputs,
    }
}
