//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`] four-slot associated-function
//! `Deps` and all `8` [`super::ILnp22VeProverCapability`] method `Params`, `Payload`, and `SuccessReturn` structs.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
};
use protocol_products::credential_forms::{
    MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES, ParameterSetProduct, ReissueWitnessProduct,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryStatementProduct, Lnp22VeProofView,
};
use protocol_products::envelope_and_pop_forms::{
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, WrapCoinsProduct,
};

use crate::abdlop_commitment::{IAbdlopCommitmentCapability, SINGLE_PROTOCOL_EXECUTION_COUNT};
use crate::c12_mp_kem::C12MpPublicParameters;
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::Lnp22VeParameterSet;
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VePreparedStatement, Lnp22VeProofTranscript,
    Lnp22VePublicParameters,
};
use super::interface_ops::{
    DecodeProofTranscriptDeps, ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload,
    ExtractDeliveryWitnessSuccessReturn, Lnp22VeWitnessSource, PrepareDeliveryStatementParams,
    PrepareDeliveryStatementPayload, PrepareDeliveryStatementSuccessReturn,
    PreparePublicParametersParams, PreparePublicParametersPayload,
    PreparePublicParametersSuccessReturn, PrepareStatementWithRingDeps,
    ProveSingleUseDeliveryParams, ProveSingleUseDeliveryPayload,
    ProveSingleUseDeliverySuccessReturn, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload, ProveUnchainedDeliverySuccessReturn,
};
use super::mock::{
    Lnp22VeParameterSetConstructorParamsOverrides,
    Lnp22VePreparedStatementConstructorParamsOverrides,
    Lnp22VePublicParametersConstructorParamsOverrides, build_lnp22_ve_parameter_set,
    build_lnp22_ve_prepared_statement, build_lnp22_ve_public_parameters,
    cached_default_cat3_regime_b_fixture,
};
use super::mock_containers::{
    Lnp22VeDeliveryWitnessConstructorParamsOverrides,
    Lnp22VeProofTranscriptConstructorParamsOverrides, build_lnp22_ve_delivery_witness,
    build_lnp22_ve_proof_transcript,
};

/// Optional overrides for [`build_prepare_statement_with_ring_deps`], implementing [`Default`] without `R: Default`.
pub struct PrepareStatementWithRingDepsOverrides<'a, R> {
    /// Optional replacement borrowed `lattice_ring`.
    pub lattice_ring: Option<&'a R>,
}

impl<R> Default for PrepareStatementWithRingDepsOverrides<'_, R> {
    fn default() -> Self {
        Self { lattice_ring: None }
    }
}

/// Builds [`PrepareStatementWithRingDeps`], handing borrowed `lattice_ring` ahead of `overrides`.
pub fn build_prepare_statement_with_ring_deps<'a, R: ILatticeRingCapability>(
    lattice_ring: &'a R,
    overrides: PrepareStatementWithRingDepsOverrides<'a, R>,
) -> PrepareStatementWithRingDeps<'a, R> {
    PrepareStatementWithRingDeps {
        lattice_ring: overrides.lattice_ring.unwrap_or(lattice_ring),
    }
}

/// Optional overrides for [`build_decode_proof_transcript_deps`], implementing [`Default`] without `T: Default`.
pub struct DecodeProofTranscriptDepsOverrides<'a, R, A> {
    /// Optional replacement borrowed `lattice_ring`.
    pub lattice_ring: Option<&'a R>,
    /// Optional replacement borrowed `abdlop_commitment`.
    pub abdlop_commitment: Option<&'a A>,
}

impl<R, A> Default for DecodeProofTranscriptDepsOverrides<'_, R, A> {
    fn default() -> Self {
        Self {
            lattice_ring: None,
            abdlop_commitment: None,
        }
    }
}

/// Builds [`DecodeProofTranscriptDeps`], handing borrowed `lattice_ring` and `abdlop_commitment` ahead of `overrides`.
pub fn build_decode_proof_transcript_deps<'a, R, A>(
    lattice_ring: &'a R,
    abdlop_commitment: &'a A,
    overrides: DecodeProofTranscriptDepsOverrides<'a, R, A>,
) -> DecodeProofTranscriptDeps<'a, R, A>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    DecodeProofTranscriptDeps {
        lattice_ring: overrides.lattice_ring.unwrap_or(lattice_ring),
        abdlop_commitment: overrides.abdlop_commitment.unwrap_or(abdlop_commitment),
    }
}

/// Optional field overrides for [`build_prepare_public_parameters_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparePublicParametersParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`PreparePublicParametersParams`].
pub fn build_prepare_public_parameters_params(
    overrides: PreparePublicParametersParamsOverrides,
) -> PreparePublicParametersParams {
    PreparePublicParametersParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_prepare_public_parameters_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparePublicParametersPayloadOverrides<'a> {
    /// Optional `ParameterSetProduct` reference (`None` by default unless overridden).
    pub parameter_set_product: Option<Option<&'a ParameterSetProduct>>,
}

/// Builds valid [`PreparePublicParametersPayload`], handing borrowed `c12_public_parameters` ahead of `overrides`.
pub fn build_prepare_public_parameters_payload<'a>(
    c12_public_parameters: &'a C12MpPublicParameters,
    overrides: PreparePublicParametersPayloadOverrides<'a>,
) -> PreparePublicParametersPayload<'a> {
    PreparePublicParametersPayload {
        c12_public_parameters,
        parameter_set_product: overrides.parameter_set_product.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_prepare_public_parameters_success_return`].
#[derive(Clone, Debug, Default)]
pub struct PreparePublicParametersSuccessReturnOverrides {
    /// Optional replacement `public_parameters`.
    pub public_parameters: Option<Lnp22VePublicParameters>,
}

/// Builds valid [`PreparePublicParametersSuccessReturn`].
pub fn build_prepare_public_parameters_success_return(
    overrides: PreparePublicParametersSuccessReturnOverrides,
) -> PreparePublicParametersSuccessReturn {
    PreparePublicParametersSuccessReturn {
        public_parameters: overrides.public_parameters.unwrap_or_else(|| {
            build_lnp22_ve_public_parameters(
                Lnp22VePublicParametersConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_prepare_delivery_statement_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareDeliveryStatementParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`PrepareDeliveryStatementParams`].
pub fn build_prepare_delivery_statement_params(
    overrides: PrepareDeliveryStatementParamsOverrides,
) -> PrepareDeliveryStatementParams {
    PrepareDeliveryStatementParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_prepare_delivery_statement_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrepareDeliveryStatementPayloadOverrides;

/// Builds valid [`PrepareDeliveryStatementPayload`], handing borrowed `public_parameters` and `statement_product` ahead of `overrides`.
pub fn build_prepare_delivery_statement_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    statement_product: &'a DeliveryStatementProduct,
    _overrides: PrepareDeliveryStatementPayloadOverrides,
) -> PrepareDeliveryStatementPayload<'a> {
    PrepareDeliveryStatementPayload {
        public_parameters,
        statement_product,
    }
}

/// Optional field overrides for [`build_prepare_delivery_statement_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareDeliveryStatementSuccessReturnOverrides {
    /// Optional replacement `prepared_statement`.
    pub prepared_statement: Option<Lnp22VePreparedStatement>,
}

/// Builds valid [`PrepareDeliveryStatementSuccessReturn`].
pub fn build_prepare_delivery_statement_success_return(
    overrides: PrepareDeliveryStatementSuccessReturnOverrides,
) -> PrepareDeliveryStatementSuccessReturn {
    PrepareDeliveryStatementSuccessReturn {
        prepared_statement: overrides.prepared_statement.unwrap_or_else(|| {
            build_lnp22_ve_prepared_statement(
                Lnp22VePreparedStatementConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_extract_delivery_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractDeliveryWitnessParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`ExtractDeliveryWitnessParams`].
pub fn build_extract_delivery_witness_params(
    overrides: ExtractDeliveryWitnessParamsOverrides,
) -> ExtractDeliveryWitnessParams {
    ExtractDeliveryWitnessParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_extract_delivery_witness_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExtractDeliveryWitnessPayloadOverrides;

/// Builds valid [`ExtractDeliveryWitnessPayload`], handing borrowed `public_parameters`, `prepared_statement`, and `witness_source` ahead of `overrides`.
pub fn build_extract_delivery_witness_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    prepared_statement: &'a Lnp22VePreparedStatement,
    witness_source: Lnp22VeWitnessSource<'a>,
    _overrides: ExtractDeliveryWitnessPayloadOverrides,
) -> ExtractDeliveryWitnessPayload<'a> {
    ExtractDeliveryWitnessPayload {
        public_parameters,
        prepared_statement,
        witness_source,
    }
}

/// Optional field overrides for [`build_extract_delivery_witness_success_return`].
#[derive(Clone, Default)]
pub struct ExtractDeliveryWitnessSuccessReturnOverrides {
    /// Optional replacement `witness`.
    pub witness: Option<Lnp22VeDeliveryWitness>,
}

/// Builds valid [`ExtractDeliveryWitnessSuccessReturn`].
pub fn build_extract_delivery_witness_success_return(
    overrides: ExtractDeliveryWitnessSuccessReturnOverrides,
) -> ExtractDeliveryWitnessSuccessReturn {
    ExtractDeliveryWitnessSuccessReturn {
        witness: overrides.witness.unwrap_or_else(|| {
            build_lnp22_ve_delivery_witness(
                Lnp22VeDeliveryWitnessConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_prove_unchained_delivery_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProveUnchainedDeliveryParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `execution_count` (`1` by default).
    pub execution_count: Option<usize>,
}

/// Builds valid [`ProveUnchainedDeliveryParams`].
pub fn build_prove_unchained_delivery_params(
    overrides: ProveUnchainedDeliveryParamsOverrides,
) -> ProveUnchainedDeliveryParams {
    ProveUnchainedDeliveryParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
        execution_count: overrides
            .execution_count
            .unwrap_or(SINGLE_PROTOCOL_EXECUTION_COUNT),
    }
}

/// Optional overrides for [`build_prove_unchained_delivery_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveUnchainedDeliveryPayloadOverrides;

/// Builds valid [`ProveUnchainedDeliveryPayload`], handing borrowed fields in field order ahead of `overrides`.
pub fn build_prove_unchained_delivery_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    prepared_statement: &'a Lnp22VePreparedStatement,
    witness: &'a Lnp22VeDeliveryWitness,
    proving_seed: &'a SecretWrapper,
    transcript_context: &'a [u8],
    _overrides: ProveUnchainedDeliveryPayloadOverrides,
) -> ProveUnchainedDeliveryPayload<'a> {
    ProveUnchainedDeliveryPayload {
        public_parameters,
        prepared_statement,
        witness,
        proving_seed,
        transcript_context,
    }
}

/// Optional field overrides for [`build_prove_unchained_delivery_success_return`].
#[derive(Clone, Debug, Default)]
pub struct ProveUnchainedDeliverySuccessReturnOverrides {
    /// Optional replacement `transcript`.
    pub transcript: Option<Lnp22VeProofTranscript>,
    /// Optional replacement `proof_view`.
    pub proof_view: Option<Lnp22VeProofView>,
}

/// Builds valid [`ProveUnchainedDeliverySuccessReturn`].
pub fn build_prove_unchained_delivery_success_return(
    overrides: ProveUnchainedDeliverySuccessReturnOverrides,
) -> ProveUnchainedDeliverySuccessReturn {
    let transcript = overrides.transcript.unwrap_or_else(|| {
        build_lnp22_ve_proof_transcript(Lnp22VeProofTranscriptConstructorParamsOverrides::default())
    });
    let proof_view = overrides
        .proof_view
        .unwrap_or_else(|| transcript.to_proof_view());
    ProveUnchainedDeliverySuccessReturn {
        transcript,
        proof_view,
    }
}

/// Optional field overrides for [`build_prove_single_use_delivery_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProveSingleUseDeliveryParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `execution_count` (`1` by default).
    pub execution_count: Option<usize>,
}

/// Builds valid [`ProveSingleUseDeliveryParams`].
pub fn build_prove_single_use_delivery_params(
    overrides: ProveSingleUseDeliveryParamsOverrides,
) -> ProveSingleUseDeliveryParams {
    ProveSingleUseDeliveryParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default())
        }),
        execution_count: overrides
            .execution_count
            .unwrap_or(SINGLE_PROTOCOL_EXECUTION_COUNT),
    }
}

/// Optional overrides for [`build_prove_single_use_delivery_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveSingleUseDeliveryPayloadOverrides;

/// Builds valid [`ProveSingleUseDeliveryPayload`], handing borrows and move-only single-use inputs in field order ahead of `overrides`.
pub fn build_prove_single_use_delivery_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    statement_product: &'a DeliveryStatementProduct,
    witness_product: ReissueWitnessProduct,
    wrap_coins_product: WrapCoinsProduct,
    proving_coin: SingleUseWrapper,
    transcript_context: &'a [u8],
    _overrides: ProveSingleUseDeliveryPayloadOverrides,
) -> ProveSingleUseDeliveryPayload<'a> {
    ProveSingleUseDeliveryPayload {
        public_parameters,
        statement_product,
        witness_product,
        wrap_coins_product,
        proving_coin,
        transcript_context,
    }
}

/// Optional field overrides for [`build_prove_single_use_delivery_success_return`].
#[derive(Clone, Debug, Default)]
pub struct ProveSingleUseDeliverySuccessReturnOverrides {
    /// Optional replacement `delivery_proof_product`.
    pub delivery_proof_product: Option<DeliveryProofProduct>,
    /// Optional replacement `transcript`.
    pub transcript: Option<Lnp22VeProofTranscript>,
    /// Optional replacement `witness_commit_receipt`.
    pub witness_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `wrap_coins_commit_receipt`.
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `coin_commit_receipt`.
    pub coin_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`ProveSingleUseDeliverySuccessReturn`].
pub fn build_prove_single_use_delivery_success_return(
    overrides: ProveSingleUseDeliverySuccessReturnOverrides,
) -> ProveSingleUseDeliverySuccessReturn {
    let base = cached_default_cat3_regime_b_fixture();
    ProveSingleUseDeliverySuccessReturn {
        delivery_proof_product: overrides
            .delivery_proof_product
            .unwrap_or_else(|| base.delivery_proof_product.clone()),
        transcript: overrides
            .transcript
            .unwrap_or_else(|| base.transcript.clone()),
        witness_commit_receipt: overrides.witness_commit_receipt.unwrap_or(
            SingleUseCommitReceipt {
                form_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
                    },
                },
                commit_mode: SingleUseCommitMode::OutputEmission,
            },
        ),
        wrap_coins_commit_receipt: overrides.wrap_coins_commit_receipt.unwrap_or(
            SingleUseCommitReceipt {
                form_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
                    },
                },
                commit_mode: SingleUseCommitMode::OutputEmission,
            },
        ),
        coin_commit_receipt: overrides
            .coin_commit_receipt
            .unwrap_or(SingleUseCommitReceipt {
                form_descriptor: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                    },
                },
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
    }
}
