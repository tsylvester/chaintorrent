//! Reusable `test-support` builders and `Overrides` structs for all `4` [`super::ILnp22VeVerifierCapability`]
//! method `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct, VerifierForm,
};

use crate::abdlop_commitment::{
    E84_QROM_STAGE_COUNT, QromChainingDigest, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use crate::lnp22_ve_prover::{
    Lnp22VeParameterSet, Lnp22VePreparedStatement, Lnp22VeProofTranscript, Lnp22VePublicParameters,
};

use super::interface::Lnp22VeVerifiedDeliveryReceipt;
use super::interface_ops::{
    VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifierDecodeTranscriptSuccessReturn, VerifierPrepareStatementParams,
    VerifierPrepareStatementPayload, VerifierPrepareStatementSuccessReturn,
    VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
    VerifyDeliveryProofProductSuccessReturn, VerifyUnchainedTranscriptParams,
    VerifyUnchainedTranscriptPayload, VerifyUnchainedTranscriptSuccessReturn,
};
use super::mock::{
    Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides,
    build_lnp22_ve_verified_delivery_receipt, cached_default_verifier_cat3_regime_b_fixture,
};

/// Optional field overrides for [`build_verifier_prepare_statement_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierPrepareStatementParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
}

/// Builds valid [`VerifierPrepareStatementParams`].
pub fn build_verifier_prepare_statement_params(
    overrides: VerifierPrepareStatementParamsOverrides,
) -> VerifierPrepareStatementParams {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifierPrepareStatementParams {
        parameters: overrides
            .parameters
            .unwrap_or_else(|| fixture.parameter_set.clone()),
    }
}

/// Optional overrides for [`build_verifier_prepare_statement_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifierPrepareStatementPayloadOverrides<'a> {
    /// Optional replacement borrowed `public_parameters`.
    pub public_parameters: Option<&'a Lnp22VePublicParameters>,
    /// Optional replacement borrowed `statement_product`.
    pub statement_product: Option<&'a DeliveryStatementProduct>,
}

/// Builds [`VerifierPrepareStatementPayload`], handing borrowed `public_parameters` and `statement_product` ahead of `overrides`.
pub fn build_verifier_prepare_statement_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    statement_product: &'a DeliveryStatementProduct,
    overrides: VerifierPrepareStatementPayloadOverrides<'a>,
) -> VerifierPrepareStatementPayload<'a> {
    VerifierPrepareStatementPayload {
        public_parameters: overrides.public_parameters.unwrap_or(public_parameters),
        statement_product: overrides.statement_product.unwrap_or(statement_product),
    }
}

/// Optional field overrides for [`build_verifier_prepare_statement_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierPrepareStatementSuccessReturnOverrides {
    /// Optional replacement `prepared_statement`.
    pub prepared_statement: Option<Lnp22VePreparedStatement>,
}

/// Builds valid [`VerifierPrepareStatementSuccessReturn`].
pub fn build_verifier_prepare_statement_success_return(
    overrides: VerifierPrepareStatementSuccessReturnOverrides,
) -> VerifierPrepareStatementSuccessReturn {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifierPrepareStatementSuccessReturn {
        prepared_statement: overrides
            .prepared_statement
            .unwrap_or_else(|| fixture.prepared_statement.clone()),
    }
}

/// Optional field overrides for [`build_verifier_decode_transcript_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
}

/// Builds valid [`VerifierDecodeTranscriptParams`].
pub fn build_verifier_decode_transcript_params(
    overrides: VerifierDecodeTranscriptParamsOverrides,
) -> VerifierDecodeTranscriptParams {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifierDecodeTranscriptParams {
        parameters: overrides
            .parameters
            .unwrap_or_else(|| fixture.parameter_set.clone()),
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| fixture.transcript.verifier_form()),
        purpose: overrides
            .purpose
            .unwrap_or_else(|| fixture.transcript.purpose()),
    }
}

/// Optional overrides for [`build_verifier_decode_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptPayloadOverrides<'a> {
    /// Optional replacement `round_challenge_digests`.
    pub round_challenge_digests: Option<[QromChainingDigest; E84_QROM_STAGE_COUNT]>,
    /// Optional replacement borrowed `commitment_and_opening_bytes`.
    pub commitment_and_opening_bytes: Option<&'a [u8]>,
}

/// Builds [`VerifierDecodeTranscriptPayload`], handing borrowed `commitment_and_opening_bytes` ahead of `overrides`.
pub fn build_verifier_decode_transcript_payload<'a>(
    commitment_and_opening_bytes: &'a [u8],
    overrides: VerifierDecodeTranscriptPayloadOverrides<'a>,
) -> VerifierDecodeTranscriptPayload<'a> {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifierDecodeTranscriptPayload {
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or(*fixture.transcript.round_challenge_digests()),
        commitment_and_opening_bytes: overrides
            .commitment_and_opening_bytes
            .unwrap_or(commitment_and_opening_bytes),
    }
}

/// Optional field overrides for [`build_verifier_decode_transcript_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptSuccessReturnOverrides {
    /// Optional replacement `transcript`.
    pub transcript: Option<Lnp22VeProofTranscript>,
}

/// Builds valid [`VerifierDecodeTranscriptSuccessReturn`].
pub fn build_verifier_decode_transcript_success_return(
    overrides: VerifierDecodeTranscriptSuccessReturnOverrides,
) -> VerifierDecodeTranscriptSuccessReturn {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifierDecodeTranscriptSuccessReturn {
        transcript: overrides
            .transcript
            .unwrap_or_else(|| fixture.transcript.clone()),
    }
}

/// Optional field overrides for [`build_verify_unchained_transcript_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `execution_count` (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1` by default).
    pub execution_count: Option<usize>,
}

/// Builds valid [`VerifyUnchainedTranscriptParams`].
pub fn build_verify_unchained_transcript_params(
    overrides: VerifyUnchainedTranscriptParamsOverrides,
) -> VerifyUnchainedTranscriptParams {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifyUnchainedTranscriptParams {
        parameters: overrides
            .parameters
            .unwrap_or_else(|| fixture.parameter_set.clone()),
        execution_count: overrides
            .execution_count
            .unwrap_or(SINGLE_PROTOCOL_EXECUTION_COUNT),
    }
}

/// Optional overrides for [`build_verify_unchained_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptPayloadOverrides<'a> {
    /// Optional replacement borrowed `public_parameters`.
    pub public_parameters: Option<&'a Lnp22VePublicParameters>,
    /// Optional replacement borrowed `prepared_statement`.
    pub prepared_statement: Option<&'a Lnp22VePreparedStatement>,
    /// Optional replacement borrowed `transcript`.
    pub transcript: Option<&'a Lnp22VeProofTranscript>,
    /// Optional replacement borrowed `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds [`VerifyUnchainedTranscriptPayload`], handing borrowed `public_parameters`, `prepared_statement`, `transcript`, and `transcript_context` ahead of `overrides`.
pub fn build_verify_unchained_transcript_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    prepared_statement: &'a Lnp22VePreparedStatement,
    transcript: &'a Lnp22VeProofTranscript,
    transcript_context: &'a [u8],
    overrides: VerifyUnchainedTranscriptPayloadOverrides<'a>,
) -> VerifyUnchainedTranscriptPayload<'a> {
    VerifyUnchainedTranscriptPayload {
        public_parameters: overrides.public_parameters.unwrap_or(public_parameters),
        prepared_statement: overrides.prepared_statement.unwrap_or(prepared_statement),
        transcript: overrides.transcript.unwrap_or(transcript),
        transcript_context: overrides.transcript_context.unwrap_or(transcript_context),
    }
}

/// Optional field overrides for [`build_verify_unchained_transcript_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptSuccessReturnOverrides {
    /// Optional replacement `verified_receipt`.
    pub verified_receipt: Option<Lnp22VeVerifiedDeliveryReceipt>,
}

/// Builds valid [`VerifyUnchainedTranscriptSuccessReturn`].
pub fn build_verify_unchained_transcript_success_return(
    overrides: VerifyUnchainedTranscriptSuccessReturnOverrides,
) -> VerifyUnchainedTranscriptSuccessReturn {
    VerifyUnchainedTranscriptSuccessReturn {
        verified_receipt: overrides.verified_receipt.unwrap_or_else(|| {
            build_lnp22_ve_verified_delivery_receipt(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_verify_delivery_proof_product_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductParamsOverrides {
    /// Optional replacement `parameters`.
    pub parameters: Option<Lnp22VeParameterSet>,
    /// Optional replacement `execution_count` (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1` by default).
    pub execution_count: Option<usize>,
}

/// Builds valid [`VerifyDeliveryProofProductParams`].
pub fn build_verify_delivery_proof_product_params(
    overrides: VerifyDeliveryProofProductParamsOverrides,
) -> VerifyDeliveryProofProductParams {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifyDeliveryProofProductParams {
        parameters: overrides
            .parameters
            .unwrap_or_else(|| fixture.parameter_set.clone()),
        execution_count: overrides
            .execution_count
            .unwrap_or(SINGLE_PROTOCOL_EXECUTION_COUNT),
    }
}

/// Optional overrides for [`build_verify_delivery_proof_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductPayloadOverrides<'a> {
    /// Optional replacement borrowed `public_parameters`.
    pub public_parameters: Option<&'a Lnp22VePublicParameters>,
    /// Optional replacement borrowed `statement_product`.
    pub statement_product: Option<&'a DeliveryStatementProduct>,
    /// Optional replacement borrowed `proof_product`.
    pub proof_product: Option<&'a DeliveryProofProduct>,
    /// Optional replacement borrowed `transcript_context`.
    pub transcript_context: Option<&'a [u8]>,
}

/// Builds [`VerifyDeliveryProofProductPayload`], handing borrowed `public_parameters`, `statement_product`, `proof_product`, and `transcript_context` ahead of `overrides`.
pub fn build_verify_delivery_proof_product_payload<'a>(
    public_parameters: &'a Lnp22VePublicParameters,
    statement_product: &'a DeliveryStatementProduct,
    proof_product: &'a DeliveryProofProduct,
    transcript_context: &'a [u8],
    overrides: VerifyDeliveryProofProductPayloadOverrides<'a>,
) -> VerifyDeliveryProofProductPayload<'a> {
    VerifyDeliveryProofProductPayload {
        public_parameters: overrides.public_parameters.unwrap_or(public_parameters),
        statement_product: overrides.statement_product.unwrap_or(statement_product),
        proof_product: overrides.proof_product.unwrap_or(proof_product),
        transcript_context: overrides.transcript_context.unwrap_or(transcript_context),
    }
}

/// Optional field overrides for [`build_verify_delivery_proof_product_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductSuccessReturnOverrides {
    /// Optional replacement `verified_receipt`.
    pub verified_receipt: Option<Lnp22VeVerifiedDeliveryReceipt>,
    /// Optional replacement `prepared_statement`.
    pub prepared_statement: Option<Lnp22VePreparedStatement>,
}

/// Builds valid [`VerifyDeliveryProofProductSuccessReturn`].
pub fn build_verify_delivery_proof_product_success_return(
    overrides: VerifyDeliveryProofProductSuccessReturnOverrides,
) -> VerifyDeliveryProofProductSuccessReturn {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    VerifyDeliveryProofProductSuccessReturn {
        verified_receipt: overrides.verified_receipt.unwrap_or_else(|| {
            build_lnp22_ve_verified_delivery_receipt(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides::default(),
            )
        }),
        prepared_statement: overrides
            .prepared_statement
            .unwrap_or_else(|| fixture.prepared_statement.clone()),
    }
}
