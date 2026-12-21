//! Reusable `test-support` builders and `Overrides` structs for [`super`] verified delivery receipts,
//! [`Lnp22VeVerifierError`], and [`Lnp22VeVerifierEngine`] constructor/engine helpers.

#![allow(clippy::expect_used)]

use std::sync::OnceLock;

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentEngine, CSHAKE256_512_DIGEST_BYTES, E84_QROM_STAGE_COUNT,
    IAbdlopCommitmentCapability, QromChainingDigest,
};
use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, Lnp22VeHintInvariantKind, Lnp22VeParameterPreset,
    Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliveryFixtureParams,
    build_seeded_lnp22_ve_delivery_fixture,
};
use crate::ntt_ring::{ILatticeRingCapability, LatticeRingEngine};

use super::interface::{
    LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerifiedDeliveryReceipt,
    Lnp22VeVerifiedDeliveryReceiptConstructorParams, Lnp22VeVerifierEngine,
    Lnp22VeVerifierEngineConstructorParams, Lnp22VeVerifierError,
};

pub(super) fn cached_default_verifier_cat3_regime_b_fixture()
-> &'static Lnp22VeSeededDeliveryFixture {
    static CACHE: OnceLock<Lnp22VeSeededDeliveryFixture> = OnceLock::new();
    CACHE.get_or_init(|| {
        build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        })
    })
}

/// Optional field overrides for [`build_lnp22_ve_verified_delivery_receipt_constructor_params`] and
/// [`build_lnp22_ve_verified_delivery_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
    /// Optional replacement `statement_form`.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `binding_regime`.
    pub binding_regime: Option<AbdlopBindingRegime>,
    /// Optional replacement `hint_invariant_kind`.
    pub hint_invariant_kind: Option<Lnp22VeHintInvariantKind>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    /// Optional replacement `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<Option<[u8; CSHAKE256_512_DIGEST_BYTES]>>,
    /// Optional replacement `round_challenge_digests`.
    pub round_challenge_digests: Option<[QromChainingDigest; E84_QROM_STAGE_COUNT]>,
    /// Optional replacement `verified_linear_equations`.
    pub verified_linear_equations: Option<usize>,
    /// Optional replacement `verified_exact_norm_claims`.
    pub verified_exact_norm_claims: Option<usize>,
    /// Optional replacement `verified_proof_byte_length`.
    pub verified_proof_byte_length: Option<usize>,
}

/// Builds valid [`Lnp22VeVerifiedDeliveryReceiptConstructorParams`] defaulting to the seeded `SubgaussianCat3RegimeB` fixture.
pub fn build_lnp22_ve_verified_delivery_receipt_constructor_params(
    overrides: Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides,
) -> Lnp22VeVerifiedDeliveryReceiptConstructorParams {
    let fixture = cached_default_verifier_cat3_regime_b_fixture();
    let stmt = &fixture.prepared_statement;
    let ps = &fixture.parameter_set;
    let hint_invariant_kind = overrides
        .hint_invariant_kind
        .unwrap_or_else(|| ps.hint_invariant_kind());
    Lnp22VeVerifiedDeliveryReceiptConstructorParams {
        statement_form: overrides
            .statement_form
            .unwrap_or_else(|| stmt.statement_form()),
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| stmt.verifier_form()),
        binding_regime: overrides
            .binding_regime
            .unwrap_or_else(|| ps.binding_regime()),
        hint_invariant_kind,
        purpose: overrides.purpose.unwrap_or_else(|| stmt.purpose()),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(*stmt.parameter_set_digest()),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or_else(|| stmt.shared_t3_context_digest().copied()),
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or(*fixture.transcript.round_challenge_digests()),
        verified_linear_equations: overrides
            .verified_linear_equations
            .unwrap_or(LNP22_VE_LINEAR_EQUATION_COUNT),
        verified_exact_norm_claims: overrides
            .verified_exact_norm_claims
            .unwrap_or_else(|| hint_invariant_kind.exact_norm_claim_count()),
        verified_proof_byte_length: overrides
            .verified_proof_byte_length
            .unwrap_or_else(|| ps.encoded_proof_byte_length()),
    }
}

/// Builds a validated [`Lnp22VeVerifiedDeliveryReceipt`] via [`Lnp22VeVerifiedDeliveryReceipt::try_new`].
pub fn build_lnp22_ve_verified_delivery_receipt(
    overrides: Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides,
) -> Lnp22VeVerifiedDeliveryReceipt {
    Lnp22VeVerifiedDeliveryReceipt::try_new(
        build_lnp22_ve_verified_delivery_receipt_constructor_params(overrides),
    )
    .expect("built Lnp22VeVerifiedDeliveryReceiptConstructorParams satisfy receipt invariants")
}

/// Optional field overrides for [`build_lnp22_ve_verifier_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeVerifierErrorOverrides {
    /// Optional replacement [`Lnp22VeVerifierError`] (`ZeroParameterSetDigest` by default).
    pub error: Option<Lnp22VeVerifierError>,
}

/// Builds a valid [`Lnp22VeVerifierError`] (`ZeroParameterSetDigest` by default).
pub fn build_lnp22_ve_verifier_error(
    overrides: Lnp22VeVerifierErrorOverrides,
) -> Lnp22VeVerifierError {
    overrides
        .error
        .unwrap_or(Lnp22VeVerifierError::ZeroParameterSetDigest)
}

/// Optional overrides for [`build_lnp22_ve_verifier_engine_constructor_params`] and [`build_lnp22_ve_verifier_engine`],
/// implementing [`Default`] by hand without `T: Default` bounds.
pub struct Lnp22VeVerifierEngineConstructorParamsOverrides<
    R = LatticeRingEngine,
    A = AbdlopCommitmentEngine,
> {
    /// Optional replacement `lattice_ring`.
    pub lattice_ring: Option<R>,
    /// Optional replacement `abdlop_commitment`.
    pub abdlop_commitment: Option<A>,
}

impl<R, A> Default for Lnp22VeVerifierEngineConstructorParamsOverrides<R, A> {
    fn default() -> Self {
        Self {
            lattice_ring: None,
            abdlop_commitment: None,
        }
    }
}

/// Builds [`Lnp22VeVerifierEngineConstructorParams`], handing `lattice_ring` and `abdlop_commitment` in field order ahead of `overrides`.
pub fn build_lnp22_ve_verifier_engine_constructor_params<
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
>(
    lattice_ring: R,
    abdlop_commitment: A,
    overrides: Lnp22VeVerifierEngineConstructorParamsOverrides<R, A>,
) -> Lnp22VeVerifierEngineConstructorParams<R, A> {
    Lnp22VeVerifierEngineConstructorParams {
        lattice_ring: overrides.lattice_ring.unwrap_or(lattice_ring),
        abdlop_commitment: overrides.abdlop_commitment.unwrap_or(abdlop_commitment),
    }
}

/// Builds [`Lnp22VeVerifierEngine`], handing `lattice_ring` and `abdlop_commitment` in field order ahead of `overrides`.
pub fn build_lnp22_ve_verifier_engine<R: ILatticeRingCapability, A: IAbdlopCommitmentCapability>(
    lattice_ring: R,
    abdlop_commitment: A,
    overrides: Lnp22VeVerifierEngineConstructorParamsOverrides<R, A>,
) -> Lnp22VeVerifierEngine<R, A> {
    Lnp22VeVerifierEngine::new(build_lnp22_ve_verifier_engine_constructor_params(
        lattice_ring,
        abdlop_commitment,
        overrides,
    ))
}
