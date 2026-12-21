//! Reusable `test-support` builders and `Overrides` structs for [`super`] `Lnp22VeExactNormBounds`,
//! `Lnp22VeParameterSet`, `Lnp22VePublicHintRelation`, `Lnp22VePublicParameters`, and `Lnp22VePreparedStatement`.

#![allow(clippy::expect_used)]

use std::sync::OnceLock;

use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::abdlop_commitment::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopParameterSet, AbdlopPublicMatrix, CSHAKE256_512_DIGEST_BYTES,
};
use crate::ntt_ring::{PrimeRingDescriptor, RingPolynomial};

use super::interface::{
    Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams, Lnp22VeHintInvariantKind,
    Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeParameterSetConstructorParams,
};
use super::interface_containers::{
    Lnp22VePreparedStatement, Lnp22VePreparedStatementConstructorParams, Lnp22VePublicHintRelation,
    Lnp22VePublicHintRelationConstructorParams, Lnp22VePublicParameters,
    Lnp22VePublicParametersConstructorParams,
};
use super::mock_seeded::{
    Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliveryFixtureParams,
    build_seeded_lnp22_ve_delivery_fixture,
};

/// Default `32`-byte deterministic `SHAKE256` seed for `lnp22_ve_prover` test-support fixtures.
pub const DEFAULT_LNP22_VE_TEST_SEED: [u8; 32] = [
    0x4C, 0x4E, 0x50, 0x32, 0x32, 0x56, 0x45, 0x50, 0x72, 0x6F, 0x76, 0x65, 0x72, 0x53, 0x65, 0x65,
    0x64, 0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x7F, 0x7D, 0x75, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Default public `transcript_context` slice for `lnp22_ve_prover` test-support fixtures.
pub const DEFAULT_LNP22_VE_TRANSCRIPT_CONTEXT: &[u8] = b"chaintorrent.lnp22_ve_prover.test-ctx.v1";

pub(super) fn cached_default_cat3_regime_b_fixture() -> &'static Lnp22VeSeededDeliveryFixture {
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

/// Optional field overrides for [`build_lnp22_ve_exact_norm_bounds_constructor_params`] and
/// [`build_lnp22_ve_exact_norm_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeExactNormBoundsConstructorParamsOverrides {
    /// Optional replacement `modulus`.
    pub modulus: Option<u64>,
    /// Optional replacement `max_a_head_linf`.
    pub max_a_head_linf: Option<u64>,
    /// Optional replacement `max_credential_linf`.
    pub max_credential_linf: Option<u64>,
    /// Optional replacement `max_coset_r_linf`.
    pub max_coset_r_linf: Option<u64>,
    /// Optional replacement `max_a_head_l2_squared`.
    pub max_a_head_l2_squared: Option<u128>,
    /// Optional replacement `max_credential_l2_squared`.
    pub max_credential_l2_squared: Option<u128>,
    /// Optional replacement `max_b1_l2_squared`.
    pub max_b1_l2_squared: Option<u128>,
    /// Optional replacement `max_phi1_l2_squared`.
    pub max_phi1_l2_squared: Option<u128>,
    /// Optional replacement `max_phi2_l2_squared`.
    pub max_phi2_l2_squared: Option<u128>,
    /// Optional replacement `max_w_perp_l2_squared`.
    pub max_w_perp_l2_squared: Option<u128>,
    /// Optional replacement `max_kem_coins_l2_squared`.
    pub max_kem_coins_l2_squared: Option<u128>,
    /// Optional replacement `max_stream_noise_l2_squared`.
    pub max_stream_noise_l2_squared: Option<u128>,
}

/// Builds valid [`Lnp22VeExactNormBoundsConstructorParams`] defaulting to compact `SubgaussianCat3RegimeB` bounds.
pub fn build_lnp22_ve_exact_norm_bounds_constructor_params(
    overrides: Lnp22VeExactNormBoundsConstructorParamsOverrides,
) -> Lnp22VeExactNormBoundsConstructorParams {
    let base_ps = super::mock_seeded_helpers::build_seeded_test_parameter_set(
        Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        false,
    );
    let nb = base_ps.norm_bounds();
    Lnp22VeExactNormBoundsConstructorParams {
        modulus: overrides
            .modulus
            .unwrap_or_else(|| base_ps.payload_ring().modulus()),
        max_a_head_linf: overrides
            .max_a_head_linf
            .unwrap_or_else(|| nb.max_a_head_linf()),
        max_credential_linf: overrides
            .max_credential_linf
            .unwrap_or_else(|| nb.max_credential_linf()),
        max_coset_r_linf: overrides
            .max_coset_r_linf
            .unwrap_or_else(|| nb.max_coset_r_linf()),
        max_a_head_l2_squared: overrides
            .max_a_head_l2_squared
            .unwrap_or_else(|| nb.max_a_head_l2_squared()),
        max_credential_l2_squared: overrides
            .max_credential_l2_squared
            .unwrap_or_else(|| nb.max_credential_l2_squared()),
        max_b1_l2_squared: overrides
            .max_b1_l2_squared
            .unwrap_or_else(|| nb.max_b1_l2_squared()),
        max_phi1_l2_squared: overrides
            .max_phi1_l2_squared
            .unwrap_or_else(|| nb.max_phi1_l2_squared()),
        max_phi2_l2_squared: overrides
            .max_phi2_l2_squared
            .unwrap_or_else(|| nb.max_phi2_l2_squared()),
        max_w_perp_l2_squared: overrides
            .max_w_perp_l2_squared
            .unwrap_or_else(|| nb.max_w_perp_l2_squared()),
        max_kem_coins_l2_squared: overrides
            .max_kem_coins_l2_squared
            .unwrap_or_else(|| nb.max_kem_coins_l2_squared()),
        max_stream_noise_l2_squared: overrides
            .max_stream_noise_l2_squared
            .unwrap_or_else(|| nb.max_stream_noise_l2_squared()),
    }
}

/// Builds a validated [`Lnp22VeExactNormBounds`] via [`Lnp22VeExactNormBounds::try_new`].
pub fn build_lnp22_ve_exact_norm_bounds(
    overrides: Lnp22VeExactNormBoundsConstructorParamsOverrides,
) -> Lnp22VeExactNormBounds {
    Lnp22VeExactNormBounds::try_new(build_lnp22_ve_exact_norm_bounds_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VeExactNormBoundsConstructorParams satisfy exact norm invariants")
}

/// Optional field overrides for [`build_lnp22_ve_parameter_set_constructor_params`] and
/// [`build_lnp22_ve_parameter_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeParameterSetConstructorParamsOverrides {
    /// Optional replacement `capability_choice`.
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement `primary_verifier_form`.
    pub primary_verifier_form: Option<VerifierForm>,
    /// Optional replacement `hint_invariant_kind`.
    pub hint_invariant_kind: Option<Lnp22VeHintInvariantKind>,
    /// Optional replacement `payload_ring`.
    pub payload_ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `abdlop`.
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `module_rank`.
    pub module_rank: Option<usize>,
    /// Optional replacement `e_rest_len`.
    pub e_rest_len: Option<usize>,
    /// Optional replacement `nu_env`.
    pub nu_env: Option<usize>,
    /// Optional replacement `norm_bounds`.
    pub norm_bounds: Option<Lnp22VeExactNormBounds>,
    /// Optional replacement `max_rejection_trials`.
    pub max_rejection_trials: Option<usize>,
}

/// Builds valid [`Lnp22VeParameterSetConstructorParams`] defaulting to compact `SubgaussianCat3RegimeB`.
pub fn build_lnp22_ve_parameter_set_constructor_params(
    overrides: Lnp22VeParameterSetConstructorParamsOverrides,
) -> Lnp22VeParameterSetConstructorParams {
    let base = super::mock_seeded_helpers::build_seeded_test_parameter_set(
        Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        false,
    );
    Lnp22VeParameterSetConstructorParams {
        capability_choice: overrides
            .capability_choice
            .unwrap_or_else(|| base.capability_choice()),
        primary_verifier_form: overrides
            .primary_verifier_form
            .unwrap_or_else(|| base.primary_verifier_form()),
        hint_invariant_kind: overrides
            .hint_invariant_kind
            .unwrap_or_else(|| base.hint_invariant_kind()),
        payload_ring: overrides
            .payload_ring
            .unwrap_or_else(|| base.payload_ring().clone()),
        abdlop: overrides.abdlop.unwrap_or_else(|| base.abdlop().clone()),
        module_rank: overrides.module_rank.unwrap_or_else(|| base.module_rank()),
        e_rest_len: overrides.e_rest_len.unwrap_or_else(|| base.e_rest_len()),
        nu_env: overrides.nu_env.unwrap_or_else(|| base.nu_env()),
        norm_bounds: overrides.norm_bounds.unwrap_or_else(|| *base.norm_bounds()),
        max_rejection_trials: overrides
            .max_rejection_trials
            .unwrap_or_else(|| base.max_rejection_trials()),
    }
}

/// Builds a validated [`Lnp22VeParameterSet`] via [`Lnp22VeParameterSet::try_new`].
pub fn build_lnp22_ve_parameter_set(
    overrides: Lnp22VeParameterSetConstructorParamsOverrides,
) -> Lnp22VeParameterSet {
    Lnp22VeParameterSet::try_new(build_lnp22_ve_parameter_set_constructor_params(overrides))
        .expect("built Lnp22VeParameterSetConstructorParams satisfy parameter-set invariants")
}

/// Optional field overrides for [`build_lnp22_ve_public_hint_relation_constructor_params`] and
/// [`build_lnp22_ve_public_hint_relation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VePublicHintRelationConstructorParamsOverrides {
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `relation`.
    pub relation: Option<Lnp22VePublicHintRelation>,
}

/// Builds valid [`Lnp22VePublicHintRelationConstructorParams`].
pub fn build_lnp22_ve_public_hint_relation_constructor_params(
    overrides: Lnp22VePublicHintRelationConstructorParamsOverrides,
) -> Lnp22VePublicHintRelationConstructorParams {
    let base = cached_default_cat3_regime_b_fixture();
    Lnp22VePublicHintRelationConstructorParams {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set.clone()),
        relation: overrides
            .relation
            .unwrap_or_else(|| base.public_parameters.public_hint_relation().clone()),
    }
}

/// Builds a validated [`Lnp22VePublicHintRelation`] via [`Lnp22VePublicHintRelation::try_new`].
pub fn build_lnp22_ve_public_hint_relation(
    overrides: Lnp22VePublicHintRelationConstructorParamsOverrides,
) -> Lnp22VePublicHintRelation {
    Lnp22VePublicHintRelation::try_new(build_lnp22_ve_public_hint_relation_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VePublicHintRelationConstructorParams satisfy hint relation invariants")
}

/// Optional field overrides for [`build_lnp22_ve_public_parameters_constructor_params`] and
/// [`build_lnp22_ve_public_parameters`].
#[derive(Clone, Debug, Default)]
pub struct Lnp22VePublicParametersConstructorParamsOverrides {
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    /// Optional replacement `abdlop_matrix_seed`.
    pub abdlop_matrix_seed: Option<[u8; ABDLOP_MATRIX_SEED_BYTES]>,
    /// Optional replacement `abdlop_matrix`.
    pub abdlop_matrix: Option<AbdlopPublicMatrix>,
    /// Optional replacement `a_rest_rows`.
    pub a_rest_rows: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `target_syndrome_u`.
    pub target_syndrome_u: Option<Vec<RingPolynomial>>,
    /// Optional replacement `public_hint_relation`.
    pub public_hint_relation: Option<Lnp22VePublicHintRelation>,
}

/// Builds valid [`Lnp22VePublicParametersConstructorParams`].
pub fn build_lnp22_ve_public_parameters_constructor_params(
    overrides: Lnp22VePublicParametersConstructorParamsOverrides,
) -> Lnp22VePublicParametersConstructorParams {
    let base = &cached_default_cat3_regime_b_fixture().public_parameters;
    Lnp22VePublicParametersConstructorParams {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set().clone()),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| *base.parameter_set_digest()),
        abdlop_matrix_seed: overrides
            .abdlop_matrix_seed
            .unwrap_or_else(|| *base.abdlop_matrix_seed()),
        abdlop_matrix: overrides
            .abdlop_matrix
            .unwrap_or_else(|| base.abdlop_matrix().clone()),
        a_rest_rows: overrides
            .a_rest_rows
            .unwrap_or_else(|| base.a_rest_rows().to_vec()),
        target_syndrome_u: overrides
            .target_syndrome_u
            .unwrap_or_else(|| base.target_syndrome_u().to_vec()),
        public_hint_relation: overrides
            .public_hint_relation
            .unwrap_or_else(|| base.public_hint_relation().clone()),
    }
}

/// Builds a validated [`Lnp22VePublicParameters`] via [`Lnp22VePublicParameters::try_new`].
pub fn build_lnp22_ve_public_parameters(
    overrides: Lnp22VePublicParametersConstructorParamsOverrides,
) -> Lnp22VePublicParameters {
    Lnp22VePublicParameters::try_new(build_lnp22_ve_public_parameters_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VePublicParametersConstructorParams satisfy public parameter invariants")
}

/// Optional field overrides for [`build_lnp22_ve_prepared_statement_constructor_params`] and
/// [`build_lnp22_ve_prepared_statement`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VePreparedStatementConstructorParamsOverrides {
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `statement_form`.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement `statement_version`.
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    /// Optional replacement `shared_t3_context_digest` (outer `Some` overrides the `Option`).
    pub shared_t3_context_digest: Option<Option<[u8; CSHAKE256_512_DIGEST_BYTES]>>,
    /// Optional replacement `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
    /// Optional replacement `matrix_b0_rows`.
    pub matrix_b0_rows: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `matrix_b0_transpose_rows`.
    pub matrix_b0_transpose_rows: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `public_vector_tb`.
    pub public_vector_tb: Option<Vec<RingPolynomial>>,
    /// Optional replacement `stream_matrix_rows`.
    pub stream_matrix_rows: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `u_kem`.
    pub u_kem: Option<Vec<RingPolynomial>>,
    /// Optional replacement `v_kem`.
    pub v_kem: Option<RingPolynomial>,
    /// Optional replacement `ct_pay`.
    pub ct_pay: Option<Vec<RingPolynomial>>,
    /// Optional replacement `transcript_statement_bytes`.
    pub transcript_statement_bytes: Option<Vec<u8>>,
}

/// Builds valid [`Lnp22VePreparedStatementConstructorParams`].
pub fn build_lnp22_ve_prepared_statement_constructor_params(
    overrides: Lnp22VePreparedStatementConstructorParamsOverrides,
) -> Lnp22VePreparedStatementConstructorParams {
    let base = &cached_default_cat3_regime_b_fixture().prepared_statement;
    Lnp22VePreparedStatementConstructorParams {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set().clone()),
        statement_form: overrides
            .statement_form
            .unwrap_or_else(|| base.statement_form()),
        statement_version: overrides
            .statement_version
            .unwrap_or_else(|| base.statement_version()),
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| base.verifier_form()),
        credential_form: overrides
            .credential_form
            .unwrap_or_else(|| base.credential_form()),
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| base.identity_scope()),
        purpose: overrides.purpose.unwrap_or_else(|| base.purpose()),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| *base.parameter_set_digest()),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or_else(|| base.shared_t3_context_digest().copied()),
        matrix_seed_b: overrides
            .matrix_seed_b
            .unwrap_or_else(|| *base.matrix_seed_b()),
        matrix_b0_rows: overrides
            .matrix_b0_rows
            .unwrap_or_else(|| base.matrix_b0_rows().to_vec()),
        matrix_b0_transpose_rows: overrides
            .matrix_b0_transpose_rows
            .unwrap_or_else(|| base.matrix_b0_transpose_rows().to_vec()),
        public_vector_tb: overrides
            .public_vector_tb
            .unwrap_or_else(|| base.public_vector_tb().to_vec()),
        stream_matrix_rows: overrides
            .stream_matrix_rows
            .unwrap_or_else(|| base.stream_matrix_rows().to_vec()),
        u_kem: overrides.u_kem.unwrap_or_else(|| base.u_kem().to_vec()),
        v_kem: overrides.v_kem.unwrap_or_else(|| base.v_kem().clone()),
        ct_pay: overrides.ct_pay.unwrap_or_else(|| base.ct_pay().to_vec()),
        transcript_statement_bytes: overrides
            .transcript_statement_bytes
            .unwrap_or_else(|| base.transcript_statement_bytes().to_vec()),
    }
}

/// Builds a validated [`Lnp22VePreparedStatement`] via [`Lnp22VePreparedStatement::try_new`].
pub fn build_lnp22_ve_prepared_statement(
    overrides: Lnp22VePreparedStatementConstructorParamsOverrides,
) -> Lnp22VePreparedStatement {
    Lnp22VePreparedStatement::try_new(build_lnp22_ve_prepared_statement_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VePreparedStatementConstructorParams satisfy statement invariants")
}
