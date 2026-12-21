//! Deterministic `SHAKE256`-seeded Category 3 and Category 5 (`CompressingRegimeB` and
//! `StatisticallyBindingRegimeA`, pure-PQ and `Alternative D`, `ErasedRzLinear` and `PlantedBezoutOrthogonal`)
//! statement-and-proof fixture builders for [`super`] and sibling `lnp22_ve_verifier`.

#![allow(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetProduct, ReissueWitnessProduct, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView, build_compatibility_suite_id, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;

use crate::c12_mp_kem::C12MpPublicParameters;
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::mlwe_envelope_pop::{
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, IMlweEnvelopePopCapability, MaskCredentialStreamParams,
    MaskCredentialStreamPayload, MlweEnvelopeParameterSet, build_default_mlwe_envelope_pop_engine,
};

use super::interface::{Lnp22VeParameterPreset, Lnp22VeParameterSet};
use super::interface_containers::{
    CachedStatementRpNtt, Lnp22VeDeliveryWitness, Lnp22VePreparedStatement, Lnp22VeProofTranscript,
    Lnp22VePublicParameters,
};
use super::interface_ops::{
    ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload, ILnp22VeProverCapability,
    Lnp22VeWitnessSource, PrepareDeliveryStatementParams, PrepareDeliveryStatementPayload,
    PreparePublicParametersParams, PreparePublicParametersPayload,
};
use super::mock::{DEFAULT_LNP22_VE_TEST_SEED, DEFAULT_LNP22_VE_TRANSCRIPT_CONTEXT};
use super::mock_containers::build_default_lnp22_ve_prover_engine;
use super::mock_seeded_helpers::{build_seeded_test_parameter_set, synthesize_planted_c12_bundle};
use super::mock_seeded_products::{
    FixtureStatementBuildInputs, build_fixture_parameter_set_product,
    build_fixture_statement_product, resolve_credential_form,
};
use super::mock_wire_ops::{
    build_single_use_inputs_for_planted, build_sparse_seeded_wrap_coins,
    prove_and_assemble_seeded_fixture,
};

/// Parameters for [`build_seeded_lnp22_ve_delivery_fixture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22VeSeededDeliveryFixtureParams {
    /// Target verified `E93` `LNP22` parameter preset (`Regime B` or `Regime A`, `Cat3` or `Cat5`).
    pub preset: Lnp22VeParameterPreset,
    /// Target lattice-using [`VerifierForm`] (pure-PQ `Lnp22VeCat{3,5}Regime{B,A}` or Cat5 `AlternativeDConjunctiveRegime{B,A}`).
    pub verifier_form: VerifierForm,
    /// Target settlement [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample fixtures.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_lnp22_ve_seeded_delivery_fixture_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeSeededDeliveryFixtureParamsOverrides {
    /// Optional replacement `preset` (`SubgaussianCat3RegimeB` by default).
    pub preset: Option<Lnp22VeParameterPreset>,
    /// Optional replacement `verifier_form` (`preset.primary_verifier_form()` by default).
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose` (`DeliveryPurpose::Mint` by default).
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`Lnp22VeSeededDeliveryFixtureParams`].
pub fn build_lnp22_ve_seeded_delivery_fixture_params(
    overrides: Lnp22VeSeededDeliveryFixtureParamsOverrides,
) -> Lnp22VeSeededDeliveryFixtureParams {
    let preset = overrides
        .preset
        .unwrap_or(Lnp22VeParameterPreset::SubgaussianCat3RegimeB);
    let verifier_form = overrides
        .verifier_form
        .unwrap_or_else(|| preset.primary_verifier_form());
    Lnp22VeSeededDeliveryFixtureParams {
        preset,
        verifier_form,
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        seed: overrides.seed.unwrap_or(DEFAULT_LNP22_VE_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Deterministic `SHAKE256`-seeded `LNP22` delivery statement, witness, proof transcript, and boundary product fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeSeededDeliveryFixture {
    /// Verified `LNP22` parameter preset used to synthesize the fixture.
    pub preset: Lnp22VeParameterPreset,
    /// Validated `LNP22` parameter set.
    pub parameter_set: Lnp22VeParameterSet,
    /// Validated `C12-MP` public parameter bundle.
    pub c12_public_parameters: C12MpPublicParameters,
    /// Boundary `ParameterSetProduct` matching `c12_public_parameters`.
    pub parameter_set_product: ParameterSetProduct,
    /// Prepared `LNP22` public parameters.
    pub public_parameters: Lnp22VePublicParameters,
    /// Boundary `DeliveryStatementProduct` (`UnchainedLnp22*` or `AlternativeDConjunctive*`).
    pub statement_product: DeliveryStatementProduct,
    /// Prepared `1`-step unchained `LNP22` delivery statement.
    pub prepared_statement: Lnp22VePreparedStatement,
    /// Validated zeroize-on-drop `Lnp22VeDeliveryWitness`.
    pub witness: Lnp22VeDeliveryWitness,
    /// Validated `4`-round `E84` QROM Fiat–Shamir `Lnp22VeProofTranscript`.
    pub transcript: Lnp22VeProofTranscript,
    /// Relationally valid `DeliveryProofProduct` (pure-PQ `Lnp22Ve*` or conjunctive `AlternativeDConjunctive*`).
    pub delivery_proof_product: DeliveryProofProduct,
    /// Public transcript context bytes bound during proving.
    pub transcript_context: Vec<u8>,
}

/// Fresh move-only single-use proving inputs matching an [`Lnp22VeSeededDeliveryFixture`].
pub struct Lnp22VeSeededSingleUseInputs {
    /// Move-only `ReissueWitnessProduct` (`Mint` or `Transfer`).
    pub witness_product: ReissueWitnessProduct,
    /// Move-only `WrapCoinsProduct`.
    pub wrap_coins_product: WrapCoinsProduct,
    /// Move-only `SingleUseWrapper` proving entropy coin.
    pub proving_coin: SingleUseWrapper,
}

/// Seeded delivery fixture paired with its unconsumed move-only [`Lnp22VeSeededSingleUseInputs`].
pub struct Lnp22VeSeededDeliveryWithSingleUse {
    /// Deterministic seeded statement, witness, proof transcript, and boundary proof product fixture.
    pub fixture: Lnp22VeSeededDeliveryFixture,
    /// Matching unconsumed move-only single-use proving inputs.
    pub single_use_inputs: Lnp22VeSeededSingleUseInputs,
}

/// Optional field overrides for [`build_lnp22_ve_seeded_delivery_fixture`].
#[derive(Clone, Debug, Default)]
pub struct Lnp22VeSeededDeliveryFixtureOverrides {
    /// Optional replacement `preset`.
    pub preset: Option<Lnp22VeParameterPreset>,
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `c12_public_parameters`.
    pub c12_public_parameters: Option<C12MpPublicParameters>,
    /// Optional replacement `parameter_set_product`.
    pub parameter_set_product: Option<ParameterSetProduct>,
    /// Optional replacement `public_parameters`.
    pub public_parameters: Option<Lnp22VePublicParameters>,
    /// Optional replacement `statement_product`.
    pub statement_product: Option<DeliveryStatementProduct>,
    /// Optional replacement `prepared_statement`.
    pub prepared_statement: Option<Lnp22VePreparedStatement>,
    /// Optional replacement `witness`.
    pub witness: Option<Lnp22VeDeliveryWitness>,
    /// Optional replacement `transcript`.
    pub transcript: Option<Lnp22VeProofTranscript>,
    /// Optional replacement `delivery_proof_product`.
    pub delivery_proof_product: Option<DeliveryProofProduct>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<Vec<u8>>,
}

/// Builds a valid [`Lnp22VeSeededDeliveryFixture`] with optional field overrides.
pub fn build_lnp22_ve_seeded_delivery_fixture(
    overrides: Lnp22VeSeededDeliveryFixtureOverrides,
) -> Lnp22VeSeededDeliveryFixture {
    let base = super::mock::cached_default_cat3_regime_b_fixture();
    Lnp22VeSeededDeliveryFixture {
        preset: overrides.preset.unwrap_or(base.preset),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set.clone()),
        c12_public_parameters: overrides
            .c12_public_parameters
            .unwrap_or_else(|| base.c12_public_parameters.clone()),
        parameter_set_product: overrides
            .parameter_set_product
            .unwrap_or_else(|| base.parameter_set_product.clone()),
        public_parameters: overrides
            .public_parameters
            .unwrap_or_else(|| base.public_parameters.clone()),
        statement_product: overrides
            .statement_product
            .unwrap_or_else(|| base.statement_product.clone()),
        prepared_statement: overrides
            .prepared_statement
            .unwrap_or_else(|| base.prepared_statement.clone()),
        witness: overrides.witness.unwrap_or_else(|| base.witness.clone()),
        transcript: overrides
            .transcript
            .unwrap_or_else(|| base.transcript.clone()),
        delivery_proof_product: overrides
            .delivery_proof_product
            .unwrap_or_else(|| base.delivery_proof_product.clone()),
        transcript_context: overrides
            .transcript_context
            .unwrap_or_else(|| base.transcript_context.clone()),
    }
}

/// Pre-proving seeded delivery bundle (everything prior to `prove_unchained_delivery`) for tests and conformance
/// laws that exercise preparation, witness extraction, or proving directly without a duplicate pre-proved transcript.
pub(super) struct Lnp22VeSeededDeliverySetup {
    pub(super) preset: Lnp22VeParameterPreset,
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) c12_public_parameters: C12MpPublicParameters,
    pub(super) parameter_set_product: ParameterSetProduct,
    pub(super) public_parameters: Lnp22VePublicParameters,
    pub(super) statement_form:
        protocol_products::delivery_statements::DeliveryStatementFormDescriptor,
    pub(super) statement_product: DeliveryStatementProduct,
    pub(super) prepared_statement: Lnp22VePreparedStatement,
    pub(super) witness: Lnp22VeDeliveryWitness,
    pub(super) transcript_context: Vec<u8>,
    pub(super) is_alt_d: bool,
    pub(super) shared_t3_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Pre-proving seeded delivery setup paired with its move-only single-use proving inputs.
pub(super) struct Lnp22VeSeededDeliverySetupBundle {
    pub(super) setup: Lnp22VeSeededDeliverySetup,
    pub(super) single_use_inputs: Lnp22VeSeededSingleUseInputs,
}

/// Shared per-`(preset, is_alt_d, seed, sample_index)` pre-parameter-preparation setup material reused across all
/// delivery purposes within one conformance round (dropped at round exit; never statically cached).
pub(super) struct SeededPresetBase {
    pub(super) preset: Lnp22VeParameterPreset,
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) is_alt_d: bool,
    pub(super) credential_form: CredentialForm,
    pub(super) seed: [u8; 32],
    pub(super) sample_index: u64,
    pub(super) planted: super::mock_seeded_helpers::PlantedC12Bundle,
    pub(super) param_digest: protocol_products::deployment_identity::ParameterSetDigest,
    pub(super) suite_id: protocol_products::deployment_identity::CompatibilitySuiteId,
    pub(super) parameter_set_product: ParameterSetProduct,
    pub(super) mlwe_params: MlweEnvelopeParameterSet,
    pub(super) kp: crate::mlwe_envelope_pop::GenerateRecipientKeypairSuccessReturn,
    pub(super) stream_matrix: crate::mlwe_envelope_pop::MlweStreamMatrix,
    pub(super) transcript_context: Vec<u8>,
    mint_ciphertext: OnceLock<crate::mlwe_envelope_pop::MlweEnvelopeCiphertext>,
    transfer_ciphertext: OnceLock<crate::mlwe_envelope_pop::MlweEnvelopeCiphertext>,
    mint_witness: OnceLock<Lnp22VeDeliveryWitness>,
    transfer_witness: OnceLock<Lnp22VeDeliveryWitness>,
    shared_rp_ntt_cache: Arc<OnceLock<CachedStatementRpNtt>>,
}

/// Builds a scoped [`SeededPresetBase`] once per `(preset, is_alt_d, seed, sample_index)`.
pub(super) fn build_seeded_preset_base(
    preset: Lnp22VeParameterPreset,
    is_alt_d: bool,
    seed: [u8; 32],
    sample_index: u64,
    use_planted_bezout: bool,
) -> SeededPresetBase {
    let parameter_set = build_seeded_test_parameter_set(preset, use_planted_bezout);
    let credential_form = resolve_credential_form(&parameter_set, is_alt_d);

    let planted = synthesize_planted_c12_bundle(
        preset.c12_preset_profile(),
        credential_form,
        seed,
        sample_index,
        use_planted_bezout,
        parameter_set.norm_bounds().max_credential_linf(),
    );
    let pp_digest_bytes = *planted.c12_public_parameters.pp_binding_digest();
    let param_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        view: Some(ParameterSetDigestView {
            bytes: pp_digest_bytes,
        }),
    });
    let suite_id = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        view: Some(CompatibilitySuiteIdView {
            bytes: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    });
    let parameter_set_product = build_fixture_parameter_set_product(
        is_alt_d,
        credential_form,
        &param_digest,
        planted.c12_public_parameters.packed_components(),
    );

    let mlwe_params = MlweEnvelopeParameterSet::from_preset(preset.mlwe_parameter_preset())
        .expect("matching MlweEnvelopeParameterSet preset valid");
    let mlwe_eng = build_default_mlwe_envelope_pop_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(seed.to_vec()),
    });
    let mut keygen_context = DEFAULT_LNP22_VE_TRANSCRIPT_CONTEXT.to_vec();
    keygen_context.extend_from_slice(&sample_index.to_le_bytes());

    let kp = mlwe_eng
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: mlwe_params.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: &seed_wrapper,
                transcript_context: &keygen_context,
            },
        )
        .expect("seeded recipient keypair valid");
    let stream_matrix = mlwe_eng
        .expand_stream_matrix(
            ExpandStreamMatrixParams {
                parameters: mlwe_params.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest: pp_digest_bytes,
                matrix_seed_b: *kp.public_key.matrix_seed_b(),
            },
        )
        .expect("stream matrix expands cleanly")
        .stream_matrix;

    SeededPresetBase {
        preset,
        parameter_set,
        is_alt_d,
        credential_form,
        seed,
        sample_index,
        planted,
        param_digest,
        suite_id,
        parameter_set_product,
        mlwe_params,
        kp,
        stream_matrix,
        transcript_context: keygen_context,
        mint_ciphertext: OnceLock::new(),
        transfer_ciphertext: OnceLock::new(),
        mint_witness: OnceLock::new(),
        transfer_witness: OnceLock::new(),
        shared_rp_ntt_cache: Arc::new(OnceLock::new()),
    }
}

impl SeededPresetBase {
    /// Prepares [`Lnp22VePublicParameters`] using the reference prover engine.
    pub(super) fn prepare_reference_public_parameters(&self) -> Lnp22VePublicParameters {
        let prover = build_default_lnp22_ve_prover_engine();
        prover
            .prepare_public_parameters(
                PreparePublicParametersParams {
                    parameters: self.parameter_set.clone(),
                },
                PreparePublicParametersPayload {
                    c12_public_parameters: &self.planted.c12_public_parameters,
                    parameter_set_product: Some(&self.parameter_set_product),
                },
            )
            .expect("seeded prepare_public_parameters succeeds")
            .public_parameters
    }

    /// Derives a purpose-specific [`Lnp22VeSeededDeliverySetup`] and fresh move-only [`Lnp22VeSeededSingleUseInputs`]
    /// reusing this base's `C12-MP` bundle, `Module-LWE` keypair/stream matrix, per-origin ciphertext/witness,
    /// shared statement NTT cache, and prepared `public_parameters`.
    pub(super) fn build_purpose_setup(
        &self,
        public_parameters: &Lnp22VePublicParameters,
        verifier_form: VerifierForm,
        purpose: DeliveryPurpose,
    ) -> Lnp22VeSeededDeliverySetupBundle {
        let origin = purpose.witness_origin();
        let ciphertext_cell = match origin {
            WitnessOrigin::MintIssuance => &self.mint_ciphertext,
            WitnessOrigin::TransferReissue => &self.transfer_ciphertext,
        };
        let ciphertext = ciphertext_cell.get_or_init(|| {
            let mlwe_eng = build_default_mlwe_envelope_pop_engine();
            let wrap_coins = build_sparse_seeded_wrap_coins(&self.mlwe_params, self.seed[0]);
            let active_erest = match origin {
                WitnessOrigin::MintIssuance => self.planted.mint_witness.credential().e_rest(),
                WitnessOrigin::TransferReissue => {
                    self.planted.transfer_witness.credential().e_rest()
                }
            };
            mlwe_eng
                .mask_credential_stream(
                    MaskCredentialStreamParams {
                        parameters: self.mlwe_params.clone(),
                    },
                    MaskCredentialStreamPayload {
                        public_key: &self.kp.public_key,
                        public_matrix: &self.kp.public_matrix,
                        stream_matrix: &self.stream_matrix,
                        wrap_coins: &wrap_coins,
                        e_rest_polynomials: active_erest,
                    },
                )
                .expect("mask_credential_stream succeeds")
                .ciphertext
        });

        let shared_t3_digest = [0xA5_u8; BYTES64_IDENTIFIER_BYTES];
        let built_stmt = build_fixture_statement_product(FixtureStatementBuildInputs {
            is_alt_d: self.is_alt_d,
            verifier_form,
            credential_form: self.credential_form,
            purpose,
            suite_id: self.suite_id.clone(),
            param_digest: &self.param_digest,
            public_key: &self.kp.public_key,
            ciphertext,
            shared_t3_digest,
        });
        let statement_form = built_stmt.statement_form;
        let statement_product = built_stmt.statement_product;

        let params = Lnp22VeSeededDeliveryFixtureParams {
            preset: self.preset,
            verifier_form,
            purpose,
            seed: self.seed,
            sample_index: self.sample_index,
        };
        let su_inputs =
            build_single_use_inputs_for_planted(params, &self.parameter_set, &self.planted);

        let prover = build_default_lnp22_ve_prover_engine();
        let mut prepared_statement = prover
            .prepare_delivery_statement(
                PrepareDeliveryStatementParams {
                    parameters: self.parameter_set.clone(),
                },
                PrepareDeliveryStatementPayload {
                    public_parameters,
                    statement_product: &statement_product,
                },
            )
            .expect("seeded prepare_delivery_statement succeeds")
            .prepared_statement;
        prepared_statement.rp_ntt_cache = Arc::clone(&self.shared_rp_ntt_cache);

        let witness_cell = match origin {
            WitnessOrigin::MintIssuance => &self.mint_witness,
            WitnessOrigin::TransferReissue => &self.transfer_witness,
        };
        let witness = witness_cell
            .get_or_init(|| {
                prover
                    .extract_delivery_witness(
                        ExtractDeliveryWitnessParams {
                            parameters: self.parameter_set.clone(),
                        },
                        ExtractDeliveryWitnessPayload {
                            public_parameters,
                            prepared_statement: &prepared_statement,
                            witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                                witness_product: &su_inputs.witness_product,
                                wrap_coins_product: &su_inputs.wrap_coins_product,
                            },
                        },
                    )
                    .expect("seeded extract_delivery_witness succeeds")
                    .witness
            })
            .clone();

        Lnp22VeSeededDeliverySetupBundle {
            setup: Lnp22VeSeededDeliverySetup {
                preset: self.preset,
                parameter_set: self.parameter_set.clone(),
                c12_public_parameters: self.planted.c12_public_parameters.clone(),
                parameter_set_product: self.parameter_set_product.clone(),
                public_parameters: public_parameters.clone(),
                statement_form,
                statement_product,
                prepared_statement,
                witness,
                transcript_context: self.transcript_context.clone(),
                is_alt_d: self.is_alt_d,
                shared_t3_digest,
            },
            single_use_inputs: su_inputs,
        }
    }
}

/// Builds a deterministic `SHAKE256`-seeded pre-proving delivery setup and its matching move-only single-use inputs.
pub(super) fn build_seeded_delivery_setup(
    params: Lnp22VeSeededDeliveryFixtureParams,
    use_planted_bezout: bool,
) -> Lnp22VeSeededDeliverySetupBundle {
    let base = build_seeded_preset_base(
        params.preset,
        params.verifier_form.is_conjunctive_hybrid(),
        params.seed,
        params.sample_index,
        use_planted_bezout,
    );
    let public_parameters = base.prepare_reference_public_parameters();
    base.build_purpose_setup(&public_parameters, params.verifier_form, params.purpose)
}

fn build_uncached_fixture(
    params: Lnp22VeSeededDeliveryFixtureParams,
    use_planted_bezout: bool,
) -> Lnp22VeSeededDeliveryWithSingleUse {
    let bundle = build_seeded_delivery_setup(params, use_planted_bezout);
    prove_and_assemble_seeded_fixture(
        params,
        use_planted_bezout,
        bundle.setup,
        bundle.single_use_inputs,
    )
}

/// Builds a complete deterministic `SHAKE256`-seeded [`Lnp22VeSeededDeliveryFixture`] across Category 3 and
/// Category 5 (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, pure-PQ and `Alternative D`, and all
/// admitted [`DeliveryPurpose`] variants).
pub fn build_seeded_lnp22_ve_delivery_fixture(
    params: Lnp22VeSeededDeliveryFixtureParams,
) -> Lnp22VeSeededDeliveryFixture {
    build_uncached_fixture(params, false).fixture
}

/// Builds both an [`Lnp22VeSeededDeliveryFixture`] and its matching unconsumed move-only
/// [`Lnp22VeSeededSingleUseInputs`] inside [`Lnp22VeSeededDeliveryWithSingleUse`].
pub fn build_seeded_lnp22_ve_delivery_fixture_with_single_use(
    params: Lnp22VeSeededDeliveryFixtureParams,
) -> Lnp22VeSeededDeliveryWithSingleUse {
    build_uncached_fixture(params, false)
}

/// Builds a complete deterministic `SHAKE256`-seeded [`Lnp22VeSeededDeliveryFixture`] configured under
/// [`super::interface::Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal`] (`5` exact-norm claims).
pub fn build_seeded_planted_bezout_delivery_fixture(
    params: Lnp22VeSeededDeliveryFixtureParams,
) -> Lnp22VeSeededDeliveryFixture {
    build_uncached_fixture(params, true).fixture
}
