//! Algebraic conformance-law checks executed by [`super::run_lnp22_ve_verifier_conformance`].

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::abdlop_commitment::{AbdlopBindingRegime, SINGLE_PROTOCOL_EXECUTION_COUNT};
use crate::lnp22_ve_prover::{
    Lnp22VeParameterPreset, Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliveryFixtureParams,
    build_seeded_lnp22_ve_delivery_fixture,
};

use super::interface::{LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerificationStage};
use super::interface_ops::{
    ILnp22VeVerifierCapability, VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
};
use super::mock_conformance::{
    Lnp22VeVerifierConformanceCheck, Lnp22VeVerifierConformanceError,
    Lnp22VeVerifierConformanceParams, Lnp22VeVerifierConformancePayload,
    Lnp22VeVerifierConformanceReturn, Lnp22VeVerifierConformanceSuccessReturn,
};
use super::mock_conformance_refusal_laws::{
    verify_alt_d_tamper_and_grant_refusal, verify_e84_chain_and_parallel_refusals,
    verify_exact_norm_and_linear_tamper_refusals, verify_statement_and_category_refusals,
};

/// Executes all `7` [`Lnp22VeVerifierConformanceCheck`] laws across persisted regression cases and seeded fixtures.
pub(super) fn verify_all_lnp22_ve_verifier_conformance_laws<C: ILnp22VeVerifierCapability>(
    cap: &C,
    params: Lnp22VeVerifierConformanceParams,
    payload: Lnp22VeVerifierConformancePayload,
) -> Lnp22VeVerifierConformanceReturn {
    if params.sample_count == 0 && payload.regression_cases.is_empty() {
        return Err(Lnp22VeVerifierConformanceError::LawViolated {
            check: Lnp22VeVerifierConformanceCheck::RegimeBPurePqAllPurposesAcceptance,
            preset: payload
                .presets
                .first()
                .copied()
                .unwrap_or(Lnp22VeParameterPreset::SubgaussianCat3RegimeB),
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
        });
    }

    let mut cases_verified: usize = 0;

    for (idx, reg) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).unwrap_or(0);
        verify_fixture_full_laws(cap, &reg.fixture, sample_index, true)?;
        cases_verified = cases_verified.saturating_add(1);
    }

    for &preset in &payload.presets {
        let is_regime_a = preset
            .primary_verifier_form()
            .is_statistically_binding_regime_a();
        let is_cat5 = match preset.primary_verifier_form() {
            VerifierForm::Lnp22VeCat5RegimeB
            | VerifierForm::Lnp22VeCat5RegimeA
            | VerifierForm::AlternativeDConjunctiveRegimeB
            | VerifierForm::AlternativeDConjunctiveRegimeA => true,
            VerifierForm::SchnorrG2Direct
            | VerifierForm::SchnorrBn254G2FirstMessage
            | VerifierForm::Lnp22VeCat3RegimeB
            | VerifierForm::Lnp22VeCat3RegimeA => false,
        };

        for round in 0..params.sample_count {
            let sample_index = u64::from(round);
            if is_regime_a {
                let fixture =
                    build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
                        preset,
                        verifier_form: preset.primary_verifier_form(),
                        purpose: DeliveryPurpose::Mint,
                        seed: params.seed,
                        sample_index,
                    });
                verify_fixture_full_laws(cap, &fixture, sample_index, true)?;
                cases_verified = cases_verified.saturating_add(1);
            } else {
                for (p_idx, &purpose) in DeliveryPurpose::ALL.iter().enumerate() {
                    let fixture = build_seeded_lnp22_ve_delivery_fixture(
                        Lnp22VeSeededDeliveryFixtureParams {
                            preset,
                            verifier_form: preset.primary_verifier_form(),
                            purpose,
                            seed: params.seed,
                            sample_index,
                        },
                    );
                    verify_fixture_full_laws(cap, &fixture, sample_index, p_idx == 0)?;
                    cases_verified = cases_verified.saturating_add(1);
                }
            }

            if is_cat5 {
                let alt_d_vf = if is_regime_a {
                    VerifierForm::AlternativeDConjunctiveRegimeA
                } else {
                    VerifierForm::AlternativeDConjunctiveRegimeB
                };
                let alt_d_purpose = if is_regime_a {
                    DeliveryPurpose::Resale
                } else {
                    DeliveryPurpose::Mint
                };
                let alt_d_fixture =
                    build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
                        preset,
                        verifier_form: alt_d_vf,
                        purpose: alt_d_purpose,
                        seed: params.seed,
                        sample_index,
                    });
                verify_fixture_full_laws(cap, &alt_d_fixture, sample_index, true)?;
                verify_alt_d_tamper_and_grant_refusal(cap, &alt_d_fixture, sample_index)?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }
    }

    Ok(Lnp22VeVerifierConformanceSuccessReturn { cases_verified })
}

fn acceptance_check_for(fixture: &Lnp22VeSeededDeliveryFixture) -> Lnp22VeVerifierConformanceCheck {
    if fixture
        .prepared_statement
        .verifier_form()
        .is_conjunctive_hybrid()
    {
        Lnp22VeVerifierConformanceCheck::AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal
    } else if fixture.parameter_set.binding_regime()
        == AbdlopBindingRegime::StatisticallyBindingRegimeA
    {
        Lnp22VeVerifierConformanceCheck::RegimeAStatisticallyBindingAcceptance
    } else {
        Lnp22VeVerifierConformanceCheck::RegimeBPurePqAllPurposesAcceptance
    }
}

fn verify_fixture_full_laws<C: ILnp22VeVerifierCapability>(
    cap: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    sample_index: u64,
    run_refusal_probes: bool,
) -> Result<(), Lnp22VeVerifierConformanceError> {
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();
    let acc_check = acceptance_check_for(fixture);

    // 1. End-to-end boundary product verification + receipt invariants.
    let first = cap
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
                proof_product: &fixture.delivery_proof_product,
                transcript_context: &fixture.transcript_context,
            },
        )
        .map_err(|err| Lnp22VeVerifierConformanceError::OperationFailed {
            check: acc_check,
            preset,
            purpose,
            sample_index,
            error: Box::new(err),
        })?;

    let r = &first.verified_receipt;
    if r.statement_form() != fixture.prepared_statement.statement_form()
        || r.verifier_form() != fixture.prepared_statement.verifier_form()
        || r.binding_regime() != fixture.parameter_set.binding_regime()
        || r.hint_invariant_kind() != fixture.parameter_set.hint_invariant_kind()
        || r.purpose() != purpose
        || r.parameter_set_digest() != fixture.prepared_statement.parameter_set_digest()
        || r.shared_t3_context_digest() != fixture.prepared_statement.shared_t3_context_digest()
        || r.verified_linear_equations() != LNP22_VE_LINEAR_EQUATION_COUNT
        || r.verified_exact_norm_claims()
            != fixture
                .parameter_set
                .hint_invariant_kind()
                .exact_norm_claim_count()
        || r.verified_proof_byte_length() != fixture.parameter_set.encoded_proof_byte_length()
        || r.final_stage() != Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    {
        return Err(Lnp22VeVerifierConformanceError::LawViolated {
            check: acc_check,
            preset,
            purpose,
            sample_index,
        });
    }

    // 2. Deterministic pure-integer repeatability.
    let second = cap
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
                proof_product: &fixture.delivery_proof_product,
                transcript_context: &fixture.transcript_context,
            },
        )
        .map_err(|err| Lnp22VeVerifierConformanceError::OperationFailed {
            check: Lnp22VeVerifierConformanceCheck::DeterministicPureIntegerRepeatability,
            preset,
            purpose,
            sample_index,
            error: Box::new(err),
        })?;
    if first != second {
        return Err(Lnp22VeVerifierConformanceError::LawViolated {
            check: Lnp22VeVerifierConformanceCheck::DeterministicPureIntegerRepeatability,
            preset,
            purpose,
            sample_index,
        });
    }

    if !run_refusal_probes {
        return Ok(());
    }

    verify_statement_and_category_refusals(cap, fixture, sample_index)?;
    verify_e84_chain_and_parallel_refusals(cap, fixture, sample_index)?;
    verify_exact_norm_and_linear_tamper_refusals(cap, fixture, sample_index)?;
    Ok(())
}
