//! Verification of all `8` [`super::Lnp22VeConformanceCheck`] laws for
//! [`super::run_lnp22_ve_prover_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::abdlop_commitment::{AbdlopBindingRegime, SINGLE_PROTOCOL_EXECUTION_COUNT};
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;

use super::interface::{Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::Lnp22VeProofTranscript;
use super::interface_ops::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    DecodeProofTranscriptParams, DecodeProofTranscriptPayload, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, ILnp22VeProverCapability, PrepareDeliveryStatementParams,
    PrepareDeliveryStatementPayload, PreparePublicParametersParams, PreparePublicParametersPayload,
    ProveUnchainedDeliveryParams, ProveUnchainedDeliveryPayload,
};
use super::mock_conformance::{
    Lnp22VeConformanceCheck, Lnp22VeProverConformanceError, Lnp22VeProverConformanceParams,
    Lnp22VeProverConformancePayload, Lnp22VeProverConformanceReturn,
    Lnp22VeProverConformanceSuccessReturn,
};
use super::mock_conformance_refusal_laws::{
    derive_trial0_lnp22_seed, verify_and_prepare_public_parameters,
    verify_tamper_parallel_single_use_and_redaction,
};
use super::mock_seeded::{
    Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliverySetup, Lnp22VeSeededDeliverySetupBundle,
    build_seeded_preset_base,
};

pub(super) fn op_err(
    check: Lnp22VeConformanceCheck,
    preset: Lnp22VeParameterPreset,
    purpose: DeliveryPurpose,
    sample_index: u64,
    error: Lnp22VeProverError,
) -> Lnp22VeProverConformanceError {
    Lnp22VeProverConformanceError::OperationFailed {
        check,
        preset,
        purpose,
        sample_index,
        error: Box::new(error),
    }
}

pub(super) fn law_err(
    check: Lnp22VeConformanceCheck,
    preset: Lnp22VeParameterPreset,
    purpose: DeliveryPurpose,
    sample_index: u64,
) -> Lnp22VeProverConformanceError {
    Lnp22VeProverConformanceError::LawViolated {
        check,
        preset,
        purpose,
        sample_index,
    }
}

pub(super) fn refusal_err(
    check: Lnp22VeConformanceCheck,
    preset: Lnp22VeParameterPreset,
    purpose: DeliveryPurpose,
    sample_index: u64,
    actual_error: Option<Lnp22VeProverError>,
) -> Lnp22VeProverConformanceError {
    Lnp22VeProverConformanceError::RefusalContractBroken {
        check,
        preset,
        purpose,
        sample_index,
        actual_error: actual_error.map(Box::new),
    }
}

fn verify_fixture_determinism_and_round_trip<C: ILnp22VeProverCapability>(
    capability: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    proving_seed: &boundary_wrappers::secret_wrapper::SecretWrapper,
    completeness_check: Lnp22VeConformanceCheck,
    sample_index: u64,
) -> Result<(), Lnp22VeProverConformanceError> {
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();
    let ps = &fixture.parameter_set;

    // Law 1: PublicParametersAndStatementDeterminism — each preparation (with and without the receipt) must equal the
    // fixture's reference parameters and is released before the next expansion.
    for parameter_set_product in [Some(&fixture.parameter_set_product), None] {
        let prepared = capability
            .prepare_public_parameters(
                PreparePublicParametersParams {
                    parameters: ps.clone(),
                },
                PreparePublicParametersPayload {
                    c12_public_parameters: &fixture.c12_public_parameters,
                    parameter_set_product,
                },
            )
            .map_err(|e| {
                op_err(
                    Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                    preset,
                    purpose,
                    sample_index,
                    e,
                )
            })?
            .public_parameters;
        if prepared != fixture.public_parameters {
            return Err(law_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
            ));
        }
    }

    let st1 = capability
        .prepare_delivery_statement(
            PrepareDeliveryStatementParams {
                parameters: ps.clone(),
            },
            PrepareDeliveryStatementPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
            },
        )
        .map_err(|e| {
            op_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
                e,
            )
        })?
        .prepared_statement;
    if st1 != fixture.prepared_statement {
        return Err(law_err(
            Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset,
            purpose,
            sample_index,
        ));
    }

    // Completeness + deterministic encode/decode round-trip:
    let proved = capability
        .prove_unchained_delivery(
            ProveUnchainedDeliveryParams {
                parameters: ps.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters: &fixture.public_parameters,
                prepared_statement: &fixture.prepared_statement,
                witness: &fixture.witness,
                proving_seed,
                transcript_context: &fixture.transcript_context,
            },
        )
        .map_err(|e| op_err(completeness_check, preset, purpose, sample_index, e))?;

    verify_transcript_round_trip_and_assembly(
        capability,
        TranscriptRoundTripContext {
            ps,
            preset,
            verifier_form: st1.verifier_form(),
            purpose,
            statement_product: &fixture.statement_product,
        },
        &proved.transcript,
        completeness_check,
        sample_index,
    )
}

struct TranscriptRoundTripContext<'a> {
    ps: &'a Lnp22VeParameterSet,
    preset: Lnp22VeParameterPreset,
    verifier_form: VerifierForm,
    purpose: DeliveryPurpose,
    statement_product: &'a protocol_products::delivery_statements::DeliveryStatementProduct,
}

fn verify_transcript_round_trip_and_assembly<C: ILnp22VeProverCapability>(
    capability: &C,
    ctx: TranscriptRoundTripContext<'_>,
    transcript: &Lnp22VeProofTranscript,
    completeness_check: Lnp22VeConformanceCheck,
    sample_index: u64,
) -> Result<(), Lnp22VeProverConformanceError> {
    if transcript.commitment_and_opening_bytes().len() != ctx.ps.encoded_proof_byte_length() {
        return Err(law_err(
            completeness_check,
            ctx.preset,
            ctx.purpose,
            sample_index,
        ));
    }
    let reencoded = capability
        .encode_proof_transcript(
            EncodeProofTranscriptParams {
                parameters: ctx.ps.clone(),
            },
            EncodeProofTranscriptPayload { transcript },
        )
        .map_err(|e| op_err(completeness_check, ctx.preset, ctx.purpose, sample_index, e))?
        .commitment_and_opening_bytes;
    if reencoded != transcript.commitment_and_opening_bytes() {
        return Err(law_err(
            completeness_check,
            ctx.preset,
            ctx.purpose,
            sample_index,
        ));
    }
    let decoded = capability
        .decode_proof_transcript(
            DecodeProofTranscriptParams {
                parameters: ctx.ps.clone(),
                verifier_form: ctx.verifier_form,
                purpose: ctx.purpose,
            },
            DecodeProofTranscriptPayload {
                round_challenge_digests: *transcript.round_challenge_digests(),
                commitment_and_opening_bytes: &reencoded,
            },
        )
        .map_err(|e| op_err(completeness_check, ctx.preset, ctx.purpose, sample_index, e))?
        .transcript;
    if &decoded != transcript {
        return Err(law_err(
            completeness_check,
            ctx.preset,
            ctx.purpose,
            sample_index,
        ));
    }

    if !ctx.verifier_form.is_conjunctive_hybrid() {
        let _ = capability
            .assemble_delivery_proof_product(
                AssembleDeliveryProofProductParams {
                    parameters: ctx.ps.clone(),
                },
                AssembleDeliveryProofProductPayload {
                    statement_product: ctx.statement_product,
                    transcript,
                },
            )
            .map_err(|e| op_err(completeness_check, ctx.preset, ctx.purpose, sample_index, e))?;
    }
    Ok(())
}

fn verify_transcript_wire_and_assembly<C: ILnp22VeProverCapability>(
    capability: &C,
    setup: &Lnp22VeSeededDeliverySetup,
    transcript: &Lnp22VeProofTranscript,
    completeness_check: Lnp22VeConformanceCheck,
    sample_index: u64,
) -> Result<(), Lnp22VeProverConformanceError> {
    verify_transcript_round_trip_and_assembly(
        capability,
        TranscriptRoundTripContext {
            ps: &setup.parameter_set,
            preset: setup.preset,
            verifier_form: setup.prepared_statement.verifier_form(),
            purpose: setup.prepared_statement.purpose(),
            statement_product: &setup.statement_product,
        },
        transcript,
        completeness_check,
        sample_index,
    )
}

fn verify_setup_statement_and_round_trip<C: ILnp22VeProverCapability>(
    capability: &C,
    setup: &Lnp22VeSeededDeliverySetup,
    proving_seed: &boundary_wrappers::secret_wrapper::SecretWrapper,
    completeness_check: Lnp22VeConformanceCheck,
    sample_index: u64,
    preproved_transcript: Option<Lnp22VeProofTranscript>,
) -> Result<Lnp22VeProofTranscript, Lnp22VeProverConformanceError> {
    let preset = setup.preset;
    let purpose = setup.prepared_statement.purpose();
    let ps = &setup.parameter_set;

    let st1 = capability
        .prepare_delivery_statement(
            PrepareDeliveryStatementParams {
                parameters: ps.clone(),
            },
            PrepareDeliveryStatementPayload {
                public_parameters: &setup.public_parameters,
                statement_product: &setup.statement_product,
            },
        )
        .map_err(|e| {
            op_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
                e,
            )
        })?
        .prepared_statement;
    if st1 != setup.prepared_statement {
        return Err(law_err(
            Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset,
            purpose,
            sample_index,
        ));
    }

    let transcript = match preproved_transcript {
        Some(tr) => tr,
        None => {
            let mut proved_opt = None;
            for nonce in 0..64_u64 {
                let mut cand_ctx = setup.transcript_context.clone();
                if nonce > 0 {
                    cand_ctx.extend_from_slice(&nonce.to_le_bytes());
                }
                match capability.prove_unchained_delivery(
                    ProveUnchainedDeliveryParams {
                        parameters: ps.clone(),
                        execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                    },
                    ProveUnchainedDeliveryPayload {
                        public_parameters: &setup.public_parameters,
                        prepared_statement: &setup.prepared_statement,
                        witness: &setup.witness,
                        proving_seed,
                        transcript_context: &cand_ctx,
                    },
                ) {
                    Ok(ok) => {
                        proved_opt = Some(ok.transcript);
                        break;
                    }
                    Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }) => continue,
                    Err(e) => {
                        return Err(op_err(completeness_check, preset, purpose, sample_index, e));
                    }
                }
            }
            proved_opt.ok_or_else(|| {
                op_err(
                    completeness_check,
                    preset,
                    purpose,
                    sample_index,
                    Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 64 },
                )
            })?
        }
    };

    verify_transcript_wire_and_assembly(
        capability,
        setup,
        &transcript,
        completeness_check,
        sample_index,
    )?;
    Ok(transcript)
}

pub(super) fn verify_all_lnp22_ve_prover_conformance_laws<C: ILnp22VeProverCapability>(
    capability: &C,
    params: Lnp22VeProverConformanceParams,
    payload: Lnp22VeProverConformancePayload,
) -> Lnp22VeProverConformanceReturn {
    if (params.sample_count == 0 || payload.presets.is_empty())
        && payload.regression_cases.is_empty()
    {
        return Err(law_err(
            Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            payload
                .presets
                .first()
                .copied()
                .unwrap_or(Lnp22VeParameterPreset::SubgaussianCat3RegimeB),
            DeliveryPurpose::Mint,
            0,
        ));
    }
    let mut cases_verified: usize = 0;

    for (idx, reg) in payload.regression_cases.into_iter().enumerate() {
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        let check = match reg.fixture.parameter_set.binding_regime() {
            AbdlopBindingRegime::CompressingRegimeB => {
                Lnp22VeConformanceCheck::RegimeBUnchainedAllPurposesCompleteness
            }
            AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                Lnp22VeConformanceCheck::RegimeAStatisticallyBindingCompleteness
            }
        };
        verify_fixture_determinism_and_round_trip(
            capability,
            &reg.fixture,
            &reg.proving_seed,
            check,
            idx_u64,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let effective_seed = derive_trial0_lnp22_seed(params.seed);
    let proving_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(effective_seed.to_vec()),
    });

    for &preset in &payload.presets {
        let ps = Lnp22VeParameterSet::from_preset(preset).map_err(|e| {
            op_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                DeliveryPurpose::Mint,
                0,
                e,
            )
        })?;
        for round in 0..params.sample_count {
            let sample_index = u64::from(round);
            let primary_base =
                build_seeded_preset_base(preset, false, effective_seed, sample_index, false);
            match ps.binding_regime() {
                AbdlopBindingRegime::CompressingRegimeB => {
                    let primary_pp = verify_and_prepare_public_parameters(
                        capability,
                        &primary_base,
                        DeliveryPurpose::Mint,
                        sample_index,
                    )?;
                    let Lnp22VeSeededDeliverySetupBundle {
                        setup: grant_setup,
                        single_use_inputs: grant_su_inputs,
                    } = primary_base.build_purpose_setup(
                        &primary_pp,
                        preset.primary_verifier_form(),
                        DeliveryPurpose::Grant,
                    );
                    let grant_transcript = verify_tamper_parallel_single_use_and_redaction(
                        capability,
                        &grant_setup,
                        grant_su_inputs,
                        effective_seed,
                        sample_index,
                    )?;
                    let mut grant_setup_opt = Some(grant_setup);
                    let mut grant_transcript_opt = Some(grant_transcript);
                    for purpose in DeliveryPurpose::ALL {
                        let (setup, preproved) = if purpose == DeliveryPurpose::Grant {
                            (
                                grant_setup_opt
                                    .take()
                                    .expect("Grant setup constructed once per round"),
                                grant_transcript_opt.take(),
                            )
                        } else {
                            let s = primary_base
                                .build_purpose_setup(
                                    &primary_pp,
                                    preset.primary_verifier_form(),
                                    purpose,
                                )
                                .setup;
                            (s, None)
                        };
                        let _ = verify_setup_statement_and_round_trip(
                            capability,
                            &setup,
                            &proving_seed,
                            Lnp22VeConformanceCheck::RegimeBUnchainedAllPurposesCompleteness,
                            sample_index,
                            preproved,
                        )?;
                        cases_verified = cases_verified.saturating_add(1);
                    }
                }
                AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                    let primary_pp = verify_and_prepare_public_parameters(
                        capability,
                        &primary_base,
                        DeliveryPurpose::Resale,
                        sample_index,
                    )?;
                    let setup = primary_base
                        .build_purpose_setup(
                            &primary_pp,
                            preset.primary_verifier_form(),
                            DeliveryPurpose::Resale,
                        )
                        .setup;
                    drop(primary_pp);
                    let _ = verify_setup_statement_and_round_trip(
                        capability,
                        &setup,
                        &proving_seed,
                        Lnp22VeConformanceCheck::RegimeAStatisticallyBindingCompleteness,
                        sample_index,
                        None,
                    )?;
                    cases_verified = cases_verified.saturating_add(1);
                }
            }
            drop(primary_base);

            // Law 4: AlternativeDSharedT3TranscriptBinding on Category 5 presets:
            let alt_d_form = match ps.binding_regime() {
                AbdlopBindingRegime::CompressingRegimeB => {
                    VerifierForm::AlternativeDConjunctiveRegimeB
                }
                AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                    VerifierForm::AlternativeDConjunctiveRegimeA
                }
            };
            if preset.admits_verifier_form(alt_d_form) {
                let alt_base =
                    build_seeded_preset_base(preset, true, effective_seed, sample_index, false);
                let alt_pp = verify_and_prepare_public_parameters(
                    capability,
                    &alt_base,
                    DeliveryPurpose::Resale,
                    sample_index,
                )?;
                let alt_setup = alt_base
                    .build_purpose_setup(&alt_pp, alt_d_form, DeliveryPurpose::Resale)
                    .setup;
                drop(alt_pp);
                drop(alt_base);
                if alt_setup
                    .prepared_statement
                    .shared_t3_context_digest()
                    .is_none()
                {
                    return Err(law_err(
                        Lnp22VeConformanceCheck::AlternativeDSharedT3TranscriptBinding,
                        preset,
                        DeliveryPurpose::Resale,
                        sample_index,
                    ));
                }
                let alt_transcript = verify_setup_statement_and_round_trip(
                    capability,
                    &alt_setup,
                    &proving_seed,
                    Lnp22VeConformanceCheck::AlternativeDSharedT3TranscriptBinding,
                    sample_index,
                    None,
                )?;
                // Pure-PQ assemble_delivery_proof_product must refuse Alternative D statements:
                if capability
                    .assemble_delivery_proof_product(
                        AssembleDeliveryProofProductParams {
                            parameters: alt_setup.parameter_set.clone(),
                        },
                        AssembleDeliveryProofProductPayload {
                            statement_product: &alt_setup.statement_product,
                            transcript: &alt_transcript,
                        },
                    )
                    .is_ok()
                {
                    return Err(refusal_err(
                        Lnp22VeConformanceCheck::AlternativeDSharedT3TranscriptBinding,
                        preset,
                        DeliveryPurpose::Resale,
                        sample_index,
                        None,
                    ));
                }
                cases_verified = cases_verified.saturating_add(1);
            }
        }
    }

    Ok(Lnp22VeProverConformanceSuccessReturn { cases_verified })
}
