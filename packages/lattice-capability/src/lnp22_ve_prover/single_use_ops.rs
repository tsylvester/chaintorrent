//! Pure-PQ boundary proof product assembly (`assemble_delivery_proof_product`) and single-use end-to-end
//! delivery proving with `CD-08` grant gating and pre-effect move recovery (`prove_single_use_delivery`).

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt, SingleUsePayloadKind,
    SingleUseScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofReceiptParams, DeliveryProofView, DeliveryPurpose,
};
use protocol_products::envelope_and_pop_forms::MAX_MLWE_WRAP_COINS_ENCODED_BYTES;

use crate::abdlop_commitment::{IAbdlopCommitmentCapability, SINGLE_PROTOCOL_EXECUTION_COUNT};
use crate::discrete_gaussian::{
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::mlwe_envelope_pop::IMlweEnvelopePopCapability;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::Lnp22VeProverError;
use super::interface_containers::{
    Lnp22VePreparedStatement, Lnp22VeProofTranscript, Lnp22VeSingleUseProvingError,
    Lnp22VeSingleUseProvingErrorConstructorParams, RecoveredLnp22VeProvingInputs,
};
use super::interface_ops::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    AssembleDeliveryProofProductReturn, AssembleDeliveryProofProductSuccessReturn,
    ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload, Lnp22VeWitnessSource,
    ProveSingleUseDeliveryParams, ProveSingleUseDeliveryPayload, ProveSingleUseDeliveryReturn,
    ProveSingleUseDeliverySuccessReturn, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload,
};
use super::prepare_ops::prepare_delivery_statement_with_ring;
use super::prove_ops::prove_unchained_delivery_impl;
use super::witness_ops::extract_delivery_witness_impl;

/// Wraps a pure-PQ [`super::Lnp22VeProofTranscript`] inside [`DeliveryProofProduct`] and verifies relational conformance.
pub(super) fn assemble_delivery_proof_product_impl(
    params: AssembleDeliveryProofProductParams,
    payload: AssembleDeliveryProofProductPayload<'_>,
) -> AssembleDeliveryProofProductReturn {
    if payload.transcript.parameter_set() != &params.parameters {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    let stmt_form = payload.statement_product.form_descriptor();
    let stmt_vf = stmt_form.verifier_form();
    if stmt_vf.is_conjunctive_hybrid() || !params.parameters.admits_verifier_form(stmt_vf) {
        return Err(Lnp22VeProverError::UnsupportedVerifierForm {
            verifier_form: stmt_vf,
        });
    }
    if payload.transcript.verifier_form() != stmt_vf {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    let purpose = payload.transcript.purpose();
    if !stmt_form.admits_purpose(purpose) {
        return Err(Lnp22VeProverError::PurposeDisallowedForStatement {
            statement_form: stmt_form,
            purpose,
        });
    }

    let proof_form = DeliveryProofFormDescriptor::resolve(stmt_vf, purpose)
        .map_err(Lnp22VeProverError::DeliveryStatements)?;
    let proof_view = payload.transcript.to_proof_view();
    let view = match proof_form {
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => {
            DeliveryProofView::Lnp22VeCat5RegimeB(proof_view)
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => {
            DeliveryProofView::Lnp22VeCat5RegimeA(proof_view)
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => {
            DeliveryProofView::Lnp22VeCat3RegimeB(proof_view)
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            DeliveryProofView::Lnp22VeCat3RegimeA(proof_view)
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectMint
        | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: stmt_vf,
            });
        }
    };

    let delivery_proof_product = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: proof_form,
        view,
    })
    .map_err(Lnp22VeProverError::DeliveryStatements)?;
    let _ = delivery_proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: proof_form,
            expected_statement: Some(payload.statement_product),
        })
        .map_err(Lnp22VeProverError::DeliveryStatements)?;

    Ok(AssembleDeliveryProofProductSuccessReturn {
        delivery_proof_product,
    })
}

struct PreCommitProvedBundle {
    prepared_statement: Lnp22VePreparedStatement,
    transcript: Lnp22VeProofTranscript,
    delivery_proof_product: DeliveryProofProduct,
}

/// Executes pure-PQ single-use delivery proving with pre-effect move recovery on any validation or proving failure.
pub(super) fn prove_single_use_delivery_impl<R, A, M>(
    ring_cap: &R,
    abdlop_cap: &A,
    mlwe_cap: &M,
    params: ProveSingleUseDeliveryParams,
    payload: ProveSingleUseDeliveryPayload<'_>,
) -> ProveSingleUseDeliveryReturn
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
    M: IMlweEnvelopePopCapability,
{
    let ProveSingleUseDeliveryPayload {
        public_parameters,
        statement_product,
        witness_product,
        wrap_coins_product,
        proving_coin,
        transcript_context,
    } = payload;

    let pre_commit_result: Result<PreCommitProvedBundle, Lnp22VeProverError> = (|| {
        if params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT {
            return Err(Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: params.execution_count,
            });
        }
        if public_parameters.parameter_set() != &params.parameters {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
        let stmt_vf = statement_product.form_descriptor().verifier_form();
        if stmt_vf.is_conjunctive_hybrid() || !params.parameters.admits_verifier_form(stmt_vf) {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: stmt_vf,
            });
        }
        if transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
            return Err(Lnp22VeProverError::TranscriptContextExceedsMaximum {
                max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
                actual_byte_length: transcript_context.len(),
            });
        }

        let coin_desc = proving_coin.form_descriptor();
        if coin_desc.payload_kind() != SingleUsePayloadKind::Secret {
            return Err(Lnp22VeProverError::SingleUseCoinNotSecret {
                actual_kind: coin_desc.payload_kind(),
            });
        }
        let coin_len = coin_desc.declared_byte_length();
        if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&coin_len) {
            return Err(Lnp22VeProverError::SeedByteLengthOutOfBounds {
                min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                actual_byte_length: coin_len,
            });
        }

        let prepared_statement =
            prepare_delivery_statement_with_ring(ring_cap, public_parameters, statement_product)?;
        if prepared_statement.purpose() == DeliveryPurpose::Grant {
            witness_product
                .admit_holder_assisted_grant()
                .map_err(Lnp22VeProverError::CredentialForms)?;
            wrap_coins_product
                .admit_holder_assisted_grant()
                .map_err(Lnp22VeProverError::EnvelopeForms)?;
            if coin_desc.scope() == SingleUseScope::EntitlementScope {
                return Err(
                    Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                        purpose: DeliveryPurpose::Grant,
                    },
                );
            }
        }

        let extracted = extract_delivery_witness_impl(
            ring_cap,
            mlwe_cap,
            ExtractDeliveryWitnessParams {
                parameters: params.parameters.clone(),
            },
            ExtractDeliveryWitnessPayload {
                public_parameters,
                prepared_statement: &prepared_statement,
                witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                    witness_product: &witness_product,
                    wrap_coins_product: &wrap_coins_product,
                },
            },
        )?;

        let transient_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: coin_len,
            },
            secret_bytes: proving_coin.expose_secret_bytes().to_vec(),
        })
        .map_err(Lnp22VeProverError::SecretWrapper)?;

        let proved = prove_unchained_delivery_impl(
            ring_cap,
            abdlop_cap,
            ProveUnchainedDeliveryParams {
                parameters: params.parameters.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters,
                prepared_statement: &prepared_statement,
                witness: &extracted.witness,
                proving_seed: &transient_seed,
                transcript_context,
            },
        )?;

        let assembled = assemble_delivery_proof_product_impl(
            AssembleDeliveryProofProductParams {
                parameters: params.parameters,
            },
            AssembleDeliveryProofProductPayload {
                statement_product,
                transcript: &proved.transcript,
            },
        )?;

        Ok(PreCommitProvedBundle {
            prepared_statement,
            transcript: proved.transcript,
            delivery_proof_product: assembled.delivery_proof_product,
        })
    })();

    let PreCommitProvedBundle {
        prepared_statement,
        transcript,
        delivery_proof_product,
    } = match pre_commit_result {
        Ok(bundle) => bundle,
        Err(reason) => {
            return Err(Lnp22VeSingleUseProvingError::new(
                Lnp22VeSingleUseProvingErrorConstructorParams {
                    reason,
                    unconsumed: RecoveredLnp22VeProvingInputs {
                        witness_product,
                        wrap_coins_product,
                        proving_coin,
                    },
                },
            ));
        }
    };

    let product_commit_mode = if prepared_statement.purpose() == DeliveryPurpose::Grant {
        SingleUseCommitMode::HolderAssistedGrantEmission
    } else {
        SingleUseCommitMode::OutputEmission
    };

    let witness_commit_receipt = match witness_product.commit(SingleUseCommitParams {
        mode: product_commit_mode,
    }) {
        Ok(receipt) => receipt,
        Err(commit_err) => {
            let reason = Lnp22VeProverError::CredentialForms(commit_err.reason().clone());
            let witness_product = commit_err.into_unconsumed();
            return Err(Lnp22VeSingleUseProvingError::new(
                Lnp22VeSingleUseProvingErrorConstructorParams {
                    reason,
                    unconsumed: RecoveredLnp22VeProvingInputs {
                        witness_product,
                        wrap_coins_product,
                        proving_coin,
                    },
                },
            ));
        }
    };

    let wrap_coins_commit_receipt = match wrap_coins_product.commit(SingleUseCommitParams {
        mode: product_commit_mode,
    }) {
        Ok(receipt) => receipt,
        Err(_already_admitted) => SingleUseCommitReceipt {
            form_descriptor: prepared_statement
                .identity_scope()
                .to_single_use_form_descriptor(SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
                }),
            commit_mode: product_commit_mode,
        },
    };
    let coin_form_descriptor = proving_coin.form_descriptor();
    let coin_commit_receipt = match proving_coin.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(receipt) => receipt,
        Err(_infallible_output_emission) => SingleUseCommitReceipt {
            form_descriptor: coin_form_descriptor,
            commit_mode: SingleUseCommitMode::OutputEmission,
        },
    };

    Ok(ProveSingleUseDeliverySuccessReturn {
        delivery_proof_product,
        transcript,
        witness_commit_receipt,
        wrap_coins_commit_receipt,
        coin_commit_receipt,
    })
}
