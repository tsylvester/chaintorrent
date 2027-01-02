//! Private `test-support` contract-runner batch validation, payload-to-bundle alignment, single-use recovery projection, and owning product receipt-decoder conformance checks for [`super`].

use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, IntervalIndexReceiptParams,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductReceiptParams;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::merkle_commitment::DecodeMerkleRootParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::acceptance::{FirstFinderStageAcceptedOutputForms, FirstFinderStageInputFormBundle};
use crate::declaration::{FirstFinderDeclaredSlotKind, FirstFinderStageOutputForm};
use crate::error::{FirstFinderStageError, FirstFinderStageUnconsumedInputsSummary};
use crate::port::{
    FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope, FirstFinderStageOutput,
    ForegroundIngestInput,
};

use super::interface::FirstFinderStageCallPayload;
use super::interface_contract::{
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageEmittedProductSlot, MAX_CONTRACT_RUNNER_CASES,
};

pub(super) fn validate_case_batch_bounds(
    section: FirstFinderStageContractSection,
    actual_count: usize,
) -> Result<(), FirstFinderStageContractViolation> {
    if actual_count == 0 {
        return Err(FirstFinderStageContractViolation::EmptyCaseBatch { section });
    }
    if actual_count > MAX_CONTRACT_RUNNER_CASES {
        return Err(FirstFinderStageContractViolation::CaseBatchExceedsMaximum {
            section,
            actual_count,
            max_count: MAX_CONTRACT_RUNNER_CASES,
        });
    }
    Ok(())
}

fn foreground_ingest_matches_bundle(
    ingest: &ForegroundIngestInput,
    bundle: &FirstFinderStageInputFormBundle,
) -> bool {
    ingest.plaintext_root_form() == bundle.foreground_ingest.plaintext_root_form()
        && ingest.upstream_attestation_presence()
            == bundle.foreground_ingest.upstream_attestation_presence()
        && ingest.attestation_scheme() == bundle.foreground_ingest.attestation_scheme()
        && bundle
            .foreground_ingest
            .content_byte_limit_policy()
            .admits_object_bytes(ingest.content_object_byte_length())
}

pub(super) fn verify_payload_matches_input_forms(
    section: FirstFinderStageContractSection,
    case_index: usize,
    bundle: &FirstFinderStageInputFormBundle,
    payload: &FirstFinderStageCallPayload,
) -> Result<(), FirstFinderStageContractViolation> {
    match payload.envelope() {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(ingest),
        ) => {
            if !foreground_ingest_matches_bundle(ingest, bundle) {
                return Err(
                    FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                        section,
                        case_index,
                        slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
                    },
                );
            }
        }
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(durable),
        ) => {
            if !foreground_ingest_matches_bundle(durable.foreground_ingest(), bundle) {
                return Err(
                    FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                        section,
                        case_index,
                        slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
                    },
                );
            }
            if durable.deployment_bootstrap().form_descriptor() != bundle.deployment_bootstrap {
                return Err(
                    FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                        section,
                        case_index,
                        slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
                    },
                );
            }
            if durable.escrow_kem_and_delivery().form_descriptor() != bundle.escrow_kem_and_delivery
            {
                return Err(
                    FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                        section,
                        case_index,
                        slot_kind: FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
                    },
                );
            }
            if durable.registration_and_seeding().form_descriptor()
                != bundle.registration_and_seeding
            {
                return Err(
                    FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                        section,
                        case_index,
                        slot_kind: FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
                    },
                );
            }
        }
        FirstFinderStageInvocationEnvelope::ResumeByKey(_) => {}
    }
    Ok(())
}

pub(super) fn project_expected_unconsumed_summary(
    payload: &FirstFinderStageCallPayload,
) -> Option<FirstFinderStageUnconsumedInputsSummary> {
    match payload.envelope() {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(durable),
        ) => Some(FirstFinderStageUnconsumedInputsSummary {
            deployment_id_allocation: Some(
                durable
                    .deployment_bootstrap()
                    .deployment_id_allocation()
                    .form_descriptor(),
            ),
            payload_cipher_iv: Some(
                durable
                    .deployment_bootstrap()
                    .payload_cipher_iv()
                    .form_descriptor(),
            ),
            issuance_secret: Some(
                durable
                    .escrow_kem_and_delivery()
                    .issuance_secret()
                    .form_descriptor(),
            ),
            mint_reissue_witness: Some(
                durable
                    .escrow_kem_and_delivery()
                    .mint_reissue_witness()
                    .form_descriptor(),
            ),
            self_grant_wrap_coins: Some(
                durable
                    .escrow_kem_and_delivery()
                    .self_grant_wrap_coins()
                    .form_descriptor(),
            ),
            piece_group_keys: durable
                .deployment_bootstrap()
                .piece_group_keys()
                .as_slice()
                .iter()
                .map(SingleUsePieceGroupKeyProduct::form_descriptor)
                .collect(),
            encapsulated_keys: durable
                .escrow_kem_and_delivery()
                .encapsulated_keys()
                .as_slice()
                .iter()
                .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
                .collect(),
            signed_intents: durable
                .registration_and_seeding()
                .signed_intents()
                .as_slice()
                .iter()
                .map(SignedIntentProduct::form_descriptor)
                .collect(),
        }),
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(_),
        )
        | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => None,
    }
}

pub(super) fn extract_admitted_release_set(
    payload: &FirstFinderStageCallPayload,
) -> Option<ReleaseCompatibilitySetProduct> {
    match payload.envelope() {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(durable),
        ) => Some(
            durable
                .deployment_bootstrap()
                .admitted_release_set()
                .clone(),
        ),
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(_),
        )
        | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => None,
    }
}

pub(super) fn verify_single_use_recovery(
    section: FirstFinderStageContractSection,
    case_index: usize,
    expected_summary: Option<FirstFinderStageUnconsumedInputsSummary>,
    error: FirstFinderStageError,
) -> Result<bool, FirstFinderStageContractViolation> {
    let Some(expected_summary) = expected_summary else {
        return Ok(false);
    };
    let Some(recovered) = error.into_unconsumed_inputs() else {
        return Err(
            FirstFinderStageContractViolation::MissingSingleUseRecovery {
                section,
                case_index,
            },
        );
    };
    let actual_summary = recovered.summary();
    if actual_summary != expected_summary {
        return Err(
            FirstFinderStageContractViolation::SingleUseRecoverySummaryMismatch {
                section,
                case_index,
                expected_summary: Box::new(expected_summary),
                actual_summary: Box::new(actual_summary),
            },
        );
    }
    Ok(true)
}

pub(super) fn verify_emitted_output_conformance(
    section: FirstFinderStageContractSection,
    case_index: usize,
    accepted: &FirstFinderStageAcceptedOutputForms,
    admitted_release_set: Option<&ReleaseCompatibilitySetProduct>,
    output: &FirstFinderStageOutput,
) -> Result<FirstFinderStageOutputForm, FirstFinderStageContractViolation> {
    let actual_form = output.output_form();
    let expected_form = match output {
        FirstFinderStageOutput::ForegroundCasServed(_) => accepted.foreground_cas_served(),
        FirstFinderStageOutput::BootstrapCompleted(_) => accepted.bootstrap_completed(),
        FirstFinderStageOutput::BootstrapCheckpointRecorded(_) => {
            accepted.bootstrap_checkpoint_recorded()
        }
    };
    if actual_form != expected_form {
        return Err(
            FirstFinderStageContractViolation::EmittedOutputFormDisagreement {
                section,
                case_index,
                expected_form: Box::new(expected_form),
                actual_form: Box::new(actual_form),
            },
        );
    }

    match output {
        FirstFinderStageOutput::ForegroundCasServed(served) => {
            let plaintext_root_form = served.plaintext_root().form();
            if served
                .plaintext_root()
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: plaintext_root_form,
                })
                .is_err()
            {
                return Err(
                    FirstFinderStageContractViolation::EmittedProductConformanceFailed {
                        section,
                        case_index,
                        product_slot: FirstFinderStageEmittedProductSlot::ForegroundPlaintextRoot,
                    },
                );
            }
        }
        FirstFinderStageOutput::BootstrapCompleted(completed) => {
            verify_bootstrap_completed_products(
                section,
                case_index,
                admitted_release_set,
                completed,
            )?;
        }
        FirstFinderStageOutput::BootstrapCheckpointRecorded(checkpoint) => {
            if checkpoint.fencing_token() != checkpoint.settlement_envelope().fencing_token() {
                return Err(
                    FirstFinderStageContractViolation::EmittedProductConformanceFailed {
                        section,
                        case_index,
                        product_slot: FirstFinderStageEmittedProductSlot::CheckpointFencingToken,
                    },
                );
            }
        }
    }

    Ok(actual_form)
}

fn verify_bootstrap_completed_products(
    section: FirstFinderStageContractSection,
    case_index: usize,
    admitted_release_set: Option<&ReleaseCompatibilitySetProduct>,
    completed: &crate::port::BootstrapCompletedOutput,
) -> Result<(), FirstFinderStageContractViolation> {
    let fail = |product_slot| FirstFinderStageContractViolation::EmittedProductConformanceFailed {
        section,
        case_index,
        product_slot,
    };

    completed
        .deployment_id()
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: completed.deployment_id().form_descriptor(),
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapDeploymentId))?;

    completed
        .hash_card()
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: completed.hash_card().form_descriptor(),
            admitted_release_set,
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapHashCard))?;

    completed
        .ciphertext_root()
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: completed.ciphertext_root().form(),
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapCiphertextRoot))?;

    completed
        .sidecar_root()
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: completed.sidecar_root().form(),
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapSidecarRoot))?;

    for locator in completed.ciphertext_locators() {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapCiphertextLocator))?;
    }

    for locator in completed.sidecar_locators() {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapSidecarLocator))?;
    }

    completed
        .self_grant_envelope()
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: completed.self_grant_envelope().form_descriptor(),
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapSelfGrantEnvelope))?;

    completed
        .self_grant_interval()
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: completed.self_grant_interval().form_descriptor(),
        })
        .map_err(|_| fail(FirstFinderStageEmittedProductSlot::BootstrapSelfGrantInterval))?;

    Ok(())
}
