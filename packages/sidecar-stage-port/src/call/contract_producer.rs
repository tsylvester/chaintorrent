//! Reusable four-slot `test-support` producer contract test runner [`run_sidecar_stage_producer_contract`] verifying receipt-decoder conformance, 4-phase gate completion, and `MemoryOnly` secret custody.

use std::collections::BTreeSet;
use std::future::ready;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParams,
    SidecarEntryProductReceiptParams, SingleUsePieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyProductReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, MerkleOutboardForm,
};

use crate::acceptance::{
    SidecarGeometryPlanPolicy, SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, accept_sidecar_stage_forms,
};
use crate::declaration::{
    DecodeHeaderSidecarBundleParams, DecodeKeyedVerificationSidecarEntryParams,
    DecodeValidatedSidecarGateParams, SidecarPieceGroupKeyOutput, SidecarStageIdentifier,
    SidecarStageMemberDeclaration, SidecarStageOperationKind, SidecarStageOutputForm,
    SidecarValidationPhase,
};
use crate::error::PreEffectSidecarRefusalDetail;
use crate::port::SidecarStageOutput;

use super::call_methods::call_sidecar_stage;
use super::interface::SidecarStageInvocationEnvelope;
use super::interface_contract::{
    SidecarContractRegressionRecord, SidecarProducerContractCheck, SidecarStageCallCase,
    SidecarStageProducerContractDeps, SidecarStageProducerContractError,
    SidecarStageProducerContractFuture, SidecarStageProducerContractParams,
    SidecarStageProducerContractPayload, SidecarStageProducerContractReport,
};
use super::mock_proptest_valid::arb_valid_case_for_declaration_and_operation;

const fn producer_check_for_operation(
    operation: SidecarStageOperationKind,
) -> SidecarProducerContractCheck {
    match operation {
        SidecarStageOperationKind::WrapPieceGroupKey => {
            SidecarProducerContractCheck::WrapOutputReceiptDecode
        }
        SidecarStageOperationKind::UnwrapPieceGroupKey => {
            SidecarProducerContractCheck::UnwrapOutputKeyReceipt
        }
        SidecarStageOperationKind::BuildHeaderSidecar => {
            SidecarProducerContractCheck::BuildBundleAndOutboard
        }
        SidecarStageOperationKind::ValidateManifestAndSidecar => {
            SidecarProducerContractCheck::ValidateGateAndPhases
        }
    }
}

fn verify_emitted_output_conformance(
    output: &SidecarStageOutput,
    expected_output_form: SidecarStageOutputForm,
    regression: &SidecarContractRegressionRecord,
) -> Result<(), SidecarStageProducerContractError> {
    let check = producer_check_for_operation(expected_output_form.operation_kind());
    let actual_form = output.emitted_output_form();
    if actual_form != expected_output_form {
        return Err(SidecarStageProducerContractError::EmittedFormMismatch {
            check,
            expected_form: expected_output_form,
            actual_form,
            regression: Box::new(*regression),
        });
    }

    match (output, expected_output_form) {
        (
            SidecarStageOutput::WrapPieceGroupKey(out),
            SidecarStageOutputForm::WrapPieceGroupKey(expected),
        ) => {
            out.wrapped_piece_group_key
                .decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
                    accepted_form: expected.wrapped_piece_group_key_form,
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::WrapOutputReceiptDecode,
                        detail: Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err)),
                        regression: Box::new(*regression),
                    },
                )?;
            out.sidecar_entry
                .decode_receipt(SidecarEntryProductReceiptParams {
                    accepted_form: expected.sidecar_entry_form,
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::WrapOutputReceiptDecode,
                        detail: Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err)),
                        regression: Box::new(*regression),
                    },
                )?;
        }
        (
            SidecarStageOutput::UnwrapPieceGroupKey(out),
            SidecarStageOutputForm::UnwrapPieceGroupKey(expected),
        ) => {
            let pgk_form = PieceGroupKeyFormDescriptor::from_counter_layout(
                expected.emitted_piece_group_key_slot.counter_layout,
            );
            let decoded_view = match &out.piece_group_key {
                SidecarPieceGroupKeyOutput::MultiUseInMemory(key) => {
                    if key.expose_for_custody().is_ok() {
                        return Err(
                            SidecarStageProducerContractError::CustodyOrDiagnosticViolation {
                                check: SidecarProducerContractCheck::EmittedSecretCustody,
                                operation_kind: SidecarStageOperationKind::UnwrapPieceGroupKey,
                                regression: Box::new(*regression),
                            },
                        );
                    }
                    key.decode_receipt(PieceGroupKeyProductReceiptParams {
                        accepted_form: pgk_form,
                    })
                    .map_err(|err| {
                        SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                            check: SidecarProducerContractCheck::UnwrapOutputKeyReceipt,
                            detail: Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(
                                err,
                            )),
                            regression: Box::new(*regression),
                        }
                    })?
                }
                SidecarPieceGroupKeyOutput::SingleUseMoveOnly(key) => {
                    if key.expose_for_custody().is_ok() {
                        return Err(
                            SidecarStageProducerContractError::CustodyOrDiagnosticViolation {
                                check: SidecarProducerContractCheck::EmittedSecretCustody,
                                operation_kind: SidecarStageOperationKind::UnwrapPieceGroupKey,
                                regression: Box::new(*regression),
                            },
                        );
                    }
                    key.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                        accepted_form: pgk_form,
                    })
                    .map_err(|err| {
                        SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                            check: SidecarProducerContractCheck::UnwrapOutputKeyReceipt,
                            detail: Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(
                                err,
                            )),
                            regression: Box::new(*regression),
                        }
                    })?
                }
            };
            // Verify secret-free Debug and Display never leak raw key hex bytes.
            let raw_key_bytes = decoded_view.key_material.expose_secret_bytes();
            let mut hex_sample = String::with_capacity(16);
            for byte in raw_key_bytes.iter().take(8) {
                let _ = std::fmt::Write::write_fmt(&mut hex_sample, format_args!("{byte:02x}"));
            }
            let dbg = format!("{out:?}");
            let disp = format!("{out}");
            if dbg.contains(&hex_sample) || disp.contains(&hex_sample) {
                return Err(
                    SidecarStageProducerContractError::CustodyOrDiagnosticViolation {
                        check: SidecarProducerContractCheck::EmittedSecretCustody,
                        operation_kind: SidecarStageOperationKind::UnwrapPieceGroupKey,
                        regression: Box::new(*regression),
                    },
                );
            }
        }
        (
            SidecarStageOutput::BuildHeaderSidecar(out),
            SidecarStageOutputForm::BuildHeaderSidecar(expected),
        ) => {
            let bundle_view = out
                .sidecar_bundle
                .decode_receipt(DecodeHeaderSidecarBundleParams {
                    accepted_form: expected,
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::BuildBundleAndOutboard,
                        detail: Box::new(PreEffectSidecarRefusalDetail::Declaration(err)),
                        regression: Box::new(*regression),
                    },
                )?;
            bundle_view
                .sidecar_root
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: expected.sidecar_root_form(),
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::BuildBundleAndOutboard,
                        detail: Box::new(PreEffectSidecarRefusalDetail::MerkleCommitment(err)),
                        regression: Box::new(*regression),
                    },
                )?;
            bundle_view
                .sidecar_outboard
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: MerkleOutboardForm::Sidecar {
                        scheme_id: expected.deployment_commitment_scheme,
                        codec_kind: expected.merkle_codec_kind,
                    },
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::BuildBundleAndOutboard,
                        detail: Box::new(PreEffectSidecarRefusalDetail::MerkleCommitment(err)),
                        regression: Box::new(*regression),
                    },
                )?;
            if let Some(keyed) = &bundle_view.keyed_verification_entry {
                keyed
                    .decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                        accepted_form: expected.entry_form,
                    })
                    .map_err(|err| {
                        SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                            check: SidecarProducerContractCheck::BuildBundleAndOutboard,
                            detail: Box::new(PreEffectSidecarRefusalDetail::Declaration(err)),
                            regression: Box::new(*regression),
                        }
                    })?;
            }
        }
        (
            SidecarStageOutput::ValidateManifestAndSidecar(out),
            SidecarStageOutputForm::ValidateManifestAndSidecar(expected),
        ) => {
            let gate_view = out
                .validated_gate
                .decode_receipt(DecodeValidatedSidecarGateParams {
                    accepted_form: expected,
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::ValidateGateAndPhases,
                        detail: Box::new(PreEffectSidecarRefusalDetail::Declaration(err)),
                        regression: Box::new(*regression),
                    },
                )?;
            if gate_view.completed_phases() != SidecarValidationPhase::ALL {
                return Err(
                    SidecarStageProducerContractError::CustodyOrDiagnosticViolation {
                        check: SidecarProducerContractCheck::ValidateGateAndPhases,
                        operation_kind: SidecarStageOperationKind::ValidateManifestAndSidecar,
                        regression: Box::new(*regression),
                    },
                );
            }
            gate_view
                .sidecar_root
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: expected.sidecar_root_form(),
                })
                .map_err(
                    |err| SidecarStageProducerContractError::OutputReceiptDecodeFailed {
                        check: SidecarProducerContractCheck::ValidateGateAndPhases,
                        detail: Box::new(PreEffectSidecarRefusalDetail::MerkleCommitment(err)),
                        regression: Box::new(*regression),
                    },
                )?;
        }
        (
            SidecarStageOutput::WrapPieceGroupKey(_),
            SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutput::UnwrapPieceGroupKey(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutput::BuildHeaderSidecar(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutput::ValidateManifestAndSidecar(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_),
        ) => {
            return Err(SidecarStageProducerContractError::EmittedFormMismatch {
                check,
                expected_form: expected_output_form,
                actual_form,
                regression: Box::new(*regression),
            });
        }
    }

    Ok(())
}

struct PreparedProducerCase {
    case: SidecarStageCallCase,
    regression: SidecarContractRegressionRecord,
}

fn derive_case_seed(base_seed: [u8; 32], op_code: u8, case_index: u32) -> [u8; 32] {
    let mut seed = base_seed;
    let idx_bytes = case_index.to_le_bytes();
    seed[0] ^= op_code;
    seed[1] ^= idx_bytes[0];
    seed[2] ^= idx_bytes[1];
    seed[3] ^= idx_bytes[2];
    seed[4] ^= idx_bytes[3];
    seed
}

fn materialize_generated_cases_sync(
    declaration: &SidecarStageMemberDeclaration,
    target_member: SidecarStageIdentifier,
    cases_per_operation: u32,
    deterministic_seed: [u8; 32],
) -> Result<Vec<PreparedProducerCase>, SidecarStageProducerContractError> {
    let mut prepared = Vec::new();
    for &op in declaration.accepted_operations() {
        let check = producer_check_for_operation(op);
        let Some(strategy) = arb_valid_case_for_declaration_and_operation(declaration, op) else {
            return Err(SidecarStageProducerContractError::CaseGenerationFailed {
                check,
                operation_kind: op,
            });
        };
        for case_index in 0..cases_per_operation {
            let case_seed = derive_case_seed(deterministic_seed, op.wire_code(), case_index);
            let mut runner = TestRunner::new_with_rng(
                Config::default(),
                TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed),
            );
            let tree = strategy.new_tree(&mut runner).map_err(|_| {
                SidecarStageProducerContractError::CaseGenerationFailed {
                    check,
                    operation_kind: op,
                }
            })?;
            let case = tree.current();
            prepared.push(PreparedProducerCase {
                case,
                regression: SidecarContractRegressionRecord {
                    target_member,
                    operation_kind: op,
                    case_seed,
                    case_index,
                    refusal_category: None,
                    validation_phase: None,
                },
            });
        }
    }
    Ok(prepared)
}

/// Reusable four-slot `test-support` producer contract test runner verifying registered declaration admission, receipt decoders, 4-phase gate completion, and `MemoryOnly` secret custody (`CR-06`, `CR-11`).
pub fn run_sidecar_stage_producer_contract<'a>(
    deps: &'a SidecarStageProducerContractDeps,
    params: SidecarStageProducerContractParams,
    payload: SidecarStageProducerContractPayload,
) -> SidecarStageProducerContractFuture<'a> {
    let Some(registered) = deps.call_deps.members.get(&params.target_member) else {
        return Box::pin(ready(Err(
            SidecarStageProducerContractError::TargetMemberNotRegistered {
                target_member: params.target_member,
            },
        )));
    };
    if registered.declaration.identifier() != params.target_member {
        return Box::pin(ready(Err(
            SidecarStageProducerContractError::TargetMemberNotRegistered {
                target_member: params.target_member,
            },
        )));
    }
    if params.cases_per_operation == 0 {
        return Box::pin(ready(Err(
            SidecarStageProducerContractError::ZeroCasesPerOperation,
        )));
    }

    let declaration = registered.declaration.clone();
    // Materialize all proptest cases synchronously before entering the async block so no !Send strategy crosses .await.
    let generated = match materialize_generated_cases_sync(
        &declaration,
        params.target_member,
        params.cases_per_operation,
        params.deterministic_seed,
    ) {
        Ok(cases) => cases,
        Err(err) => return Box::pin(ready(Err(err))),
    };

    let mut all_cases = Vec::new();
    for (idx, case) in payload.explicit_cases.into_iter().enumerate() {
        let Ok(case_index) = u32::try_from(idx) else {
            return Box::pin(ready(Err(
                SidecarStageProducerContractError::CaseCountOverflow,
            )));
        };
        let op = case.params.operation_kind();
        all_cases.push(PreparedProducerCase {
            case,
            regression: SidecarContractRegressionRecord {
                target_member: params.target_member,
                operation_kind: op,
                case_seed: params.deterministic_seed,
                case_index,
                refusal_category: None,
                validation_phase: None,
            },
        });
    }
    all_cases.extend(generated);

    Box::pin(async move {
        let mut verified_operations = BTreeSet::new();
        let mut executed_case_count: u32 = 0;

        for prepared in all_cases {
            let op = prepared.case.params.operation_kind();
            let check = producer_check_for_operation(op);

            if let SidecarStageInvocationEnvelope::Fresh(ref input) = prepared.case.payload.envelope
            {
                let input_form = input.received_input_form();
                if let Err(refusal) = accept_sidecar_stage_forms(
                    &SidecarStageAcceptanceDeps,
                    SidecarStageAcceptanceParams {
                        stage_plan_params: prepared.case.params.plan_params,
                        liveness_policy: SidecarParameterSetLivenessPolicy::SingleTargetActiveSet,
                        geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
                    },
                    SidecarStageAcceptancePayload {
                        declaration: &declaration,
                        input_form,
                    },
                ) {
                    return Err(
                        SidecarStageProducerContractError::AcceptanceRejectedGeneratedCase {
                            check: SidecarProducerContractCheck::RegisteredDeclarationValid,
                            refusal,
                            regression: Box::new(prepared.regression),
                        },
                    );
                }
            }

            let output =
                call_sidecar_stage(&deps.call_deps, prepared.case.params, prepared.case.payload)
                    .await
                    .map_err(|error| SidecarStageProducerContractError::CallFailed {
                        check,
                        error: Box::new(error),
                        regression: Box::new(prepared.regression),
                    })?;

            verify_emitted_output_conformance(
                &output,
                prepared.case.expected_output_form,
                &prepared.regression,
            )?;

            verified_operations.insert(op);
            executed_case_count = executed_case_count
                .checked_add(1)
                .ok_or(SidecarStageProducerContractError::CaseCountOverflow)?;
        }

        Ok(SidecarStageProducerContractReport {
            target_member: params.target_member,
            verified_operations,
            executed_case_count,
        })
    })
}
