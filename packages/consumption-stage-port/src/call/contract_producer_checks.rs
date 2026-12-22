//! Output-form conformance verifiers for [`super::contract_producer::run_consumption_stage_producer_contract`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdFormDescriptor, DeploymentIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams, MerkleRoot, MerkleRootForm,
    MerkleRootProduct, MerkleRootView, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::GroupIndex;

use crate::declaration::{
    AttemptAuthorizationFormDescriptor, AttemptAuthorizationOutput, AttemptContext,
    AuthorizationDecisionKind, ConsumptionDecryptSingleUseInputs, ConsumptionOutputFormDescriptor,
    ConsumptionStageInput, DecryptedPieceGroupOutput, DecryptedPlaintextOutput,
    DecryptedPlaintextOutputForm, DeviceAuthorizationStatus, IntervalZeroizationAction,
    IntervalZeroizationOutput,
};

use super::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageContractCheck, ConsumptionStageContractError,
};

pub(super) struct AuthorizeExpectation {
    pub(super) attempt_contexts: Vec<AttemptContext>,
    pub(super) page_offset: u32,
    pub(super) page_limit: u16,
    pub(super) max_batch_size: u16,
    pub(super) authorization_form: AttemptAuthorizationFormDescriptor,
}

pub(super) struct DecryptExpectation {
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: GroupIndex,
    pub(super) asset_root: MerkleRoot,
    pub(super) plaintext_root_product: MerkleRootProduct,
    pub(super) piece_range_count: u32,
    pub(super) plaintext_output_form: DecryptedPlaintextOutputForm,
}

pub(super) struct ZeroizationExpectation {
    pub(super) observed_transfer_out_tier: Option<SettlementTierIdentifier>,
    pub(super) device_status: DeviceAuthorizationStatus,
    pub(super) stop_attempts_tier: SettlementTierIdentifier,
    pub(super) live_single_use_forms: Vec<SingleUseFormDescriptor>,
}

pub(super) enum CapturedCaseExpectation {
    AuthorizeAttempt(AuthorizeExpectation),
    UnwrapAndDecrypt(DecryptExpectation),
    IntervalZeroization(ZeroizationExpectation),
}

pub(super) fn capture_expectation(
    input: &ConsumptionStageInput,
    max_batch_size: u16,
    expected_output_form: ConsumptionOutputFormDescriptor,
) -> Option<CapturedCaseExpectation> {
    match (input, expected_output_form) {
        (
            ConsumptionStageInput::AuthorizeAttempt(auth_in),
            ConsumptionOutputFormDescriptor::AttemptAuthorization {
                authorization_form, ..
            },
        ) => Some(CapturedCaseExpectation::AuthorizeAttempt(
            AuthorizeExpectation {
                attempt_contexts: auth_in.attempt_contexts.clone(),
                page_offset: auth_in.page_offset,
                page_limit: auth_in.page_limit,
                max_batch_size,
                authorization_form,
            },
        )),
        (
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_in),
            ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
                plaintext_output_form,
                ..
            },
        ) => Some(CapturedCaseExpectation::UnwrapAndDecrypt(
            DecryptExpectation {
                deployment_id: unwrap_in.attempt_context.deployment_id().clone(),
                group_index: unwrap_in.attempt_context.group_index(),
                asset_root: unwrap_in.attempt_context.asset_root(),
                plaintext_root_product: unwrap_in.plaintext_root.clone(),
                piece_range_count: unwrap_in.piece_range_count,
                plaintext_output_form,
            },
        )),
        (
            ConsumptionStageInput::EvaluateIntervalZeroization(zero_in),
            ConsumptionOutputFormDescriptor::IntervalZeroization {
                stop_attempts_tier, ..
            },
        ) => Some(CapturedCaseExpectation::IntervalZeroization(
            ZeroizationExpectation {
                observed_transfer_out_tier: zero_in.observed_transfer_out_tier,
                device_status: zero_in.device_status,
                stop_attempts_tier,
                live_single_use_forms: zero_in
                    .live_single_use_inputs
                    .iter()
                    .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                    .collect(),
            },
        )),
        (
            ConsumptionStageInput::AuthorizeAttempt(_),
            ConsumptionOutputFormDescriptor::DecryptedPieceGroup { .. }
            | ConsumptionOutputFormDescriptor::IntervalZeroization { .. },
        )
        | (
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(_),
            ConsumptionOutputFormDescriptor::AttemptAuthorization { .. }
            | ConsumptionOutputFormDescriptor::IntervalZeroization { .. },
        )
        | (
            ConsumptionStageInput::EvaluateIntervalZeroization(_),
            ConsumptionOutputFormDescriptor::AttemptAuthorization { .. }
            | ConsumptionOutputFormDescriptor::DecryptedPieceGroup { .. },
        ) => None,
    }
}

fn conformance_violation(
    case_index: usize,
    defect: ConsumptionStageConformanceDefect,
) -> ConsumptionStageContractError {
    ConsumptionStageContractError::ProducerOutputConformanceViolation {
        case_index,
        check: ConsumptionStageContractCheck::ProducerOutputFormConformance,
        defect,
    }
}

pub(super) fn verify_authorize_output(
    case_index: usize,
    output: &AttemptAuthorizationOutput,
    expected: &AuthorizeExpectation,
) -> Result<(), ConsumptionStageContractError> {
    if output.page_offset != expected.page_offset {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::AuthorizationPageOffsetMismatch,
        ));
    }
    let effective_limit =
        usize::from(expected.page_limit).min(usize::from(expected.max_batch_size));
    if output.results.len() > effective_limit {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::AuthorizationResultCountExceedsLimit,
        ));
    }
    let expected_len = expected.attempt_contexts.len().min(effective_limit);
    if output.results.len() != expected_len
        || !output
            .results
            .iter()
            .zip(expected.attempt_contexts.iter())
            .all(|(res, ctx)| res.attempt_context == *ctx)
    {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::AuthorizationContextBindingMismatch,
        ));
    }
    for res in &output.results {
        if res.decision == AuthorizationDecisionKind::Authorized {
            if !res.quorum_outcome.is_admitted_view() || !res.device_status.permits_attempt() {
                return Err(conformance_violation(
                    case_index,
                    ConsumptionStageConformanceDefect::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice,
                ));
            }
            let tier_ok = res.observed_tier.is_some_and(|tier| {
                tier.satisfies_minimum(expected.authorization_form.min_settlement_tier())
            });
            if !tier_ok {
                return Err(conformance_violation(
                    case_index,
                    ConsumptionStageConformanceDefect::AuthorizedDecisionBelowMinimumTier,
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn verify_decrypt_output(
    case_index: usize,
    output: &DecryptedPieceGroupOutput,
    expected: &DecryptExpectation,
) -> Result<(), ConsumptionStageContractError> {
    if output
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .is_err()
    {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::DecryptDeploymentIdReceiptInvalid,
        ));
    }
    if output.deployment_id != expected.deployment_id || output.group_index != expected.group_index
    {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::DecryptDeploymentOrGroupBindingMismatch,
        ));
    }
    if output.decrypted_piece_range_count != expected.piece_range_count {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch,
        ));
    }
    if output.plaintext.disclosure_mode() != expected.plaintext_output_form.disclosure_mode() {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch,
        ));
    }
    match (&output.plaintext, expected.plaintext_output_form) {
        (
            DecryptedPlaintextOutput::VerifiedPublic {
                plaintext_root,
                plaintext_slice,
            },
            DecryptedPlaintextOutputForm::VerifiedPublic { codec_kind },
        ) => {
            let decoded_slice = plaintext_slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: MerkleVerifiedSliceForm::PlaintextPublic { codec_kind },
                })
                .map_err(|_| {
                    conformance_violation(
                        case_index,
                        ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid,
                    )
                })?;
            let emitted_root = plaintext_root.into_merkle_root();
            let input_root_matches = expected
                .plaintext_root_product
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: MerkleRootForm::PlaintextPublic { codec_kind },
                })
                .is_ok_and(|decoded| match decoded.view {
                    MerkleRootView::PlaintextPublic { root } => root == emitted_root,
                    MerkleRootView::PlaintextKeyed { .. }
                    | MerkleRootView::PlaintextAbsent
                    | MerkleRootView::Ciphertext { .. }
                    | MerkleRootView::Sidecar { .. }
                    | MerkleRootView::ClaimSet { .. } => false,
                });
            if decoded_slice.view.root != emitted_root
                || emitted_root != expected.asset_root
                || !input_root_matches
            {
                return Err(conformance_violation(
                    case_index,
                    ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch,
                ));
            }
        }
        (
            DecryptedPlaintextOutput::VerifiedKeyed {
                plaintext_root,
                plaintext_slice,
            },
            DecryptedPlaintextOutputForm::VerifiedKeyed {
                scheme_id,
                codec_kind,
            },
        ) => {
            let decoded_slice = plaintext_slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: MerkleVerifiedSliceForm::PlaintextKeyed {
                        scheme_id,
                        codec_kind,
                    },
                })
                .map_err(|_| {
                    conformance_violation(
                        case_index,
                        ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid,
                    )
                })?;
            let input_root_matches = expected
                .plaintext_root_product
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id,
                        codec_kind,
                    },
                })
                .is_ok_and(|decoded| match decoded.view {
                    MerkleRootView::PlaintextKeyed { root, .. } => root == *plaintext_root,
                    MerkleRootView::PlaintextPublic { .. }
                    | MerkleRootView::PlaintextAbsent
                    | MerkleRootView::Ciphertext { .. }
                    | MerkleRootView::Sidecar { .. }
                    | MerkleRootView::ClaimSet { .. } => false,
                });
            if decoded_slice.view.root != *plaintext_root
                || *plaintext_root != expected.asset_root
                || !input_root_matches
            {
                return Err(conformance_violation(
                    case_index,
                    ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch,
                ));
            }
        }
        (
            DecryptedPlaintextOutput::UnverifiedAbsent { .. },
            DecryptedPlaintextOutputForm::UnverifiedAbsent,
        ) => {}
        (
            DecryptedPlaintextOutput::VerifiedPublic { .. },
            DecryptedPlaintextOutputForm::VerifiedKeyed { .. }
            | DecryptedPlaintextOutputForm::UnverifiedAbsent,
        )
        | (
            DecryptedPlaintextOutput::VerifiedKeyed { .. },
            DecryptedPlaintextOutputForm::VerifiedPublic { .. }
            | DecryptedPlaintextOutputForm::UnverifiedAbsent,
        )
        | (
            DecryptedPlaintextOutput::UnverifiedAbsent { .. },
            DecryptedPlaintextOutputForm::VerifiedPublic { .. }
            | DecryptedPlaintextOutputForm::VerifiedKeyed { .. },
        ) => {
            return Err(conformance_violation(
                case_index,
                ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch,
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_zeroization_output(
    case_index: usize,
    output: &IntervalZeroizationOutput,
    expected: &ZeroizationExpectation,
) -> Result<(), ConsumptionStageContractError> {
    let expected_action = IntervalZeroizationAction::resolve_for_transfer_tier(
        expected.observed_transfer_out_tier,
        expected.stop_attempts_tier,
        expected.device_status,
    );
    if output.action() != expected_action {
        return Err(conformance_violation(
            case_index,
            ConsumptionStageConformanceDefect::IntervalZeroizationActionMismatch,
        ));
    }
    match output {
        IntervalZeroizationOutput::Continued {
            retained_single_use_inputs,
        }
        | IntervalZeroizationOutput::StoppedNewAttempts {
            retained_single_use_inputs,
        } => {
            let actual_forms: Vec<SingleUseFormDescriptor> = retained_single_use_inputs
                .iter()
                .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                .collect();
            if actual_forms != expected.live_single_use_forms {
                return Err(conformance_violation(
                    case_index,
                    ConsumptionStageConformanceDefect::IntervalRetainedSingleUseFormsMismatch,
                ));
            }
        }
        IntervalZeroizationOutput::DestroyedAtHardTier
        | IntervalZeroizationOutput::PurgedForRevokedDevice => {}
    }
    Ok(())
}
