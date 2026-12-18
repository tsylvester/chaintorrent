//! Out-of-bounds and malformed-encoding `ValueRefusal` verification helpers for [`super::run_transport_consumer_contract`] (`SW-01`).

use crate::declaration::{
    TransportDeclarationError, TransportOperationKind, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams, TransportTransferEnvelopeForm,
    ValidateTransportTransferEnvelopeParams, arb_malformed_transport_transfer_envelope_for_form,
    malformed_transport_transfer_envelope_regression_fixtures,
};

use super::consumer_refusals::{ConsumerRefusalContext, expect_value_refusal_on_call};
use super::contract_fixtures::{draw_seeded_envelopes, increment_checked_counter};
use super::interface_contract::{
    InternalRefusalCountsReturn, OutOfBoundsAndMalformedCounts, TransportContractPhase,
    TransportContractViolation,
};

fn classify_declaration_error_phase(error: &TransportDeclarationError) -> TransportContractPhase {
    match error {
        TransportDeclarationError::ExtentExceedsStreamingU64Ceiling { .. }
        | TransportDeclarationError::PieceSizeExceedsTransportCeiling { .. }
        | TransportDeclarationError::EmptyVerifiedSliceList
        | TransportDeclarationError::VerifiedSliceCountExceedsMaximum { .. }
        | TransportDeclarationError::VerifiedPiecePayloadExceedsMaximum { .. }
        | TransportDeclarationError::EmptyPieceBatch
        | TransportDeclarationError::PieceBatchCountExceedsMaximum { .. }
        | TransportDeclarationError::EmptyLocatorSet
        | TransportDeclarationError::LocatorSetExceedsMaximum { .. }
        | TransportDeclarationError::EmptyMissingPieceSelection
        | TransportDeclarationError::MissingPieceSelectionExceedsMaximum { .. }
        | TransportDeclarationError::CandidatePeerCountExceedsMaximum { .. } => {
            TransportContractPhase::ConsumerOutOfBoundsRefusal
        }
        TransportDeclarationError::SecretWrapper(_)
        | TransportDeclarationError::IdempotencyPrimitives(_)
        | TransportDeclarationError::DeploymentIdentity(_)
        | TransportDeclarationError::PieceGeometry(_)
        | TransportDeclarationError::MerkleCommitment(_)
        | TransportDeclarationError::SwarmLocators(_)
        | TransportDeclarationError::UnknownIdentifierName { .. }
        | TransportDeclarationError::UnknownWireCode { .. }
        | TransportDeclarationError::CheckedArithmeticOverflow
        | TransportDeclarationError::TargetFormMismatch { .. }
        | TransportDeclarationError::ObjectIdentityKindMismatch { .. }
        | TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement { .. }
        | TransportDeclarationError::NonContiguousVerifiedSliceWindow { .. }
        | TransportDeclarationError::IncompleteVerifiedPieceSpan { .. }
        | TransportDeclarationError::EmptyObjectRequiresRootLeafPayload { .. }
        | TransportDeclarationError::NonEmptyObjectRequiresPieceBatch
        | TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf { .. }
        | TransportDeclarationError::NonAscendingPieceBatchOrder { .. }
        | TransportDeclarationError::LocatorTranslationFormMismatch { .. }
        | TransportDeclarationError::LocatorTargetBindingDisagreement
        | TransportDeclarationError::TransferEnvelopeFormMismatch { .. }
        | TransportDeclarationError::OutboardRootOrExtentDisagreement { .. }
        | TransportDeclarationError::TranslationRequiresCompleteObjectPieces { .. }
        | TransportDeclarationError::RelayHintForbiddenOnBitTorrentLocator
        | TransportDeclarationError::DuplicateSwarmLocatorInSet
        | TransportDeclarationError::NonAscendingMissingPieceSelection { .. }
        | TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden
        | TransportDeclarationError::PeerDialPolicyForbiddenOnTranslation
        | TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation { .. }
        | TransportDeclarationError::CandidatePeerRootDisagreement
        | TransportDeclarationError::DuplicateCandidatePeerEndpoint
        | TransportDeclarationError::VerifiedOutputFormMismatch { .. }
        | TransportDeclarationError::OutputTargetMismatch
        | TransportDeclarationError::ActiveLocatorAbsentFromRequest
        | TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection
        | TransportDeclarationError::RemainingUnfetchedPieceCountInvalid { .. }
        | TransportDeclarationError::RegisteredLocatorsMismatch
        | TransportDeclarationError::StagedPieceCountExceedsObjectPieceCount { .. }
        | TransportDeclarationError::CompleteObjectStagedFlagInconsistent { .. }
        | TransportDeclarationError::StagedPieceCountBelowDelivered { .. }
        | TransportDeclarationError::EmptyDeclaredCapabilitySet { .. }
        | TransportDeclarationError::NonCohesiveOperationSet { .. }
        | TransportDeclarationError::IncompleteDeclaredSlotRelations { .. }
        | TransportDeclarationError::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted
        | TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope => {
            TransportContractPhase::ConsumerMalformedPayloadRefusal
        }
    }
}

fn try_stage_plan_from_envelope_form(
    form: TransportTransferEnvelopeForm,
) -> Option<TransportStagePlanParams> {
    let params = match form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind,
            emitted_swarm_codec_kind,
        } => TransportStagePlanParamsConstructorParams {
            operation_kind: TransportOperationKind::TranslateRootToLocator,
            target_form,
            locator_kind: emitted_locator_kind,
            swarm_codec_kind: emitted_swarm_codec_kind,
            peer_dial_policy: None,
        },
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => TransportStagePlanParamsConstructorParams {
            operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            target_form,
            locator_kind: accepted_locator_kind,
            swarm_codec_kind,
            peer_dial_policy: Some(candidate_peer_policy),
        },
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => TransportStagePlanParamsConstructorParams {
            operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
            target_form,
            locator_kind,
            swarm_codec_kind,
            peer_dial_policy: Some(candidate_peer_policy),
        },
    };
    TransportStagePlanParams::try_new(params).ok()
}

pub(super) async fn verify_out_of_bounds_and_malformed_refusals(
    ctx: &ConsumerRefusalContext<'_>,
    representative_plans: &[TransportStagePlanParams],
) -> InternalRefusalCountsReturn {
    let mut out_of_bounds_count: usize = 0;
    let mut malformed_count: usize = 0;
    let Some(&fallback_plan) = representative_plans.first() else {
        return Err(TransportContractViolation::NoAdmittedStageForms {
            identifier: ctx.identifier,
        });
    };

    for fixture in malformed_transport_transfer_envelope_regression_fixtures() {
        let phase = match fixture.validate_receipt(ValidateTransportTransferEnvelopeParams {
            accepted_form: fixture.form(),
        }) {
            Err(ref decl_err) => classify_declaration_error_phase(decl_err),
            Ok(_) => TransportContractPhase::ConsumerMalformedPayloadRefusal,
        };
        let dispatch_plan =
            try_stage_plan_from_envelope_form(fixture.form()).unwrap_or(fallback_plan);
        expect_value_refusal_on_call(
            ctx.call_deps,
            ctx.identifier,
            dispatch_plan,
            ctx.execution_context,
            fixture,
            phase,
        )
        .await?;
        match phase {
            TransportContractPhase::ConsumerOutOfBoundsRefusal => {
                out_of_bounds_count = increment_checked_counter(out_of_bounds_count, phase)?;
            }
            TransportContractPhase::ConsumerMalformedPayloadRefusal
            | TransportContractPhase::PreRunAcceptance
            | TransportContractPhase::FixturePreparation
            | TransportContractPhase::ProducerDispatch
            | TransportContractPhase::ProducerOutputConformance
            | TransportContractPhase::ConsumerAcceptedDispatch
            | TransportContractPhase::ConsumerFingerprintDeterminism
            | TransportContractPhase::ConsumerUnacceptedFormRefusal => {
                malformed_count = increment_checked_counter(
                    malformed_count,
                    TransportContractPhase::ConsumerMalformedPayloadRefusal,
                )?;
            }
        }
    }

    let min_draws_per_op = ctx.sample_params.samples_per_form.max(24);
    for (op_idx, &plan) in representative_plans.iter().enumerate() {
        let salt = u8::try_from(op_idx & 0xFF_usize)
            .unwrap_or(0_u8)
            .wrapping_add(0x5B_u8);
        let candidates = draw_seeded_envelopes(
            arb_malformed_transport_transfer_envelope_for_form(plan.expected_input_form()),
            ctx.sample_params.seed,
            salt,
            48,
        );
        let mut op_oob_seen = false;
        let mut op_mal_seen = false;
        for (draw_idx, bad_envelope) in candidates.into_iter().enumerate() {
            if draw_idx >= min_draws_per_op && op_oob_seen && op_mal_seen {
                break;
            }
            let phase =
                match bad_envelope.validate_receipt(ValidateTransportTransferEnvelopeParams {
                    accepted_form: plan.expected_input_form(),
                }) {
                    Err(ref decl_err) => classify_declaration_error_phase(decl_err),
                    Ok(_) => TransportContractPhase::ConsumerMalformedPayloadRefusal,
                };
            expect_value_refusal_on_call(
                ctx.call_deps,
                ctx.identifier,
                plan,
                ctx.execution_context,
                bad_envelope,
                phase,
            )
            .await?;
            match phase {
                TransportContractPhase::ConsumerOutOfBoundsRefusal => {
                    op_oob_seen = true;
                    out_of_bounds_count = increment_checked_counter(out_of_bounds_count, phase)?;
                }
                TransportContractPhase::ConsumerMalformedPayloadRefusal
                | TransportContractPhase::PreRunAcceptance
                | TransportContractPhase::FixturePreparation
                | TransportContractPhase::ProducerDispatch
                | TransportContractPhase::ProducerOutputConformance
                | TransportContractPhase::ConsumerAcceptedDispatch
                | TransportContractPhase::ConsumerFingerprintDeterminism
                | TransportContractPhase::ConsumerUnacceptedFormRefusal => {
                    op_mal_seen = true;
                    malformed_count = increment_checked_counter(
                        malformed_count,
                        TransportContractPhase::ConsumerMalformedPayloadRefusal,
                    )?;
                }
            }
        }
    }

    Ok(OutOfBoundsAndMalformedCounts {
        out_of_bounds_count,
        malformed_count,
    })
}
