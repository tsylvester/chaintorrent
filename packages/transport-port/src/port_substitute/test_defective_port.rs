//! Defective `ITransportPort` test double (`ScriptedDefectivePort`) for post-consumer phase violation testing of `run_transport_port_contract` (`SW-01`, `EC-02`).

use std::future::ready;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use protocol_products::piece_geometry::PieceIndex;

use crate::declaration::{
    PieceAcquisitionSelection, SwarmObjectIdentity, TransportFamilyOutput,
    TransportLocatorTranslationProductOverrides, TransportTransferEnvelope,
    TransportVerifiedOutputForm, VerifiedPieceAcquisitionOutputOverrides,
    VerifiedPieceBatchPayload, VerifiedSeedStagingOutputOverrides,
    build_transport_locator_translation_product, build_verified_piece_acquisition_output,
    build_verified_seed_staging_output,
};
use crate::error::{
    TransportError, TransportMemberSourceErrorParamsOverrides, TransportObjectErrorScope,
    TransportReceiptBoundary, TransportRefusalDetail,
    TransportResumableTransferInterruptedParamsOverrides, TransportResumableWindowProgress,
    TransportWindowProgressParamsOverrides, TransportWindowProgressState,
    build_transport_member_source_error_params,
    build_transport_resumable_transfer_interrupted_params, build_transport_window_progress_params,
};
use crate::port::{
    ITransportPort, TransportPortCallFuture, TransportPortParams, TransportPortPayload,
};

use super::port_contract_synthesis::{build_contract_locator, synthesize_contract_payload};
use super::test::drive_bounded_future;
use super::{TransportPortContractPhase, TransportPortSubstitute};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ScriptedDefectMode {
    NonDeterministicTranslationPostConsumer,
    DivergeMultiHomedPieceBytesPostConsumer,
    CorruptIncrementalStagingPostConsumer,
    CorruptIncrementalAcquisitionPostConsumer,
    MisclassifyDirectRefusalAsPreEffectFailure,
    InterruptWithAllPiecesVerifiedProgress,
}

impl ScriptedDefectMode {
    pub(super) const ALL: [Self; 6] = [
        Self::NonDeterministicTranslationPostConsumer,
        Self::DivergeMultiHomedPieceBytesPostConsumer,
        Self::CorruptIncrementalStagingPostConsumer,
        Self::CorruptIncrementalAcquisitionPostConsumer,
        Self::MisclassifyDirectRefusalAsPreEffectFailure,
        Self::InterruptWithAllPiecesVerifiedProgress,
    ];
}

pub(super) struct ScriptedDefectivePort {
    inner: TransportPortSubstitute,
    defect: ScriptedDefectMode,
    saw_malformed_input: AtomicBool,
    post_consumer_counter: AtomicUsize,
}

impl ScriptedDefectivePort {
    pub(super) fn new(inner: TransportPortSubstitute, defect: ScriptedDefectMode) -> Self {
        Self {
            inner,
            defect,
            saw_malformed_input: AtomicBool::new(false),
            post_consumer_counter: AtomicUsize::new(0),
        }
    }
}

impl ITransportPort for ScriptedDefectivePort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        let plan_params = params.plan_params;
        match &self.defect {
            ScriptedDefectMode::MisclassifyDirectRefusalAsPreEffectFailure => {
                return Box::pin(ready(Err(TransportError::from_member_source(
                    build_transport_member_source_error_params(
                        TransportMemberSourceErrorParamsOverrides {
                            operation_kind: Some(Some(plan_params.operation_kind())),
                            idempotency_key: Some(Some(payload.execution_context.idempotency_key)),
                            ..Default::default()
                        },
                    ),
                ))));
            }
            ScriptedDefectMode::InterruptWithAllPiecesVerifiedProgress => {
                let target = payload.envelope.target();
                let progress = TransportResumableWindowProgress::from_window_state(
                    build_transport_window_progress_params(
                        TransportWindowProgressParamsOverrides {
                            geometry_form: Some(target.form().geometry_form),
                            state: Some(TransportWindowProgressState::AllPiecesVerified {
                                verified_piece_count: target.piece_count().saturating_add(2),
                            }),
                        },
                    ),
                );
                let object_scope = match target.identity() {
                    SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
                        TransportObjectErrorScope::DeploymentCiphertext {
                            deployment_id: deployment_id.clone(),
                            object_root: target.decoded_root(),
                        }
                    }
                    SwarmObjectIdentity::HeaderSidecar {
                        deployment_id,
                        parameter_set_digest,
                    } => TransportObjectErrorScope::HeaderSidecar {
                        deployment_id: deployment_id.clone(),
                        parameter_set_digest: parameter_set_digest.clone(),
                        object_root: target.decoded_root(),
                    },
                    SwarmObjectIdentity::RootScopedCiphertext => {
                        TransportObjectErrorScope::RootScopedCiphertext {
                            object_root: target.decoded_root(),
                        }
                    }
                };
                return Box::pin(ready(Err(TransportError::resumable_transfer_interrupted(
                    build_transport_resumable_transfer_interrupted_params(
                        TransportResumableTransferInterruptedParamsOverrides {
                            idempotency_key: Some(Some(payload.execution_context.idempotency_key)),
                            object_scope: Some(object_scope),
                            locator_kind: Some(plan_params.locator_kind()),
                            progress: Some(progress),
                            ..Default::default()
                        },
                    ),
                ))));
            }
            ScriptedDefectMode::NonDeterministicTranslationPostConsumer
            | ScriptedDefectMode::DivergeMultiHomedPieceBytesPostConsumer
            | ScriptedDefectMode::CorruptIncrementalStagingPostConsumer
            | ScriptedDefectMode::CorruptIncrementalAcquisitionPostConsumer => {}
        }

        let in_port_phases = self.saw_malformed_input.load(Ordering::SeqCst);
        let inner_outcome = drive_bounded_future(self.inner.invoke(params, payload.clone()));
        let valid_output = match inner_outcome {
            Ok(output) => output,
            Err(error) => {
                if matches!(
                    error.refusal_detail(),
                    Some(TransportRefusalDetail::DeclarationValidation {
                        boundary: TransportReceiptBoundary::InputEnvelope,
                        ..
                    })
                ) {
                    self.saw_malformed_input.store(true, Ordering::SeqCst);
                }
                return Box::pin(ready(Err(error)));
            }
        };

        if !in_port_phases {
            return Box::pin(ready(Ok(valid_output)));
        }

        match &self.defect {
            ScriptedDefectMode::NonDeterministicTranslationPostConsumer => {
                if let TransportTransferEnvelope::TranslateRootToLocator(ref req) = payload.envelope
                {
                    let seq = self.post_consumer_counter.fetch_add(1, Ordering::SeqCst);
                    let alt_locator = build_contract_locator(
                        req.target(),
                        plan_params.locator_kind(),
                        plan_params.swarm_codec_kind(),
                        u8::try_from((seq & 0x3F_usize).saturating_add(0x41)).unwrap_or(0x45_u8),
                        Some(String::from("https://alt-relay.example.org:8443")),
                        TransportPortContractPhase::RootTranslationAndObjectIsolation,
                    )
                    .expect("synthetic alternate locator constructs");
                    if let TransportVerifiedOutputForm::LocatorTranslation(trans_form) =
                        plan_params.computed_output_form()
                    {
                        let product = build_transport_locator_translation_product(
                            TransportLocatorTranslationProductOverrides {
                                form: Some(trans_form),
                                target: Some(req.target().clone()),
                                locator: Some(alt_locator),
                            },
                        );
                        return Box::pin(ready(Ok(TransportFamilyOutput::LocatorTranslated(
                            product,
                        ))));
                    }
                }
                Box::pin(ready(Ok(valid_output)))
            }
            ScriptedDefectMode::DivergeMultiHomedPieceBytesPostConsumer => {
                if let TransportTransferEnvelope::AcquireVerifiedPieces(ref req) = payload.envelope
                    && req.target().piece_count() == 2
                {
                    let seq = self.post_consumer_counter.fetch_add(1, Ordering::SeqCst);
                    if seq >= 1 {
                        let selected: Option<Vec<PieceIndex>> = match req.selection() {
                            PieceAcquisitionSelection::EmptyObjectRootLeaf => None,
                            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                                Some(piece_indices.clone())
                            }
                        };
                        let altered_payload = synthesize_contract_payload(
                            req.target(),
                            selected.as_deref(),
                            0xEE_u8,
                            TransportPortContractPhase::MultiHomedSharedObjectTransfer,
                        )
                        .expect("altered piece payload constructs");
                        let active_locator = req.locators()[0].clone();
                        let bogus = build_verified_piece_acquisition_output(
                            VerifiedPieceAcquisitionOutputOverrides {
                                form: Some(plan_params.computed_output_form()),
                                target: Some(req.target().clone()),
                                active_locator: Some(active_locator),
                                verified_payload: Some(altered_payload),
                                remaining_unfetched_piece_count: Some(0),
                            },
                        );
                        return Box::pin(ready(Ok(TransportFamilyOutput::VerifiedPiecesAcquired(
                            bogus,
                        ))));
                    }
                }
                Box::pin(ready(Ok(valid_output)))
            }
            ScriptedDefectMode::CorruptIncrementalStagingPostConsumer => {
                if let TransportTransferEnvelope::StageVerifiedObjectForSeeding(ref req) =
                    payload.envelope
                    && let VerifiedPieceBatchPayload::Pieces { ref pieces } =
                        *req.verified_payload()
                    && u64::try_from(pieces.len()).ok() != Some(req.target().piece_count())
                {
                    let total_pieces = req.target().piece_count();
                    let bogus =
                        build_verified_seed_staging_output(VerifiedSeedStagingOutputOverrides {
                            form: Some(plan_params.computed_output_form()),
                            target: Some(req.target().clone()),
                            registered_locators: Some(req.locators().to_vec()),
                            staged_piece_count: Some(total_pieces),
                            complete_object_staged: Some(true),
                        });
                    return Box::pin(ready(Ok(TransportFamilyOutput::ObjectStagedForSeeding(
                        bogus,
                    ))));
                }
                Box::pin(ready(Ok(valid_output)))
            }
            ScriptedDefectMode::CorruptIncrementalAcquisitionPostConsumer => {
                if let TransportTransferEnvelope::AcquireVerifiedPieces(ref req) = payload.envelope
                    && let PieceAcquisitionSelection::MissingPieces { ref piece_indices } =
                        *req.selection()
                    && u64::try_from(piece_indices.len()).ok() != Some(req.target().piece_count())
                    && let TransportFamilyOutput::VerifiedPiecesAcquired(valid_acq) = valid_output
                {
                    let bogus = build_verified_piece_acquisition_output(
                        VerifiedPieceAcquisitionOutputOverrides {
                            form: Some(valid_acq.form()),
                            target: Some(valid_acq.target().clone()),
                            active_locator: Some(valid_acq.active_locator().clone()),
                            verified_payload: Some(valid_acq.verified_payload().clone()),
                            remaining_unfetched_piece_count: Some(0),
                        },
                    );
                    return Box::pin(ready(Ok(TransportFamilyOutput::VerifiedPiecesAcquired(
                        bogus,
                    ))));
                }
                Box::pin(ready(Ok(valid_output)))
            }
            ScriptedDefectMode::MisclassifyDirectRefusalAsPreEffectFailure
            | ScriptedDefectMode::InterruptWithAllPiecesVerifiedProgress => {
                Box::pin(ready(Ok(valid_output)))
            }
        }
    }
}
