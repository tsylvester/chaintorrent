//! Constructors, receipt validators, and relational request checks for [`VerifiedPieceAcquisitionOutput`], [`VerifiedSeedStagingOutput`], and [`TransportFamilyOutput`].

use protocol_products::swarm_locators::{DecodeSwarmLocatorParams, SwarmLocatorProduct};

use super::batches_and_translation::validate_locator_matches_target;
use super::envelopes_and_outputs::validate_locator_set;
use super::interface::{TransportOperationKind, TransportVerifiedOutputForm};
use super::interface_declaration::{InternalUnitReturn, TransportDeclarationError};
use super::interface_envelopes::{
    PieceAcquisitionSelection, TransportFamilyOutput, TransportFamilyOutputView,
    ValidateAcquisitionOutputAgainstRequestParams, ValidatePieceAcquisitionEnvelopeParams,
    ValidateSeedStagingOutputAgainstRequestParams, ValidateTransportFamilyOutputParams,
    ValidateTransportFamilyOutputReturn, ValidateVerifiedPieceAcquisitionOutputParams,
    ValidateVerifiedPieceAcquisitionOutputReturn, ValidateVerifiedSeedStagingOutputParams,
    ValidateVerifiedSeedStagingOutputReturn, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParams, VerifiedPieceAcquisitionOutputTryNewReturn,
    VerifiedPieceAcquisitionOutputView, VerifiedSeedStagingOutput,
    VerifiedSeedStagingOutputConstructorParams, VerifiedSeedStagingOutputTryNewReturn,
    VerifiedSeedStagingOutputView,
};
use super::interface_products::{
    SwarmObjectTarget, ValidateSwarmObjectTargetParams, ValidateTransportLocatorTranslationParams,
    VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView,
};

fn verify_acquisition_output_parts(
    form: TransportVerifiedOutputForm,
    target: &SwarmObjectTarget,
    active_locator: &SwarmLocatorProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    remaining_unfetched_piece_count: u64,
) -> InternalUnitReturn {
    let TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form,
        locator_kind,
        swarm_codec_kind,
    } = form
    else {
        let fallback_expected = TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form: form.target_form(),
            locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
        };
        return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_decoded = active_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: expected_locator_form,
        })
        .map_err(TransportDeclarationError::SwarmLocators)?;
    validate_locator_matches_target(&target_view, &locator_decoded.view)?;

    let delivered_usize = verified_payload.verify_with_decoded_target(&target_view, target_form)?;
    let delivered_count = u64::try_from(delivered_usize)
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    let max_remaining = target
        .piece_count()
        .checked_sub(delivered_count)
        .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
    if remaining_unfetched_piece_count > max_remaining {
        return Err(
            TransportDeclarationError::RemainingUnfetchedPieceCountInvalid {
                piece_count: target.piece_count(),
                delivered_count,
                reported_remaining: remaining_unfetched_piece_count,
            },
        );
    }

    Ok(())
}

fn validate_acquisition_output_parts(
    form: TransportVerifiedOutputForm,
    target: &SwarmObjectTarget,
    active_locator: &SwarmLocatorProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    remaining_unfetched_piece_count: u64,
) -> ValidateVerifiedPieceAcquisitionOutputReturn {
    let TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form,
        locator_kind,
        swarm_codec_kind,
    } = form
    else {
        let fallback_expected = TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form: form.target_form(),
            locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
        };
        return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_decoded = active_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: expected_locator_form,
        })
        .map_err(TransportDeclarationError::SwarmLocators)?;
    validate_locator_matches_target(&target_view, &locator_decoded.view)?;

    let payload_view = verified_payload.validate_with_decoded_target(&target_view, target_form)?;
    let delivered_count = match &payload_view {
        VerifiedPieceBatchPayloadView::EmptyObjectRootLeaf { .. } => 0_u64,
        VerifiedPieceBatchPayloadView::Pieces { pieces } => u64::try_from(pieces.len())
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?,
    };
    let max_remaining = target
        .piece_count()
        .checked_sub(delivered_count)
        .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
    if remaining_unfetched_piece_count > max_remaining {
        return Err(
            TransportDeclarationError::RemainingUnfetchedPieceCountInvalid {
                piece_count: target.piece_count(),
                delivered_count,
                reported_remaining: remaining_unfetched_piece_count,
            },
        );
    }

    Ok(VerifiedPieceAcquisitionOutputView {
        form,
        target: target_view,
        active_locator: locator_decoded.view,
        verified_payload: payload_view,
        remaining_unfetched_piece_count,
    })
}

impl VerifiedPieceAcquisitionOutput {
    /// Validates `VerifiedPieceBatch` form, target, active locator, verified piece batch, and `remaining_unfetched_piece_count` bounds and constructs [`VerifiedPieceAcquisitionOutput`].
    pub fn try_new(
        params: VerifiedPieceAcquisitionOutputConstructorParams,
    ) -> VerifiedPieceAcquisitionOutputTryNewReturn {
        verify_acquisition_output_parts(
            params.form,
            &params.target,
            &params.active_locator,
            &params.verified_payload,
            params.remaining_unfetched_piece_count,
        )?;
        Ok(Self {
            form: params.form,
            target: params.target,
            active_locator: params.active_locator,
            verified_payload: params.verified_payload,
            remaining_unfetched_piece_count: params.remaining_unfetched_piece_count,
        })
    }

    /// Validates `self.form == params.accepted_form`, re-verifies all constituent fields, and projects [`VerifiedPieceAcquisitionOutputView`].
    pub fn validate_receipt(
        &self,
        params: ValidateVerifiedPieceAcquisitionOutputParams,
    ) -> ValidateVerifiedPieceAcquisitionOutputReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        validate_acquisition_output_parts(
            self.form,
            &self.target,
            &self.active_locator,
            &self.verified_payload,
            self.remaining_unfetched_piece_count,
        )
    }

    /// Validates this output against its originating [`super::PieceAcquisitionTransferEnvelope`] request.
    pub fn validate_against_request(
        &self,
        params: ValidateAcquisitionOutputAgainstRequestParams<'_>,
    ) -> ValidateVerifiedPieceAcquisitionOutputReturn {
        let _ = params
            .request
            .validate_receipt(ValidatePieceAcquisitionEnvelopeParams {
                accepted_form: params.request.form(),
            })?;
        let view = self.validate_receipt(ValidateVerifiedPieceAcquisitionOutputParams {
            accepted_form: params.accepted_form,
        })?;
        if self.target != *params.request.target() {
            return Err(TransportDeclarationError::OutputTargetMismatch);
        }
        if !params.request.locators().contains(&self.active_locator) {
            return Err(TransportDeclarationError::ActiveLocatorAbsentFromRequest);
        }
        let selection_matches = match (params.request.selection(), &self.verified_payload) {
            (
                PieceAcquisitionSelection::EmptyObjectRootLeaf,
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. },
            ) => true,
            (
                PieceAcquisitionSelection::MissingPieces { piece_indices },
                VerifiedPieceBatchPayload::Pieces { pieces },
            ) => {
                pieces.len() == piece_indices.len()
                    && pieces
                        .iter()
                        .zip(piece_indices.iter())
                        .all(|(piece, req_idx)| piece.piece_index() == *req_idx)
            }
            (
                PieceAcquisitionSelection::EmptyObjectRootLeaf,
                VerifiedPieceBatchPayload::Pieces { .. },
            )
            | (
                PieceAcquisitionSelection::MissingPieces { .. },
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. },
            ) => false,
        };
        if !selection_matches {
            return Err(TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection);
        }
        Ok(view)
    }

    /// Returns the closed [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn form(&self) -> TransportVerifiedOutputForm {
        self.form
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the active [`SwarmLocatorProduct`].
    #[must_use]
    pub const fn active_locator(&self) -> &SwarmLocatorProduct {
        &self.active_locator
    }

    /// Borrows the [`VerifiedPieceBatchPayload`].
    #[must_use]
    pub const fn verified_payload(&self) -> &VerifiedPieceBatchPayload {
        &self.verified_payload
    }

    /// Returns the remaining unfetched piece count.
    #[must_use]
    pub const fn remaining_unfetched_piece_count(&self) -> u64 {
        self.remaining_unfetched_piece_count
    }
}

fn validate_seed_staging_output_parts(
    form: TransportVerifiedOutputForm,
    target: &SwarmObjectTarget,
    registered_locators: &[SwarmLocatorProduct],
    staged_piece_count: u64,
    complete_object_staged: bool,
) -> ValidateVerifiedSeedStagingOutputReturn {
    let TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form,
        locator_kind,
        swarm_codec_kind,
    } = form
    else {
        let fallback_expected = TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form: form.target_form(),
            locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
        };
        return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_views =
        validate_locator_set(registered_locators, expected_locator_form, &target_view)?;
    let piece_count = target.piece_count();
    if staged_piece_count > piece_count {
        return Err(
            TransportDeclarationError::StagedPieceCountExceedsObjectPieceCount {
                piece_count,
                staged_piece_count,
            },
        );
    }
    if complete_object_staged != (staged_piece_count == piece_count) {
        return Err(
            TransportDeclarationError::CompleteObjectStagedFlagInconsistent {
                piece_count,
                staged_piece_count,
                complete_object_staged,
            },
        );
    }
    Ok(VerifiedSeedStagingOutputView {
        form,
        target: target_view,
        registered_locators: locator_views,
        staged_piece_count,
        complete_object_staged,
    })
}

impl VerifiedSeedStagingOutput {
    /// Validates `StagedSeedReceipt` form, target, registered locators, and staged piece progress accounting and constructs [`VerifiedSeedStagingOutput`].
    pub fn try_new(
        params: VerifiedSeedStagingOutputConstructorParams,
    ) -> VerifiedSeedStagingOutputTryNewReturn {
        let _ = validate_seed_staging_output_parts(
            params.form,
            &params.target,
            &params.registered_locators,
            params.staged_piece_count,
            params.complete_object_staged,
        )?;
        Ok(Self {
            form: params.form,
            target: params.target,
            registered_locators: params.registered_locators,
            staged_piece_count: params.staged_piece_count,
            complete_object_staged: params.complete_object_staged,
        })
    }

    /// Validates `self.form == params.accepted_form`, re-verifies all constituent fields, and projects [`VerifiedSeedStagingOutputView`].
    pub fn validate_receipt(
        &self,
        params: ValidateVerifiedSeedStagingOutputParams,
    ) -> ValidateVerifiedSeedStagingOutputReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        validate_seed_staging_output_parts(
            self.form,
            &self.target,
            &self.registered_locators,
            self.staged_piece_count,
            self.complete_object_staged,
        )
    }

    /// Validates this seed-staging output against its originating [`super::ObjectSeedingTransferEnvelope`] request.
    pub fn validate_against_request(
        &self,
        params: ValidateSeedStagingOutputAgainstRequestParams<'_>,
    ) -> ValidateVerifiedSeedStagingOutputReturn {
        params.request.verify_receipt(params.request.form())?;
        let view = self.validate_receipt(ValidateVerifiedSeedStagingOutputParams {
            accepted_form: params.accepted_form,
        })?;
        if self.target != *params.request.target() {
            return Err(TransportDeclarationError::OutputTargetMismatch);
        }
        if self.registered_locators.as_slice() != params.request.locators() {
            return Err(TransportDeclarationError::RegisteredLocatorsMismatch);
        }
        let delivered_usize = match params.request.verified_payload() {
            VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => 0_usize,
            VerifiedPieceBatchPayload::Pieces { pieces } => pieces.len(),
        };
        let delivered_u64 = u64::try_from(delivered_usize)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        if self.staged_piece_count < delivered_u64 {
            let staged_piece_count = u32::try_from(self.staged_piece_count)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let delivered_piece_count = u32::try_from(delivered_usize)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            return Err(TransportDeclarationError::StagedPieceCountBelowDelivered {
                staged_piece_count,
                delivered_piece_count,
            });
        }
        Ok(view)
    }

    /// Returns the closed [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn form(&self) -> TransportVerifiedOutputForm {
        self.form
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the registered [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn registered_locators(&self) -> &[SwarmLocatorProduct] {
        &self.registered_locators
    }

    /// Returns the cumulative staged piece count.
    #[must_use]
    pub const fn staged_piece_count(&self) -> u64 {
        self.staged_piece_count
    }

    /// Returns whether the complete object is staged (`staged_piece_count == target.piece_count()`).
    #[must_use]
    pub const fn complete_object_staged(&self) -> bool {
        self.complete_object_staged
    }
}

impl TransportFamilyOutput {
    /// Projects the closed [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn form(&self) -> TransportVerifiedOutputForm {
        match self {
            Self::LocatorTranslated(inner) => {
                TransportVerifiedOutputForm::LocatorTranslation(inner.form())
            }
            Self::VerifiedPiecesAcquired(inner) => inner.form(),
            Self::ObjectStagedForSeeding(inner) => inner.form(),
        }
    }

    /// Projects the [`TransportOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> TransportOperationKind {
        self.form().operation_kind()
    }

    /// Checks `self.form() == params.accepted_form` and delegates receipt validation to the inner output arm.
    pub fn validate_receipt(
        &self,
        params: ValidateTransportFamilyOutputParams,
    ) -> ValidateTransportFamilyOutputReturn {
        if self.form() != params.accepted_form {
            return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form(),
            });
        }
        match self {
            Self::LocatorTranslated(inner) => {
                let TransportVerifiedOutputForm::LocatorTranslation(translation_form) =
                    params.accepted_form
                else {
                    return Err(TransportDeclarationError::VerifiedOutputFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: self.form(),
                    });
                };
                inner
                    .validate_receipt(ValidateTransportLocatorTranslationParams {
                        accepted_form: translation_form,
                    })
                    .map(TransportFamilyOutputView::LocatorTranslated)
            }
            Self::VerifiedPiecesAcquired(inner) => inner
                .validate_receipt(ValidateVerifiedPieceAcquisitionOutputParams {
                    accepted_form: params.accepted_form,
                })
                .map(TransportFamilyOutputView::VerifiedPiecesAcquired),
            Self::ObjectStagedForSeeding(inner) => inner
                .validate_receipt(ValidateVerifiedSeedStagingOutputParams {
                    accepted_form: params.accepted_form,
                })
                .map(TransportFamilyOutputView::ObjectStagedForSeeding),
        }
    }
}
