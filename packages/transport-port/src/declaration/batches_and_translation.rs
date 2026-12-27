//! Receipt validation and constructors for [`VerifiedPieceBatchPayload`] and [`TransportLocatorTranslationProduct`], plus shared locator-to-target binding conformance.

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::DecodeMerkleVerifiedSliceParams;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorProduct, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use super::interface::{
    MAX_TRANSPORT_PIECE_BATCH_COUNT, TransportLocatorTranslationForm, TransportObjectTargetForm,
};
use super::interface_declaration::{
    InternalAdmissionReturn, InternalUnitReturn, TransportDeclarationError,
};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationProduct, TransportLocatorTranslationTryNewReturn,
    TransportLocatorTranslationView, ValidateSwarmObjectTargetParams,
    ValidateTransportLocatorTranslationParams, ValidateTransportLocatorTranslationReturn,
    ValidateVerifiedPieceBatchParams, ValidateVerifiedPieceBatchReturn, VerifiedPieceBatchPayload,
    VerifiedPieceBatchPayloadView,
};

pub(super) fn validate_locator_matches_target(
    target_view: &SwarmObjectTargetView,
    locator_view: &SwarmLocatorView,
) -> InternalUnitReturn {
    let expected_scope = target_view.form.object_kind.locator_scope();
    match (
        expected_scope,
        &target_view.deployment_id,
        &target_view.parameter_set_digest,
        &locator_view.target,
    ) {
        (
            SwarmLocatorScope::RootOnly,
            None,
            None,
            SwarmLocatorTargetView::RootOnly { object_root },
        ) => {
            if *object_root != target_view.object_root {
                return Err(TransportDeclarationError::LocatorTargetBindingDisagreement);
            }
            Ok(())
        }
        (
            SwarmLocatorScope::DeploymentCiphertext,
            Some(target_dep),
            None,
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            },
        ) => {
            let loc_dep = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            if loc_dep.bytes != target_dep.bytes || *object_root != target_view.object_root {
                return Err(TransportDeclarationError::LocatorTargetBindingDisagreement);
            }
            Ok(())
        }
        (
            SwarmLocatorScope::DeploymentSidecar,
            Some(target_dep),
            Some(target_param),
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            },
        ) => {
            let loc_dep = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            let loc_param = parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            if loc_dep.bytes != target_dep.bytes
                || loc_param.bytes != target_param.bytes
                || *object_root != target_view.object_root
            {
                return Err(TransportDeclarationError::LocatorTargetBindingDisagreement);
            }
            Ok(())
        }
        (SwarmLocatorScope::RootOnly, _, _, _)
        | (SwarmLocatorScope::DeploymentCiphertext, _, _, _)
        | (SwarmLocatorScope::DeploymentSidecar, _, _, _) => {
            Err(TransportDeclarationError::LocatorTargetBindingDisagreement)
        }
    }
}

impl VerifiedPieceBatchPayload {
    pub(super) fn verify_with_decoded_target(
        &self,
        target_view: &SwarmObjectTargetView,
        expected_target_form: TransportObjectTargetForm,
    ) -> InternalAdmissionReturn<usize> {
        let target_piece_count = target_view.geometry.piece_count();
        match self {
            Self::EmptyObjectRootLeaf { root_leaf_slice } => {
                if target_piece_count > 0 {
                    return Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch);
                }
                let decoded = root_leaf_slice
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: expected_target_form.merkle_verified_slice_form(),
                    })
                    .map_err(TransportDeclarationError::MerkleCommitment)?;
                if decoded.view.root != target_view.object_root {
                    return Err(
                        TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                            expected_total_bytes: target_view.total_byte_length,
                            actual_total_bytes: decoded.view.total_byte_length,
                        },
                    );
                }
                if !decoded.view.slice_bytes.is_empty() {
                    return Err(
                        TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf {
                            actual_bytes: decoded.view.slice_bytes.len(),
                        },
                    );
                }
                if decoded.view.total_byte_length != 0_u64 {
                    return Err(
                        TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                            expected_total_bytes: 0_u64,
                            actual_total_bytes: decoded.view.total_byte_length,
                        },
                    );
                }
                Ok(0)
            }
            Self::Pieces { pieces } => {
                if target_piece_count == 0 {
                    let actual_piece_count = u64::try_from(pieces.len())
                        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
                    return Err(
                        TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
                            actual_piece_count,
                        },
                    );
                }
                if pieces.is_empty() {
                    return Err(TransportDeclarationError::EmptyPieceBatch);
                }
                if pieces.len() > MAX_TRANSPORT_PIECE_BATCH_COUNT {
                    return Err(TransportDeclarationError::PieceBatchCountExceedsMaximum {
                        actual_count: pieces.len(),
                        max_count: MAX_TRANSPORT_PIECE_BATCH_COUNT,
                    });
                }
                let mut previous_index: Option<u64> = None;
                for piece in pieces {
                    piece.verify_with_decoded_target(target_view, expected_target_form)?;
                    let current_idx = piece.piece_index().index();
                    if let Some(prev) = previous_index
                        && prev >= current_idx
                    {
                        return Err(TransportDeclarationError::NonAscendingPieceBatchOrder {
                            previous_piece_index: prev,
                            offending_piece_index: current_idx,
                        });
                    }
                    previous_index = Some(current_idx);
                }
                Ok(pieces.len())
            }
        }
    }

    pub(super) fn validate_with_decoded_target(
        &self,
        target_view: &SwarmObjectTargetView,
        expected_target_form: TransportObjectTargetForm,
    ) -> ValidateVerifiedPieceBatchReturn {
        let target_piece_count = target_view.geometry.piece_count();
        match self {
            Self::EmptyObjectRootLeaf { root_leaf_slice } => {
                if target_piece_count > 0 {
                    return Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch);
                }
                let decoded = root_leaf_slice
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: expected_target_form.merkle_verified_slice_form(),
                    })
                    .map_err(TransportDeclarationError::MerkleCommitment)?;
                if decoded.view.root != target_view.object_root {
                    return Err(
                        TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                            expected_total_bytes: target_view.total_byte_length,
                            actual_total_bytes: decoded.view.total_byte_length,
                        },
                    );
                }
                if !decoded.view.slice_bytes.is_empty() {
                    return Err(
                        TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf {
                            actual_bytes: decoded.view.slice_bytes.len(),
                        },
                    );
                }
                if decoded.view.total_byte_length != 0_u64 {
                    return Err(
                        TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                            expected_total_bytes: 0_u64,
                            actual_total_bytes: decoded.view.total_byte_length,
                        },
                    );
                }
                Ok(VerifiedPieceBatchPayloadView::EmptyObjectRootLeaf {
                    root_leaf_view: Box::new(decoded.view),
                })
            }
            Self::Pieces { pieces } => {
                if target_piece_count == 0 {
                    let actual_piece_count = u64::try_from(pieces.len())
                        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
                    return Err(
                        TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
                            actual_piece_count,
                        },
                    );
                }
                if pieces.is_empty() {
                    return Err(TransportDeclarationError::EmptyPieceBatch);
                }
                if pieces.len() > MAX_TRANSPORT_PIECE_BATCH_COUNT {
                    return Err(TransportDeclarationError::PieceBatchCountExceedsMaximum {
                        actual_count: pieces.len(),
                        max_count: MAX_TRANSPORT_PIECE_BATCH_COUNT,
                    });
                }
                let mut previous_index: Option<u64> = None;
                let mut piece_views = Vec::with_capacity(pieces.len());
                for piece in pieces {
                    let piece_view =
                        piece.validate_with_decoded_target(target_view, expected_target_form)?;
                    let current_idx = piece.piece_index().index();
                    if let Some(prev) = previous_index
                        && prev >= current_idx
                    {
                        return Err(TransportDeclarationError::NonAscendingPieceBatchOrder {
                            previous_piece_index: prev,
                            offending_piece_index: current_idx,
                        });
                    }
                    previous_index = Some(current_idx);
                    piece_views.push(piece_view);
                }
                Ok(VerifiedPieceBatchPayloadView::Pieces {
                    pieces: piece_views,
                })
            }
        }
    }

    /// Validates `EmptyObjectRootLeaf` (`0`-byte target) or `Pieces` (`1..=MAX_TRANSPORT_PIECE_BATCH_COUNT` strictly ascending pieces on non-empty target) and projects [`VerifiedPieceBatchPayloadView`].
    pub fn validate_for_target(
        &self,
        params: ValidateVerifiedPieceBatchParams<'_>,
    ) -> ValidateVerifiedPieceBatchReturn {
        let target_view = params
            .target
            .validate_receipt(ValidateSwarmObjectTargetParams {
                accepted_form: params.expected_target_form,
            })?;
        self.validate_with_decoded_target(&target_view, params.expected_target_form)
    }
}

impl TransportLocatorTranslationProduct {
    /// Validates `target`, `locator` decoding under `form.swarm_locator_form()`, and exact `(scope, identities, MerkleRoot)` binding and constructs [`TransportLocatorTranslationProduct`].
    pub fn try_new(
        params: TransportLocatorTranslationConstructorParams,
    ) -> TransportLocatorTranslationTryNewReturn {
        let target_view = params
            .target
            .validate_receipt(ValidateSwarmObjectTargetParams {
                accepted_form: params.form.target_form,
            })?;
        let locator_decoded = params
            .locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: params.form.swarm_locator_form(),
            })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        validate_locator_matches_target(&target_view, &locator_decoded.view)?;
        Ok(Self {
            form: params.form,
            target: params.target,
            locator: params.locator,
        })
    }

    /// Validates `self.form == params.accepted_form`, re-decodes `target` and `locator`, verifies target binding, and projects [`TransportLocatorTranslationView`].
    pub fn validate_receipt(
        &self,
        params: ValidateTransportLocatorTranslationParams,
    ) -> ValidateTransportLocatorTranslationReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::LocatorTranslationFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        let target_view = self
            .target
            .validate_receipt(ValidateSwarmObjectTargetParams {
                accepted_form: self.form.target_form,
            })?;
        let locator_decoded = self
            .locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: self.form.swarm_locator_form(),
            })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        validate_locator_matches_target(&target_view, &locator_decoded.view)?;
        Ok(TransportLocatorTranslationView {
            form: self.form,
            target: target_view,
            locator: locator_decoded.view,
        })
    }

    /// Returns the closed [`TransportLocatorTranslationForm`].
    #[must_use]
    pub const fn form(&self) -> TransportLocatorTranslationForm {
        self.form
    }

    /// Borrows the validated [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the validated [`SwarmLocatorProduct`].
    #[must_use]
    pub const fn locator(&self) -> &SwarmLocatorProduct {
        &self.locator
    }
}
