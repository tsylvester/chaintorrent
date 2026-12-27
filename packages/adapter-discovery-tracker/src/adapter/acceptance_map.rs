//! Pre-decode `accept_discovery` refusal mapping and multi-homed `SwarmLocatorProduct`
//! receipt decoding / `MerkleRoot` verification for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use discovery_port::acceptance::DiscoveryCompositionRefusal;
use discovery_port::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, DiscoveryOutputSlot,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{DecodeSwarmLocatorParams, SwarmLocatorPayloadView};

use crate::error::{
    TrackerDiscoveryError, TrackerTargetRefusalErrorParams, TrackerTargetRefusalReason,
};

use super::interface::TRACKER_BTIH_V1_BYTE_LENGTH;

pub(super) struct DecodedQueryTarget {
    pub(super) expected_object_root: MerkleRoot,
    pub(super) info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
}

pub(super) fn tracker_refusal(detail: DiscoveryRefusalDetail) -> DiscoveryError {
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(DiscoveryIdentifier::Tracker),
        detail,
    })
}

pub(super) fn map_acceptance_refusal(
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
) -> DiscoveryError {
    let detail = match refusal {
        DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { .. }
        | DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { .. }
        | DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch { .. }
        | DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource
        | DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { .. } => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::Tracker,
            }
        }
        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form } => {
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                    offending_form,
                },
            )
        }
        DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms
        | DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers
        | DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms
        | DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
            ..
        }
        | DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { .. }
        | DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { .. }
        | DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { .. } => {
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            }
        }
        DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            received_query_form: rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            slot,
            rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => {
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            }
        }
        DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
            actual_count,
            max_count,
            ..
        } => {
            let decl_err = if actual_count == 0 {
                DiscoveryDeclarationError::EmptyQueryLocators
            } else {
                DiscoveryDeclarationError::TooManyQueryLocators {
                    actual_count,
                    max_count,
                }
            };
            DiscoveryRefusalDetail::Declaration(decl_err)
        }
        DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
            expected_locator_form,
            actual_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                expected_form: expected_locator_form,
                actual_form: actual_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
            expected_scope,
            expected_scheme_id,
            offending_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                actual_form: offending_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            expected_output_form,
            received_output_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: expected_output_form,
                received_form: received_output_form,
            },
        },
        DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            actual_count,
            effective_limit,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count,
                max_count: effective_limit,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
            expected_candidate_form,
            offending_candidate_form,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberCandidateFormMismatch {
                expected_form: expected_candidate_form,
                actual_form: offending_candidate_form,
            },
        ),
    };
    tracker_refusal(detail)
}

pub(super) fn decode_and_verify_query_locators(
    query: &DiscoveryLocatorQuery,
) -> Result<DecodedQueryTarget, DiscoveryError> {
    let locators = query.locators();
    let Some(primary_locator) = locators.first() else {
        return Err(tracker_refusal(DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::EmptyQueryLocators,
        )));
    };

    let primary_decoded = primary_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query.query_form().swarm_locator_form(),
        })
        .map_err(|err| tracker_refusal(DiscoveryRefusalDetail::SwarmLocators(err)))?;
    let expected_object_root = *primary_decoded.view.target.object_root();
    let info_hash = match &primary_decoded.view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(bt_v1) => bt_v1.btih,
        SwarmLocatorPayloadView::MerkleStreamNative(_) => {
            return Err(
                TrackerDiscoveryError::target_refusal(TrackerTargetRefusalErrorParams {
                    reason: TrackerTargetRefusalReason::MissingBitTorrentV1Infohash,
                })
                .into_discovery_error(),
            );
        }
    };

    for secondary in &locators[1..] {
        let decoded = secondary
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: secondary.form(),
            })
            .map_err(|err| tracker_refusal(DiscoveryRefusalDetail::SwarmLocators(err)))?;
        let actual_root = *decoded.view.target.object_root();
        if actual_root != expected_object_root {
            return Err(tracker_refusal(
                DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root: expected_object_root,
                    actual_root,
                },
            ));
        }
    }

    Ok(DecodedQueryTarget {
        expected_object_root,
        info_hash,
    })
}
