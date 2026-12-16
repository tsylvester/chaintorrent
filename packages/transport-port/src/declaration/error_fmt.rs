//! Secret-free [`Display`] and [`std::error::Error`] implementations for [`TransportDeclarationError`].

use std::fmt::{Display, Formatter};

use super::interface_declaration::TransportDeclarationError;

impl Display for TransportDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::IdempotencyPrimitives(err) => write!(f, "idempotency primitive refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry refusal: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment refusal: {err}"),
            Self::SwarmLocators(err) => write!(f, "swarm locators refusal: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::CheckedArithmeticOverflow => {
                write!(f, "checked integer conversion or arithmetic overflow")
            }
            Self::TargetFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "swarm object target form mismatch (expected {}/{}/{}/{}, actual {}/{}/{}/{})",
                expected_form.object_kind.name(),
                expected_form.commitment_scheme_id.name(),
                expected_form.merkle_codec_kind.name(),
                expected_form.geometry_form.name(),
                actual_form.object_kind.name(),
                actual_form.commitment_scheme_id.name(),
                actual_form.merkle_codec_kind.name(),
                actual_form.geometry_form.name()
            ),
            Self::ObjectIdentityKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "swarm object identity kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::ExtentExceedsStreamingU64Ceiling { total_bytes } => write!(
                f,
                "object byte extent {total_bytes} exceeds 64-bit streaming Merkle ceiling"
            ),
            Self::PieceSizeExceedsTransportCeiling {
                piece_size_bytes,
                max_piece_payload_bytes,
            } => write!(
                f,
                "piece size {piece_size_bytes} bytes exceeds transport payload ceiling {max_piece_payload_bytes} bytes"
            ),
            Self::EmptyVerifiedSliceList => {
                write!(
                    f,
                    "verified transport piece requires at least one verified slice"
                )
            }
            Self::VerifiedSliceCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "verified slice count {actual_count} exceeds maximum {max_count}"
            ),
            Self::VerifiedPiecePayloadExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "verified piece payload {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes,
                actual_total_bytes,
            } => write!(
                f,
                "verified slice root or extent disagreed with target (expected {expected_total_bytes} bytes, actual {actual_total_bytes} bytes)"
            ),
            Self::NonContiguousVerifiedSliceWindow {
                expected_slice_start,
                actual_slice_start,
            } => write!(
                f,
                "non-contiguous verified slice window (expected offset {expected_slice_start}, actual {actual_slice_start})"
            ),
            Self::IncompleteVerifiedPieceSpan {
                expected_piece_bytes,
                actual_verified_bytes,
            } => write!(
                f,
                "incomplete verified piece span (expected {expected_piece_bytes} bytes, actual {actual_verified_bytes} bytes)"
            ),
            Self::EmptyObjectRequiresRootLeafPayload { actual_piece_count } => write!(
                f,
                "empty 0-byte swarm object requires EmptyObjectRootLeaf payload, received {actual_piece_count} piece entries"
            ),
            Self::NonEmptyObjectRequiresPieceBatch => {
                write!(
                    f,
                    "non-empty swarm object requires piece batch rather than EmptyObjectRootLeaf"
                )
            }
            Self::NonZeroPayloadOnEmptyObjectRootLeaf { actual_bytes } => write!(
                f,
                "empty-object root-leaf slice carried non-zero payload ({actual_bytes} bytes)"
            ),
            Self::EmptyPieceBatch => write!(f, "verified piece batch must be non-empty"),
            Self::PieceBatchCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "piece batch count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingPieceBatchOrder {
                previous_piece_index,
                offending_piece_index,
            } => write!(
                f,
                "non-ascending piece batch order ({previous_piece_index} followed by {offending_piece_index})"
            ),
            Self::LocatorTranslationFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "locator translation form mismatch (expected {}/{}, actual {}/{})",
                expected_form.locator_kind.name(),
                expected_form.swarm_codec_kind.name(),
                actual_form.locator_kind.name(),
                actual_form.swarm_codec_kind.name()
            ),
            Self::LocatorTargetBindingDisagreement => write!(
                f,
                "swarm locator target scope, identities, or MerkleRoot disagreed with SwarmObjectTarget"
            ),
            Self::TransferEnvelopeFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "transfer envelope form mismatch (expected operation {}, actual operation {})",
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::OutboardRootOrExtentDisagreement {
                expected_total_bytes,
                actual_total_bytes,
            } => write!(
                f,
                "Merkle outboard root or extent disagreed with target (expected {expected_total_bytes} bytes, actual {actual_total_bytes} bytes)"
            ),
            Self::TranslationRequiresCompleteObjectPieces {
                expected_piece_count,
                actual_piece_count,
            } => write!(
                f,
                "root-to-locator translation requires complete object coverage ({expected_piece_count} pieces, received {actual_piece_count})"
            ),
            Self::RelayHintForbiddenOnBitTorrentLocator => {
                write!(f, "relay hint URI is forbidden on BitTorrentV1 translation")
            }
            Self::EmptyLocatorSet => write!(f, "swarm locator set must be non-empty"),
            Self::LocatorSetExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "swarm locator set count {actual_count} exceeds maximum {max_count}"
            ),
            Self::DuplicateSwarmLocatorInSet => {
                write!(f, "duplicate SwarmLocatorProduct in locator set")
            }
            Self::EmptyMissingPieceSelection => {
                write!(f, "missing piece selection must be non-empty")
            }
            Self::MissingPieceSelectionExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "missing piece selection count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingMissingPieceSelection {
                previous_piece_index,
                offending_piece_index,
            } => write!(
                f,
                "non-ascending missing piece selection ({previous_piece_index} followed by {offending_piece_index})"
            ),
            Self::UnfilteredCandidatePeerPolicyForbidden => write!(
                f,
                "ObservedUnfiltered candidate peer policy is forbidden on dialing transport operations"
            ),
            Self::PeerDialPolicyForbiddenOnTranslation => {
                write!(f, "peer dial policy is forbidden on TranslateRootToLocator")
            }
            Self::MissingPeerDialPolicyForNetworkOperation { operation_kind } => write!(
                f,
                "missing bogon-filtered peer dial policy for network operation {}",
                operation_kind.name()
            ),
            Self::CandidatePeerCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "candidate peer count {actual_count} exceeds maximum {max_count}"
            ),
            Self::CandidatePeerRootDisagreement => {
                write!(
                    f,
                    "candidate peer object_root disagreed with target MerkleRoot"
                )
            }
            Self::DuplicateCandidatePeerEndpoint => {
                write!(f, "duplicate candidate peer deduplication key in peer set")
            }
            Self::VerifiedOutputFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verified output form mismatch (expected operation {}, actual operation {})",
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::OutputTargetMismatch => {
                write!(f, "verified output target disagreed with request target")
            }
            Self::ActiveLocatorAbsentFromRequest => {
                write!(
                    f,
                    "acquisition output active_locator was absent from request locators"
                )
            }
            Self::DeliveredPiecesDoNotMatchRequestedSelection => {
                write!(
                    f,
                    "delivered verified pieces did not match requested selection"
                )
            }
            Self::RemainingUnfetchedPieceCountInvalid {
                piece_count,
                delivered_count,
                reported_remaining,
            } => write!(
                f,
                "invalid remaining_unfetched_piece_count {reported_remaining} for piece_count {piece_count} and delivered_count {delivered_count}"
            ),
            Self::RegisteredLocatorsMismatch => {
                write!(
                    f,
                    "seed staging output registered_locators disagreed with request locators"
                )
            }
            Self::StagedPieceCountExceedsObjectPieceCount {
                piece_count,
                staged_piece_count,
            } => write!(
                f,
                "staged_piece_count {staged_piece_count} exceeds target piece_count {piece_count}"
            ),
            Self::CompleteObjectStagedFlagInconsistent {
                piece_count,
                staged_piece_count,
                complete_object_staged,
            } => write!(
                f,
                "complete_object_staged flag {complete_object_staged} inconsistent with staged_piece_count {staged_piece_count} and piece_count {piece_count}"
            ),
            Self::StagedPieceCountBelowDelivered {
                staged_piece_count,
                delivered_piece_count,
            } => write!(
                f,
                "staged_piece_count {staged_piece_count} is smaller than delivered piece count {delivered_piece_count}"
            ),
            Self::EmptyDeclaredCapabilitySet { field } => {
                write!(
                    f,
                    "declared capability set {} must be non-empty",
                    field.name()
                )
            }
            Self::NonCohesiveOperationSet { missing_operation } => write!(
                f,
                "non-cohesive transport operation set omitted {}",
                missing_operation.name()
            ),
            Self::IncompleteDeclaredSlotRelations { missing_relation } => write!(
                f,
                "incomplete declared slot relations omitted {}",
                missing_relation.name()
            ),
            Self::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted => write!(
                f,
                "allowed_peer_dial_policies must be non-empty when network operations are permitted"
            ),
            Self::PeerDialPoliciesForbiddenOnTranslationOnlyScope => write!(
                f,
                "allowed_peer_dial_policies must be empty when only TranslateRootToLocator is permitted"
            ),
        }
    }
}

impl std::error::Error for TransportDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitives(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::PieceGeometry(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::CheckedArithmeticOverflow
            | Self::TargetFormMismatch { .. }
            | Self::ObjectIdentityKindMismatch { .. }
            | Self::ExtentExceedsStreamingU64Ceiling { .. }
            | Self::PieceSizeExceedsTransportCeiling { .. }
            | Self::EmptyVerifiedSliceList
            | Self::VerifiedSliceCountExceedsMaximum { .. }
            | Self::VerifiedPiecePayloadExceedsMaximum { .. }
            | Self::VerifiedSliceRootOrExtentDisagreement { .. }
            | Self::NonContiguousVerifiedSliceWindow { .. }
            | Self::IncompleteVerifiedPieceSpan { .. }
            | Self::EmptyObjectRequiresRootLeafPayload { .. }
            | Self::NonEmptyObjectRequiresPieceBatch
            | Self::NonZeroPayloadOnEmptyObjectRootLeaf { .. }
            | Self::EmptyPieceBatch
            | Self::PieceBatchCountExceedsMaximum { .. }
            | Self::NonAscendingPieceBatchOrder { .. }
            | Self::LocatorTranslationFormMismatch { .. }
            | Self::LocatorTargetBindingDisagreement
            | Self::TransferEnvelopeFormMismatch { .. }
            | Self::OutboardRootOrExtentDisagreement { .. }
            | Self::TranslationRequiresCompleteObjectPieces { .. }
            | Self::RelayHintForbiddenOnBitTorrentLocator
            | Self::EmptyLocatorSet
            | Self::LocatorSetExceedsMaximum { .. }
            | Self::DuplicateSwarmLocatorInSet
            | Self::EmptyMissingPieceSelection
            | Self::MissingPieceSelectionExceedsMaximum { .. }
            | Self::NonAscendingMissingPieceSelection { .. }
            | Self::UnfilteredCandidatePeerPolicyForbidden
            | Self::PeerDialPolicyForbiddenOnTranslation
            | Self::MissingPeerDialPolicyForNetworkOperation { .. }
            | Self::CandidatePeerCountExceedsMaximum { .. }
            | Self::CandidatePeerRootDisagreement
            | Self::DuplicateCandidatePeerEndpoint
            | Self::VerifiedOutputFormMismatch { .. }
            | Self::OutputTargetMismatch
            | Self::ActiveLocatorAbsentFromRequest
            | Self::DeliveredPiecesDoNotMatchRequestedSelection
            | Self::RemainingUnfetchedPieceCountInvalid { .. }
            | Self::RegisteredLocatorsMismatch
            | Self::StagedPieceCountExceedsObjectPieceCount { .. }
            | Self::CompleteObjectStagedFlagInconsistent { .. }
            | Self::StagedPieceCountBelowDelivered { .. }
            | Self::EmptyDeclaredCapabilitySet { .. }
            | Self::NonCohesiveOperationSet { .. }
            | Self::IncompleteDeclaredSlotRelations { .. }
            | Self::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted
            | Self::PeerDialPoliciesForbiddenOnTranslationOnlyScope => None,
        }
    }
}
