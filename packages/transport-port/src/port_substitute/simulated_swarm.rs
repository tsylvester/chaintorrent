//! Root-keyed in-memory simulated swarm medium [`TransportSimulatedSwarm`] sharing authenticated `bytes64`-root objects across multi-homed locators while isolating `Ciphertext` and `Sidecar` roles (`SW-01`, `EC-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex, PoisonError};

use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, MerkleRoot, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
};
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorScope,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    PieceAcquisitionSelection, SwarmObjectTarget, TransportDeclarationError,
    VerifiedPieceBatchPayload, VerifiedTransportPiece, VerifiedTransportPieceConstructorParams,
};

use super::interface::{
    InspectSimulatedSwarmParams, InspectSimulatedSwarmPayload, InternalVerifiedPiecesReturn,
    InternalVerifiedSliceReturn, InternalVerifiedSlicesReturn, SimulatedSwarmCatalogSnapshot,
    SimulatedSwarmObjectKey, StoredPieceSlices, TransportSimulatedSwarmConstructorParams,
};
use super::substitute_swarm_ops::synthesize_streaming_pieces_beyond_outboard_ceiling;

#[derive(Clone, PartialEq, Eq)]
struct LocatorDeduplicationKey {
    scope: SwarmLocatorScope,
    object_root: MerkleRoot,
    addressing: SwarmLocatorPayloadView,
}

#[derive(Clone)]
struct RegisteredSwarmLocator {
    dedup_key: LocatorDeduplicationKey,
    product: SwarmLocatorProduct,
}

#[derive(Default)]
struct StagedSwarmObjectRecord {
    empty_root_leaf: Option<MerkleVerifiedSliceProduct>,
    staged_pieces: BTreeMap<PieceIndex, Vec<MerkleVerifiedSliceProduct>>,
    registered_locators: Vec<RegisteredSwarmLocator>,
}

#[derive(Default)]
struct SimulatedSwarmCatalogState {
    objects: BTreeMap<SimulatedSwarmObjectKey, StagedSwarmObjectRecord>,
}

pub(super) struct SwarmTargetStateSnapshot {
    pub(super) staged_in_swarm: bool,
    pub(super) staged_piece_count: u64,
    pub(super) complete_object_staged: bool,
    pub(super) registered_locators: Vec<SwarmLocatorProduct>,
}

pub(super) struct SwarmStagingProgress {
    pub(super) staged_piece_count: u64,
    pub(super) complete_object_staged: bool,
}

pub(super) enum SwarmAcquireEvaluation {
    Ready {
        active_locator: SwarmLocatorProduct,
        verified_payload: VerifiedPieceBatchPayload,
        verified_indices: Vec<PieceIndex>,
        verified_empty_root_leaf: bool,
    },
    MissingOrUnseeded {
        verified_prefix_indices: Vec<PieceIndex>,
        earliest_missing_piece_index: Option<PieceIndex>,
    },
    ValidationError(TransportDeclarationError),
}

/// Shared root-keyed in-memory simulated swarm medium backing standalone or multi-peer [`super::TransportPortSubstitute`] instances (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v4, EC-02@v4, BRANCH-SWARM-NEW-AND-CATALOG-SNAPSHOT
/// // Contract: TransportSimulatedSwarm::new initializes an empty shared catalog whose inspect_catalog snapshot reports zero staged objects and zero registered locators.
/// // Arrange: default TransportSimulatedSwarmConstructorParams, InspectSimulatedSwarmParams, and InspectSimulatedSwarmPayload.
/// // Act: construct TransportSimulatedSwarm::new and query inspect_catalog.
/// // Assert: staged_object_keys is empty and total_registered_locator_count equals 0.
/// use transport_port::port_substitute::{
///     InspectSimulatedSwarmParamsOverrides, InspectSimulatedSwarmPayloadOverrides,
///     TransportSimulatedSwarm, TransportSimulatedSwarmConstructorParamsOverrides,
///     build_inspect_simulated_swarm_params, build_inspect_simulated_swarm_payload,
///     build_transport_simulated_swarm_constructor_params,
/// };
///
/// // Arrange
/// let ctor_params = build_transport_simulated_swarm_constructor_params(
///     TransportSimulatedSwarmConstructorParamsOverrides,
/// );
/// let inspect_params =
///     build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides);
/// let inspect_payload =
///     build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides);
///
/// // Act
/// let swarm = TransportSimulatedSwarm::new(ctor_params);
/// let snapshot = swarm.inspect_catalog(inspect_params, inspect_payload);
///
/// // Assert
/// assert!(snapshot.staged_object_keys.is_empty());
/// assert_eq!(snapshot.total_registered_locator_count, 0);
/// ```
#[derive(Clone)]
pub struct TransportSimulatedSwarm {
    inner: Arc<Mutex<SimulatedSwarmCatalogState>>,
}

impl Debug for TransportSimulatedSwarm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let snapshot =
            self.inspect_catalog(InspectSimulatedSwarmParams, InspectSimulatedSwarmPayload);
        f.debug_struct("TransportSimulatedSwarm")
            .field("staged_object_count", &snapshot.staged_object_keys.len())
            .field(
                "total_registered_locator_count",
                &snapshot.total_registered_locator_count,
            )
            .finish()
    }
}

impl TransportSimulatedSwarm {
    /// Allocates an empty shared in-memory simulated swarm catalog.
    #[must_use]
    pub fn new(params: TransportSimulatedSwarmConstructorParams) -> Self {
        let _ = params;
        Self {
            inner: Arc::new(Mutex::new(SimulatedSwarmCatalogState::default())),
        }
    }

    /// Snapshots staged [`SimulatedSwarmObjectKey`] entries and cumulative registered locator count synchronously without holding any mutex across return.
    #[must_use]
    pub fn inspect_catalog(
        &self,
        params: InspectSimulatedSwarmParams,
        payload: InspectSimulatedSwarmPayload,
    ) -> SimulatedSwarmCatalogSnapshot {
        let _ = (params, payload);
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut staged_object_keys = BTreeSet::new();
        let mut total_registered_locator_count: usize = 0;
        for (key, record) in &guard.objects {
            staged_object_keys.insert(*key);
            total_registered_locator_count =
                total_registered_locator_count.saturating_add(record.registered_locators.len());
        }
        drop(guard);
        SimulatedSwarmCatalogSnapshot {
            staged_object_keys,
            total_registered_locator_count,
        }
    }

    pub(super) fn inspect_target(&self, target: &SwarmObjectTarget) -> SwarmTargetStateSnapshot {
        let object_key = SimulatedSwarmObjectKey::from_target(target);
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(record) = guard.objects.get(&object_key) else {
            return SwarmTargetStateSnapshot {
                staged_in_swarm: false,
                staged_piece_count: 0,
                complete_object_staged: false,
                registered_locators: Vec::new(),
            };
        };
        let (staged_piece_count, complete_object_staged) = if target.piece_count() == 0 {
            (0_u64, record.empty_root_leaf.is_some())
        } else {
            let count = u64::try_from(record.staged_pieces.len()).unwrap_or(u64::MAX);
            (count, count == target.piece_count())
        };
        let registered_locators = record
            .registered_locators
            .iter()
            .map(|entry| entry.product.clone())
            .collect();
        drop(guard);
        SwarmTargetStateSnapshot {
            staged_in_swarm: true,
            staged_piece_count,
            complete_object_staged,
            registered_locators,
        }
    }

    pub(super) fn stage_empty_root_leaf(
        &self,
        target: &SwarmObjectTarget,
        locators: &[SwarmLocatorProduct],
        root_leaf_slice: MerkleVerifiedSliceProduct,
    ) -> SwarmStagingProgress {
        let object_key = SimulatedSwarmObjectKey::from_target(target);
        let decoded_locators = decode_locator_entries(locators);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let record = guard.objects.entry(object_key).or_default();
        record.empty_root_leaf = Some(root_leaf_slice);
        merge_registered_locators(&mut record.registered_locators, decoded_locators);
        drop(guard);
        SwarmStagingProgress {
            staged_piece_count: 0_u64,
            complete_object_staged: true,
        }
    }

    pub(super) fn stage_pieces(
        &self,
        target: &SwarmObjectTarget,
        locators: &[SwarmLocatorProduct],
        pieces: &[VerifiedTransportPiece],
    ) -> SwarmStagingProgress {
        let object_key = SimulatedSwarmObjectKey::from_target(target);
        let decoded_locators = decode_locator_entries(locators);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let record = guard.objects.entry(object_key).or_default();
        for piece in pieces {
            record
                .staged_pieces
                .insert(piece.piece_index(), piece.verified_slices().to_vec());
        }
        merge_registered_locators(&mut record.registered_locators, decoded_locators);
        let staged_count = u64::try_from(record.staged_pieces.len()).unwrap_or(u64::MAX);
        let complete = staged_count == target.piece_count();
        drop(guard);
        SwarmStagingProgress {
            staged_piece_count: staged_count,
            complete_object_staged: complete,
        }
    }

    pub(super) fn verified_leading_prefix_for_disconnect(
        &self,
        target: &SwarmObjectTarget,
        locators: &[SwarmLocatorProduct],
        candidate_prefix: &[PieceIndex],
    ) -> Vec<PieceIndex> {
        if candidate_prefix.is_empty() {
            return Vec::new();
        }
        let object_key = SimulatedSwarmObjectKey::from_target(target);
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(record) = guard.objects.get(&object_key) else {
            return Vec::new();
        };
        if find_earliest_matching_locator(locators, &record.registered_locators).is_none() {
            return Vec::new();
        }
        let target_slice_form = target.form().merkle_verified_slice_form();
        let expected_root = target.decoded_root();
        let expected_total_bytes = target.total_byte_length();
        let mut verified = Vec::with_capacity(candidate_prefix.len());
        for &piece_index in candidate_prefix {
            let Some(stored_slices) = record.staged_pieces.get(&piece_index) else {
                break;
            };
            if verify_and_adapt_slices(
                stored_slices,
                target_slice_form,
                expected_root,
                expected_total_bytes,
            )
            .is_err()
            {
                break;
            }
            verified.push(piece_index);
        }
        drop(guard);
        verified
    }

    pub(super) fn evaluate_acquire(
        &self,
        target: &SwarmObjectTarget,
        locators: &[SwarmLocatorProduct],
        selection: &PieceAcquisitionSelection,
        has_candidate_peers: bool,
    ) -> SwarmAcquireEvaluation {
        let outboard_exceeds_in_memory_ceiling = target
            .form()
            .merkle_outboard_form()
            .scheme_id()
            .expected_outboard_byte_length(target.total_byte_length())
            .is_none();
        if outboard_exceeds_in_memory_ceiling
            && has_candidate_peers
            && let PieceAcquisitionSelection::MissingPieces { ref piece_indices } = *selection
        {
            match synthesize_streaming_pieces_beyond_outboard_ceiling(target, piece_indices) {
                Ok(synthesized_pieces) => {
                    let _ = self.stage_pieces(target, locators, &synthesized_pieces);
                }
                Err(err) => return SwarmAcquireEvaluation::ValidationError(err),
            }
        }

        let object_key = SimulatedSwarmObjectKey::from_target(target);
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(record) = guard.objects.get(&object_key) else {
            let earliest = match selection {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => None,
                PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                    piece_indices.first().copied()
                }
            };
            return SwarmAcquireEvaluation::MissingOrUnseeded {
                verified_prefix_indices: Vec::new(),
                earliest_missing_piece_index: earliest,
            };
        };
        let Some(active_locator) =
            find_earliest_matching_locator(locators, &record.registered_locators)
        else {
            let earliest = match selection {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => None,
                PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                    piece_indices.first().copied()
                }
            };
            return SwarmAcquireEvaluation::MissingOrUnseeded {
                verified_prefix_indices: Vec::new(),
                earliest_missing_piece_index: earliest,
            };
        };

        let target_slice_form = target.form().merkle_verified_slice_form();
        let expected_root = target.decoded_root();
        let expected_total_bytes = target.total_byte_length();

        match selection {
            PieceAcquisitionSelection::EmptyObjectRootLeaf => {
                let Some(ref stored_root_leaf) = record.empty_root_leaf else {
                    return SwarmAcquireEvaluation::MissingOrUnseeded {
                        verified_prefix_indices: Vec::new(),
                        earliest_missing_piece_index: None,
                    };
                };
                let adapted = verify_and_adapt_single_slice(
                    stored_root_leaf,
                    target_slice_form,
                    expected_root,
                    expected_total_bytes,
                );
                drop(guard);
                match adapted {
                    Ok(root_leaf_slice) => SwarmAcquireEvaluation::Ready {
                        active_locator,
                        verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                            root_leaf_slice,
                        },
                        verified_indices: Vec::new(),
                        verified_empty_root_leaf: true,
                    },
                    Err(err) => SwarmAcquireEvaluation::ValidationError(err),
                }
            }
            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                let mut raw_slices_per_piece: Vec<StoredPieceSlices> =
                    Vec::with_capacity(piece_indices.len());
                let mut missing_cursor: Option<PieceIndex> = None;
                for &piece_index in piece_indices {
                    if let Some(stored) = record.staged_pieces.get(&piece_index) {
                        raw_slices_per_piece.push(StoredPieceSlices {
                            piece_index,
                            stored_slices: stored.clone(),
                        });
                    } else {
                        missing_cursor = Some(piece_index);
                        break;
                    }
                }
                drop(guard);

                if let Some(earliest_missing) = missing_cursor {
                    let mut verified_prefix_indices =
                        Vec::with_capacity(raw_slices_per_piece.len());
                    for entry in &raw_slices_per_piece {
                        if verify_and_adapt_slices(
                            &entry.stored_slices,
                            target_slice_form,
                            expected_root,
                            expected_total_bytes,
                        )
                        .is_err()
                        {
                            return SwarmAcquireEvaluation::MissingOrUnseeded {
                                verified_prefix_indices,
                                earliest_missing_piece_index: Some(entry.piece_index),
                            };
                        }
                        verified_prefix_indices.push(entry.piece_index);
                    }
                    return SwarmAcquireEvaluation::MissingOrUnseeded {
                        verified_prefix_indices,
                        earliest_missing_piece_index: Some(earliest_missing),
                    };
                }

                match build_verified_pieces_from_stored(
                    target,
                    target_slice_form,
                    expected_root,
                    expected_total_bytes,
                    &raw_slices_per_piece,
                ) {
                    Ok(pieces) => {
                        let verified_indices = pieces
                            .iter()
                            .map(VerifiedTransportPiece::piece_index)
                            .collect();
                        SwarmAcquireEvaluation::Ready {
                            active_locator,
                            verified_payload: VerifiedPieceBatchPayload::Pieces { pieces },
                            verified_indices,
                            verified_empty_root_leaf: false,
                        }
                    }
                    Err(err) => SwarmAcquireEvaluation::ValidationError(err),
                }
            }
        }
    }
}

fn decode_locator_entries(locators: &[SwarmLocatorProduct]) -> Vec<RegisteredSwarmLocator> {
    let mut entries = Vec::with_capacity(locators.len());
    for locator in locators {
        if let Ok(decoded) = locator.decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator.form(),
        }) {
            entries.push(RegisteredSwarmLocator {
                dedup_key: LocatorDeduplicationKey {
                    scope: decoded.view.target.scope(),
                    object_root: *decoded.view.target.object_root(),
                    addressing: decoded.view.addressing,
                },
                product: locator.clone(),
            });
        }
    }
    entries
}

fn merge_registered_locators(
    existing: &mut Vec<RegisteredSwarmLocator>,
    incoming: Vec<RegisteredSwarmLocator>,
) {
    for candidate in incoming {
        let already_registered = existing.iter().any(|entry| {
            entry.dedup_key.scope == candidate.dedup_key.scope
                && entry.dedup_key.object_root.scheme_id()
                    == candidate.dedup_key.object_root.scheme_id()
                && bool::from(
                    entry
                        .dedup_key
                        .object_root
                        .as_bytes()
                        .ct_eq(candidate.dedup_key.object_root.as_bytes()),
                )
                && entry.dedup_key.addressing == candidate.dedup_key.addressing
        });
        if !already_registered {
            existing.push(candidate);
        }
    }
}

fn find_earliest_matching_locator(
    requested_locators: &[SwarmLocatorProduct],
    registered: &[RegisteredSwarmLocator],
) -> Option<SwarmLocatorProduct> {
    for req_loc in requested_locators {
        let Ok(decoded) = req_loc.decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: req_loc.form(),
        }) else {
            continue;
        };
        let req_scope = decoded.view.target.scope();
        let req_root = *decoded.view.target.object_root();
        let req_addressing = decoded.view.addressing;
        let matches_registered = registered.iter().any(|entry| {
            entry.dedup_key.scope == req_scope
                && entry.dedup_key.object_root.scheme_id() == req_root.scheme_id()
                && bool::from(
                    entry
                        .dedup_key
                        .object_root
                        .as_bytes()
                        .ct_eq(req_root.as_bytes()),
                )
                && entry.dedup_key.addressing == req_addressing
        });
        if matches_registered {
            return Some(req_loc.clone());
        }
    }
    None
}

fn verify_and_adapt_single_slice(
    stored_slice: &MerkleVerifiedSliceProduct,
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
) -> InternalVerifiedSliceReturn {
    let decoded = stored_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: stored_slice.form(),
        })
        .map_err(TransportDeclarationError::MerkleCommitment)?;
    let roots_match = decoded.view.root.scheme_id() == expected_root.scheme_id()
        && bool::from(decoded.view.root.as_bytes().ct_eq(expected_root.as_bytes()));
    if !roots_match || decoded.view.total_byte_length != expected_total_bytes {
        return Err(
            TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes,
                actual_total_bytes: decoded.view.total_byte_length,
            },
        );
    }
    if stored_slice.form() == target_slice_form {
        Ok(stored_slice.clone())
    } else {
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: target_slice_form,
            view: decoded.view,
        })
        .map_err(TransportDeclarationError::MerkleCommitment)
    }
}

fn verify_and_adapt_slices(
    stored_slices: &[MerkleVerifiedSliceProduct],
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
) -> InternalVerifiedSlicesReturn {
    let mut adapted = Vec::with_capacity(stored_slices.len());
    for slice in stored_slices {
        adapted.push(verify_and_adapt_single_slice(
            slice,
            target_slice_form,
            expected_root,
            expected_total_bytes,
        )?);
    }
    Ok(adapted)
}

fn build_verified_pieces_from_stored(
    target: &SwarmObjectTarget,
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
    raw_slices_per_piece: &[StoredPieceSlices],
) -> InternalVerifiedPiecesReturn {
    let mut pieces = Vec::with_capacity(raw_slices_per_piece.len());
    for entry in raw_slices_per_piece {
        let verified_slices = verify_and_adapt_slices(
            &entry.stored_slices,
            target_slice_form,
            expected_root,
            expected_total_bytes,
        )?;
        pieces.push(VerifiedTransportPiece::try_new(
            VerifiedTransportPieceConstructorParams {
                expected_target_form: target.form(),
                target: target.clone(),
                piece_index: entry.piece_index,
                verified_slices,
            },
        )?);
    }
    Ok(pieces)
}
