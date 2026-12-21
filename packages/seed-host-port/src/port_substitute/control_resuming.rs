//! Resuming-transfer staging, virtual-clock control, reconciliation wiring, and snapshot projection methods on [`super::SeedHostPortSubstitute`].

use std::collections::BTreeMap;
use std::sync::Arc;

use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, InspectSubstituteSnapshotParams,
    InspectSubstituteSnapshotPayload,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{DecodeMerkleRootParams, MerkleRoot, MerkleRootView};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams, SeedHostCustodyState,
    SeedHostDeclarationError, SeedHostEvictionPolicy, SeedHostHoldingKind, SeedHostHoldingRecord,
    SeedHostHoldingRecordConstructorParams, SeedHostQuotaAdditionParams, VoluntaryHoldingPolicy,
};
use crate::reconcile::{
    SeedHostReconcileDeps, SeedHostReconcileParams, SeedHostReconcileRegisteredMember,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceSeedHostClockParams, AdvanceSeedHostClockPayload, AdvanceSeedHostClockReturn,
    BuildSubstituteReconcileDepsParams, BuildSubstituteReconcileDepsPayload,
    BuildSubstituteReconcileParams, BuildSubstituteReconcilePayload, InspectSeedHostSnapshotParams,
    InspectSeedHostSnapshotPayload, SeedHostPortSubstitute, SeedHostSubstituteControlError,
    SeedHostSubstituteSnapshot, StageResumingTransferParams, StageResumingTransferPayload,
    StageResumingTransferReturn,
};
use super::interface_substitute::{StoredHoldingBaseline, StoredHoldingEntry};
use super::setup_and_control::build_public_multi_use_outcome_form;

fn extract_root_from_view(view: MerkleRootView) -> Result<MerkleRoot, SeedHostDeclarationError> {
    match view {
        MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::ClaimSet { root } => Ok(root),
        MerkleRootView::PlaintextAbsent => {
            Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole {
                role: protocol_products::merkle_commitment::MerkleObjectRole::Plaintext,
            })
        }
    }
}

impl SeedHostPortSubstitute {
    /// Stages an incomplete unauthenticated [`SeedHostCustodyState::ResumingTransfer`] holding excluded from `InspectArchive` and refused by `ChallengeCustody` and `FinalizeCustody`.
    pub fn stage_resuming_transfer(
        &self,
        params: StageResumingTransferParams,
        payload: StageResumingTransferPayload,
    ) -> StageResumingTransferReturn {
        let scope = self.declaration.authority_scope();
        if !scope.admitted_object_roles().contains(&params.object_role) {
            return Err(
                SeedHostSubstituteControlError::ObjectRoleOutsideAuthorityScope {
                    object_role: params.object_role,
                },
            );
        }
        if !scope
            .admitted_holding_kinds()
            .contains(&params.holding_kind)
        {
            return Err(
                SeedHostSubstituteControlError::HoldingKindOutsideAuthorityScope {
                    holding_kind: params.holding_kind,
                },
            );
        }

        let decoded_root_view = payload
            .object_root
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: payload.object_root.form(),
            })
            .map_err(|err| {
                SeedHostSubstituteControlError::Declaration(
                    SeedHostDeclarationError::MerkleCommitment(err),
                )
            })?;
        let decoded_root = extract_root_from_view(decoded_root_view.view)
            .map_err(SeedHostSubstituteControlError::Declaration)?;
        if !scope
            .admitted_commitment_schemes()
            .contains(&decoded_root.scheme_id())
        {
            return Err(
                SeedHostSubstituteControlError::CommitmentSchemeOutsideAuthorityScope {
                    scheme_id: decoded_root.scheme_id(),
                },
            );
        }

        if let Some(dep) = &payload.deployment_id {
            let _ = dep
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep.form_descriptor(),
                })
                .map_err(|err| {
                    SeedHostSubstituteControlError::Declaration(
                        SeedHostDeclarationError::DeploymentIdentity(err),
                    )
                })?;
        }
        if let Some(psd) = &payload.parameter_set_digest {
            let _ = psd
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: psd.form_descriptor(),
                })
                .map_err(|err| {
                    SeedHostSubstituteControlError::Declaration(
                        SeedHostDeclarationError::DeploymentIdentity(err),
                    )
                })?;
        }
        if let Some(geom) = &payload.piece_geometry {
            let decoded_geom = geom
                .decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: geom.form(),
                })
                .map_err(|err| {
                    SeedHostSubstituteControlError::Declaration(
                        SeedHostDeclarationError::PieceGeometry(err),
                    )
                })?;
            if decoded_geom.geometry.addressable_extent().total_bytes()
                != u128::from(params.total_byte_length)
            {
                return Err(SeedHostSubstituteControlError::Declaration(
                    SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                        geometry_total_bytes: decoded_geom
                            .geometry
                            .addressable_extent()
                            .total_bytes(),
                        merkle_total_bytes: params.total_byte_length,
                    },
                ));
            }
        }
        for loc in &payload.locators {
            let _ = loc
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: loc.form(),
                })
                .map_err(|err| {
                    SeedHostSubstituteControlError::Declaration(
                        SeedHostDeclarationError::SwarmLocators(err),
                    )
                })?;
        }

        let record = SeedHostHoldingRecord::try_new(SeedHostHoldingRecordConstructorParams {
            object_role: params.object_role,
            object_root: payload.object_root,
            deployment_id: payload.deployment_id.clone(),
            parameter_set_digest: payload.parameter_set_digest.clone(),
            piece_geometry: payload.piece_geometry.clone(),
            total_byte_length: params.total_byte_length,
            holding_kind: params.holding_kind,
            seeding_directive: params.seeding_directive,
            custody_state: SeedHostCustodyState::ResumingTransfer,
            audit_status: None,
            locators: payload.locators.clone(),
        })
        .map_err(SeedHostSubstituteControlError::Declaration)?;

        let mut guard = lock_state(&self.shared_state);
        let key = (params.object_role, decoded_root);
        let collides = guard.holdings.contains_key(&key)
            || guard
                .holdings
                .keys()
                .any(|&(_, existing_root)| existing_root == decoded_root);
        if collides {
            return Err(
                SeedHostSubstituteControlError::HoldingAlreadyPresentForResumingStage {
                    object_role: params.object_role,
                    target_root: decoded_root,
                },
            );
        }

        let current_total_bytes = guard.obligated_bytes.saturating_add(guard.voluntary_bytes);
        let max_quota = scope.max_capacity_quota();
        let admitted = max_quota
            .admits_additional_bytes(SeedHostQuotaAdditionParams {
                current_total_bytes,
                additional_bytes: params.total_byte_length,
            })
            .unwrap_or(false);
        if !admitted {
            return Err(
                SeedHostSubstituteControlError::ResumingTransferExceedsAuthorityQuota {
                    max_capacity_quota: max_quota,
                    current_total_bytes,
                    additional_bytes: params.total_byte_length,
                },
            );
        }

        match params.holding_kind {
            SeedHostHoldingKind::Obligated => {
                let Some(next_bytes) = guard.obligated_bytes.checked_add(params.total_byte_length)
                else {
                    return Err(
                        SeedHostSubstituteControlError::ResumingTransferExceedsAuthorityQuota {
                            max_capacity_quota: max_quota,
                            current_total_bytes,
                            additional_bytes: params.total_byte_length,
                        },
                    );
                };
                guard.obligated_bytes = next_bytes;
                guard.obligated_object_count = guard.obligated_object_count.saturating_add(1_u64);
            }
            SeedHostHoldingKind::Voluntary => {
                let Some(next_bytes) = guard.voluntary_bytes.checked_add(params.total_byte_length)
                else {
                    return Err(
                        SeedHostSubstituteControlError::ResumingTransferExceedsAuthorityQuota {
                            max_capacity_quota: max_quota,
                            current_total_bytes,
                            additional_bytes: params.total_byte_length,
                        },
                    );
                };
                guard.voluntary_bytes = next_bytes;
                guard.voluntary_object_count = guard.voluntary_object_count.saturating_add(1_u64);
            }
        }

        let baseline = StoredHoldingBaseline {
            object_role: params.object_role,
            root: decoded_root,
            deployment_id: payload.deployment_id,
            parameter_set_digest: payload.parameter_set_digest,
            piece_geometry: payload.piece_geometry,
            total_byte_length: params.total_byte_length,
            holding_kind: params.holding_kind,
            seeding_directive: params.seeding_directive,
            custody_state: SeedHostCustodyState::ResumingTransfer,
            audit_status: None,
            locators: payload.locators,
            object_bytes: None,
            lru_sequence: guard.lru_sequence,
        };
        guard.holdings.insert(
            key,
            StoredHoldingEntry {
                active: baseline,
                committed_baseline: None,
                pending_provisional_eviction: false,
            },
        );
        Ok(record)
    }

    /// Advances the shared deterministic virtual clock via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceSeedHostClockParams,
        _payload: AdvanceSeedHostClockPayload,
    ) -> AdvanceSeedHostClockReturn {
        self.backing_store
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload,
            )
            .map_err(SeedHostSubstituteControlError::IdempotencyStoreControl)
    }

    /// Wires [`SeedHostReconcileDeps`] pairing this substitute handle with its backing [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`].
    #[must_use]
    pub fn reconcile_dependencies(
        &self,
        _params: BuildSubstituteReconcileDepsParams,
        _payload: BuildSubstituteReconcileDepsPayload,
    ) -> SeedHostReconcileDeps {
        let store_member = IdempotencyStoreRegisteredMember {
            declaration: self.store_declaration.clone(),
            port: Arc::new(self.backing_store.clone()),
        };
        let seed_host_member = SeedHostReconcileRegisteredMember {
            declaration: self.declaration.clone(),
            port: Arc::new(self.clone()),
        };
        SeedHostReconcileDeps {
            idempotency_store: IdempotencyStoreCallDeps {
                members: BTreeMap::from([(self.store_declaration.identifier(), store_member)]),
            },
            seed_hosts: BTreeMap::from([(self.declaration.member_id(), seed_host_member)]),
        }
    }

    /// Wires [`SeedHostReconcileParams`] pairing `params.seed_host_plan_params` with the substitute's store plan and `PublicMultiUse` outcome form.
    #[must_use]
    pub fn reconcile_parameters(
        &self,
        params: BuildSubstituteReconcileParams,
        _payload: BuildSubstituteReconcilePayload,
    ) -> SeedHostReconcileParams {
        SeedHostReconcileParams {
            seed_host_identifier: self.declaration.member_id(),
            seed_host_plan_params: params.seed_host_plan_params,
            store_identifier: self.store_declaration.identifier(),
            store_plan_params: self.store_plan_params.clone(),
            expected_outcome_form: build_public_multi_use_outcome_form(),
        }
    }

    /// Projects a secret-free diagnostic snapshot without nesting locks (reading the backing store snapshot before acquiring the seed-host mutex).
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectSeedHostSnapshotParams,
        _payload: InspectSeedHostSnapshotPayload,
    ) -> SeedHostSubstituteSnapshot {
        let idempotency_store_snapshot = self.backing_store.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: Some(self.store_plan_params.namespace().clone()),
            },
            InspectSubstituteSnapshotPayload,
        );
        let guard = lock_state(&self.shared_state);
        let mut total_holding_count = 0_usize;
        let mut archive_visible_holding_count = 0_usize;
        let mut provisional_holding_count = 0_usize;
        let mut resuming_transfer_count = 0_usize;

        for ((role, _), entry) in &guard.holdings {
            if let Some(filter) = params.role_filter
                && *role != filter
            {
                continue;
            }
            total_holding_count = total_holding_count.saturating_add(1_usize);
            let state = entry.active.custody_state;
            if state.is_visible_in_archive() {
                archive_visible_holding_count =
                    archive_visible_holding_count.saturating_add(1_usize);
            }
            match state {
                SeedHostCustodyState::Provisional => {
                    provisional_holding_count = provisional_holding_count.saturating_add(1_usize);
                }
                SeedHostCustodyState::ResumingTransfer => {
                    resuming_transfer_count = resuming_transfer_count.saturating_add(1_usize);
                }
                SeedHostCustodyState::VerifiedSeeding | SeedHostCustodyState::VerifiedPaused => {}
            }
        }

        let total_held_bytes = guard.obligated_bytes.saturating_add(guard.voluntary_bytes);
        let capacity_snapshot =
            SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
                capacity_quota: self.declaration.authority_scope().max_capacity_quota(),
                eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
                voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
                obligated_bytes: guard.obligated_bytes,
                voluntary_bytes: guard.voluntary_bytes,
                total_held_bytes,
                obligated_object_count: guard.obligated_object_count,
                voluntary_object_count: guard.voluntary_object_count,
            })
            .unwrap_or_else(|_| {
                crate::declaration::build_seed_host_capacity_snapshot(Default::default())
            });

        SeedHostSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            default_challenge_mode: guard.default_challenge_mode,
            current_unix_millis: idempotency_store_snapshot.current_unix_millis,
            lru_sequence: guard.lru_sequence,
            capacity_snapshot,
            total_holding_count,
            archive_visible_holding_count,
            provisional_holding_count,
            resuming_transfer_count,
            pending_in_flight_stage_count: guard.pending_stages.len(),
            idempotency_store_snapshot,
        }
    }
}
