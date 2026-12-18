//! Stateful in-test [`super::ISeedHostContractHarness`] and `ISeedHostPort` ([`crate::port`]) test double supporting both full contract conformance and targeted fault injection for [`super::run_seed_host_producer_contract`] and [`super::run_seed_host_consumer_contract`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRoot, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostDeclaration,
    SeedHostDeclarationError, SeedHostHoldingKind, SeedHostHoldingRecord,
    SeedHostHoldingRecordConstructorParams, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutput, SeedHostPlanParams,
    SeedHostSingleUseTicket,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal, SeedHostSlotBoundary,
};
use crate::port::{ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload};

use super::interface::StoredHoldingKey;
use super::mock_samples::select_swarm_locator_form;
use super::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
    SeedHostContractError, SeedHostMemberHandle, SpawnHarnessMemberFuture,
    SpawnHarnessMemberParams, SpawnHarnessMemberPayload, build_structural_seed_host_merkle_fixture,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum HarnessFaultMode {
    None,
    FailSpawnMember,
    RefuseAllPortCalls,
    EmitMismatchedOutputOperation,
    AcceptAllWithoutValidation,
    ReturnPreEffectFailureOnRefusal,
    DropSingleUseTicketOnRefusal,
}

impl HarnessFaultMode {
    pub(super) const ALL: [Self; 7] = [
        Self::None,
        Self::FailSpawnMember,
        Self::RefuseAllPortCalls,
        Self::EmitMismatchedOutputOperation,
        Self::AcceptAllWithoutValidation,
        Self::ReturnPreEffectFailureOnRefusal,
        Self::DropSingleUseTicketOnRefusal,
    ];
}

#[derive(Clone)]
pub(super) struct StoredHolding {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) object_bytes: Vec<u8>,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) custody_state: SeedHostCustodyState,
    pub(super) audit_status: Option<SeedHostCustodyAuditStatus>,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

#[derive(Default)]
pub(super) struct ReferencePortState {
    pub(super) settled_stages: BTreeMap<StageIdempotencyKey, SeedHostOutput>,
    pub(super) holdings: BTreeMap<StoredHoldingKey, StoredHolding>,
}

pub(super) struct ReferenceSeedHostHarness {
    declaration: SeedHostDeclaration,
    fault_mode: HarnessFaultMode,
    spawn_calls: AtomicUsize,
}

impl ReferenceSeedHostHarness {
    pub(super) fn new(declaration: SeedHostDeclaration, fault_mode: HarnessFaultMode) -> Self {
        Self {
            declaration,
            fault_mode,
            spawn_calls: AtomicUsize::new(0),
        }
    }

    pub(super) fn spawn_count(&self) -> usize {
        self.spawn_calls.load(Ordering::SeqCst)
    }
}

impl ISeedHostContractHarness for ReferenceSeedHostHarness {
    fn read_declaration(
        &self,
        _params: ReadHarnessDeclarationParams,
        _payload: ReadHarnessDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    fn spawn_member<'a>(
        &'a self,
        params: SpawnHarnessMemberParams,
        _payload: SpawnHarnessMemberPayload,
    ) -> SpawnHarnessMemberFuture<'a> {
        self.spawn_calls.fetch_add(1, Ordering::SeqCst);
        let fault_mode = self.fault_mode;
        Box::pin(async move {
            if fault_mode == HarnessFaultMode::FailSpawnMember {
                return Err(SeedHostContractError::HarnessSetup {
                    detail: String::from("injected spawn_member failure"),
                });
            }
            let handle: SeedHostMemberHandle = Arc::new(ReferenceStatefulSeedHostPort {
                declaration: params.declaration,
                fault_mode,
                state: Mutex::new(ReferencePortState::default()),
            });
            Ok(handle)
        })
    }

    fn materialize_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(async move { build_structural_seed_host_merkle_fixture(params, payload) })
    }
}

struct ReferenceStatefulSeedHostPort {
    declaration: SeedHostDeclaration,
    fault_mode: HarnessFaultMode,
    state: Mutex<ReferencePortState>,
}

fn format_hex_magnet(btih: [u8; BTIH_V1_BYTE_LENGTH]) -> String {
    let mut magnet = String::from(MAGNET_BTIH_PREFIX);
    for byte in btih {
        let hi = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
        let lo = char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0');
        magnet.push(hi);
        magnet.push(lo);
    }
    magnet
}

pub(super) fn encode_holding_record(
    stored: &StoredHolding,
    merkle_codec_kind: MerkleCodecKind,
    swarm_codec_kind: SwarmCodecKind,
    emitted_locator_kind: SwarmLocatorKind,
) -> Result<SeedHostHoldingRecord, SeedHostDeclarationError> {
    let scheme_id = stored.root.scheme_id();
    let (root_form, root_view) = match stored.object_role {
        SeedHostObjectRole::Ciphertext => (
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind: merkle_codec_kind,
            },
            MerkleRootView::Ciphertext {
                scheme_id,
                root: stored.root,
            },
        ),
        SeedHostObjectRole::Sidecar => (
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind: merkle_codec_kind,
            },
            MerkleRootView::Sidecar {
                scheme_id,
                root: stored.root,
            },
        ),
    };
    let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form,
        view: root_view,
    })
    .map_err(SeedHostDeclarationError::MerkleCommitment)?;

    let scope = match stored.object_role {
        SeedHostObjectRole::Ciphertext => {
            if stored.deployment_id.is_some() {
                SwarmLocatorScope::DeploymentCiphertext
            } else {
                SwarmLocatorScope::RootOnly
            }
        }
        SeedHostObjectRole::Sidecar => {
            if stored.deployment_id.is_some() && stored.parameter_set_digest.is_some() {
                SwarmLocatorScope::DeploymentSidecar
            } else {
                SwarmLocatorScope::RootOnly
            }
        }
    };
    let loc_form =
        select_swarm_locator_form(emitted_locator_kind, scope, scheme_id, swarm_codec_kind);
    let target = match scope {
        SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly {
            object_root: stored.root,
        },
        SwarmLocatorScope::DeploymentCiphertext => SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id: stored.deployment_id.clone().expect("deployment_id present"),
            object_root: stored.root,
        },
        SwarmLocatorScope::DeploymentSidecar => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: stored.deployment_id.clone().expect("deployment_id present"),
            parameter_set_digest: stored
                .parameter_set_digest
                .clone()
                .expect("parameter_set_digest present"),
            object_root: stored.root,
        },
    };
    let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    btih.copy_from_slice(&stored.root.as_bytes()[..BTIH_V1_BYTE_LENGTH]);
    if btih == [0_u8; BTIH_V1_BYTE_LENGTH] {
        btih[0] = 1_u8;
    }
    let addressing = match emitted_locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format_hex_magnet(btih),
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };
    let emitted_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: loc_form,
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(SeedHostDeclarationError::SwarmLocators)?;
    let locators = if stored.locators.is_empty() {
        Vec::new()
    } else {
        vec![emitted_locator]
    };

    SeedHostHoldingRecord::try_new(SeedHostHoldingRecordConstructorParams {
        object_role: stored.object_role,
        object_root,
        deployment_id: stored.deployment_id.clone(),
        parameter_set_digest: stored.parameter_set_digest.clone(),
        piece_geometry: stored.piece_geometry.clone(),
        total_byte_length: stored.total_byte_length,
        holding_kind: stored.holding_kind,
        seeding_directive: stored.seeding_directive,
        custody_state: stored.custody_state,
        audit_status: stored.audit_status,
        locators,
    })
}

pub(super) fn compute_snapshot(
    state: &ReferencePortState,
    plan_params: &SeedHostPlanParams,
) -> Result<SeedHostCapacitySnapshot, SeedHostDeclarationError> {
    let mut obligated_bytes = 0_u64;
    let mut voluntary_bytes = 0_u64;
    let mut obligated_object_count = 0_u64;
    let mut voluntary_object_count = 0_u64;
    for stored in state.holdings.values() {
        match stored.holding_kind {
            SeedHostHoldingKind::Obligated => {
                obligated_bytes = obligated_bytes.saturating_add(stored.total_byte_length);
                obligated_object_count = obligated_object_count.saturating_add(1);
            }
            SeedHostHoldingKind::Voluntary => {
                voluntary_bytes = voluntary_bytes.saturating_add(stored.total_byte_length);
                voluntary_object_count = voluntary_object_count.saturating_add(1);
            }
        }
    }
    let total_held_bytes = obligated_bytes.saturating_add(voluntary_bytes);
    SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
        capacity_quota: plan_params.capacity_quota(),
        eviction_policy: plan_params.eviction_policy(),
        voluntary_policy: plan_params.voluntary_policy(),
        obligated_bytes,
        voluntary_bytes,
        total_held_bytes,
        obligated_object_count,
        voluntary_object_count,
    })
}

pub(super) fn map_refusal_with_fault(
    fault_mode: HarnessFaultMode,
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    slot: Option<SeedHostSlotBoundary>,
    boundary_error: Option<SeedHostBoundaryError>,
    composition_refusal: Option<SeedHostCompositionRefusal>,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    let preserved_ticket = if fault_mode == HarnessFaultMode::DropSingleUseTicketOnRefusal {
        None
    } else {
        ticket
    };
    let disp = if fault_mode == HarnessFaultMode::ReturnPreEffectFailureOnRefusal {
        SeedHostPreEffectDisposition::PreEffectFailure
    } else {
        SeedHostPreEffectDisposition::ValueRefusal
    };
    if disp == SeedHostPreEffectDisposition::ValueRefusal
        && let Some(comp) = composition_refusal
    {
        let refusal = match comp {
            SeedHostCompositionRefusal::OperationNotAdmittedByScope { operation: op, .. }
            | SeedHostCompositionRefusal::FinalityModeNotAdmitted { operation: op, .. }
            | SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                operation: op,
                ..
            }
            | SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                operation: op,
                ..
            }
            | SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                operation: op, ..
            } => SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                operation: op,
                object_role: None,
                holding_kind: None,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { object_role, .. } => {
                SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: Some(object_role),
                    holding_kind: None,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                }
            }
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { holding_kind, .. } => {
                SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: None,
                    holding_kind: Some(holding_kind),
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                }
            }
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                commitment_scheme_id,
                ..
            } => SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                operation,
                object_role: None,
                holding_kind: None,
                scheme_id: commitment_scheme_id,
            },
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { .. } => {
                SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: None,
                    holding_kind: None,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                }
            }
            SeedHostCompositionRefusal::UnsupportedMerkleCodec { .. }
            | SeedHostCompositionRefusal::UnsupportedSwarmCodec { .. }
            | SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { .. }
            | SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { .. }
            | SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { .. }
            | SeedHostCompositionRefusal::Declaration(_) => {
                SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                }
            }
        };
        return SeedHostError::new(SeedHostErrorParams {
            operation: Some(operation),
            cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal,
                unconsumed_single_use_ticket: preserved_ticket,
            },
        });
    }
    let source = boundary_error.unwrap_or(SeedHostBoundaryError::Declaration(
        SeedHostDeclarationError::ZeroDeduplicationIdentity,
    ));
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(member_id),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot,
                source: Box::new(source),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: disp,
                unconsumed_single_use_ticket: preserved_ticket,
            },
        },
    })
}

impl ISeedHostPort for ReferenceStatefulSeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        let outcome = super::test_contract_harness_ops::execute_reference_port_call(
            &self.declaration,
            self.fault_mode,
            &self.state,
            params,
            payload,
        );
        Box::pin(async move { outcome })
    }
}
