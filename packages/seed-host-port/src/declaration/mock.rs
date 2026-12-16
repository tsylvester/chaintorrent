//! Reusable `test-support` builders for [`super`] operation requests, input and invocation envelopes, fingerprinting/deduplication parameters, and archive outputs.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParamsOverrides, MerkleVerifiedSliceProduct,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    PieceGeometryProduct, PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

pub use super::mock_declarations::{
    SeedHostDeclarationConstructorParamsOverrides, SeedHostDeclarationOverrides,
    SeedHostFinalityDeclarationConstructorParamsOverrides, SeedHostFinalityDeclarationOverrides,
    SeedHostOutputFormConstructorParamsOverrides, SeedHostOutputFormOverrides,
    build_seed_host_declaration, build_seed_host_declaration_constructor_params,
    build_seed_host_finality_declaration, build_seed_host_finality_declaration_constructor_params,
    build_seed_host_output_form, build_seed_host_output_form_constructor_params,
};
pub use super::mock_forms::{
    SeedHostAuthorityScopeConstructorParamsOverrides, SeedHostAuthorityScopeOverrides,
    SeedHostCapacityQuotaConstructorParamsOverrides, SeedHostCapacityQuotaOverrides,
    SeedHostInputFormConstructorParamsOverrides, SeedHostInputFormOverrides,
    SeedHostPlanParamsConstructorParamsOverrides, SeedHostPlanParamsOverrides,
    SeedHostQuotaAdditionParamsOverrides, SeedHostSlotInheritanceOverrides,
    build_seed_host_authority_scope, build_seed_host_authority_scope_constructor_params,
    build_seed_host_capacity_quota, build_seed_host_capacity_quota_constructor_params,
    build_seed_host_input_form, build_seed_host_input_form_constructor_params,
    build_seed_host_plan_params, build_seed_host_plan_params_constructor_params,
    build_seed_host_quota_addition_params, build_seed_host_slot_inheritance,
};
pub use super::mock_io::{
    SeedHostChallengeCustodyRequestConstructorParamsOverrides,
    SeedHostChallengeCustodyRequestOverrides, SeedHostDeduplicationParamsOverrides,
    SeedHostFingerprintParamsOverrides, SeedHostInputConstructorParamsOverrides,
    SeedHostInputOverrides, SeedHostInspectArchiveRequestConstructorParamsOverrides,
    SeedHostInspectArchiveRequestOverrides, SeedHostInvocationEnvelopeOverrides,
    SeedHostOutputConstructorParamsOverrides, SeedHostOutputOverrides,
    build_seed_host_challenge_custody_request,
    build_seed_host_challenge_custody_request_constructor_params,
    build_seed_host_deduplication_params, build_seed_host_fingerprint_params,
    build_seed_host_input, build_seed_host_input_constructor_params,
    build_seed_host_inspect_archive_request,
    build_seed_host_inspect_archive_request_constructor_params,
    build_seed_host_invocation_envelope, build_seed_host_output,
    build_seed_host_output_constructor_params,
};
pub use super::mock_records::{
    SeedHostCapacitySnapshotConstructorParamsOverrides, SeedHostCapacitySnapshotOverrides,
    SeedHostDeduplicationIdentityConstructorParamsOverrides,
    SeedHostDeduplicationIdentityOverrides, SeedHostHoldingRecordConstructorParamsOverrides,
    SeedHostHoldingRecordOverrides, build_seed_host_capacity_snapshot,
    build_seed_host_capacity_snapshot_constructor_params, build_seed_host_deduplication_identity,
    build_seed_host_deduplication_identity_constructor_params, build_seed_host_holding_record,
    build_seed_host_holding_record_constructor_params,
};
pub use super::mock_tickets_and_records::{
    SeedHostCommittedTicketOverrides, SeedHostMoveRecoveryErrorOverrides,
    SeedHostMoveRecoveryPartsOverrides, SeedHostSingleUseTicketConstructorParamsOverrides,
    SeedHostSingleUseTicketErrorOverrides, SeedHostSingleUseTicketOverrides,
    SeedHostTicketCommitErrorOverrides, SeedHostTicketDigestParamsOverrides,
    build_seed_host_committed_ticket, build_seed_host_move_recovery_error,
    build_seed_host_move_recovery_parts, build_seed_host_single_use_ticket,
    build_seed_host_single_use_ticket_constructor_params, build_seed_host_single_use_ticket_error,
    build_seed_host_ticket_commit_error, build_seed_host_ticket_digest_params,
};

use super::interface::{
    ObjectSeedingDirective, SeedHostEvictVoluntaryRequest,
    SeedHostEvictVoluntaryRequestConstructorParams, SeedHostHoldingKind, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostPinCustodyRequest, SeedHostPinCustodyRequestConstructorParams,
    SeedHostSettlementRequest, SeedHostSettlementRequestConstructorParams, SeedHostSingleUseTicket,
    SeedHostUpdatePolicyRequest, SeedHostUpdatePolicyRequestConstructorParams,
};
use super::mock_forms::DEFAULT_CIPHERTEXT_ROOT_FORM;
use super::mock_records::DEFAULT_HOLDING_TOTAL_BYTES;

pub(super) fn default_root_for_role(
    role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
) -> MerkleRootProduct {
    let form = match role {
        SeedHostObjectRole::Ciphertext => MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        SeedHostObjectRole::Sidecar => MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        },
    };
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form),
        view: None,
    })
}

pub(super) fn default_locator_for_role_and_binding(
    role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
    has_deployment_id: bool,
) -> SwarmLocatorProduct {
    let form = match (role, has_deployment_id) {
        (SeedHostObjectRole::Ciphertext, false) => SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        (SeedHostObjectRole::Ciphertext, true) => {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind: SwarmCodecKind::FieldFrame,
            }
        }
        (SeedHostObjectRole::Sidecar, true) => SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        (SeedHostObjectRole::Sidecar, false) => SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    };
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(form),
        view: None,
    })
}

/// Optional field overrides for [`build_seed_host_pin_custody_request_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostPinCustodyRequestConstructorParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `outboard`.
    pub outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement `verified_slices`.
    pub verified_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostPinCustodyRequestConstructorParams`] aligned across role, geometry, outboard, and locators.
#[must_use]
pub fn build_seed_host_pin_custody_request_constructor_params(
    overrides: SeedHostPinCustodyRequestConstructorParamsOverrides,
) -> SeedHostPinCustodyRequestConstructorParams {
    let object_role = overrides
        .object_role
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let target_root = overrides.target_root.unwrap_or_else(|| {
        default_root_for_role(
            object_role,
            CommitmentSchemeId::CtMerkle512_4kV1,
            MerkleCodecKind::FieldFrame,
        )
    });
    let scheme_id = target_root
        .form()
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let single_use_ticket = overrides.single_use_ticket.unwrap_or(None);
    let ticket_has_dep = single_use_ticket.as_ref().is_some_and(|t| {
        t.single_use_form_descriptor().public_material_kind()
            == Some(PublicSingleUseMaterialKind::DeploymentId)
    });
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| match object_role {
            SeedHostObjectRole::Ciphertext => None,
            SeedHostObjectRole::Sidecar if !ticket_has_dep => Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            )),
            SeedHostObjectRole::Sidecar => None,
        });
    let parameter_set_digest =
        overrides
            .parameter_set_digest
            .unwrap_or_else(|| match object_role {
                SeedHostObjectRole::Ciphertext => None,
                SeedHostObjectRole::Sidecar => Some(build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                )),
            });
    let piece_geometry = overrides
        .piece_geometry
        .unwrap_or_else(|| match object_role {
            SeedHostObjectRole::Ciphertext => Some(build_piece_geometry_product(
                PieceGeometryProductOverrides::default(),
            )),
            SeedHostObjectRole::Sidecar => None,
        });
    let outboard = overrides.outboard.unwrap_or_else(|| {
        let outboard_form = match object_role {
            SeedHostObjectRole::Ciphertext => MerkleOutboardForm::Ciphertext {
                scheme_id,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            SeedHostObjectRole::Sidecar => MerkleOutboardForm::Sidecar {
                scheme_id,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        };
        let view = build_merkle_outboard_view(MerkleOutboardViewOverrides {
            scheme_id: Some(scheme_id),
            disclosure_mode: Some(None),
            root: None,
            total_byte_length: Some(DEFAULT_HOLDING_TOTAL_BYTES),
            outboard_bytes: None,
        });
        Some(build_merkle_outboard_product(
            MerkleOutboardProductConstructorParamsOverrides {
                form: Some(outboard_form),
                view: Some(view),
            },
        ))
    });
    let has_dep = deployment_id.is_some() || ticket_has_dep;
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![default_locator_for_role_and_binding(
            object_role,
            scheme_id,
            has_dep,
        )]
    });
    SeedHostPinCustodyRequestConstructorParams {
        object_role,
        target_root,
        deployment_id,
        parameter_set_digest,
        piece_geometry,
        outboard,
        verified_slices: overrides.verified_slices.unwrap_or_default(),
        holding_kind: overrides
            .holding_kind
            .unwrap_or(SeedHostHoldingKind::Obligated),
        seeding_directive: overrides
            .seeding_directive
            .unwrap_or(ObjectSeedingDirective::Seed),
        locators,
        single_use_ticket,
    }
}

/// Optional field overrides for [`build_seed_host_pin_custody_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostPinCustodyRequestOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `outboard`.
    pub outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement `verified_slices`.
    pub verified_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostPinCustodyRequest`] via [`SeedHostPinCustodyRequest::try_new`].
#[must_use]
pub fn build_seed_host_pin_custody_request(
    overrides: SeedHostPinCustodyRequestOverrides,
) -> SeedHostPinCustodyRequest {
    SeedHostPinCustodyRequest::try_new(build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            object_role: overrides.object_role,
            target_root: overrides.target_root,
            deployment_id: overrides.deployment_id,
            parameter_set_digest: overrides.parameter_set_digest,
            piece_geometry: overrides.piece_geometry,
            outboard: overrides.outboard,
            verified_slices: overrides.verified_slices,
            holding_kind: overrides.holding_kind,
            seeding_directive: overrides.seeding_directive,
            locators: overrides.locators,
            single_use_ticket: overrides.single_use_ticket,
        },
    ))
    .expect("built SeedHostPinCustodyRequestConstructorParams satisfy pin-custody invariants")
}

/// Optional field overrides for [`build_seed_host_settlement_request_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostSettlementRequestConstructorParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
}

/// Builds valid [`SeedHostSettlementRequestConstructorParams`] (`FinalizeCustody` by default).
#[must_use]
pub fn build_seed_host_settlement_request_constructor_params(
    overrides: SeedHostSettlementRequestConstructorParamsOverrides,
) -> SeedHostSettlementRequestConstructorParams {
    let object_role = overrides
        .object_role
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    SeedHostSettlementRequestConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(SeedHostOperationKind::FinalizeCustody),
        object_role,
        target_root: overrides.target_root.unwrap_or_else(|| {
            default_root_for_role(
                object_role,
                CommitmentSchemeId::CtMerkle512_4kV1,
                MerkleCodecKind::FieldFrame,
            )
        }),
    }
}

/// Optional field overrides for [`build_seed_host_settlement_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostSettlementRequestOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
}

/// Builds a valid [`SeedHostSettlementRequest`] via [`SeedHostSettlementRequest::try_new`].
#[must_use]
pub fn build_seed_host_settlement_request(
    overrides: SeedHostSettlementRequestOverrides,
) -> SeedHostSettlementRequest {
    SeedHostSettlementRequest::try_new(build_seed_host_settlement_request_constructor_params(
        SeedHostSettlementRequestConstructorParamsOverrides {
            operation: overrides.operation,
            object_role: overrides.object_role,
            target_root: overrides.target_root,
        },
    ))
    .expect("built SeedHostSettlementRequestConstructorParams satisfy settlement invariants")
}

/// Optional field overrides for [`build_seed_host_update_policy_request_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostUpdatePolicyRequestConstructorParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostUpdatePolicyRequestConstructorParams`].
#[must_use]
pub fn build_seed_host_update_policy_request_constructor_params(
    overrides: SeedHostUpdatePolicyRequestConstructorParamsOverrides,
) -> SeedHostUpdatePolicyRequestConstructorParams {
    let object_role = overrides
        .object_role
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let target_root = overrides.target_root.unwrap_or_else(|| {
        default_root_for_role(
            object_role,
            CommitmentSchemeId::CtMerkle512_4kV1,
            MerkleCodecKind::FieldFrame,
        )
    });
    let scheme_id = target_root
        .form()
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let single_use_ticket = overrides.single_use_ticket.unwrap_or(None);
    let ticket_has_dep = single_use_ticket.as_ref().is_some_and(|t| {
        t.single_use_form_descriptor().public_material_kind()
            == Some(PublicSingleUseMaterialKind::DeploymentId)
    });
    let deployment_id = overrides.deployment_id.unwrap_or(None);
    let has_dep = deployment_id.is_some() || ticket_has_dep;
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        if object_role == SeedHostObjectRole::Sidecar && has_dep {
            Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![default_locator_for_role_and_binding(
            object_role,
            scheme_id,
            has_dep
                && (object_role == SeedHostObjectRole::Ciphertext
                    || parameter_set_digest.is_some()),
        )]
    });
    SeedHostUpdatePolicyRequestConstructorParams {
        object_role,
        target_root,
        deployment_id,
        parameter_set_digest,
        piece_geometry: overrides.piece_geometry.unwrap_or(None),
        holding_kind: overrides
            .holding_kind
            .unwrap_or(SeedHostHoldingKind::Voluntary),
        seeding_directive: overrides
            .seeding_directive
            .unwrap_or(ObjectSeedingDirective::Seed),
        locators,
        single_use_ticket,
    }
}

/// Optional field overrides for [`build_seed_host_update_policy_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostUpdatePolicyRequestOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostUpdatePolicyRequest`] via [`SeedHostUpdatePolicyRequest::try_new`].
#[must_use]
pub fn build_seed_host_update_policy_request(
    overrides: SeedHostUpdatePolicyRequestOverrides,
) -> SeedHostUpdatePolicyRequest {
    SeedHostUpdatePolicyRequest::try_new(build_seed_host_update_policy_request_constructor_params(
        SeedHostUpdatePolicyRequestConstructorParamsOverrides {
            object_role: overrides.object_role,
            target_root: overrides.target_root,
            deployment_id: overrides.deployment_id,
            parameter_set_digest: overrides.parameter_set_digest,
            piece_geometry: overrides.piece_geometry,
            holding_kind: overrides.holding_kind,
            seeding_directive: overrides.seeding_directive,
            locators: overrides.locators,
            single_use_ticket: overrides.single_use_ticket,
        },
    ))
    .expect("built SeedHostUpdatePolicyRequestConstructorParams satisfy update-policy invariants")
}

/// Optional field overrides for [`build_seed_host_evict_voluntary_request_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostEvictVoluntaryRequestConstructorParamsOverrides {
    /// Optional replacement `target_root`.
    pub target_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostEvictVoluntaryRequestConstructorParams`].
#[must_use]
pub fn build_seed_host_evict_voluntary_request_constructor_params(
    overrides: SeedHostEvictVoluntaryRequestConstructorParamsOverrides,
) -> SeedHostEvictVoluntaryRequestConstructorParams {
    SeedHostEvictVoluntaryRequestConstructorParams {
        target_root: overrides.target_root.unwrap_or_else(|| {
            Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(DEFAULT_CIPHERTEXT_ROOT_FORM),
                    view: None,
                },
            ))
        }),
        single_use_ticket: overrides.single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_evict_voluntary_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostEvictVoluntaryRequestOverrides {
    /// Optional replacement `target_root`.
    pub target_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostEvictVoluntaryRequest`] via [`SeedHostEvictVoluntaryRequest::try_new`].
#[must_use]
pub fn build_seed_host_evict_voluntary_request(
    overrides: SeedHostEvictVoluntaryRequestOverrides,
) -> SeedHostEvictVoluntaryRequest {
    SeedHostEvictVoluntaryRequest::try_new(
        build_seed_host_evict_voluntary_request_constructor_params(
            SeedHostEvictVoluntaryRequestConstructorParamsOverrides {
                target_root: overrides.target_root,
                single_use_ticket: overrides.single_use_ticket,
            },
        ),
    )
    .expect("built SeedHostEvictVoluntaryRequestConstructorParams satisfy eviction invariants")
}
