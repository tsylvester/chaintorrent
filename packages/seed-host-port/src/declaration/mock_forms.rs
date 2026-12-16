//! Reusable `test-support` builders for [`super`] quota, authority-scope, plan-parameter, input/output form, finality-declaration, and member-declaration types.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use super::interface::{
    SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams, SeedHostCapacityQuota,
    SeedHostCapacityQuotaConstructorParams, SeedHostEvictionPolicy, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostInputForm, SeedHostInputFormConstructorParams, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputSlot, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaAdditionParams, SeedHostQuotaMode,
    SeedHostSlotInheritance, VoluntaryHoldingPolicy,
};

pub(super) const DEFAULT_BOUNDED_QUOTA_BYTES: u64 = 1_073_741_824;
pub(super) const DEFAULT_CURRENT_TOTAL_BYTES: u64 = 131_072;
pub(super) const DEFAULT_ADDITIONAL_BYTES: u64 = 65_536;

pub(super) const DEFAULT_CIPHERTEXT_ROOT_FORM: MerkleRootForm = MerkleRootForm::Ciphertext {
    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    codec_kind: MerkleCodecKind::FieldFrame,
};

pub(super) const DEFAULT_CIPHERTEXT_OUTBOARD_FORM: MerkleOutboardForm =
    MerkleOutboardForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

pub(super) const DEFAULT_PIECE_GEOMETRY_FORM: PieceGeometryForm = PieceGeometryForm::FieldFrame {
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    extent_width: ExtentWireWidth::SixtyFour,
};

pub(super) const DEFAULT_ROOT_ONLY_LOCATOR_FORM: SwarmLocatorForm =
    SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_seed_host_capacity_quota_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostCapacityQuotaConstructorParamsOverrides {
    /// Optional replacement [`SeedHostQuotaMode`].
    pub mode: Option<SeedHostQuotaMode>,
    /// Optional replacement `Option<u64>` byte ceiling.
    pub max_bytes: Option<Option<u64>>,
}

/// Builds valid [`SeedHostCapacityQuotaConstructorParams`] (`BoundedBytes(1 GiB)` by default).
#[must_use]
pub fn build_seed_host_capacity_quota_constructor_params(
    overrides: SeedHostCapacityQuotaConstructorParamsOverrides,
) -> SeedHostCapacityQuotaConstructorParams {
    let mode = overrides.mode.unwrap_or(SeedHostQuotaMode::BoundedBytes);
    let max_bytes = overrides.max_bytes.unwrap_or(match mode {
        SeedHostQuotaMode::Unbounded => None,
        SeedHostQuotaMode::BoundedBytes => Some(DEFAULT_BOUNDED_QUOTA_BYTES),
    });
    SeedHostCapacityQuotaConstructorParams { mode, max_bytes }
}

/// Optional field overrides for [`build_seed_host_capacity_quota`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostCapacityQuotaOverrides {
    /// Optional replacement [`SeedHostQuotaMode`].
    pub mode: Option<SeedHostQuotaMode>,
    /// Optional replacement `Option<u64>` byte ceiling.
    pub max_bytes: Option<Option<u64>>,
}

/// Builds a valid [`SeedHostCapacityQuota`] via [`SeedHostCapacityQuota::try_new`].
#[must_use]
pub fn build_seed_host_capacity_quota(
    overrides: SeedHostCapacityQuotaOverrides,
) -> SeedHostCapacityQuota {
    SeedHostCapacityQuota::try_new(build_seed_host_capacity_quota_constructor_params(
        SeedHostCapacityQuotaConstructorParamsOverrides {
            mode: overrides.mode,
            max_bytes: overrides.max_bytes,
        },
    ))
    .expect("built SeedHostCapacityQuotaConstructorParams satisfy quota invariants")
}

/// Optional field overrides for [`build_seed_host_quota_addition_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostQuotaAdditionParamsOverrides {
    /// Optional replacement `current_total_bytes`.
    pub current_total_bytes: Option<u64>,
    /// Optional replacement `additional_bytes`.
    pub additional_bytes: Option<u64>,
}

/// Builds valid [`SeedHostQuotaAdditionParams`].
#[must_use]
pub fn build_seed_host_quota_addition_params(
    overrides: SeedHostQuotaAdditionParamsOverrides,
) -> SeedHostQuotaAdditionParams {
    SeedHostQuotaAdditionParams {
        current_total_bytes: overrides
            .current_total_bytes
            .unwrap_or(DEFAULT_CURRENT_TOTAL_BYTES),
        additional_bytes: overrides
            .additional_bytes
            .unwrap_or(DEFAULT_ADDITIONAL_BYTES),
    }
}

/// Optional field overrides for [`build_seed_host_authority_scope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostAuthorityScopeConstructorParamsOverrides {
    /// Optional replacement `admitted_operations`.
    pub admitted_operations: Option<BTreeSet<SeedHostOperationKind>>,
    /// Optional replacement `admitted_object_roles`.
    pub admitted_object_roles: Option<BTreeSet<SeedHostObjectRole>>,
    /// Optional replacement `admitted_holding_kinds`.
    pub admitted_holding_kinds: Option<BTreeSet<SeedHostHoldingKind>>,
    /// Optional replacement `admitted_commitment_schemes`.
    pub admitted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement `max_capacity_quota`.
    pub max_capacity_quota: Option<SeedHostCapacityQuota>,
}

/// Builds valid [`SeedHostAuthorityScopeConstructorParams`] admitting all operations, roles, holding kinds, and schemes.
#[must_use]
pub fn build_seed_host_authority_scope_constructor_params(
    overrides: SeedHostAuthorityScopeConstructorParamsOverrides,
) -> SeedHostAuthorityScopeConstructorParams {
    SeedHostAuthorityScopeConstructorParams {
        admitted_operations: overrides
            .admitted_operations
            .unwrap_or_else(|| BTreeSet::from(SeedHostOperationKind::ALL)),
        admitted_object_roles: overrides
            .admitted_object_roles
            .unwrap_or_else(|| BTreeSet::from(SeedHostObjectRole::ALL)),
        admitted_holding_kinds: overrides
            .admitted_holding_kinds
            .unwrap_or_else(|| BTreeSet::from(SeedHostHoldingKind::ALL)),
        admitted_commitment_schemes: overrides
            .admitted_commitment_schemes
            .unwrap_or_else(|| BTreeSet::from(CommitmentSchemeId::ALL)),
        max_capacity_quota: overrides.max_capacity_quota.unwrap_or_else(|| {
            build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_host_authority_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostAuthorityScopeOverrides {
    /// Optional replacement `admitted_operations`.
    pub admitted_operations: Option<BTreeSet<SeedHostOperationKind>>,
    /// Optional replacement `admitted_object_roles`.
    pub admitted_object_roles: Option<BTreeSet<SeedHostObjectRole>>,
    /// Optional replacement `admitted_holding_kinds`.
    pub admitted_holding_kinds: Option<BTreeSet<SeedHostHoldingKind>>,
    /// Optional replacement `admitted_commitment_schemes`.
    pub admitted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement `max_capacity_quota`.
    pub max_capacity_quota: Option<SeedHostCapacityQuota>,
}

/// Builds a valid [`SeedHostAuthorityScope`] via [`SeedHostAuthorityScope::try_new`].
#[must_use]
pub fn build_seed_host_authority_scope(
    overrides: SeedHostAuthorityScopeOverrides,
) -> SeedHostAuthorityScope {
    SeedHostAuthorityScope::try_new(build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_operations: overrides.admitted_operations,
            admitted_object_roles: overrides.admitted_object_roles,
            admitted_holding_kinds: overrides.admitted_holding_kinds,
            admitted_commitment_schemes: overrides.admitted_commitment_schemes,
            max_capacity_quota: overrides.max_capacity_quota,
        },
    ))
    .expect("built SeedHostAuthorityScopeConstructorParams satisfy authority-scope invariants")
}

/// Optional field overrides for [`build_seed_host_plan_params_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostPlanParamsConstructorParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `object_role`.
    pub object_role: Option<Option<SeedHostObjectRole>>,
    /// Optional replacement `commitment_scheme_id`.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `merkle_codec_kind`.
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement `swarm_codec_kind`.
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement `emitted_locator_kind`.
    pub emitted_locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `voluntary_policy`.
    pub voluntary_policy: Option<VoluntaryHoldingPolicy>,
    /// Optional replacement `capacity_quota`.
    pub capacity_quota: Option<SeedHostCapacityQuota>,
    /// Optional replacement `eviction_policy`.
    pub eviction_policy: Option<SeedHostEvictionPolicy>,
    /// Optional replacement `requested_finality`.
    pub requested_finality: Option<Option<SeedHostFinalityMode>>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds valid [`SeedHostPlanParamsConstructorParams`] aligned with the selected `operation`.
#[must_use]
pub fn build_seed_host_plan_params_constructor_params(
    overrides: SeedHostPlanParamsConstructorParamsOverrides,
) -> SeedHostPlanParamsConstructorParams {
    let operation = overrides
        .operation
        .unwrap_or(SeedHostOperationKind::PinCustody);
    let default_role = match operation {
        SeedHostOperationKind::PinCustody
        | SeedHostOperationKind::FinalizeCustody
        | SeedHostOperationKind::CompensateCustody
        | SeedHostOperationKind::UpdateHoldingPolicy
        | SeedHostOperationKind::ChallengeCustody => Some(SeedHostObjectRole::Ciphertext),
        SeedHostOperationKind::EvictVoluntary | SeedHostOperationKind::InspectArchive => None,
    };
    let default_holding_kind = match operation {
        SeedHostOperationKind::PinCustody | SeedHostOperationKind::UpdateHoldingPolicy => {
            Some(SeedHostHoldingKind::Obligated)
        }
        SeedHostOperationKind::EvictVoluntary => Some(SeedHostHoldingKind::Voluntary),
        SeedHostOperationKind::FinalizeCustody
        | SeedHostOperationKind::CompensateCustody
        | SeedHostOperationKind::ChallengeCustody
        | SeedHostOperationKind::InspectArchive => None,
    };
    let default_finality = match operation {
        SeedHostOperationKind::PinCustody
        | SeedHostOperationKind::UpdateHoldingPolicy
        | SeedHostOperationKind::EvictVoluntary => Some(SeedHostFinalityMode::Compensable),
        SeedHostOperationKind::FinalizeCustody | SeedHostOperationKind::CompensateCustody => {
            Some(SeedHostFinalityMode::Resumable)
        }
        SeedHostOperationKind::ChallengeCustody | SeedHostOperationKind::InspectArchive => None,
    };
    SeedHostPlanParamsConstructorParams {
        operation,
        object_role: overrides.object_role.unwrap_or(default_role),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        swarm_codec_kind: overrides
            .swarm_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        emitted_locator_kind: overrides
            .emitted_locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        holding_kind: overrides.holding_kind.unwrap_or(default_holding_kind),
        voluntary_policy: overrides
            .voluntary_policy
            .unwrap_or(VoluntaryHoldingPolicy::OwnClosure),
        capacity_quota: overrides.capacity_quota.unwrap_or_else(|| {
            build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides::default())
        }),
        eviction_policy: overrides
            .eviction_policy
            .unwrap_or(SeedHostEvictionPolicy::EvictVoluntaryLru),
        requested_finality: overrides.requested_finality.unwrap_or(default_finality),
        admits_crash_repetition: overrides
            .admits_crash_repetition
            .unwrap_or(operation.is_irreversible()),
    }
}

/// Optional field overrides for [`build_seed_host_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostPlanParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `object_role`.
    pub object_role: Option<Option<SeedHostObjectRole>>,
    /// Optional replacement `commitment_scheme_id`.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `merkle_codec_kind`.
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement `swarm_codec_kind`.
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement `emitted_locator_kind`.
    pub emitted_locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `voluntary_policy`.
    pub voluntary_policy: Option<VoluntaryHoldingPolicy>,
    /// Optional replacement `capacity_quota`.
    pub capacity_quota: Option<SeedHostCapacityQuota>,
    /// Optional replacement `eviction_policy`.
    pub eviction_policy: Option<SeedHostEvictionPolicy>,
    /// Optional replacement `requested_finality`.
    pub requested_finality: Option<Option<SeedHostFinalityMode>>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds a valid [`SeedHostPlanParams`] via [`SeedHostPlanParams::try_new`].
#[must_use]
pub fn build_seed_host_plan_params(overrides: SeedHostPlanParamsOverrides) -> SeedHostPlanParams {
    SeedHostPlanParams::try_new(build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: overrides.operation,
            object_role: overrides.object_role,
            commitment_scheme_id: overrides.commitment_scheme_id,
            merkle_codec_kind: overrides.merkle_codec_kind,
            swarm_codec_kind: overrides.swarm_codec_kind,
            emitted_locator_kind: overrides.emitted_locator_kind,
            holding_kind: overrides.holding_kind,
            voluntary_policy: overrides.voluntary_policy,
            capacity_quota: overrides.capacity_quota,
            eviction_policy: overrides.eviction_policy,
            requested_finality: overrides.requested_finality,
            admits_crash_repetition: overrides.admits_crash_repetition,
        },
    ))
    .expect("built SeedHostPlanParamsConstructorParams satisfy plan-parameter invariants")
}

/// Optional field overrides for [`build_seed_host_input_form_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostInputFormConstructorParamsOverrides {
    /// Optional replacement `target_root_form`.
    pub target_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `deployment_id_form`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `parameter_set_digest_form`.
    pub parameter_set_digest_form: Option<Option<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement `piece_geometry_form`.
    pub piece_geometry_form: Option<Option<PieceGeometryForm>>,
    /// Optional replacement `outboard_form`.
    pub outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `verified_slice_form`.
    pub verified_slice_form: Option<Option<MerkleVerifiedSliceForm>>,
    /// Optional replacement `locator_form`.
    pub locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `challenge_request_form`.
    pub challenge_request_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `single_use_ticket_form`.
    pub single_use_ticket_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds valid [`SeedHostInputFormConstructorParams`] (`Ciphertext` `PinCustody` root-only default).
#[must_use]
pub fn build_seed_host_input_form_constructor_params(
    overrides: SeedHostInputFormConstructorParamsOverrides,
) -> SeedHostInputFormConstructorParams {
    SeedHostInputFormConstructorParams {
        target_root_form: overrides
            .target_root_form
            .unwrap_or(Some(DEFAULT_CIPHERTEXT_ROOT_FORM)),
        deployment_id_form: overrides.deployment_id_form.unwrap_or(None),
        parameter_set_digest_form: overrides.parameter_set_digest_form.unwrap_or(None),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(Some(DEFAULT_PIECE_GEOMETRY_FORM)),
        outboard_form: overrides
            .outboard_form
            .unwrap_or(Some(DEFAULT_CIPHERTEXT_OUTBOARD_FORM)),
        verified_slice_form: overrides.verified_slice_form.unwrap_or(None),
        locator_form: overrides
            .locator_form
            .unwrap_or(Some(DEFAULT_ROOT_ONLY_LOCATOR_FORM)),
        challenge_request_form: overrides.challenge_request_form.unwrap_or(None),
        single_use_ticket_form: overrides.single_use_ticket_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostInputFormOverrides {
    /// Optional replacement `target_root_form`.
    pub target_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `deployment_id_form`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `parameter_set_digest_form`.
    pub parameter_set_digest_form: Option<Option<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement `piece_geometry_form`.
    pub piece_geometry_form: Option<Option<PieceGeometryForm>>,
    /// Optional replacement `outboard_form`.
    pub outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `verified_slice_form`.
    pub verified_slice_form: Option<Option<MerkleVerifiedSliceForm>>,
    /// Optional replacement `locator_form`.
    pub locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `challenge_request_form`.
    pub challenge_request_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `single_use_ticket_form`.
    pub single_use_ticket_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`SeedHostInputForm`] via [`SeedHostInputForm::try_new`].
#[must_use]
pub fn build_seed_host_input_form(overrides: SeedHostInputFormOverrides) -> SeedHostInputForm {
    SeedHostInputForm::try_new(build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            target_root_form: overrides.target_root_form,
            deployment_id_form: overrides.deployment_id_form,
            parameter_set_digest_form: overrides.parameter_set_digest_form,
            piece_geometry_form: overrides.piece_geometry_form,
            outboard_form: overrides.outboard_form,
            verified_slice_form: overrides.verified_slice_form,
            locator_form: overrides.locator_form,
            challenge_request_form: overrides.challenge_request_form,
            single_use_ticket_form: overrides.single_use_ticket_form,
        },
    ))
    .expect("built SeedHostInputFormConstructorParams satisfy input-form invariants")
}

/// Optional field overrides for [`build_seed_host_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostSlotInheritanceOverrides {
    /// Optional replacement `output_slot`.
    pub output_slot: Option<SeedHostOutputSlot>,
    /// Optional replacement `inherited_from`.
    pub inherited_from: Option<SeedHostInputSlot>,
}

/// Builds a valid [`SeedHostSlotInheritance`] (`Root <- TargetRoot` by default).
#[must_use]
pub fn build_seed_host_slot_inheritance(
    overrides: SeedHostSlotInheritanceOverrides,
) -> SeedHostSlotInheritance {
    SeedHostSlotInheritance {
        output_slot: overrides.output_slot.unwrap_or(SeedHostOutputSlot::Root),
        inherited_from: overrides
            .inherited_from
            .unwrap_or(SeedHostInputSlot::TargetRoot),
    }
}
