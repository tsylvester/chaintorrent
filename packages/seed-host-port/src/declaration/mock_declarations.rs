//! Reusable `test-support` builders for [`super::SeedHostOutputForm`], [`super::SeedHostFinalityDeclaration`], and [`super::SeedHostDeclaration`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleCustodyChallengeForm, MerkleRootForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use super::interface::{
    SeedHostAuthorityScope, SeedHostCrashRepetitionBehavior, SeedHostDeclaration,
    SeedHostDeclarationConstructorParams, SeedHostFinalityDeclaration,
    SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInnerFamilyKind, SeedHostInputSlot, SeedHostOperationKind,
    SeedHostOutputForm, SeedHostOutputFormConstructorParams, SeedHostOutputSlot,
    SeedHostSlotInheritance,
};
use super::mock_forms::{
    DEFAULT_CIPHERTEXT_ROOT_FORM, DEFAULT_ROOT_ONLY_LOCATOR_FORM, SeedHostAuthorityScopeOverrides,
    build_seed_host_authority_scope,
};

/// Optional field overrides for [`build_seed_host_output_form_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostOutputFormConstructorParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `emitted_root_form`.
    pub emitted_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `emitted_deployment_id_form`.
    pub emitted_deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `emitted_locator_form`.
    pub emitted_locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `emitted_audit_packet_form`.
    pub emitted_audit_packet_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `effective_holding_kind`.
    pub effective_holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `effective_finality`.
    pub effective_finality: Option<Option<SeedHostFinalityMode>>,
    /// Optional replacement `provisional_on_return`.
    pub provisional_on_return: Option<bool>,
    /// Optional replacement `inherited_slots`.
    pub inherited_slots: Option<BTreeSet<SeedHostSlotInheritance>>,
}

/// Builds valid [`SeedHostOutputFormConstructorParams`] aligned with `operation` and populated output slots.
#[must_use]
pub fn build_seed_host_output_form_constructor_params(
    overrides: SeedHostOutputFormConstructorParamsOverrides,
) -> SeedHostOutputFormConstructorParams {
    let operation = overrides
        .operation
        .unwrap_or(SeedHostOperationKind::PinCustody);
    let emitted_root_form = overrides
        .emitted_root_form
        .unwrap_or(Some(DEFAULT_CIPHERTEXT_ROOT_FORM));
    let emitted_deployment_id_form = overrides.emitted_deployment_id_form.unwrap_or(None);
    let emitted_locator_form = overrides
        .emitted_locator_form
        .unwrap_or(Some(DEFAULT_ROOT_ONLY_LOCATOR_FORM));
    let emitted_audit_packet_form = overrides.emitted_audit_packet_form.unwrap_or(None);
    let default_finality = match operation {
        SeedHostOperationKind::PinCustody
        | SeedHostOperationKind::UpdateHoldingPolicy
        | SeedHostOperationKind::EvictVoluntary => Some(SeedHostFinalityMode::Compensable),
        SeedHostOperationKind::FinalizeCustody | SeedHostOperationKind::CompensateCustody => {
            Some(SeedHostFinalityMode::Resumable)
        }
        SeedHostOperationKind::ChallengeCustody | SeedHostOperationKind::InspectArchive => None,
    };
    let effective_finality = overrides.effective_finality.unwrap_or(default_finality);
    let default_provisional = match operation {
        SeedHostOperationKind::PinCustody
        | SeedHostOperationKind::UpdateHoldingPolicy
        | SeedHostOperationKind::EvictVoluntary => {
            effective_finality == Some(SeedHostFinalityMode::Compensable)
        }
        SeedHostOperationKind::FinalizeCustody
        | SeedHostOperationKind::CompensateCustody
        | SeedHostOperationKind::ChallengeCustody
        | SeedHostOperationKind::InspectArchive => false,
    };
    let inherited_slots = overrides.inherited_slots.unwrap_or_else(|| {
        let mut set = BTreeSet::new();
        if emitted_root_form.is_some() {
            set.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::Root,
                inherited_from: SeedHostInputSlot::TargetRoot,
            });
        }
        if emitted_deployment_id_form.is_some() {
            set.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::DeploymentId,
                inherited_from: SeedHostInputSlot::DeploymentId,
            });
        }
        if emitted_locator_form.is_some() {
            set.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::Locator,
                inherited_from: SeedHostInputSlot::Locator,
            });
        }
        if emitted_audit_packet_form.is_some() {
            set.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::AuditPacket,
                inherited_from: SeedHostInputSlot::ChallengeRequest,
            });
        }
        set
    });
    SeedHostOutputFormConstructorParams {
        operation,
        emitted_root_form,
        emitted_deployment_id_form,
        emitted_locator_form,
        emitted_audit_packet_form,
        effective_holding_kind: overrides
            .effective_holding_kind
            .unwrap_or(Some(SeedHostHoldingKind::Obligated)),
        effective_finality,
        provisional_on_return: overrides
            .provisional_on_return
            .unwrap_or(default_provisional),
        inherited_slots,
    }
}

/// Optional field overrides for [`build_seed_host_output_form`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostOutputFormOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `emitted_root_form`.
    pub emitted_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `emitted_deployment_id_form`.
    pub emitted_deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `emitted_locator_form`.
    pub emitted_locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `emitted_audit_packet_form`.
    pub emitted_audit_packet_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `effective_holding_kind`.
    pub effective_holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `effective_finality`.
    pub effective_finality: Option<Option<SeedHostFinalityMode>>,
    /// Optional replacement `provisional_on_return`.
    pub provisional_on_return: Option<bool>,
    /// Optional replacement `inherited_slots`.
    pub inherited_slots: Option<BTreeSet<SeedHostSlotInheritance>>,
}

/// Builds a valid [`SeedHostOutputForm`] via [`SeedHostOutputForm::try_new`].
#[must_use]
pub fn build_seed_host_output_form(overrides: SeedHostOutputFormOverrides) -> SeedHostOutputForm {
    SeedHostOutputForm::try_new(build_seed_host_output_form_constructor_params(
        SeedHostOutputFormConstructorParamsOverrides {
            operation: overrides.operation,
            emitted_root_form: overrides.emitted_root_form,
            emitted_deployment_id_form: overrides.emitted_deployment_id_form,
            emitted_locator_form: overrides.emitted_locator_form,
            emitted_audit_packet_form: overrides.emitted_audit_packet_form,
            effective_holding_kind: overrides.effective_holding_kind,
            effective_finality: overrides.effective_finality,
            provisional_on_return: overrides.provisional_on_return,
            inherited_slots: overrides.inherited_slots,
        },
    ))
    .expect("built SeedHostOutputFormConstructorParams satisfy output-form invariants")
}

/// Optional field overrides for [`build_seed_host_finality_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostFinalityDeclarationConstructorParamsOverrides {
    /// Optional replacement `admitted_custody_finality_modes`.
    pub admitted_custody_finality_modes: Option<BTreeSet<SeedHostFinalityMode>>,
    /// Optional replacement `crash_repetition`.
    pub crash_repetition: Option<SeedHostCrashRepetitionBehavior>,
    /// Optional replacement `can_refuse_after_admission`.
    pub can_refuse_after_admission: Option<bool>,
    /// Optional replacement `can_refuse_after_own_effect`.
    pub can_refuse_after_own_effect: Option<bool>,
}

/// Builds valid [`SeedHostFinalityDeclarationConstructorParams`].
#[must_use]
pub fn build_seed_host_finality_declaration_constructor_params(
    overrides: SeedHostFinalityDeclarationConstructorParamsOverrides,
) -> SeedHostFinalityDeclarationConstructorParams {
    SeedHostFinalityDeclarationConstructorParams {
        admitted_custody_finality_modes: overrides
            .admitted_custody_finality_modes
            .unwrap_or_else(|| BTreeSet::from(SeedHostFinalityMode::ALL)),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity),
        can_refuse_after_admission: overrides.can_refuse_after_admission.unwrap_or(true),
        can_refuse_after_own_effect: overrides.can_refuse_after_own_effect.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_seed_host_finality_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostFinalityDeclarationOverrides {
    /// Optional replacement `admitted_custody_finality_modes`.
    pub admitted_custody_finality_modes: Option<BTreeSet<SeedHostFinalityMode>>,
    /// Optional replacement `crash_repetition`.
    pub crash_repetition: Option<SeedHostCrashRepetitionBehavior>,
    /// Optional replacement `can_refuse_after_admission`.
    pub can_refuse_after_admission: Option<bool>,
    /// Optional replacement `can_refuse_after_own_effect`.
    pub can_refuse_after_own_effect: Option<bool>,
}

/// Builds a valid [`SeedHostFinalityDeclaration`] via [`SeedHostFinalityDeclaration::try_new`].
#[must_use]
pub fn build_seed_host_finality_declaration(
    overrides: SeedHostFinalityDeclarationOverrides,
) -> SeedHostFinalityDeclaration {
    SeedHostFinalityDeclaration::try_new(build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides {
            admitted_custody_finality_modes: overrides.admitted_custody_finality_modes,
            crash_repetition: overrides.crash_repetition,
            can_refuse_after_admission: overrides.can_refuse_after_admission,
            can_refuse_after_own_effect: overrides.can_refuse_after_own_effect,
        },
    ))
    .expect("built SeedHostFinalityDeclarationConstructorParams satisfy finality invariants")
}

/// Optional field overrides for [`build_seed_host_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostDeclarationConstructorParamsOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement `authority_scope`.
    pub authority_scope: Option<SeedHostAuthorityScope>,
    /// Optional replacement `accepted_merkle_codecs`.
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement `accepted_swarm_codecs`.
    pub accepted_swarm_codecs: Option<BTreeSet<SwarmCodecKind>>,
    /// Optional replacement `accepted_locator_kinds`.
    pub accepted_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `accepted_piece_geometry_forms`.
    pub accepted_piece_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement `admitted_single_use_ticket_forms`.
    pub admitted_single_use_ticket_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement `requires_delegated_custody_challenge`.
    pub requires_delegated_custody_challenge: Option<bool>,
    /// Optional replacement `declared_inner_families`.
    pub declared_inner_families: Option<BTreeSet<SeedHostInnerFamilyKind>>,
    /// Optional replacement `finality`.
    pub finality: Option<SeedHostFinalityDeclaration>,
}

/// Builds valid [`SeedHostDeclarationConstructorParams`] (`Owned` member by default, aligning `requires_delegated_custody_challenge` with `member_id.is_delegated()`).
#[must_use]
pub fn build_seed_host_declaration_constructor_params(
    overrides: SeedHostDeclarationConstructorParamsOverrides,
) -> SeedHostDeclarationConstructorParams {
    let member_id = overrides.member_id.unwrap_or(SeedHostIdentifier::Owned);
    SeedHostDeclarationConstructorParams {
        member_id,
        authority_scope: overrides.authority_scope.unwrap_or_else(|| {
            build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides::default())
        }),
        accepted_merkle_codecs: overrides
            .accepted_merkle_codecs
            .unwrap_or_else(|| BTreeSet::from(MerkleCodecKind::ALL)),
        accepted_swarm_codecs: overrides
            .accepted_swarm_codecs
            .unwrap_or_else(|| BTreeSet::from(SwarmCodecKind::ALL)),
        accepted_locator_kinds: overrides
            .accepted_locator_kinds
            .unwrap_or_else(|| BTreeSet::from(SwarmLocatorKind::ALL)),
        accepted_piece_geometry_forms: overrides
            .accepted_piece_geometry_forms
            .unwrap_or_else(|| BTreeSet::from(PieceGeometryForm::ALL)),
        admitted_single_use_ticket_forms: overrides
            .admitted_single_use_ticket_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                    },
                    SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 32,
                    },
                ])
            }),
        requires_delegated_custody_challenge: overrides
            .requires_delegated_custody_challenge
            .unwrap_or_else(|| member_id.is_delegated()),
        declared_inner_families: overrides.declared_inner_families.unwrap_or_else(|| {
            BTreeSet::from([
                SeedHostInnerFamilyKind::Filesystem,
                SeedHostInnerFamilyKind::Hashing,
                SeedHostInnerFamilyKind::IdempotencyStore,
            ])
        }),
        finality: overrides.finality.unwrap_or_else(|| {
            build_seed_host_finality_declaration(SeedHostFinalityDeclarationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_host_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostDeclarationOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement `authority_scope`.
    pub authority_scope: Option<SeedHostAuthorityScope>,
    /// Optional replacement `accepted_merkle_codecs`.
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement `accepted_swarm_codecs`.
    pub accepted_swarm_codecs: Option<BTreeSet<SwarmCodecKind>>,
    /// Optional replacement `accepted_locator_kinds`.
    pub accepted_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `accepted_piece_geometry_forms`.
    pub accepted_piece_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement `admitted_single_use_ticket_forms`.
    pub admitted_single_use_ticket_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement `requires_delegated_custody_challenge`.
    pub requires_delegated_custody_challenge: Option<bool>,
    /// Optional replacement `declared_inner_families`.
    pub declared_inner_families: Option<BTreeSet<SeedHostInnerFamilyKind>>,
    /// Optional replacement `finality`.
    pub finality: Option<SeedHostFinalityDeclaration>,
}

/// Builds a valid [`SeedHostDeclaration`] via [`SeedHostDeclaration::try_new`].
#[must_use]
pub fn build_seed_host_declaration(overrides: SeedHostDeclarationOverrides) -> SeedHostDeclaration {
    SeedHostDeclaration::try_new(build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            member_id: overrides.member_id,
            authority_scope: overrides.authority_scope,
            accepted_merkle_codecs: overrides.accepted_merkle_codecs,
            accepted_swarm_codecs: overrides.accepted_swarm_codecs,
            accepted_locator_kinds: overrides.accepted_locator_kinds,
            accepted_piece_geometry_forms: overrides.accepted_piece_geometry_forms,
            admitted_single_use_ticket_forms: overrides.admitted_single_use_ticket_forms,
            requires_delegated_custody_challenge: overrides.requires_delegated_custody_challenge,
            declared_inner_families: overrides.declared_inner_families,
            finality: overrides.finality,
        },
    ))
    .expect("built SeedHostDeclarationConstructorParams satisfy declaration invariants")
}
