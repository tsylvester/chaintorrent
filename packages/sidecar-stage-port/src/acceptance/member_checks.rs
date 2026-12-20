//! Member-declaration closed-set constraint checks and inner capability expectation validation for [`super::accept_sidecar_stage_forms`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SidecarBuildSourceMode, SidecarCrossSlotRelation, SidecarRequiredInnerFamily,
    SidecarStageMemberDeclaration, SidecarStageOperationKind,
};

use super::interface::{
    InternalAcceptanceUnitReturn, SidecarStageCompositionRefusal,
    SidecarUnmetDeclarationConstraint, SidecarUnmetInnerCapability,
};
use super::validation::{PlanContext, ValidatedLivenessRoster};

pub(super) struct ResolvedSuitePrimitives {
    pub(super) kem: SuiteKemConstructionIdentifier,
    pub(super) kdf: SuiteKdfIdentifier,
    pub(super) payload_cipher: SuitePayloadCipherIdentifier,
}

fn require_member_item<T: Ord>(
    declaration: &SidecarStageMemberDeclaration,
    set: &BTreeSet<T>,
    value: &T,
    unmet: SidecarUnmetDeclarationConstraint,
) -> InternalAcceptanceUnitReturn {
    if !set.contains(value) {
        return Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: declaration.identifier(),
            unmet,
        });
    }
    Ok(())
}

pub(super) fn validate_member_declaration(
    declaration: &SidecarStageMemberDeclaration,
    ctx: &PlanContext,
    roster: &ValidatedLivenessRoster,
) -> InternalAcceptanceUnitReturn {
    require_member_item(
        declaration,
        declaration.accepted_operations(),
        &ctx.operation_kind,
        SidecarUnmetDeclarationConstraint::Operation(ctx.operation_kind),
    )?;
    require_member_item(
        declaration,
        declaration.accepted_credential_forms(),
        &ctx.credential_form,
        SidecarUnmetDeclarationConstraint::CredentialForm(ctx.credential_form),
    )?;
    for slot in &roster.live_slots {
        require_member_item(
            declaration,
            declaration.accepted_credential_forms(),
            &slot.credential_form,
            SidecarUnmetDeclarationConstraint::CredentialForm(slot.credential_form),
        )?;
    }
    require_member_item(
        declaration,
        declaration.accepted_wrap_suites(),
        &ctx.wrap_suite,
        SidecarUnmetDeclarationConstraint::WrapSuite(ctx.wrap_suite),
    )?;
    for slot in &roster.live_slots {
        require_member_item(
            declaration,
            declaration.accepted_wrap_suites(),
            &slot.wrap_suite,
            SidecarUnmetDeclarationConstraint::WrapSuite(slot.wrap_suite),
        )?;
    }
    require_member_item(
        declaration,
        declaration.accepted_counter_layouts(),
        &ctx.counter_layout,
        SidecarUnmetDeclarationConstraint::CounterLayout(ctx.counter_layout),
    )?;
    require_member_item(
        declaration,
        declaration.accepted_commitment_schemes(),
        &ctx.deployment_commitment_scheme,
        SidecarUnmetDeclarationConstraint::CommitmentScheme(ctx.deployment_commitment_scheme),
    )?;
    let is_public_disclosure = match ctx.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => true,
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => false,
    };
    let is_sidecar_manifest_operation = match ctx.operation_kind {
        SidecarStageOperationKind::BuildHeaderSidecar
        | SidecarStageOperationKind::ValidateManifestAndSidecar => true,
        SidecarStageOperationKind::WrapPieceGroupKey
        | SidecarStageOperationKind::UnwrapPieceGroupKey => false,
    };
    if is_public_disclosure && is_sidecar_manifest_operation {
        require_member_item(
            declaration,
            declaration.accepted_commitment_schemes(),
            &CommitmentSchemeId::CtMerkle512_4kV1,
            SidecarUnmetDeclarationConstraint::CommitmentScheme(
                CommitmentSchemeId::CtMerkle512_4kV1,
            ),
        )?;
    }
    require_member_item(
        declaration,
        declaration.accepted_plaintext_disclosure_modes(),
        &ctx.plaintext_disclosure_mode,
        SidecarUnmetDeclarationConstraint::PlaintextDisclosure(ctx.plaintext_disclosure_mode),
    )?;
    require_member_item(
        declaration,
        declaration.accepted_authority_postures(),
        &ctx.authority_posture,
        SidecarUnmetDeclarationConstraint::AuthorityPosture(ctx.authority_posture),
    )?;
    if let Some(hash_card_form) = ctx.hash_card_form {
        require_member_item(
            declaration,
            declaration.accepted_hash_card_forms(),
            &hash_card_form,
            SidecarUnmetDeclarationConstraint::HashCardForm(hash_card_form),
        )?;
    }
    if let Some(release_form) = ctx.release_set_form {
        require_member_item(
            declaration,
            declaration.accepted_release_set_forms(),
            &release_form,
            SidecarUnmetDeclarationConstraint::ReleaseSetForm(release_form),
        )?;
    }
    if let Some(merkle_codec) = ctx.merkle_codec_kind {
        require_member_item(
            declaration,
            declaration.accepted_merkle_codecs(),
            &merkle_codec,
            SidecarUnmetDeclarationConstraint::MerkleCodec(merkle_codec),
        )?;
    }
    for &encoding in &ctx.geometry_wire_encodings {
        require_member_item(
            declaration,
            declaration.accepted_geometry_wire_encodings(),
            &encoding,
            SidecarUnmetDeclarationConstraint::GeometryWireEncoding(encoding),
        )?;
    }
    if let Some(extent_width) = ctx.extent_wire_width {
        require_member_item(
            declaration,
            declaration.accepted_extent_wire_widths(),
            &extent_width,
            SidecarUnmetDeclarationConstraint::ExtentWireWidth(extent_width),
        )?;
    }
    if let Some(locator_set_kind) = ctx.locator_set_kind {
        for kind in SwarmLocatorKind::ALL {
            if locator_set_kind.admits_locator_kind(kind) {
                require_member_item(
                    declaration,
                    declaration.accepted_swarm_locator_kinds(),
                    &kind,
                    SidecarUnmetDeclarationConstraint::SwarmLocatorKind(kind),
                )?;
            }
        }
    }

    let mut required_relations = BTreeSet::from([
        SidecarCrossSlotRelation::OptionH1WrapSuiteCapability,
        SidecarCrossSlotRelation::OptionC1CommitmentAndDisclosure,
        SidecarCrossSlotRelation::DeploymentParameterSetAndGroupParity,
    ]);
    match ctx.operation_kind {
        SidecarStageOperationKind::WrapPieceGroupKey
        | SidecarStageOperationKind::UnwrapPieceGroupKey => {}
        SidecarStageOperationKind::BuildHeaderSidecar => {
            required_relations
                .insert(SidecarCrossSlotRelation::ContiguousGroupAndKeyedSlotCoverage);
        }
        SidecarStageOperationKind::ValidateManifestAndSidecar => {
            required_relations
                .insert(SidecarCrossSlotRelation::ContiguousGroupAndKeyedSlotCoverage);
            required_relations.insert(SidecarCrossSlotRelation::StrictPreDecapsulationPhaseOrder);
            required_relations
                .insert(SidecarCrossSlotRelation::LiveSetMembershipAndSidecarLocators);
        }
    }
    if roster.uses_asset_roster {
        required_relations.insert(SidecarCrossSlotRelation::LiveSetMembershipAndSidecarLocators);
    }
    if ctx.uses_single_use_slot {
        required_relations.insert(SidecarCrossSlotRelation::PreEffectSingleUseMoveRecovery);
    }
    for rel in required_relations {
        require_member_item(
            declaration,
            declaration.required_cross_slot_relations(),
            &rel,
            SidecarUnmetDeclarationConstraint::CrossSlotRelation(rel),
        )?;
    }
    Ok(())
}

const fn kem_construction_for_credential_form(
    credential_form: CredentialForm,
) -> SuiteKemConstructionIdentifier {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            SuiteKemConstructionIdentifier::C12Mp
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => SuiteKemConstructionIdentifier::Bb1DepthOne,
        CredentialForm::AlternativeDDualEntitlement => {
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
        }
    }
}

const fn kdf_for_wrap_suite(wrap_suite: SidecarWrapSuiteIdentifier) -> SuiteKdfIdentifier {
    match wrap_suite {
        SidecarWrapSuiteIdentifier::Kmac256OptionH1 => SuiteKdfIdentifier::Kmac256,
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical => SuiteKdfIdentifier::Blake3Keyed,
    }
}

fn require_inner_item<T: Ord>(
    declaration: &SidecarStageMemberDeclaration,
    set: &BTreeSet<T>,
    value: &T,
    unmet: SidecarUnmetInnerCapability,
) -> InternalAcceptanceUnitReturn {
    if !set.contains(value) {
        return Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: declaration.identifier(),
            unmet,
        });
    }
    Ok(())
}

pub(super) fn validate_inner_capabilities(
    declaration: &SidecarStageMemberDeclaration,
    ctx: &PlanContext,
    roster: &ValidatedLivenessRoster,
) -> Result<ResolvedSuitePrimitives, SidecarStageCompositionRefusal> {
    let caps = declaration.inner_capabilities();
    let required_families = match ctx.operation_kind {
        SidecarStageOperationKind::WrapPieceGroupKey
        | SidecarStageOperationKind::UnwrapPieceGroupKey => BTreeSet::from([
            SidecarRequiredInnerFamily::Kdf,
            SidecarRequiredInnerFamily::PayloadCipher,
        ]),
        SidecarStageOperationKind::BuildHeaderSidecar => {
            let mut families = BTreeSet::from([
                SidecarRequiredInnerFamily::Hashing,
                SidecarRequiredInnerFamily::PayloadCipher,
            ]);
            let source_needs_kem_and_kdf = match ctx.build_source_mode {
                Some(SidecarBuildSourceMode::EncapsulateAndWrap) => true,
                Some(SidecarBuildSourceMode::PreWrappedEntries) | None => false,
            };
            let disclosure_needs_kem_and_kdf = match ctx.plaintext_disclosure_mode {
                PlaintextRootDisclosureMode::Keyed => true,
                PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => false,
            };
            if source_needs_kem_and_kdf || disclosure_needs_kem_and_kdf {
                families.insert(SidecarRequiredInnerFamily::Kem);
                families.insert(SidecarRequiredInnerFamily::Kdf);
            }
            families
        }
        SidecarStageOperationKind::ValidateManifestAndSidecar => {
            BTreeSet::from(SidecarRequiredInnerFamily::ALL)
        }
    };
    for family in required_families {
        require_inner_item(
            declaration,
            &caps.required_inner_families,
            &family,
            SidecarUnmetInnerCapability::RequiredFamily(family),
        )?;
    }

    let resolved_kem = kem_construction_for_credential_form(ctx.credential_form);
    if !resolved_kem.admits_credential_form(ctx.credential_form)
        || !caps.supported_kem_constructions.contains(&resolved_kem)
    {
        return Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: declaration.identifier(),
            unmet: SidecarUnmetInnerCapability::KemConstruction(resolved_kem),
        });
    }
    for slot in &roster.live_slots {
        let slot_kem = kem_construction_for_credential_form(slot.credential_form);
        if !slot_kem.admits_credential_form(slot.credential_form)
            || !caps.supported_kem_constructions.contains(&slot_kem)
        {
            return Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: declaration.identifier(),
                unmet: SidecarUnmetInnerCapability::KemConstruction(slot_kem),
            });
        }
    }

    let resolved_kdf = kdf_for_wrap_suite(ctx.wrap_suite);
    if !resolved_kdf.admits_capability_choice(ctx.credential_form.capability_choice())
        || !caps.supported_kdfs.contains(&resolved_kdf)
    {
        return Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: declaration.identifier(),
            unmet: SidecarUnmetInnerCapability::WrappingKdf(resolved_kdf),
        });
    }
    for slot in &roster.live_slots {
        let slot_kdf = kdf_for_wrap_suite(slot.wrap_suite);
        if !slot_kdf.admits_capability_choice(slot.credential_form.capability_choice())
            || !caps.supported_kdfs.contains(&slot_kdf)
        {
            return Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: declaration.identifier(),
                unmet: SidecarUnmetInnerCapability::WrappingKdf(slot_kdf),
            });
        }
    }

    let payload_cipher = SuitePayloadCipherIdentifier::Aes256Ctr;
    require_inner_item(
        declaration,
        &caps.supported_payload_ciphers,
        &payload_cipher,
        SidecarUnmetInnerCapability::PayloadCipher(payload_cipher),
    )?;

    Ok(ResolvedSuitePrimitives {
        kem: resolved_kem,
        kdf: resolved_kdf,
        payload_cipher,
    })
}
