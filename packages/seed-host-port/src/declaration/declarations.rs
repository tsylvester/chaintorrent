//! Implementations for [`super::SeedHostOutputForm`], [`super::SeedHostFinalityDeclaration`], and [`super::SeedHostDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleCustodyChallengeForm, MerkleRootForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use super::forms::validate_public_single_use_ticket_form;
use super::interface::{
    SeedHostAuthorityScope, SeedHostCrashRepetitionBehavior, SeedHostDeclaration,
    SeedHostDeclarationConstructorParams, SeedHostDeclarationError,
    SeedHostDeclarationTryNewReturn, SeedHostFinalityDeclaration,
    SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityDeclarationTryNewReturn,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInnerFamilyKind,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputForm,
    SeedHostOutputFormConstructorParams, SeedHostOutputFormTryNewReturn, SeedHostOutputSlot,
    SeedHostSlotInheritance,
};

impl SeedHostOutputForm {
    /// Validates `emitted_audit_packet_form` phase, `(operation, effective_finality)` provisional coherence, and `inherited_slots` uniqueness and slot population.
    pub fn try_new(params: SeedHostOutputFormConstructorParams) -> SeedHostOutputFormTryNewReturn {
        if let Some(root_form) = params.emitted_root_form {
            let _ = SeedHostObjectRole::try_from_merkle_object_role(root_form.role())?;
        }
        if let Some(audit_form) = params.emitted_audit_packet_form
            && !audit_form.is_audit_packet()
        {
            return Err(SeedHostDeclarationError::AuditPacketOutputCarriesRequestForm);
        }
        let expected_provisional = match params.operation {
            SeedHostOperationKind::PinCustody
            | SeedHostOperationKind::UpdateHoldingPolicy
            | SeedHostOperationKind::EvictVoluntary => {
                params.effective_finality == Some(SeedHostFinalityMode::Compensable)
            }
            SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::ChallengeCustody
            | SeedHostOperationKind::InspectArchive => false,
        };
        if params.provisional_on_return != expected_provisional {
            return Err(SeedHostDeclarationError::ProvisionalFlagFinalityMismatch {
                operation: params.operation,
                effective_finality: params.effective_finality,
                provisional_on_return: params.provisional_on_return,
            });
        }
        let mut seen_outputs = BTreeSet::new();
        for edge in &params.inherited_slots {
            let slot_populated = match edge.output_slot {
                SeedHostOutputSlot::Root => params.emitted_root_form.is_some(),
                SeedHostOutputSlot::DeploymentId => params.emitted_deployment_id_form.is_some(),
                SeedHostOutputSlot::Locator => params.emitted_locator_form.is_some(),
                SeedHostOutputSlot::AuditPacket => params.emitted_audit_packet_form.is_some(),
            };
            if !slot_populated || !seen_outputs.insert(edge.output_slot) {
                return Err(SeedHostDeclarationError::InvalidOutputFormInheritance);
            }
        }
        Ok(Self {
            operation: params.operation,
            emitted_root_form: params.emitted_root_form,
            emitted_deployment_id_form: params.emitted_deployment_id_form,
            emitted_locator_form: params.emitted_locator_form,
            emitted_audit_packet_form: params.emitted_audit_packet_form,
            effective_holding_kind: params.effective_holding_kind,
            effective_finality: params.effective_finality,
            provisional_on_return: params.provisional_on_return,
            inherited_slots: params.inherited_slots,
        })
    }

    /// Returns the stage operation producing this output form.
    #[must_use]
    pub const fn operation(&self) -> SeedHostOperationKind {
        self.operation
    }

    /// Returns the optional emitted root form.
    #[must_use]
    pub const fn emitted_root_form(&self) -> Option<MerkleRootForm> {
        self.emitted_root_form
    }

    /// Returns the optional emitted deployment-identifier form.
    #[must_use]
    pub const fn emitted_deployment_id_form(&self) -> Option<DeploymentIdFormDescriptor> {
        self.emitted_deployment_id_form
    }

    /// Returns the optional emitted swarm-locator form.
    #[must_use]
    pub const fn emitted_locator_form(&self) -> Option<SwarmLocatorForm> {
        self.emitted_locator_form
    }

    /// Returns the optional emitted custody-challenge audit-packet form.
    #[must_use]
    pub const fn emitted_audit_packet_form(&self) -> Option<MerkleCustodyChallengeForm> {
        self.emitted_audit_packet_form
    }

    /// Returns the optional effective holding retention reason.
    #[must_use]
    pub const fn effective_holding_kind(&self) -> Option<SeedHostHoldingKind> {
        self.effective_holding_kind
    }

    /// Returns the optional effective finality mode.
    #[must_use]
    pub const fn effective_finality(&self) -> Option<SeedHostFinalityMode> {
        self.effective_finality
    }

    /// Returns whether custody state remains provisional until subsequent saga settlement.
    #[must_use]
    pub const fn provisional_on_return(&self) -> bool {
        self.provisional_on_return
    }

    /// Borrows the ordered set of output-to-input slot inheritance edges.
    #[must_use]
    pub const fn inherited_slots(&self) -> &BTreeSet<SeedHostSlotInheritance> {
        &self.inherited_slots
    }
}

impl SeedHostFinalityDeclaration {
    /// Validates non-empty custody finality modes and post-effect refusal compensability rules.
    pub fn try_new(
        params: SeedHostFinalityDeclarationConstructorParams,
    ) -> SeedHostFinalityDeclarationTryNewReturn {
        if params.admitted_custody_finality_modes.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAdmittedFinalityModes);
        }
        if params.can_refuse_after_own_effect && !params.can_refuse_after_admission {
            return Err(
                SeedHostDeclarationError::RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag,
            );
        }
        if params.can_refuse_after_own_effect
            && !params
                .admitted_custody_finality_modes
                .contains(&SeedHostFinalityMode::Compensable)
        {
            return Err(SeedHostDeclarationError::RefusalAfterOwnEffectRequiresCompensableFinality);
        }
        Ok(Self {
            admitted_custody_finality_modes: params.admitted_custody_finality_modes,
            crash_repetition: params.crash_repetition,
            can_refuse_after_admission: params.can_refuse_after_admission,
            can_refuse_after_own_effect: params.can_refuse_after_own_effect,
        })
    }

    /// Borrows the non-empty set of supported custody finality modes.
    #[must_use]
    pub const fn admitted_custody_finality_modes(&self) -> &BTreeSet<SeedHostFinalityMode> {
        &self.admitted_custody_finality_modes
    }

    /// Returns the declared crash-repetition behavior.
    #[must_use]
    pub const fn crash_repetition(&self) -> SeedHostCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Returns whether runtime refusals can occur after plan admission.
    #[must_use]
    pub const fn can_refuse_after_admission(&self) -> bool {
        self.can_refuse_after_admission
    }

    /// Returns whether runtime refusals can follow the member's own effect inside a compensable saga.
    #[must_use]
    pub const fn can_refuse_after_own_effect(&self) -> bool {
        self.can_refuse_after_own_effect
    }
}

impl SeedHostDeclaration {
    /// Validates accepted codec/locator/geometry sets, public-only ticket descriptors, and mandatory delegated custody challenges on `Rqbit`.
    pub fn try_new(
        params: SeedHostDeclarationConstructorParams,
    ) -> SeedHostDeclarationTryNewReturn {
        if params.accepted_merkle_codecs.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAcceptedMerkleCodecs);
        }
        if params.accepted_swarm_codecs.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAcceptedSwarmCodecs);
        }
        if params.accepted_locator_kinds.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAcceptedLocatorKinds);
        }
        let admits_ciphertext_pin = params
            .authority_scope
            .admitted_operations()
            .contains(&SeedHostOperationKind::PinCustody)
            && params
                .authority_scope
                .admitted_object_roles()
                .contains(&SeedHostObjectRole::Ciphertext);
        if admits_ciphertext_pin && params.accepted_piece_geometry_forms.is_empty() {
            return Err(SeedHostDeclarationError::CiphertextPinRequiresAcceptedPieceGeometryForms);
        }
        for &ticket_form in &params.admitted_single_use_ticket_forms {
            let _ = validate_public_single_use_ticket_form(ticket_form)?;
        }
        if params.member_id.is_delegated() && !params.requires_delegated_custody_challenge {
            return Err(
                SeedHostDeclarationError::DelegatedMemberRequiresCustodyChallenge {
                    member_id: params.member_id,
                },
            );
        }
        Ok(Self {
            member_id: params.member_id,
            authority_scope: params.authority_scope,
            accepted_merkle_codecs: params.accepted_merkle_codecs,
            accepted_swarm_codecs: params.accepted_swarm_codecs,
            accepted_locator_kinds: params.accepted_locator_kinds,
            accepted_piece_geometry_forms: params.accepted_piece_geometry_forms,
            admitted_single_use_ticket_forms: params.admitted_single_use_ticket_forms,
            requires_delegated_custody_challenge: params.requires_delegated_custody_challenge,
            declared_inner_families: params.declared_inner_families,
            finality: params.finality,
        })
    }

    /// Returns the selectable member identifier.
    #[must_use]
    pub const fn member_id(&self) -> SeedHostIdentifier {
        self.member_id
    }

    /// Borrows the holder-scoped least-authority capability bounds.
    #[must_use]
    pub const fn authority_scope(&self) -> &SeedHostAuthorityScope {
        &self.authority_scope
    }

    /// Borrows the non-empty accepted Merkle codec set.
    #[must_use]
    pub const fn accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_merkle_codecs
    }

    /// Borrows the non-empty accepted swarm-locator codec set.
    #[must_use]
    pub const fn accepted_swarm_codecs(&self) -> &BTreeSet<SwarmCodecKind> {
        &self.accepted_swarm_codecs
    }

    /// Borrows the non-empty accepted swarm-locator kind set.
    #[must_use]
    pub const fn accepted_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> {
        &self.accepted_locator_kinds
    }

    /// Borrows the accepted piece-geometry form set.
    #[must_use]
    pub const fn accepted_piece_geometry_forms(&self) -> &BTreeSet<PieceGeometryForm> {
        &self.accepted_piece_geometry_forms
    }

    /// Borrows the admitted public single-use ticket form set.
    #[must_use]
    pub const fn admitted_single_use_ticket_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.admitted_single_use_ticket_forms
    }

    /// Returns whether random streaming Merkle custody challenges are mandatory.
    #[must_use]
    pub const fn requires_delegated_custody_challenge(&self) -> bool {
        self.requires_delegated_custody_challenge
    }

    /// Borrows the declared inner family roles required by this concrete or adapter.
    #[must_use]
    pub const fn declared_inner_families(&self) -> &BTreeSet<SeedHostInnerFamilyKind> {
        &self.declared_inner_families
    }

    /// Borrows the member's finality and post-effect refusal declaration.
    #[must_use]
    pub const fn finality(&self) -> &SeedHostFinalityDeclaration {
        &self.finality
    }
}
