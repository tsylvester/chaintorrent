//! Static non-irreversible [`SidecarStageMemberDeclaration`] constructor, getters, and effect-posture predicates for [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    MAX_SIDECAR_GROUPS_PER_BUILD, SidecarCrossSlotRelation, SidecarDeclarationSetField,
    SidecarInnerCapabilityExpectations, SidecarStageDeclarationError, SidecarStageIdentifier,
    SidecarStageMemberDeclaration, SidecarStageMemberDeclarationConstructorParams,
    SidecarStageMemberDeclarationTryNewReturn, SidecarStageOperationKind,
};
use super::interface_error::InternalUnitCheckReturn;

fn check_non_empty<T>(
    set: &BTreeSet<T>,
    set_field: SidecarDeclarationSetField,
) -> InternalUnitCheckReturn {
    if set.is_empty() {
        return Err(SidecarStageDeclarationError::EmptyAcceptedDeclarationSet { set_field });
    }
    Ok(())
}

impl SidecarStageMemberDeclaration {
    /// Constructs a validated static [`SidecarStageMemberDeclaration`], refusing empty sets, out-of-bounds group ceilings, and Option-H1-unsatisfiable `(credential_form, wrap_suite)` combinations.
    pub fn try_new(
        params: SidecarStageMemberDeclarationConstructorParams,
    ) -> SidecarStageMemberDeclarationTryNewReturn {
        check_non_empty(
            &params.accepted_operations,
            SidecarDeclarationSetField::Operations,
        )?;
        check_non_empty(
            &params.accepted_credential_forms,
            SidecarDeclarationSetField::CredentialForms,
        )?;
        check_non_empty(
            &params.accepted_wrap_suites,
            SidecarDeclarationSetField::WrapSuites,
        )?;
        check_non_empty(
            &params.accepted_counter_layouts,
            SidecarDeclarationSetField::CounterLayouts,
        )?;
        check_non_empty(
            &params.accepted_commitment_schemes,
            SidecarDeclarationSetField::CommitmentSchemes,
        )?;
        check_non_empty(
            &params.accepted_plaintext_disclosure_modes,
            SidecarDeclarationSetField::PlaintextDisclosureModes,
        )?;
        check_non_empty(
            &params.accepted_authority_postures,
            SidecarDeclarationSetField::AuthorityPostures,
        )?;
        check_non_empty(
            &params.accepted_hash_card_forms,
            SidecarDeclarationSetField::HashCardForms,
        )?;
        check_non_empty(
            &params.accepted_release_set_forms,
            SidecarDeclarationSetField::ReleaseSetForms,
        )?;
        check_non_empty(
            &params.accepted_merkle_codecs,
            SidecarDeclarationSetField::MerkleCodecs,
        )?;
        check_non_empty(
            &params.accepted_geometry_wire_encodings,
            SidecarDeclarationSetField::GeometryWireEncodings,
        )?;
        check_non_empty(
            &params.accepted_extent_wire_widths,
            SidecarDeclarationSetField::ExtentWireWidths,
        )?;
        check_non_empty(
            &params.accepted_swarm_locator_kinds,
            SidecarDeclarationSetField::SwarmLocatorKinds,
        )?;
        check_non_empty(
            &params.inner_capabilities.required_inner_families,
            SidecarDeclarationSetField::RequiredInnerFamilies,
        )?;
        check_non_empty(
            &params.required_cross_slot_relations,
            SidecarDeclarationSetField::CrossSlotRelations,
        )?;
        check_non_empty(
            &params.inner_capabilities.supported_kem_constructions,
            SidecarDeclarationSetField::KemConstructions,
        )?;
        check_non_empty(
            &params.inner_capabilities.supported_kdfs,
            SidecarDeclarationSetField::SuiteKdfs,
        )?;
        check_non_empty(
            &params.inner_capabilities.supported_payload_ciphers,
            SidecarDeclarationSetField::PayloadCiphers,
        )?;

        if params.max_groups_per_build == 0
            || params.max_groups_per_build > MAX_SIDECAR_GROUPS_PER_BUILD
        {
            return Err(SidecarStageDeclarationError::MaxGroupsPerBuildOutOfBounds {
                declared_groups: params.max_groups_per_build,
                max_groups: MAX_SIDECAR_GROUPS_PER_BUILD,
            });
        }

        for &credential_form in &params.accepted_credential_forms {
            let has_compatible_suite = params
                .accepted_wrap_suites
                .iter()
                .any(|suite| suite.admits_credential_form(credential_form));
            if !has_compatible_suite {
                let first_suite = params.accepted_wrap_suites.iter().copied().next().ok_or(
                    SidecarStageDeclarationError::EmptyAcceptedDeclarationSet {
                        set_field: SidecarDeclarationSetField::WrapSuites,
                    },
                )?;
                return Err(
                    SidecarStageDeclarationError::DeclarationAdmitsDisallowedOptionH1Combination {
                        credential_form,
                        wrap_suite: first_suite,
                    },
                );
            }
        }

        Ok(Self {
            identifier: params.identifier,
            accepted_operations: params.accepted_operations,
            accepted_credential_forms: params.accepted_credential_forms,
            accepted_wrap_suites: params.accepted_wrap_suites,
            accepted_counter_layouts: params.accepted_counter_layouts,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_plaintext_disclosure_modes: params.accepted_plaintext_disclosure_modes,
            accepted_authority_postures: params.accepted_authority_postures,
            accepted_hash_card_forms: params.accepted_hash_card_forms,
            accepted_release_set_forms: params.accepted_release_set_forms,
            accepted_merkle_codecs: params.accepted_merkle_codecs,
            accepted_geometry_wire_encodings: params.accepted_geometry_wire_encodings,
            accepted_extent_wire_widths: params.accepted_extent_wire_widths,
            accepted_swarm_locator_kinds: params.accepted_swarm_locator_kinds,
            required_cross_slot_relations: params.required_cross_slot_relations,
            inner_capabilities: params.inner_capabilities,
            max_groups_per_build: params.max_groups_per_build,
        })
    }

    /// Returns the declared [`SidecarStageIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> SidecarStageIdentifier {
        self.identifier
    }

    /// Borrows the declared non-empty ordered [`SidecarStageOperationKind`] set.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<SidecarStageOperationKind> {
        &self.accepted_operations
    }

    /// Borrows the declared non-empty ordered [`CredentialForm`] set.
    #[must_use]
    pub const fn accepted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.accepted_credential_forms
    }

    /// Borrows the declared non-empty ordered [`SidecarWrapSuiteIdentifier`] set.
    #[must_use]
    pub const fn accepted_wrap_suites(&self) -> &BTreeSet<SidecarWrapSuiteIdentifier> {
        &self.accepted_wrap_suites
    }

    /// Borrows the declared non-empty ordered [`CounterLayout`] set.
    #[must_use]
    pub const fn accepted_counter_layouts(&self) -> &BTreeSet<CounterLayout> {
        &self.accepted_counter_layouts
    }

    /// Borrows the declared non-empty ordered [`CommitmentSchemeId`] set.
    #[must_use]
    pub const fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Borrows the declared non-empty ordered [`PlaintextRootDisclosureMode`] set.
    #[must_use]
    pub const fn accepted_plaintext_disclosure_modes(
        &self,
    ) -> &BTreeSet<PlaintextRootDisclosureMode> {
        &self.accepted_plaintext_disclosure_modes
    }

    /// Borrows the declared non-empty ordered [`DeploymentAuthorityPosture`] set.
    #[must_use]
    pub const fn accepted_authority_postures(&self) -> &BTreeSet<DeploymentAuthorityPosture> {
        &self.accepted_authority_postures
    }

    /// Borrows the declared non-empty ordered [`DeploymentHashCardFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_hash_card_forms(&self) -> &BTreeSet<DeploymentHashCardFormDescriptor> {
        &self.accepted_hash_card_forms
    }

    /// Borrows the declared non-empty ordered [`ReleaseCompatibilitySetFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_release_set_forms(
        &self,
    ) -> &BTreeSet<ReleaseCompatibilitySetFormDescriptor> {
        &self.accepted_release_set_forms
    }

    /// Borrows the declared non-empty ordered [`MerkleCodecKind`] set.
    #[must_use]
    pub const fn accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_merkle_codecs
    }

    /// Borrows the declared non-empty ordered [`PieceGeometryWireEncoding`] set.
    #[must_use]
    pub const fn accepted_geometry_wire_encodings(&self) -> &BTreeSet<PieceGeometryWireEncoding> {
        &self.accepted_geometry_wire_encodings
    }

    /// Borrows the declared non-empty ordered [`ExtentWireWidth`] set.
    #[must_use]
    pub const fn accepted_extent_wire_widths(&self) -> &BTreeSet<ExtentWireWidth> {
        &self.accepted_extent_wire_widths
    }

    /// Borrows the declared non-empty ordered [`SwarmLocatorKind`] set.
    #[must_use]
    pub const fn accepted_swarm_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> {
        &self.accepted_swarm_locator_kinds
    }

    /// Borrows the declared non-empty ordered [`SidecarCrossSlotRelation`] set.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<SidecarCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Borrows the declared [`SidecarInnerCapabilityExpectations`].
    #[must_use]
    pub const fn inner_capabilities(&self) -> &SidecarInnerCapabilityExpectations {
        &self.inner_capabilities
    }

    /// Returns the declared per-call group ceiling (`1..=MAX_SIDECAR_GROUPS_PER_BUILD`).
    #[must_use]
    pub const fn max_groups_per_build(&self) -> usize {
        self.max_groups_per_build
    }

    /// Reports that `sidecar-stage-port` performs zero irreversible side effects (`false`, zero `reconcile` surface).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        false
    }

    /// Reports that `sidecar-stage-port` repeats zero external side effects after a crash (`false`).
    #[must_use]
    pub const fn repeats_external_effect_after_crash(&self) -> bool {
        false
    }

    /// Reports that `sidecar-stage-port` can raise typed runtime value refusals after plan admission (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        true
    }

    /// Reports that `sidecar-stage-port` never refuses after an irreversible effect of its own (`false`).
    #[must_use]
    pub const fn can_refuse_after_own_irreversible_effect(&self) -> bool {
        false
    }
}
