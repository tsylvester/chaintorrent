//! Stage plan-parameter and closed slot form-descriptor projections and Option H1 / Option C1 / First Finder posture validators for [`super`].

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    SidecarBuildSourceMode, SidecarBuildSourceSlotForm, SidecarInputSlot, SidecarKeySlotForm,
    SidecarPieceGroupKeySlotForm, SidecarPlanParamsValidateReturn, SidecarReleaseAdmissionPolicy,
    SidecarStageDeclarationError, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm, SidecarValidationTargetScope,
    SidecarVerificationCarrierForm,
};
use super::interface_error::InternalUnitCheckReturn;

pub(super) fn validate_common_posture_and_option_h1(
    authority_posture: DeploymentAuthorityPosture,
    credential_form: CredentialForm,
    wrap_suite: SidecarWrapSuiteIdentifier,
    deployment_commitment_scheme: CommitmentSchemeId,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode,
) -> InternalUnitCheckReturn {
    let identity_scope = credential_form.identity_scope();
    let capability_choice = credential_form.capability_choice();
    match authority_posture {
        DeploymentAuthorityPosture::FirstFinderEscrow => {
            let is_asset_public = match (identity_scope, plaintext_disclosure_mode) {
                (IdentityScope::Asset, PlaintextRootDisclosureMode::Public) => true,
                (
                    IdentityScope::Asset,
                    PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
                )
                | (
                    IdentityScope::Entitlement,
                    PlaintextRootDisclosureMode::Public
                    | PlaintextRootDisclosureMode::Keyed
                    | PlaintextRootDisclosureMode::Absent,
                ) => false,
            };
            if !is_asset_public {
                return Err(
                    SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                        actual_scope: identity_scope,
                        actual_mode: plaintext_disclosure_mode,
                    },
                );
            }
        }
        DeploymentAuthorityPosture::ExplicitPublisher => {}
    }

    match plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => {}
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => {
            if !capability_choice.uses_lattice_algebra() {
                return Err(
                    SidecarStageDeclarationError::ConfidentialDisclosureRequiresLatticeCapability {
                        disclosure_mode: plaintext_disclosure_mode,
                        capability_choice,
                    },
                );
            }
        }
    }

    if !wrap_suite.admits_credential_form(credential_form) {
        return Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
            credential_form,
            wrap_suite,
        });
    }

    match deployment_commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {}
        CommitmentSchemeId::Blake3Bao1k => {
            if capability_choice.uses_lattice_algebra() {
                return Err(
                    SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability {
                        scheme_id: deployment_commitment_scheme,
                        capability_choice,
                    },
                );
            }
        }
    }

    Ok(())
}

pub(super) fn validate_hash_card_and_release_policy(
    hash_card_form: DeploymentHashCardFormDescriptor,
    release_admission_policy: SidecarReleaseAdmissionPolicy,
    credential_form: CredentialForm,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode,
) -> InternalUnitCheckReturn {
    if !hash_card_form.admits_disclosure_mode(plaintext_disclosure_mode) {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::HashCard,
                right_slot: SidecarInputSlot::PlanParameters,
            },
        );
    }
    let statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(
        credential_form.capability_choice(),
    );
    match release_admission_policy {
        SidecarReleaseAdmissionPolicy::StandaloneStatement => {}
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(release_form) => {
            if !release_form.admits_statement_form(statement_form) {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::ReleaseCompatibilitySet,
                        right_slot: SidecarInputSlot::CompatibilityStatement,
                    },
                );
            }
        }
    }
    Ok(())
}

impl SidecarKeySlotForm {
    /// Projects the [`EncapsulatedKeyFormDescriptor`] fixed by `self.credential_form`.
    #[must_use]
    pub const fn encapsulated_key_form(self) -> EncapsulatedKeyFormDescriptor {
        EncapsulatedKeyFormDescriptor::from_credential_form(self.credential_form)
    }
}

impl SidecarPieceGroupKeySlotForm {
    /// Projects the [`PieceGroupKeyFormDescriptor`] fixed by `self.counter_layout`.
    #[must_use]
    pub const fn piece_group_key_form(self) -> PieceGroupKeyFormDescriptor {
        PieceGroupKeyFormDescriptor::from_counter_layout(self.counter_layout)
    }
}

impl SidecarUnwrapSourceSlotForm {
    /// Projects the [`SidecarUnwrapSourceKind`] of this unwrap source slot.
    #[must_use]
    pub const fn source_kind(self) -> SidecarUnwrapSourceKind {
        match self {
            Self::SidecarEntry(_) => SidecarUnwrapSourceKind::SidecarEntry,
            Self::StandaloneWrappedKey { .. } => SidecarUnwrapSourceKind::StandaloneWrappedKey,
        }
    }

    /// Projects the governing [`CredentialForm`] of this unwrap source slot.
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::SidecarEntry(entry_form) => entry_form.credential_form(),
            Self::StandaloneWrappedKey {
                credential_form, ..
            } => credential_form,
        }
    }

    /// Projects the [`SidecarWrapSuiteIdentifier`] of this unwrap source slot.
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        match self {
            Self::SidecarEntry(entry_form) => entry_form.wrap_suite(),
            Self::StandaloneWrappedKey {
                wrapped_key_form, ..
            } => wrapped_key_form.wrap_suite(),
        }
    }

    /// Projects `Some(CounterLayout)` on `StandaloneWrappedKey` or `None` on `SidecarEntry`.
    #[must_use]
    pub const fn counter_layout(self) -> Option<CounterLayout> {
        match self {
            Self::SidecarEntry(_) => None,
            Self::StandaloneWrappedKey {
                wrapped_key_form, ..
            } => Some(wrapped_key_form.counter_layout()),
        }
    }
}

impl SidecarBuildSourceSlotForm {
    /// Projects the [`SidecarBuildSourceMode`] of this build source slot.
    #[must_use]
    pub const fn source_mode(self) -> SidecarBuildSourceMode {
        match self {
            Self::EncapsulateAndWrap { .. } => SidecarBuildSourceMode::EncapsulateAndWrap,
            Self::PreWrappedEntries { .. } => SidecarBuildSourceMode::PreWrappedEntries,
        }
    }
}

impl SidecarVerificationCarrierForm {
    /// Projects the [`SidecarValidationTargetScope`] of this verification carrier slot.
    #[must_use]
    pub const fn target_scope(self) -> SidecarValidationTargetScope {
        match self {
            Self::FullBundle(_) => SidecarValidationTargetScope::FullSidecarBundle,
            Self::VerifiedGroupSlice { .. } => {
                SidecarValidationTargetScope::SingleGroupVerifiedSlice
            }
        }
    }
}

impl SidecarStagePlanParams {
    /// Projects the [`SidecarStageOperationKind`] selected by these stage plan parameters.
    #[must_use]
    pub const fn operation_kind(self) -> SidecarStageOperationKind {
        match self {
            Self::WrapPieceGroupKey(_) => SidecarStageOperationKind::WrapPieceGroupKey,
            Self::UnwrapPieceGroupKey(_) => SidecarStageOperationKind::UnwrapPieceGroupKey,
            Self::BuildHeaderSidecar(_) => SidecarStageOperationKind::BuildHeaderSidecar,
            Self::ValidateManifestAndSidecar(_) => {
                SidecarStageOperationKind::ValidateManifestAndSidecar
            }
        }
    }

    /// Validates First Finder posture, Option C1 disclosure, Option H1 capability, and release-set alignment on `self`.
    pub fn validate(self) -> SidecarPlanParamsValidateReturn {
        match self {
            Self::WrapPieceGroupKey(plan) => {
                validate_common_posture_and_option_h1(
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                Ok(Self::WrapPieceGroupKey(plan))
            }
            Self::UnwrapPieceGroupKey(plan) => {
                validate_common_posture_and_option_h1(
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                Ok(Self::UnwrapPieceGroupKey(plan))
            }
            Self::BuildHeaderSidecar(plan) => {
                if plan.authority_posture == DeploymentAuthorityPosture::FirstFinderEscrow
                    && plan
                        .capsule_derivation_mode
                        .derivation_role()
                        .requires_explicit_publisher_posture()
                {
                    return Err(
                        SidecarStageDeclarationError::PublisherCapsuleDerivationForbiddenUnderEscrow,
                    );
                }
                validate_common_posture_and_option_h1(
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                Ok(Self::BuildHeaderSidecar(plan))
            }
            Self::ValidateManifestAndSidecar(plan) => {
                validate_common_posture_and_option_h1(
                    plan.hash_card_form.authority_posture(),
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                validate_hash_card_and_release_policy(
                    plan.hash_card_form,
                    plan.release_admission_policy,
                    plan.credential_form,
                    plan.plaintext_disclosure_mode,
                )?;
                Ok(Self::ValidateManifestAndSidecar(plan))
            }
        }
    }
}
