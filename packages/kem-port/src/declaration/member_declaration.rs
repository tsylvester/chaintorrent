//! Implementations for `KemIdentityBindingForm`, `KemStagePlanParams`, `KemInputSlotForms`, and `KemMemberDeclaration`.

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use super::interface::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemComputedOutputFormsReturn,
    KemCrashRepetition, KemCredentialFormResolveReturn, KemCrossSlotRelation, KemDeclarationError,
    KemEffectPosture, KemIdentifier, KemIdentityBindingForm, KemInputSlotForms,
    KemMemberDeclaration, KemMemberDeclarationConstructorParams, KemMemberDeclarationReturn,
    KemOperation, KemOutputSlotForms, KemReissueHopBound, KemRuntimeFailurePosture,
    KemStagePlanParams, KemSupportedScopes,
};

impl KemIdentityBindingForm {
    /// Projects the [`IdentityScope`] represented by this binding form.
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        match self {
            Self::AssetDeployment { .. } => IdentityScope::Asset,
            Self::EntitlementToken { .. } => IdentityScope::Entitlement,
        }
    }

    /// Projects the [`DeploymentIdFormDescriptor`] carried by this binding form.
    #[must_use]
    pub const fn deployment_id_form(self) -> DeploymentIdFormDescriptor {
        match self {
            Self::AssetDeployment { deployment_id_form }
            | Self::EntitlementToken {
                deployment_id_form, ..
            } => deployment_id_form,
        }
    }

    /// Projects the [`EntitlementIdFormDescriptor`] when present (`None` on [`Self::AssetDeployment`]).
    #[must_use]
    pub const fn entitlement_id_form(self) -> Option<EntitlementIdFormDescriptor> {
        match self {
            Self::AssetDeployment { .. } => None,
            Self::EntitlementToken {
                entitlement_id_form,
                ..
            } => Some(entitlement_id_form),
        }
    }

    /// Reports whether `capability_choice` is compatible with this identity-binding form and entitlement token width (`CD-08`, `S32`).
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::AssetDeployment {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            } => match capability_choice {
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::ModuleLweCat3
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254 => true,
                AlgebraicCapabilityChoice::DualModuleLweBls12_381 => false,
            },
            Self::EntitlementToken {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                entitlement_id_form,
            } => match (entitlement_id_form, capability_choice) {
                (
                    EntitlementIdFormDescriptor::EvmUint256
                    | EntitlementIdFormDescriptor::ProtocolBytes64,
                    AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                )
                | (
                    EntitlementIdFormDescriptor::EvmUint256,
                    AlgebraicCapabilityChoice::Bls12_381 | AlgebraicCapabilityChoice::Bn254,
                ) => true,
                (
                    EntitlementIdFormDescriptor::ProtocolBytes64,
                    AlgebraicCapabilityChoice::Bls12_381 | AlgebraicCapabilityChoice::Bn254,
                )
                | (
                    EntitlementIdFormDescriptor::EvmUint256
                    | EntitlementIdFormDescriptor::ProtocolBytes64,
                    AlgebraicCapabilityChoice::ModuleLweCat5
                    | AlgebraicCapabilityChoice::ModuleLweCat3,
                ) => false,
            },
        }
    }
}

impl KemStagePlanParams {
    /// Reports whether `(self.operation, self.delivery_purpose)` is a valid operation-purpose pairing.
    #[must_use]
    pub const fn admits_operation_purpose(self) -> bool {
        if self.operation.requires_delivery_purpose() {
            match self.delivery_purpose {
                Some(purpose) => self.operation.admits_delivery_purpose(purpose),
                None => false,
            }
        } else {
            self.delivery_purpose.is_none()
        }
    }

    /// Detects attempted holder-assisted [`DeliveryPurpose::Grant`] authorship under [`IdentityScope::Entitlement`] (`CD-08`, `S32`).
    #[must_use]
    pub const fn is_holder_assisted_grant_under_entitlement_scope(self) -> bool {
        match self.delivery_purpose {
            Some(DeliveryPurpose::Grant) => !self.identity_scope.admits_holder_assisted_grant(),
            Some(
                DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Replacement,
            )
            | None => false,
        }
    }

    /// Projects the expected [`SingleUseCommitMode`] when `self.delivery_purpose` is present and compatible with `self.operation`.
    #[must_use]
    pub const fn expected_single_use_commit_mode(self) -> Option<SingleUseCommitMode> {
        match self.delivery_purpose {
            Some(purpose) => self.operation.single_use_commit_mode_for_purpose(purpose),
            None => None,
        }
    }
}

impl KemInputSlotForms {
    /// Projects the [`KemOperation`] owning this input-slot descriptor set.
    #[must_use]
    pub const fn operation(self) -> KemOperation {
        match self {
            Self::Setup => KemOperation::Setup,
            Self::Issue { .. } => KemOperation::Issue,
            Self::Reissue { .. } => KemOperation::Reissue,
            Self::Encapsulate { .. } => KemOperation::Encapsulate,
            Self::Decapsulate { .. } => KemOperation::Decapsulate,
        }
    }

    /// Projects the cross-slot descriptor and decoded-digest relation enforced by this input-slot set.
    #[must_use]
    pub const fn cross_slot_relation(self) -> KemCrossSlotRelation {
        match self {
            Self::Setup => KemCrossSlotRelation::NoneRequired,
            Self::Encapsulate { .. } => KemCrossSlotRelation::CredentialFormAndDeploymentBinding,
            Self::Issue { .. } | Self::Reissue { .. } | Self::Decapsulate { .. } => {
                KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope
            }
        }
    }
}

impl KemMemberDeclaration {
    /// Validates every canonical capability, construction, statement-form, collaborator, scope, `O(1)` geometry, `∞`-hop reissue, posture, and credential-form invariant for `params.identifier`.
    pub fn try_new(params: KemMemberDeclarationConstructorParams) -> KemMemberDeclarationReturn {
        let expected_capability = params.identifier.capability_choice();
        if params.capability_choice != expected_capability {
            return Err(KemDeclarationError::CapabilityChoiceMismatch {
                identifier: params.identifier,
                expected: expected_capability,
                actual: params.capability_choice,
            });
        }

        let expected_construction = params.identifier.kem_construction();
        if params.kem_construction != expected_construction {
            return Err(KemDeclarationError::KemConstructionMismatch {
                identifier: params.identifier,
                expected: expected_construction,
                actual: params.kem_construction,
            });
        }

        let expected_statement_form = params.identifier.compatibility_statement_form();
        if params.compatibility_statement_form != expected_statement_form {
            return Err(KemDeclarationError::CompatibilityStatementFormMismatch {
                identifier: params.identifier,
                expected: expected_statement_form,
                actual: params.compatibility_statement_form,
            });
        }

        let expected_collaborator_profile = params.identifier.collaborator_profile();
        if params.collaborator_profile != expected_collaborator_profile {
            return Err(KemDeclarationError::CollaboratorProfileMismatch {
                identifier: params.identifier,
                expected: expected_collaborator_profile,
                actual: params.collaborator_profile,
            });
        }

        let expected_scopes = params.identifier.supported_scopes();
        if params.supported_scopes != expected_scopes {
            return Err(KemDeclarationError::SupportedScopesMismatch {
                identifier: params.identifier,
                expected: expected_scopes,
                actual: params.supported_scopes,
            });
        }

        let expected_geometry = params.identifier.capsule_geometry();
        if params.capsule_geometry != expected_geometry {
            return Err(KemDeclarationError::CapsuleGeometryMismatch {
                identifier: params.identifier,
                expected: expected_geometry,
                actual: params.capsule_geometry,
            });
        }

        let expected_hop_bound = params.identifier.reissue_hop_bound();
        if params.reissue_hop_bound != expected_hop_bound {
            return Err(KemDeclarationError::ReissueHopBoundMismatch {
                identifier: params.identifier,
                expected: expected_hop_bound,
                actual: params.reissue_hop_bound,
            });
        }

        let expected_effect = KemEffectPosture::PureInProcessZeroIrreversibleEffects;
        if params.effect_posture != expected_effect {
            return Err(KemDeclarationError::EffectPostureMismatch {
                identifier: params.identifier,
                expected: expected_effect,
                actual: params.effect_posture,
            });
        }

        let expected_crash = KemCrashRepetition::StatelessSafeRerun;
        if params.crash_repetition != expected_crash {
            return Err(KemDeclarationError::CrashRepetitionMismatch {
                identifier: params.identifier,
                expected: expected_crash,
                actual: params.crash_repetition,
            });
        }

        let expected_runtime_failure =
            KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery;
        if params.runtime_failure_posture != expected_runtime_failure {
            return Err(KemDeclarationError::RuntimeFailurePostureMismatch {
                identifier: params.identifier,
                expected: expected_runtime_failure,
                actual: params.runtime_failure_posture,
            });
        }

        let expected_forms: BTreeSet<CredentialForm> = params
            .identifier
            .admitted_credential_forms()
            .iter()
            .copied()
            .collect();
        if params.admitted_credential_forms != expected_forms {
            return Err(KemDeclarationError::AdmittedCredentialFormsMismatch {
                identifier: params.identifier,
                expected: expected_forms,
                actual: params.admitted_credential_forms,
            });
        }

        Ok(Self {
            identifier: params.identifier,
            capability_choice: params.capability_choice,
            kem_construction: params.kem_construction,
            compatibility_statement_form: params.compatibility_statement_form,
            collaborator_profile: params.collaborator_profile,
            supported_scopes: params.supported_scopes,
            capsule_geometry: params.capsule_geometry,
            reissue_hop_bound: params.reissue_hop_bound,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
            runtime_failure_posture: params.runtime_failure_posture,
            admitted_credential_forms: params.admitted_credential_forms,
        })
    }

    /// Returns the validated [`KemIdentifier`] of this member declaration.
    #[must_use]
    pub const fn identifier(&self) -> KemIdentifier {
        self.identifier
    }

    /// Returns the validated [`AlgebraicCapabilityChoice`] of this member declaration.
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.capability_choice
    }

    /// Returns the validated [`SuiteKemConstructionIdentifier`] of this member declaration.
    #[must_use]
    pub const fn kem_construction(&self) -> SuiteKemConstructionIdentifier {
        self.kem_construction
    }

    /// Returns the validated [`CompatibilityStatementFormDescriptor`] of this member declaration.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Projects the closed [`KemCollaboratorSet`] of this member declaration.
    #[must_use]
    pub const fn collaborator_set(&self) -> KemCollaboratorSet {
        self.collaborator_profile.collaborator_set()
    }

    /// Returns the validated [`KemCollaboratorProfile`] of this member declaration.
    #[must_use]
    pub const fn collaborator_profile(&self) -> KemCollaboratorProfile {
        self.collaborator_profile
    }

    /// Returns the validated [`KemSupportedScopes`] of this member declaration.
    #[must_use]
    pub const fn supported_scopes(&self) -> KemSupportedScopes {
        self.supported_scopes
    }

    /// Returns the validated `O(1)` [`KemCapsuleGeometry`] (`R01`).
    #[must_use]
    pub const fn capsule_geometry(&self) -> KemCapsuleGeometry {
        self.capsule_geometry
    }

    /// Returns the validated unbounded-hop [`KemReissueHopBound`] (`R09`).
    #[must_use]
    pub const fn reissue_hop_bound(&self) -> KemReissueHopBound {
        self.reissue_hop_bound
    }

    /// Returns the validated [`KemEffectPosture`].
    #[must_use]
    pub const fn effect_posture(&self) -> KemEffectPosture {
        self.effect_posture
    }

    /// Returns the validated [`KemCrashRepetition`] posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> KemCrashRepetition {
        self.crash_repetition
    }

    /// Returns the validated [`KemRuntimeFailurePosture`].
    #[must_use]
    pub const fn runtime_failure_posture(&self) -> KemRuntimeFailurePosture {
        self.runtime_failure_posture
    }

    /// Borrows the set of closed [`CredentialForm`] variants admitted by this member.
    #[must_use]
    pub const fn admitted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.admitted_credential_forms
    }

    /// Reports whether `identity_scope` is supported by this member (`CD-08`, `S32`).
    #[must_use]
    pub const fn admits_identity_scope(&self, identity_scope: IdentityScope) -> bool {
        self.identifier.admits_identity_scope(identity_scope)
    }

    /// Reports whether `credential_form` is admitted by this member.
    #[must_use]
    pub const fn admits_credential_form(&self, credential_form: CredentialForm) -> bool {
        self.identifier.admits_credential_form(credential_form)
    }

    /// Reports whether `suite_kdf` is admitted by this member.
    #[must_use]
    pub const fn admits_suite_kdf(&self, suite_kdf: SuiteKdfIdentifier) -> bool {
        self.identifier.admits_suite_kdf(suite_kdf)
    }

    /// Reports whether `(wrap_suite, credential_form)` is admitted by this member.
    #[must_use]
    pub const fn admits_sidecar_wrap_suite(
        &self,
        wrap_suite: SidecarWrapSuiteIdentifier,
        credential_form: CredentialForm,
    ) -> bool {
        self.identifier
            .admits_sidecar_wrap_suite(wrap_suite, credential_form)
    }

    /// Reports whether `chain_forms` is admitted by this member.
    #[must_use]
    pub const fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        self.identifier.admits_chain_forms(chain_forms)
    }

    /// Reports whether `(verifier_form, credential_form)` is admitted by this member.
    #[must_use]
    pub const fn admits_verifier_form(
        &self,
        verifier_form: VerifierForm,
        credential_form: CredentialForm,
    ) -> bool {
        self.identifier
            .admits_verifier_form(verifier_form, credential_form)
    }

    /// Resolves the unique [`CredentialForm`] for `(self.identifier(), identity_scope)`.
    pub fn resolve_credential_form(
        &self,
        identity_scope: IdentityScope,
    ) -> KemCredentialFormResolveReturn {
        self.identifier.resolve_credential_form(identity_scope)
    }

    /// Computes the exact [`KemOutputSlotForms`] emitted by `operation` under `identity_scope` when `identity_scope` is supported by this member.
    pub fn compute_output_slot_forms(
        &self,
        operation: KemOperation,
        identity_scope: IdentityScope,
    ) -> KemComputedOutputFormsReturn {
        let credential_form = self.resolve_credential_form(identity_scope)?;
        Ok(KemOutputSlotForms::resolve_for_operation(
            operation,
            credential_form,
        ))
    }
}
