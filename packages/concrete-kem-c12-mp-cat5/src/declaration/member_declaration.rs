//! Implementation of [`super::C12MpCat5Declaration`] construction, static metadata projections, per-operation slot and stage-plan resolvers, suite-compatibility predicates, and pre-fold inner collaborator declaration admissions.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use entropy_port::declaration::{EntropyDeclaration, EntropyIdentifier};
use hashing_port::declaration::HashingMemberDeclaration;
use kdf_port::declaration::KdfMemberDeclaration;
use kem_port::declaration::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemCrashRepetition,
    KemCrossSlotRelation, KemEffectPosture, KemIdentifier, KemIdentityBindingForm,
    KemInputSlotForms, KemMemberDeclaration, KemOperation, KemReissueHopBound,
    KemRuntimeFailurePosture, KemStagePlanParams, KemSupportedScopes,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::settings::C12MpCat5Settings;

use super::interface::{
    C12_MP_CAT5_CREDENTIAL_FORM, C12_MP_CAT5_DECLARATION_MEMBER, C12_MP_CAT5_IDENTITY_SCOPE,
    C12MpCat5Declaration, C12MpCat5DeclarationConstructReturn,
    C12MpCat5DeclarationConstructorParams, C12MpCat5DeclarationError,
    C12MpCat5HashingAdmissionReturn, C12MpCat5InnerSelections, C12MpCat5KdfAdmissionReturn,
    C12MpCat5OutputFormsReturn, C12MpCat5ScopedEntropyDeclarationReturn,
    C12MpCat5StagePlanAdmissionReturn,
};

impl C12MpCat5Declaration {
    /// Validates `params.kem_declaration.identifier() == KemIdentifier::C12MpCat5` and seals the validated Category 5 `C12-MP` member declaration (`CD-08`, `CR-08`).
    pub fn try_new(
        params: C12MpCat5DeclarationConstructorParams,
    ) -> C12MpCat5DeclarationConstructReturn {
        let actual = params.kem_declaration.identifier();
        if actual != C12_MP_CAT5_DECLARATION_MEMBER {
            return Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
                expected: C12_MP_CAT5_DECLARATION_MEMBER,
                actual,
            });
        }
        Ok(Self {
            settings: params.settings,
            kem_declaration: params.kem_declaration,
            inner_selections: params.inner_selections,
        })
    }

    /// Returns the boundary-validated zero-setting [`C12MpCat5Settings`] value.
    #[must_use]
    pub const fn settings(&self) -> C12MpCat5Settings {
        self.settings
    }

    /// Borrows the canonical [`KemMemberDeclaration`] for `KemIdentifier::C12MpCat5`.
    #[must_use]
    pub const fn kem_declaration(&self) -> &KemMemberDeclaration {
        &self.kem_declaration
    }

    /// Borrows the validated Category 5 `C12-MP` [`C12MpCat5InnerSelections`].
    #[must_use]
    pub const fn inner_selections(&self) -> &C12MpCat5InnerSelections {
        &self.inner_selections
    }

    /// Returns `KemIdentifier::C12MpCat5`.
    #[must_use]
    pub const fn member_identifier(&self) -> KemIdentifier {
        self.kem_declaration.identifier()
    }

    /// Returns `AlgebraicCapabilityChoice::ModuleLweCat5`.
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.kem_declaration.capability_choice()
    }

    /// Returns `IdentityScope::Asset` (`CD-08`).
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        let _ = &self.kem_declaration;
        C12_MP_CAT5_IDENTITY_SCOPE
    }

    /// Projects `SingleUseScope::AssetScope` via `IdentityScope::to_single_use_scope` (`CD-08`).
    #[must_use]
    pub const fn single_use_scope(&self) -> SingleUseScope {
        self.identity_scope().to_single_use_scope()
    }

    /// Returns `CredentialForm::C12MpCat5Asset`.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        let _ = &self.kem_declaration;
        C12_MP_CAT5_CREDENTIAL_FORM
    }

    /// Returns `SuiteKemConstructionIdentifier::C12Mp`.
    #[must_use]
    pub const fn kem_construction(&self) -> SuiteKemConstructionIdentifier {
        self.kem_declaration.kem_construction()
    }

    /// Returns `CompatibilityStatementFormDescriptor::PurePostQuantumLattice`.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.kem_declaration.compatibility_statement_form()
    }

    /// Returns `KemCollaboratorSet::LatticeXof` (`CR-08`).
    #[must_use]
    pub const fn collaborator_set(&self) -> KemCollaboratorSet {
        self.kem_declaration.collaborator_set()
    }

    /// Returns `KemCollaboratorProfile::LatticeXofOnly` (`CR-08`).
    #[must_use]
    pub const fn collaborator_profile(&self) -> KemCollaboratorProfile {
        self.kem_declaration.collaborator_profile()
    }

    /// Returns `KemSupportedScopes::AssetOnly` (`CD-08`).
    #[must_use]
    pub const fn supported_scopes(&self) -> KemSupportedScopes {
        self.kem_declaration.supported_scopes()
    }

    /// Returns `KemCapsuleGeometry::SupplyIndependentConstant` (`O(1)` capsule geometry).
    #[must_use]
    pub const fn capsule_geometry(&self) -> KemCapsuleGeometry {
        self.kem_declaration.capsule_geometry()
    }

    /// Returns `KemReissueHopBound::Unbounded` (`∞`-hop holder `reissue`).
    #[must_use]
    pub const fn reissue_hop_bound(&self) -> KemReissueHopBound {
        self.kem_declaration.reissue_hop_bound()
    }

    /// Returns `KemEffectPosture::PureInProcessZeroIrreversibleEffects`.
    #[must_use]
    pub const fn effect_posture(&self) -> KemEffectPosture {
        self.kem_declaration.effect_posture()
    }

    /// Returns `KemCrashRepetition::StatelessSafeRerun`.
    #[must_use]
    pub const fn crash_repetition(&self) -> KemCrashRepetition {
        self.kem_declaration.crash_repetition()
    }

    /// Returns `KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery`.
    #[must_use]
    pub const fn runtime_failure_posture(&self) -> KemRuntimeFailurePosture {
        self.kem_declaration.runtime_failure_posture()
    }

    /// Reports `false` because pure post-quantum Category 5 `C12-MP` uses zero pairing or hash-to-scalar collaborators (`CR-08`).
    #[must_use]
    pub const fn uses_pairing_collaborators(&self) -> bool {
        self.collaborator_set().uses_pairing_and_hash_to_scalar()
    }

    /// Projects the fixed `C12MpCat5Asset` [`KemInputSlotForms`] accepted by `operation` (`CD-08`, `CR-08`).
    #[must_use]
    pub const fn accepted_input_slot_forms(&self, operation: KemOperation) -> KemInputSlotForms {
        let single_use_scope = self.single_use_scope();
        let identity_binding = KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        };
        match operation {
            KemOperation::Setup => KemInputSlotForms::Setup,
            KemOperation::Issue => KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding,
            },
            KemOperation::Reissue => KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: single_use_scope,
                identity_binding,
            },
            KemOperation::Encapsulate => KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            KemOperation::Decapsulate => KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding,
            },
        }
    }

    /// Projects the [`KemCrossSlotRelation`] enforced across input slots for `operation`.
    #[must_use]
    pub const fn required_cross_slot_relation(
        &self,
        operation: KemOperation,
    ) -> KemCrossSlotRelation {
        self.accepted_input_slot_forms(operation)
            .cross_slot_relation()
    }

    /// Computes the `C12MpCat5Asset` [`kem_port::declaration::KemOutputSlotForms`] emitted by `operation` under `identity_scope`, refusing `IdentityScope::Entitlement` closed (`CD-08`).
    pub fn compute_output_slot_forms(
        &self,
        operation: KemOperation,
        identity_scope: IdentityScope,
    ) -> C12MpCat5OutputFormsReturn {
        self.kem_declaration
            .compute_output_slot_forms(operation, identity_scope)
            .map_err(C12MpCat5DeclarationError::KemDeclaration)
    }

    /// Validates `stage_plan_params` against pure-PQ asset-scope `C12-MP` grant policy, scope bounds, and operation-purpose pairing, returning the expected [`boundary_wrappers::single_use_wrapper::SingleUseCommitMode`] (`CD-08`).
    pub fn admit_stage_plan_params(
        &self,
        stage_plan_params: KemStagePlanParams,
    ) -> C12MpCat5StagePlanAdmissionReturn {
        if stage_plan_params.is_holder_assisted_grant_under_entitlement_scope() {
            return Err(C12MpCat5DeclarationError::HolderAssistedGrantRefusedForEntitlementScope);
        }
        if !self
            .kem_declaration
            .admits_identity_scope(stage_plan_params.identity_scope)
        {
            return Err(C12MpCat5DeclarationError::UnsupportedIdentityScope {
                attempted_scope: stage_plan_params.identity_scope,
            });
        }
        if !stage_plan_params.admits_operation_purpose() {
            return Err(
                C12MpCat5DeclarationError::IncompatibleOperationDeliveryPurpose {
                    operation: stage_plan_params.operation,
                    delivery_purpose: stage_plan_params.delivery_purpose,
                },
            );
        }
        Ok(stage_plan_params.expected_single_use_commit_mode())
    }

    /// Reports whether `suite_kdf` is compatible with Category 5 `C12-MP` (`SuiteKdfIdentifier::Kmac256` only).
    #[must_use]
    pub const fn admits_suite_kdf(&self, suite_kdf: SuiteKdfIdentifier) -> bool {
        self.kem_declaration.admits_suite_kdf(suite_kdf)
    }

    /// Reports whether `wrap_suite` is compatible with `CredentialForm::C12MpCat5Asset` (`SidecarWrapSuiteIdentifier::Kmac256OptionH1` only).
    #[must_use]
    pub const fn admits_sidecar_wrap_suite(&self, wrap_suite: SidecarWrapSuiteIdentifier) -> bool {
        self.kem_declaration
            .admits_sidecar_wrap_suite(wrap_suite, self.credential_form())
    }

    /// Reports whether `chain_forms` is compatible with `AlgebraicCapabilityChoice::ModuleLweCat5` (`Evm` and `ChainPq`).
    #[must_use]
    pub const fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        self.kem_declaration.admits_chain_forms(chain_forms)
    }

    /// Reports whether `verifier_form` is compatible with `CredentialForm::C12MpCat5Asset` (`Lnp22VeCat5RegimeB` and `Lnp22VeCat5RegimeA`).
    #[must_use]
    pub const fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        self.kem_declaration
            .admits_verifier_form(verifier_form, self.credential_form())
    }

    /// Reports whether `statement_version` is compatible with Category 5 `C12-MP` (`DeliveryStatementVersion::UnchainedLnp22` only).
    #[must_use]
    pub const fn admits_statement_version(
        &self,
        statement_version: DeliveryStatementVersion,
    ) -> bool {
        let _ = &self.kem_declaration;
        match statement_version {
            DeliveryStatementVersion::UnchainedLnp22 => true,
            DeliveryStatementVersion::ChainedSchnorr
            | DeliveryStatementVersion::AlternativeDConjunctive => false,
        }
    }

    /// Narrows `entropy_declaration` (`EntropyIdentifier::Os`) to `self.inner_selections().entropy_handle_scope()` (`32..=512` bytes), refusing widening beyond the inner member's draw bounds (`CR-08`).
    pub fn admit_inner_entropy_declaration(
        &self,
        entropy_declaration: &EntropyDeclaration,
    ) -> C12MpCat5ScopedEntropyDeclarationReturn {
        match entropy_declaration.identifier() {
            EntropyIdentifier::Os => (),
        }
        entropy_declaration
            .try_with_handle_scope(self.inner_selections.entropy_handle_scope())
            .map_err(C12MpCat5DeclarationError::EntropyDeclaration)
    }

    /// Validates `hashing_declaration` against `self.inner_selections()` (`HashingIdentifier::CtMerkle`, `PostQuantumCategory5`, `DomainSeparated`, `DomainMessage`, and `>= 131_072`-byte public and secret XOF ceilings, `CR-08`).
    pub fn admit_inner_hashing_declaration(
        &self,
        hashing_declaration: &HashingMemberDeclaration,
    ) -> C12MpCat5HashingAdmissionReturn {
        let expected_member = self.inner_selections.hashing_member();
        let actual_member = hashing_declaration.identifier();
        if actual_member != expected_member {
            return Err(C12MpCat5DeclarationError::UnexpectedHashingMember {
                expected: expected_member,
                actual: actual_member,
            });
        }

        let expected_tier = self.inner_selections.hashing_security_tier();
        let actual_tier = hashing_declaration.security_tier();
        if actual_tier != expected_tier {
            return Err(C12MpCat5DeclarationError::InsufficientHashingSecurityTier {
                expected: expected_tier,
                actual: actual_tier,
            });
        }

        let required_mode = self.inner_selections.hashing_customization_mode();
        if !hashing_declaration
            .accepted_customization_modes()
            .contains(&required_mode)
        {
            return Err(C12MpCat5DeclarationError::UnsupportedHashingCustomization {
                required_mode,
            });
        }

        let required_role = self.inner_selections.hashing_byte_input_role();
        if !hashing_declaration
            .accepted_byte_input_roles()
            .contains(&required_role)
        {
            return Err(C12MpCat5DeclarationError::UnsupportedHashingInputRole { required_role });
        }

        let required_min_bytes = self.inner_selections.min_hashing_xof_ceiling_bytes();
        let actual_public_xof_bytes = hashing_declaration.max_xof_output_bytes();
        let actual_secret_xof_bytes = hashing_declaration.max_secret_xof_output_bytes();
        if actual_public_xof_bytes < required_min_bytes
            || actual_secret_xof_bytes < required_min_bytes
        {
            return Err(C12MpCat5DeclarationError::InsufficientHashingXofCeiling {
                required_min_bytes,
                actual_public_xof_bytes,
                actual_secret_xof_bytes,
            });
        }

        Ok(actual_member)
    }

    /// Validates `kdf_declaration` against `self.inner_selections()` (`KdfIdentifier::Kmac256`, `DomainSeparatedDerivation`, `KemEncapsulatedKey`, `64`-byte output bounds, and `KemEncapsulatedLatticeWidthAndForm`, `CR-08`).
    pub fn admit_inner_kdf_declaration(
        &self,
        kdf_declaration: &KdfMemberDeclaration,
    ) -> C12MpCat5KdfAdmissionReturn {
        let expected_member = self.inner_selections.kdf_member();
        let actual_member = kdf_declaration.member();
        if actual_member != expected_member {
            return Err(C12MpCat5DeclarationError::UnexpectedKdfMember {
                expected: expected_member,
                actual: actual_member,
            });
        }

        let required_mode = self.inner_selections.kdf_operation_mode();
        if !kdf_declaration
            .accepted_operation_modes()
            .contains(&required_mode)
        {
            return Err(C12MpCat5DeclarationError::UnsupportedKdfOperationMode { required_mode });
        }

        let required_profile = self.inner_selections.kdf_domain_profile();
        if !kdf_declaration
            .accepted_domain_profiles()
            .contains(&required_profile)
        {
            return Err(C12MpCat5DeclarationError::UnsupportedKdfDomainProfile {
                required_profile,
            });
        }

        let min_output_bytes = kdf_declaration.min_output_bytes();
        let max_output_bytes = kdf_declaration.max_output_bytes();
        if min_output_bytes > C12_MP_ENCAPSULATED_KEY_BYTES
            || max_output_bytes < C12_MP_ENCAPSULATED_KEY_BYTES
        {
            return Err(C12MpCat5DeclarationError::IncompatibleKdfOutputBounds {
                required_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                min_output_bytes,
                max_output_bytes,
            });
        }

        let required_relation = self.inner_selections.kdf_cross_slot_relation();
        if !kdf_declaration
            .required_cross_slot_relations()
            .contains(&required_relation)
        {
            return Err(C12MpCat5DeclarationError::MissingKdfCrossSlotRelation {
                required_relation,
            });
        }

        Ok(actual_member)
    }
}
