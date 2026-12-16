//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BN254_CREDENTIAL_ENCODED_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialForm, IdentityScope,
    IssuanceSecretFormDescriptor, MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    KemCollaboratorProfile, KemCollaboratorSet, KemIdentityBindingForm, KemInputSlotForms,
    KemMemberDeclaration, KemOperation, KemOutputSlotForms, KemStagePlanParams,
    KemStagePlanParamsOverrides, build_kem_member_declaration, build_kem_stage_plan_params,
};

use super::interface::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemAcceptanceReturn,
    KemSuiteExpectations,
};

/// Optional field overrides for [`build_kem_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`KemAcceptanceDeps`].
#[must_use]
pub const fn build_kem_acceptance_deps(
    _overrides: KemAcceptanceDepsOverrides,
) -> KemAcceptanceDeps {
    KemAcceptanceDeps {}
}

const fn default_verifier_form_for_credential_form(
    credential_form: CredentialForm,
) -> VerifierForm {
    match credential_form {
        CredentialForm::C12MpCat5Asset => VerifierForm::Lnp22VeCat5RegimeB,
        CredentialForm::C12MpCat3Asset => VerifierForm::Lnp22VeCat3RegimeB,
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => VerifierForm::SchnorrG2Direct,
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            VerifierForm::SchnorrBn254G2FirstMessage
        }
        CredentialForm::AlternativeDDualEntitlement => VerifierForm::AlternativeDConjunctiveRegimeB,
    }
}

/// Optional field overrides for [`build_kem_suite_expectations`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemSuiteExpectationsOverrides {
    /// Optional replacement [`SuiteKemConstructionIdentifier`].
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`KemCollaboratorSet`].
    pub collaborator_set: Option<KemCollaboratorSet>,
    /// Optional replacement [`KemCollaboratorProfile`].
    pub collaborator_profile: Option<KemCollaboratorProfile>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub suite_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`SidecarWrapSuiteIdentifier`].
    pub sidecar_wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement `Option<VerifierForm>` (`Some(None)` clears verifier form; `Some(Some(form))` sets `form`).
    pub verifier_form: Option<Option<VerifierForm>>,
}

/// Builds valid [`KemSuiteExpectations`] defaulting to a `C12-MP` Category 5 `PurePostQuantumLattice` suite unless overridden.
#[must_use]
pub fn build_kem_suite_expectations(
    overrides: KemSuiteExpectationsOverrides,
) -> KemSuiteExpectations {
    let collaborator_profile = overrides
        .collaborator_profile
        .unwrap_or(KemCollaboratorProfile::LatticeXofOnly);
    KemSuiteExpectations {
        kem_construction: overrides
            .kem_construction
            .unwrap_or(SuiteKemConstructionIdentifier::C12Mp),
        statement_form: overrides
            .statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        collaborator_set: overrides
            .collaborator_set
            .unwrap_or_else(|| collaborator_profile.collaborator_set()),
        collaborator_profile,
        suite_kdf: overrides.suite_kdf.unwrap_or(SuiteKdfIdentifier::Kmac256),
        sidecar_wrap_suite: overrides
            .sidecar_wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(Some(VerifierForm::Lnp22VeCat5RegimeB)),
    }
}

/// Optional field overrides for [`build_kem_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemAcceptanceParamsOverrides {
    /// Optional replacement [`KemMemberDeclaration`].
    pub declaration: Option<KemMemberDeclaration>,
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
    /// Optional replacement `Option<KemSuiteExpectations>` (`Some(None)` clears suite expectations; `Some(Some(expectations))` sets `expectations`).
    pub suite_expectations: Option<Option<KemSuiteExpectations>>,
}

/// Builds valid [`KemAcceptanceParams`] defaulting plan scope and suite expectations coherently for `declaration` unless overridden.
#[must_use]
pub fn build_kem_acceptance_params(overrides: KemAcceptanceParamsOverrides) -> KemAcceptanceParams {
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| build_kem_member_declaration(Default::default()));
    let default_scope = if declaration.admits_identity_scope(IdentityScope::Asset) {
        IdentityScope::Asset
    } else {
        IdentityScope::Entitlement
    };
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            identity_scope: Some(default_scope),
            ..Default::default()
        })
    });
    let suite_expectations = overrides.suite_expectations.unwrap_or_else(|| {
        let verifier_form = declaration
            .resolve_credential_form(plan_params.identity_scope)
            .ok()
            .map(default_verifier_form_for_credential_form)
            .or(Some(VerifierForm::Lnp22VeCat5RegimeB));
        Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(declaration.kem_construction()),
                statement_form: Some(declaration.compatibility_statement_form()),
                collaborator_set: Some(declaration.collaborator_set()),
                collaborator_profile: Some(declaration.collaborator_profile()),
                verifier_form: Some(verifier_form),
                ..Default::default()
            },
        ))
    });
    KemAcceptanceParams {
        declaration,
        plan_params,
        suite_expectations,
    }
}

const fn max_issuance_secret_bytes(credential_form: CredentialForm) -> usize {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
        CredentialForm::AlternativeDDualEntitlement => {
            MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
        }
    }
}

const fn max_credential_bytes(credential_form: CredentialForm) -> usize {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            MAX_C12_MP_CREDENTIAL_ENCODED_BYTES
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => BLS12_381_CREDENTIAL_ENCODED_BYTES,
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            BN254_CREDENTIAL_ENCODED_BYTES
        }
        CredentialForm::AlternativeDDualEntitlement => MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    }
}

const fn default_single_use_form_for_inputs(
    input_forms: KemInputSlotForms,
) -> Option<SingleUseFormDescriptor> {
    match input_forms {
        KemInputSlotForms::Setup
        | KemInputSlotForms::Encapsulate { .. }
        | KemInputSlotForms::Decapsulate { .. } => None,
        KemInputSlotForms::Issue {
            issuance_secret_form,
            ..
        } => {
            let credential_form = issuance_secret_form.credential_form();
            let secret_form = SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: max_issuance_secret_bytes(credential_form),
            };
            Some(
                credential_form
                    .identity_scope()
                    .to_single_use_form_descriptor(secret_form),
            )
        }
        KemInputSlotForms::Reissue {
            source_credential_form,
            ..
        } => {
            let credential_form = source_credential_form.credential_form();
            let secret_form = SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: max_credential_bytes(credential_form),
            };
            Some(
                credential_form
                    .identity_scope()
                    .to_single_use_form_descriptor(secret_form),
            )
        }
    }
}

/// Optional field overrides for [`build_kem_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemAcceptancePayloadOverrides {
    /// Optional replacement [`KemInputSlotForms`].
    pub input_forms: Option<KemInputSlotForms>,
    /// Optional replacement `Option<SingleUseFormDescriptor>` (`Some(None)` clears wrapper metadata; `Some(Some(form))` sets `form`).
    pub single_use_input_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`KemAcceptancePayload`] defaulting `single_use_input_form` coherently for `input_forms` unless overridden.
#[must_use]
pub fn build_kem_acceptance_payload(
    overrides: KemAcceptancePayloadOverrides,
) -> KemAcceptancePayload {
    let input_forms = overrides.input_forms.unwrap_or(KemInputSlotForms::Issue {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        identity_binding: KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    });
    let single_use_input_form = overrides
        .single_use_input_form
        .unwrap_or_else(|| default_single_use_form_for_inputs(input_forms));
    KemAcceptancePayload {
        input_forms,
        single_use_input_form,
    }
}

/// Standalone function mock matching [`super::KemAcceptanceFn`] with zero extra parameters, returning built `C12-MP` Category 5 `Issue` output slot forms.
pub fn mock_accept_kem_forms(
    _deps: &KemAcceptanceDeps,
    _params: KemAcceptanceParams,
    _payload: KemAcceptancePayload,
) -> KemAcceptanceReturn {
    Ok(KemOutputSlotForms::resolve_for_operation(
        KemOperation::Issue,
        CredentialForm::C12MpCat5Asset,
    ))
}
