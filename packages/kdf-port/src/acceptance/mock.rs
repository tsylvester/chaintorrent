//! Reusable `test-support` builders and standalone function mock for [`super`] suite posture, acceptance records, and `accept_kdf`.

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KDF_OUTPUT_512_BYTES, KdfDomainProfile, KdfIdentifier, KdfMemberDeclaration,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotForms, KdfSlotFormsOverrides,
    build_kdf_member_declaration, build_kdf_plan_params, build_kdf_slot_forms,
};

use super::interface::{
    KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, KdfAcceptanceReturn,
    KdfAcceptedForms, KdfSuitePosture,
};

/// Optional field overrides for [`build_kdf_suite_posture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSuitePostureOverrides {
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub suite_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`AlgebraicCapabilityChoice`].
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement nullable [`DeploymentAuthorityPosture`].
    pub authority_posture: Option<Option<DeploymentAuthorityPosture>>,
    /// Optional replacement nullable [`CounterLayout`].
    pub counter_layout: Option<Option<CounterLayout>>,
}

/// Builds a coherent [`KdfSuitePosture`] defaulting to an explicit-publisher Category 5 pure post-quantum `KMAC256` suite.
#[must_use]
pub fn build_kdf_suite_posture(overrides: KdfSuitePostureOverrides) -> KdfSuitePosture {
    KdfSuitePosture {
        statement_form: overrides
            .statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        suite_kdf: overrides.suite_kdf.unwrap_or(SuiteKdfIdentifier::Kmac256),
        capability_choice: overrides
            .capability_choice
            .unwrap_or(AlgebraicCapabilityChoice::ModuleLweCat5),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(Some(DeploymentAuthorityPosture::ExplicitPublisher)),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(Some(CounterLayout::SixtyFourIvSixtyFour)),
    }
}

/// Fieldless overrides record for [`build_kdf_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptanceDepsOverrides;

/// Builds a valid [`KdfAcceptanceDeps`] collaborator record.
#[must_use]
pub const fn build_kdf_acceptance_deps(
    _overrides: KdfAcceptanceDepsOverrides,
) -> KdfAcceptanceDeps {
    KdfAcceptanceDeps
}

/// Optional field overrides for [`build_kdf_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptanceParamsOverrides {
    /// Optional replacement [`KdfMemberDeclaration`].
    pub declaration: Option<KdfMemberDeclaration>,
    /// Optional replacement [`KdfPlanParams`].
    pub plan_params: Option<KdfPlanParams>,
    /// Optional replacement nullable [`KdfSuitePosture`].
    pub suite_posture: Option<Option<KdfSuitePosture>>,
}

/// Builds a valid [`KdfAcceptanceParams`] defaulting to canonical `Kmac256` `PublisherRoot` derivation with no suite posture.
#[must_use]
pub fn build_kdf_acceptance_params(overrides: KdfAcceptanceParamsOverrides) -> KdfAcceptanceParams {
    KdfAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default())
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
        }),
        suite_posture: overrides.suite_posture.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_kdf_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptancePayloadOverrides {
    /// Optional replacement [`KdfSlotForms`].
    pub slot_forms: Option<KdfSlotForms>,
}

/// Builds a valid [`KdfAcceptancePayload`] defaulting to `PublisherRoot` single-key derivation over `BoundedPublicTranscript`.
#[must_use]
pub fn build_kdf_acceptance_payload(
    overrides: KdfAcceptancePayloadOverrides,
) -> KdfAcceptancePayload {
    KdfAcceptancePayload {
        slot_forms: overrides
            .slot_forms
            .unwrap_or_else(|| build_kdf_slot_forms(KdfSlotFormsOverrides::default())),
    }
}

/// Optional field overrides for [`build_kdf_accepted_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptedFormsOverrides {
    /// Optional replacement [`KdfIdentifier`] member.
    pub member: Option<KdfIdentifier>,
    /// Optional replacement [`KdfOperationMode`].
    pub operation_mode: Option<KdfOperationMode>,
    /// Optional replacement [`KdfDomainProfile`].
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional replacement [`KdfOutputWidthDescriptor`].
    pub output_width: Option<KdfOutputWidthDescriptor>,
    /// Optional replacement [`KdfOutputFormDescriptor`].
    pub output_form: Option<KdfOutputFormDescriptor>,
    /// Optional replacement [`SecretCustodyClass`].
    pub output_custody_class: Option<SecretCustodyClass>,
    /// Optional replacement nullable [`SingleUseScope`].
    pub output_single_use_scope: Option<Option<SingleUseScope>>,
    /// Optional replacement static [`KdfOutputSlotInheritance`] provenance slice.
    pub inherited_slot_provenance: Option<&'static [KdfOutputSlotInheritance]>,
    /// Optional replacement nullable [`DeploymentIdFormDescriptor`].
    pub bound_deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement nullable [`ParameterSetDigestFormDescriptor`].
    pub bound_parameter_set_digest_form: Option<Option<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement nullable [`GroupIndexForm`].
    pub bound_group_index_form: Option<Option<GroupIndexForm>>,
    /// Optional replacement nullable [`CounterLayout`].
    pub bound_counter_layout: Option<Option<CounterLayout>>,
    /// Optional replacement nullable [`CredentialForm`].
    pub bound_credential_form: Option<Option<CredentialForm>>,
    /// Optional replacement nullable [`AlgebraicCapabilityChoice`].
    pub bound_capability_choice: Option<Option<AlgebraicCapabilityChoice>>,
    /// Optional replacement nullable [`IdentityScope`].
    pub bound_identity_scope: Option<Option<IdentityScope>>,
    /// Optional replacement nullable [`SidecarWrapSuiteIdentifier`].
    pub bound_wrap_suite: Option<Option<SidecarWrapSuiteIdentifier>>,
}

/// Builds a valid [`KdfAcceptedForms`] defaulting to canonical `Kmac256` `PublisherRoot` `512`-bit `CustodyProtected` seed output.
#[must_use]
pub fn build_kdf_accepted_forms(overrides: KdfAcceptedFormsOverrides) -> KdfAcceptedForms {
    KdfAcceptedForms {
        member: overrides.member.unwrap_or(KdfIdentifier::Kmac256),
        operation_mode: overrides
            .operation_mode
            .unwrap_or(KdfOperationMode::DomainSeparatedDerivation),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(KdfDomainProfile::PublisherRoot),
        output_width: overrides
            .output_width
            .unwrap_or(KdfOutputWidthDescriptor::Bits512),
        output_form: overrides
            .output_form
            .unwrap_or(KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            }),
        output_custody_class: overrides
            .output_custody_class
            .unwrap_or(SecretCustodyClass::CustodyProtected),
        output_single_use_scope: overrides.output_single_use_scope.unwrap_or(None),
        inherited_slot_provenance: overrides.inherited_slot_provenance.unwrap_or(&[]),
        bound_deployment_id_form: overrides.bound_deployment_id_form.unwrap_or(None),
        bound_parameter_set_digest_form: overrides.bound_parameter_set_digest_form.unwrap_or(None),
        bound_group_index_form: overrides.bound_group_index_form.unwrap_or(None),
        bound_counter_layout: overrides.bound_counter_layout.unwrap_or(None),
        bound_credential_form: overrides.bound_credential_form.unwrap_or(None),
        bound_capability_choice: overrides.bound_capability_choice.unwrap_or(None),
        bound_identity_scope: overrides.bound_identity_scope.unwrap_or(None),
        bound_wrap_suite: overrides.bound_wrap_suite.unwrap_or(None),
    }
}

/// Standalone function mock matching [`super::KdfAcceptanceFn`] and returning built default [`KdfAcceptedForms`].
pub fn mock_accept_kdf(
    _deps: &KdfAcceptanceDeps,
    _params: KdfAcceptanceParams,
    _payload: KdfAcceptancePayload,
) -> KdfAcceptanceReturn {
    Ok(build_kdf_accepted_forms(
        KdfAcceptedFormsOverrides::default(),
    ))
}
