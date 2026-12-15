//! `KemOutputSlotForms` resolution, scope projections, and static [`KemSlotInheritanceRule`] provenance tables for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::deployment_identity::ParameterSetDigestFormDescriptor;

use super::interface::{
    KemInheritedProperty, KemInputSlot, KemOperation, KemOutputSlot, KemOutputSlotForms,
    KemSlotInheritanceRule,
};

const fn rule(
    output_slot: KemOutputSlot,
    source_input_slot: KemInputSlot,
    property: KemInheritedProperty,
) -> KemSlotInheritanceRule {
    KemSlotInheritanceRule {
        output_slot,
        source_input_slot,
        property,
    }
}

macro_rules! slot_rule {
    ($output_slot:ident, $source_input_slot:ident, $property:ident) => {
        rule(
            KemOutputSlot::$output_slot,
            KemInputSlot::$source_input_slot,
            KemInheritedProperty::$property,
        )
    };
}

macro_rules! issue_inheritance_rules {
    ($($entitlement_input:ident)?) => {
        &[
            slot_rule!(RetainedIssuanceSecret, IssuanceSecret, CredentialForm),
            slot_rule!(RetainedIssuanceSecret, IssuanceSecret, IdentityScope),
            slot_rule!(RetainedIssuanceSecret, IssuanceSecret, ParameterSetDigest),
            slot_rule!(IssuedCredential, ParameterSet, CredentialForm),
            slot_rule!(IssuedCredential, ParameterSet, IdentityScope),
            slot_rule!(IssuedCredential, ParameterSet, ParameterSetDigest),
            slot_rule!(IssuedCredential, IssuanceSecret, ParameterSetDigest),
            slot_rule!(IssuedCredential, IdentityBinding, IdentityScope),
            slot_rule!(IssuedCredential, IdentityBinding, DeploymentBinding),
            $(slot_rule!(IssuedCredential, $entitlement_input, EntitlementBinding),)?
            slot_rule!(ReissueWitness, ParameterSet, CredentialForm),
            slot_rule!(ReissueWitness, ParameterSet, IdentityScope),
            slot_rule!(ReissueWitness, ParameterSet, ParameterSetDigest),
            slot_rule!(ReissueWitness, IdentityBinding, IdentityScope),
            slot_rule!(ReissueWitness, IdentityBinding, DeploymentBinding),
            $(slot_rule!(ReissueWitness, $entitlement_input, EntitlementBinding),)?
        ]
    };
}

macro_rules! reissue_inheritance_rules {
    ($($entitlement_input:ident)?) => {
        &[
            slot_rule!(ReissuedCredential, ParameterSet, CredentialForm),
            slot_rule!(ReissuedCredential, ParameterSet, ParameterSetDigest),
            slot_rule!(ReissuedCredential, SourceCredential, CredentialForm),
            slot_rule!(ReissuedCredential, SourceCredential, IdentityScope),
            slot_rule!(ReissuedCredential, SourceCredential, ParameterSetDigest),
            slot_rule!(ReissuedCredential, IdentityBinding, IdentityScope),
            slot_rule!(ReissuedCredential, IdentityBinding, DeploymentBinding),
            $(slot_rule!(ReissuedCredential, $entitlement_input, EntitlementBinding),)?
            slot_rule!(ReissueWitness, ParameterSet, CredentialForm),
            slot_rule!(ReissueWitness, ParameterSet, ParameterSetDigest),
            slot_rule!(ReissueWitness, SourceCredential, CredentialForm),
            slot_rule!(ReissueWitness, SourceCredential, IdentityScope),
            slot_rule!(ReissueWitness, SourceCredential, ParameterSetDigest),
            slot_rule!(ReissueWitness, IdentityBinding, IdentityScope),
            slot_rule!(ReissueWitness, IdentityBinding, DeploymentBinding),
            $(slot_rule!(ReissueWitness, $entitlement_input, EntitlementBinding),)?
        ]
    };
}

const ISSUE_ASSET_INHERITANCE_RULES: &[KemSlotInheritanceRule] = issue_inheritance_rules!();
const ISSUE_ENTITLEMENT_INHERITANCE_RULES: &[KemSlotInheritanceRule] =
    issue_inheritance_rules!(IdentityBinding);

const REISSUE_ASSET_INHERITANCE_RULES: &[KemSlotInheritanceRule] = reissue_inheritance_rules!();
const REISSUE_ENTITLEMENT_INHERITANCE_RULES: &[KemSlotInheritanceRule] =
    reissue_inheritance_rules!(IdentityBinding);

macro_rules! decapsulate_inheritance_rules {
    ($($entitlement_input:ident)?) => {
        &[
            slot_rule!(EncapsulatedKey, ParameterSet, CredentialForm),
            slot_rule!(EncapsulatedKey, ParameterSet, IdentityScope),
            slot_rule!(EncapsulatedKey, ParameterSet, ParameterSetDigest),
            slot_rule!(EncapsulatedKey, Credential, CredentialForm),
            slot_rule!(EncapsulatedKey, Credential, IdentityScope),
            slot_rule!(EncapsulatedKey, Credential, ParameterSetDigest),
            slot_rule!(EncapsulatedKey, Capsule, CredentialForm),
            slot_rule!(EncapsulatedKey, Capsule, ParameterSetDigest),
            slot_rule!(EncapsulatedKey, Capsule, DeploymentBinding),
            slot_rule!(EncapsulatedKey, IdentityBinding, IdentityScope),
            slot_rule!(EncapsulatedKey, IdentityBinding, DeploymentBinding),
            $(slot_rule!(EncapsulatedKey, $entitlement_input, EntitlementBinding),)?
        ]
    };
}

const ENCAPSULATE_INHERITANCE_RULES: &[KemSlotInheritanceRule] = &[
    slot_rule!(Capsule, ParameterSet, CredentialForm),
    slot_rule!(Capsule, ParameterSet, IdentityScope),
    slot_rule!(Capsule, ParameterSet, ParameterSetDigest),
    slot_rule!(Capsule, DeploymentId, DeploymentBinding),
    slot_rule!(EncapsulatedKey, ParameterSet, CredentialForm),
    slot_rule!(EncapsulatedKey, ParameterSet, IdentityScope),
    slot_rule!(EncapsulatedKey, ParameterSet, ParameterSetDigest),
    slot_rule!(EncapsulatedKey, DeploymentId, DeploymentBinding),
];

const DECAPSULATE_ASSET_INHERITANCE_RULES: &[KemSlotInheritanceRule] =
    decapsulate_inheritance_rules!();
const DECAPSULATE_ENTITLEMENT_INHERITANCE_RULES: &[KemSlotInheritanceRule] =
    decapsulate_inheritance_rules!(IdentityBinding);

impl KemOutputSlotForms {
    /// Projects the [`KemOperation`] owning this output-slot descriptor set.
    #[must_use]
    pub const fn operation(self) -> KemOperation {
        match self {
            Self::Setup { .. } => KemOperation::Setup,
            Self::Issue { .. } => KemOperation::Issue,
            Self::Reissue { .. } => KemOperation::Reissue,
            Self::Encapsulate { .. } => KemOperation::Encapsulate,
            Self::Decapsulate { .. } => KemOperation::Decapsulate,
        }
    }

    /// Projects the closed [`CredentialForm`] governing every output slot in this set.
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::Setup {
                parameter_set_form, ..
            } => parameter_set_form.credential_form(),
            Self::Issue {
                issued_credential_form,
                ..
            } => issued_credential_form.credential_form(),
            Self::Reissue {
                reissued_credential_form,
                ..
            } => reissued_credential_form.credential_form(),
            Self::Encapsulate { capsule_form, .. } => capsule_form.credential_form(),
            Self::Decapsulate {
                encapsulated_key_form,
            } => encapsulated_key_form.credential_form(),
        }
    }

    /// Projects the [`IdentityScope`] governing this output-slot descriptor set.
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Projects the [`SingleUseScope`] carried by single-use outputs emitted in this set.
    #[must_use]
    pub const fn single_use_scope(self) -> SingleUseScope {
        self.identity_scope().to_single_use_scope()
    }

    /// Returns the static [`KemSlotInheritanceRule`] slice recording cross-slot DAG provenance for this output set.
    #[must_use]
    pub const fn inheritance_rules(self) -> &'static [KemSlotInheritanceRule] {
        match (self, self.identity_scope()) {
            (Self::Setup { .. }, IdentityScope::Asset | IdentityScope::Entitlement) => &[],
            (Self::Issue { .. }, IdentityScope::Asset) => ISSUE_ASSET_INHERITANCE_RULES,
            (Self::Issue { .. }, IdentityScope::Entitlement) => ISSUE_ENTITLEMENT_INHERITANCE_RULES,
            (Self::Reissue { .. }, IdentityScope::Asset) => REISSUE_ASSET_INHERITANCE_RULES,
            (Self::Reissue { .. }, IdentityScope::Entitlement) => {
                REISSUE_ENTITLEMENT_INHERITANCE_RULES
            }
            (Self::Encapsulate { .. }, IdentityScope::Asset | IdentityScope::Entitlement) => {
                ENCAPSULATE_INHERITANCE_RULES
            }
            (Self::Decapsulate { .. }, IdentityScope::Asset) => DECAPSULATE_ASSET_INHERITANCE_RULES,
            (Self::Decapsulate { .. }, IdentityScope::Entitlement) => {
                DECAPSULATE_ENTITLEMENT_INHERITANCE_RULES
            }
        }
    }

    /// Total resolution of `(operation, credential_form)` onto its exact [`KemOutputSlotForms`] descriptor set.
    #[must_use]
    pub const fn resolve_for_operation(
        operation: KemOperation,
        credential_form: CredentialForm,
    ) -> Self {
        match operation {
            KemOperation::Setup => Self::Setup {
                parameter_set_form: ParameterSetFormDescriptor::from_credential_form(
                    credential_form,
                ),
                issuance_secret_form: IssuanceSecretFormDescriptor::from_credential_form(
                    credential_form,
                ),
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
            KemOperation::Issue => Self::Issue {
                retained_issuance_secret_form: IssuanceSecretFormDescriptor::from_credential_form(
                    credential_form,
                ),
                issued_credential_form: CredentialProductFormDescriptor::from_credential_form(
                    credential_form,
                ),
                reissue_witness_form: ReissueWitnessFormDescriptor::resolve(
                    credential_form,
                    WitnessOrigin::MintIssuance,
                ),
            },
            KemOperation::Reissue => Self::Reissue {
                reissued_credential_form: CredentialProductFormDescriptor::from_credential_form(
                    credential_form,
                ),
                reissue_witness_form: ReissueWitnessFormDescriptor::resolve(
                    credential_form,
                    WitnessOrigin::TransferReissue,
                ),
            },
            KemOperation::Encapsulate => Self::Encapsulate {
                capsule_form: CapsuleFormDescriptor::from_credential_form(credential_form),
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::from_credential_form(
                    credential_form,
                ),
            },
            KemOperation::Decapsulate => Self::Decapsulate {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::from_credential_form(
                    credential_form,
                ),
            },
        }
    }
}
