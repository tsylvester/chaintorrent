//! Cross-family suite-expectation, input-slot descriptor, identity-binding, and outer single-use wrapper checks for [`super::accept_kem_forms`].

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::credential_forms::{
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BN254_CREDENTIAL_ENCODED_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialForm, CredentialProductFormDescriptor,
    IdentityScope, IssuanceSecretFormDescriptor, MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemMemberDeclaration,
    KemOperation,
};

use super::interface::{
    InternalSingleUseSlotReturn, InternalUnitReturn, KemCompositionRefusal, KemSuiteExpectations,
    SingleUseSlotExpectation,
};

pub(super) fn check_suite_expectations(
    declaration: &KemMemberDeclaration,
    credential_form: CredentialForm,
    expectations: KemSuiteExpectations,
) -> InternalUnitReturn {
    let identifier = declaration.identifier();
    let declared_construction = declaration.kem_construction();
    if declared_construction != expectations.kem_construction {
        return Err(KemCompositionRefusal::SuiteKemConstructionMismatch {
            identifier,
            declared_construction,
            expected_construction: expectations.kem_construction,
        });
    }

    let declared_form = declaration.compatibility_statement_form();
    if declared_form != expectations.statement_form {
        return Err(KemCompositionRefusal::CompatibilityStatementFormMismatch {
            identifier,
            declared_form,
            expected_form: expectations.statement_form,
        });
    }

    let declared_collaborators = declaration.collaborator_set();
    if declared_collaborators != expectations.collaborator_set {
        return Err(KemCompositionRefusal::CollaboratorSetMismatch {
            identifier,
            declared_collaborators,
            expected_collaborators: expectations.collaborator_set,
        });
    }

    let declared_profile = declaration.collaborator_profile();
    if declared_profile != expectations.collaborator_profile {
        return Err(KemCompositionRefusal::CollaboratorProfileMismatch {
            identifier,
            declared_profile,
            expected_profile: expectations.collaborator_profile,
        });
    }

    if !declaration.admits_suite_kdf(expectations.suite_kdf) {
        return Err(KemCompositionRefusal::UnsupportedSuiteKdf {
            identifier,
            capability_choice: declaration.capability_choice(),
            suite_kdf: expectations.suite_kdf,
        });
    }

    if !declaration.admits_sidecar_wrap_suite(expectations.sidecar_wrap_suite, credential_form) {
        return Err(KemCompositionRefusal::UnsupportedSidecarWrapSuite {
            identifier,
            credential_form,
            sidecar_wrap_suite: expectations.sidecar_wrap_suite,
        });
    }

    if !declaration.admits_chain_forms(expectations.chain_forms) {
        return Err(KemCompositionRefusal::UnsupportedChainForms {
            identifier,
            capability_choice: declaration.capability_choice(),
            chain_forms: expectations.chain_forms,
        });
    }

    if let Some(verifier_form) = expectations.verifier_form
        && !declaration.admits_verifier_form(verifier_form, credential_form)
    {
        return Err(KemCompositionRefusal::UnsupportedVerifierForm {
            identifier,
            credential_form,
            verifier_form,
        });
    }

    Ok(())
}

fn check_parameter_set_slot(
    identifier: KemIdentifier,
    operation: KemOperation,
    credential_form: CredentialForm,
    actual_form: ParameterSetFormDescriptor,
) -> InternalUnitReturn {
    let expected_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    if actual_form != expected_form {
        return Err(KemCompositionRefusal::ParameterSetSlotFormMismatch {
            identifier,
            operation,
            slot: KemInputSlot::ParameterSet,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

fn check_credential_slot(
    identifier: KemIdentifier,
    operation: KemOperation,
    slot: KemInputSlot,
    credential_form: CredentialForm,
    actual_form: CredentialProductFormDescriptor,
) -> InternalUnitReturn {
    let expected_form = CredentialProductFormDescriptor::from_credential_form(credential_form);
    if actual_form != expected_form {
        return Err(KemCompositionRefusal::CredentialSlotFormMismatch {
            identifier,
            operation,
            slot,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

fn check_identity_binding(
    declaration: &KemMemberDeclaration,
    operation: KemOperation,
    identity_scope: IdentityScope,
    suite_expectations: Option<KemSuiteExpectations>,
    identity_binding: KemIdentityBindingForm,
) -> InternalUnitReturn {
    let identifier = declaration.identifier();
    match identity_binding.deployment_id_form() {
        DeploymentIdFormDescriptor::CanonicalBytes64 => {}
    }

    let actual_scope = identity_binding.identity_scope();
    if actual_scope != identity_scope {
        return Err(KemCompositionRefusal::IdentityBindingScopeMismatch {
            identifier,
            operation,
            slot: KemInputSlot::IdentityBinding,
            expected_scope: identity_scope,
            actual_scope,
        });
    }

    let capability_choice = declaration.capability_choice();
    if !identity_binding.admits_capability_choice(capability_choice) {
        return Err(KemCompositionRefusal::IdentityBindingCapabilityMismatch {
            identifier,
            operation,
            slot: KemInputSlot::IdentityBinding,
            capability_choice,
            identity_binding,
        });
    }

    match identity_binding {
        KemIdentityBindingForm::AssetDeployment { .. } => Ok(()),
        KemIdentityBindingForm::EntitlementToken {
            entitlement_id_form,
            ..
        } => {
            if let Some(expectations) = suite_expectations {
                let expected_form = expectations.chain_forms.entitlement_form();
                if entitlement_id_form != expected_form {
                    return Err(KemCompositionRefusal::EntitlementIdChainFormsMismatch {
                        identifier,
                        operation,
                        slot: KemInputSlot::IdentityBinding,
                        chain_forms: expectations.chain_forms,
                        expected_form,
                        actual_form: entitlement_id_form,
                    });
                }
            }
            Ok(())
        }
    }
}

pub(super) fn check_input_slot_forms(
    declaration: &KemMemberDeclaration,
    credential_form: CredentialForm,
    identity_scope: IdentityScope,
    suite_expectations: Option<KemSuiteExpectations>,
    input_forms: KemInputSlotForms,
) -> InternalUnitReturn {
    let identifier = declaration.identifier();
    match input_forms {
        KemInputSlotForms::Setup => Ok(()),
        KemInputSlotForms::Issue {
            parameter_set_form,
            issuance_secret_form,
            identity_binding,
        } => {
            check_parameter_set_slot(
                identifier,
                KemOperation::Issue,
                credential_form,
                parameter_set_form,
            )?;
            let expected_issuance =
                IssuanceSecretFormDescriptor::from_credential_form(credential_form);
            if issuance_secret_form != expected_issuance {
                return Err(KemCompositionRefusal::IssuanceSecretSlotFormMismatch {
                    identifier,
                    operation: KemOperation::Issue,
                    slot: KemInputSlot::IssuanceSecret,
                    expected_form: expected_issuance,
                    actual_form: issuance_secret_form,
                });
            }
            check_identity_binding(
                declaration,
                KemOperation::Issue,
                identity_scope,
                suite_expectations,
                identity_binding,
            )
        }
        KemInputSlotForms::Reissue {
            parameter_set_form,
            source_credential_form,
            source_single_use_scope,
            identity_binding,
        } => {
            check_parameter_set_slot(
                identifier,
                KemOperation::Reissue,
                credential_form,
                parameter_set_form,
            )?;
            check_credential_slot(
                identifier,
                KemOperation::Reissue,
                KemInputSlot::SourceCredential,
                credential_form,
                source_credential_form,
            )?;
            let expected_scope = identity_scope.to_single_use_scope();
            if source_single_use_scope != expected_scope {
                return Err(KemCompositionRefusal::SourceSingleUseScopeMismatch {
                    identifier,
                    operation: KemOperation::Reissue,
                    slot: KemInputSlot::SourceCredential,
                    expected_scope,
                    actual_scope: source_single_use_scope,
                });
            }
            check_identity_binding(
                declaration,
                KemOperation::Reissue,
                identity_scope,
                suite_expectations,
                identity_binding,
            )
        }
        KemInputSlotForms::Encapsulate {
            parameter_set_form,
            deployment_id_form,
        } => {
            check_parameter_set_slot(
                identifier,
                KemOperation::Encapsulate,
                credential_form,
                parameter_set_form,
            )?;
            match deployment_id_form {
                DeploymentIdFormDescriptor::CanonicalBytes64 => Ok(()),
            }
        }
        KemInputSlotForms::Decapsulate {
            parameter_set_form,
            credential_form: credential_slot_form,
            capsule_form,
            identity_binding,
        } => {
            check_parameter_set_slot(
                identifier,
                KemOperation::Decapsulate,
                credential_form,
                parameter_set_form,
            )?;
            check_credential_slot(
                identifier,
                KemOperation::Decapsulate,
                KemInputSlot::Credential,
                credential_form,
                credential_slot_form,
            )?;
            let expected_capsule = CapsuleFormDescriptor::from_credential_form(credential_form);
            if capsule_form != expected_capsule {
                return Err(KemCompositionRefusal::CapsuleSlotFormMismatch {
                    identifier,
                    operation: KemOperation::Decapsulate,
                    slot: KemInputSlot::Capsule,
                    expected_form: expected_capsule,
                    actual_form: capsule_form,
                });
            }
            check_identity_binding(
                declaration,
                KemOperation::Decapsulate,
                identity_scope,
                suite_expectations,
                identity_binding,
            )
        }
    }
}

const fn max_issuance_secret_encoded_bytes(credential_form: CredentialForm) -> usize {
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

const fn max_credential_encoded_bytes(credential_form: CredentialForm) -> usize {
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

fn resolve_single_use_slot_expectation(
    identifier: KemIdentifier,
    operation: KemOperation,
    credential_form: CredentialForm,
    single_use_form: SingleUseFormDescriptor,
) -> InternalSingleUseSlotReturn {
    if !operation.consumes_single_use_input() {
        return Err(
            KemCompositionRefusal::UnexpectedSingleUseInputForOperation {
                identifier,
                operation,
                actual_form: single_use_form,
            },
        );
    }
    match operation {
        KemOperation::Issue => Ok(SingleUseSlotExpectation {
            slot: KemInputSlot::IssuanceSecret,
            expected_material: SecretMaterialKind::IssuanceSecret,
            expected_custody: SecretCustodyClass::CustodyProtected,
            max_encoded_bytes: max_issuance_secret_encoded_bytes(credential_form),
        }),
        KemOperation::Reissue => Ok(SingleUseSlotExpectation {
            slot: KemInputSlot::SourceCredential,
            expected_material: SecretMaterialKind::DecryptedCredential,
            expected_custody: SecretCustodyClass::MemoryOnly,
            max_encoded_bytes: max_credential_encoded_bytes(credential_form),
        }),
        KemOperation::Setup | KemOperation::Encapsulate | KemOperation::Decapsulate => Err(
            KemCompositionRefusal::UnexpectedSingleUseInputForOperation {
                identifier,
                operation,
                actual_form: single_use_form,
            },
        ),
    }
}

pub(super) fn check_single_use_wrapper(
    identifier: KemIdentifier,
    operation: KemOperation,
    identity_scope: IdentityScope,
    credential_form: CredentialForm,
    single_use_form: SingleUseFormDescriptor,
) -> InternalUnitReturn {
    let expectation = resolve_single_use_slot_expectation(
        identifier,
        operation,
        credential_form,
        single_use_form,
    )?;

    let actual_kind = single_use_form.payload_kind();
    let Some(secret_form) = single_use_form.secret_form() else {
        return Err(KemCompositionRefusal::SingleUseInputPayloadKindMismatch {
            identifier,
            operation,
            slot: expectation.slot,
            expected_kind: SingleUsePayloadKind::Secret,
            actual_kind,
        });
    };
    if actual_kind != SingleUsePayloadKind::Secret {
        return Err(KemCompositionRefusal::SingleUseInputPayloadKindMismatch {
            identifier,
            operation,
            slot: expectation.slot,
            expected_kind: SingleUsePayloadKind::Secret,
            actual_kind,
        });
    }

    let expected_scope = identity_scope.to_single_use_scope();
    let actual_scope = single_use_form.scope();
    if actual_scope != expected_scope {
        return Err(KemCompositionRefusal::SingleUseInputScopeMismatch {
            identifier,
            operation,
            slot: expectation.slot,
            expected_scope,
            actual_scope,
        });
    }

    let actual_material = secret_form.material_kind();
    let actual_custody = secret_form.custody_class();
    if actual_material != expectation.expected_material
        || actual_custody != expectation.expected_custody
    {
        return Err(
            KemCompositionRefusal::SingleUseInputSecretMaterialMismatch {
                identifier,
                operation,
                slot: expectation.slot,
                expected_material: expectation.expected_material,
                expected_custody: expectation.expected_custody,
                actual_material,
                actual_custody,
            },
        );
    }

    let actual_bytes = secret_form.declared_byte_length();
    if !(MIN_SECRET_BYTE_LENGTH..=expectation.max_encoded_bytes).contains(&actual_bytes) {
        return Err(KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds {
            identifier,
            operation,
            slot: expectation.slot,
            min_bytes: MIN_SECRET_BYTE_LENGTH,
            max_bytes: expectation.max_encoded_bytes,
            actual_bytes,
        });
    }

    Ok(())
}
