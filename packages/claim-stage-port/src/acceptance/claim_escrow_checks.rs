//! `ClaimEscrow` voucher, claimant parameter-set, `ML-DSA-87` anchor, verifier-key (`PC-07`), and optional `CD-06` encrypted handover checks for [`super::admit_claim_stage_composition`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot, FirstFinderDependencyPolicy,
    IssuanceHandoverPolicy, VerifierKeyStatusPolicy,
};

use super::interface::{ClaimStageAcceptancePlanParams, ClaimStageInputForms};
use super::interface_error::ClaimStageCompositionRefusal;
use super::plan_checks::ValidatedSharedContext;

const fn verifier_scheme_compatible_with_voucher(
    voucher_form: ClaimVoucherFormDescriptor,
    verifier_scheme: SignatureSchemeId,
) -> bool {
    match voucher_form {
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => match verifier_scheme {
            SignatureSchemeId::MlDsa87 => true,
            SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            | SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384 => false,
        },
        ClaimVoucherFormDescriptor::BaseDualSigned => match verifier_scheme {
            SignatureSchemeId::MlDsa87
            | SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384 => true,
            SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => false,
        },
    }
}

pub(super) fn validate_claimant_parameter_set(
    plan_params: &ClaimStageAcceptancePlanParams,
    chain_forms: SuiteChainFormsIdentifier,
    input_forms: &ClaimStageInputForms,
) -> Result<
    (ParameterSetFormDescriptor, ParameterSetDigestFormDescriptor),
    ClaimStageCompositionRefusal,
> {
    let operation = plan_params.plan_parameters.operation();
    let descriptor = input_forms
        .slots
        .get(&ClaimStageInputSlot::ClaimantParameterSet)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::ClaimantParameterSet,
        })?;
    let ClaimStageInputFormDescriptor::ClaimantParameterSet {
        parameter_set_form,
        digest_form,
        lifecycle_action,
    } = *descriptor
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::ClaimantParameterSet,
            descriptor_slot: descriptor.input_slot(),
        });
    };

    let expected_action = plan_params.plan_parameters.parameter_set_lifecycle_action();
    if lifecycle_action != expected_action {
        return Err(
            ClaimStageCompositionRefusal::ParameterSetLifecycleMismatch {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                expected_action,
                actual_action: lifecycle_action,
            },
        );
    }

    let capability_choice = parameter_set_form.capability_choice();
    let claimant_statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if !plan_params
        .release_form
        .admits_statement_form(claimant_statement_form)
    {
        return Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: plan_params.release_form,
                statement_form: claimant_statement_form,
            },
        );
    }

    if !chain_forms.admits_capability_choice(capability_choice) {
        return Err(
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                chain_forms,
                capability_choice,
            },
        );
    }

    Ok((parameter_set_form, digest_form))
}

fn validate_handover_slots(
    plan_params: &ClaimStageAcceptancePlanParams,
    chain_forms: SuiteChainFormsIdentifier,
    input_forms: &ClaimStageInputForms,
) -> Result<(IssuanceSecretFormDescriptor, EnvelopeAlgebraIdentifier), ClaimStageCompositionRefusal>
{
    let operation = plan_params.plan_parameters.operation();
    let secret_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::HandoverSecret)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::HandoverSecret,
        })?;
    let ClaimStageInputFormDescriptor::HandoverSecret {
        issuance_secret_form,
        secret_material_kind,
        secret_custody_class,
        single_use_scope,
        handover_envelope_form,
    } = *secret_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::HandoverSecret,
            descriptor_slot: secret_desc.input_slot(),
        });
    };

    if secret_material_kind != SecretMaterialKind::IssuanceSecret
        || secret_custody_class != SecretCustodyClass::CustodyProtected
    {
        return Err(ClaimStageCompositionRefusal::InvalidHandoverSecretCustody {
            actual_material_kind: secret_material_kind,
            actual_custody_class: secret_custody_class,
        });
    }

    if single_use_scope != SingleUseScope::AssetScope {
        return Err(
            ClaimStageCompositionRefusal::InvalidHandoverSingleUseScope {
                actual_scope: single_use_scope,
            },
        );
    }

    if issuance_secret_form.identity_scope() != IdentityScope::Asset {
        return Err(
            ClaimStageCompositionRefusal::HandoverIssuanceSecretRequiresAssetScope {
                issuance_secret_form,
            },
        );
    }

    let envelope_algebra = handover_envelope_form.envelope_algebra();
    if !envelope_algebra.is_recipient_delivery_algebra() {
        return Err(
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMustBeRecipientDelivery {
                envelope_algebra,
            },
        );
    }

    let capability_choice = issuance_secret_form.capability_choice();
    let handover_statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if !plan_params
        .release_form
        .admits_statement_form(handover_statement_form)
    {
        return Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: plan_params.release_form,
                statement_form: handover_statement_form,
            },
        );
    }

    if !chain_forms.admits_capability_choice(capability_choice) {
        return Err(
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::HandoverSecret,
                chain_forms,
                capability_choice,
            },
        );
    }

    let proof_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::HandoverProof)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::HandoverProof,
        })?;
    let ClaimStageInputFormDescriptor::HandoverProof {
        statement_form,
        proof_form,
        verifier_form,
    } = *proof_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::HandoverProof,
            descriptor_slot: proof_desc.input_slot(),
        });
    };

    let expected_proof_form = statement_form.expected_proof_form();
    if proof_form != expected_proof_form {
        return Err(ClaimStageCompositionRefusal::HandoverProofFormMismatch {
            statement_form,
            expected_proof_form,
            actual_proof_form: proof_form,
        });
    }

    let expected_verifier_form = statement_form.verifier_form();
    if verifier_form != expected_verifier_form {
        return Err(ClaimStageCompositionRefusal::HandoverVerifierFormMismatch {
            statement_form,
            expected_verifier_form,
            actual_verifier_form: verifier_form,
        });
    }

    if statement_form.credential_form() != issuance_secret_form.credential_form() {
        return Err(
            ClaimStageCompositionRefusal::HandoverSecretProofCredentialMismatch {
                issuance_secret_credential_form: issuance_secret_form.credential_form(),
                proof_credential_form: statement_form.credential_form(),
            },
        );
    }

    if statement_form.envelope_algebra() != envelope_algebra {
        return Err(
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMismatch {
                handover_envelope_algebra: envelope_algebra,
                proof_envelope_algebra: statement_form.envelope_algebra(),
            },
        );
    }

    Ok((issuance_secret_form, envelope_algebra))
}

pub(super) fn validate_claim_escrow(
    plan_params: &ClaimStageAcceptancePlanParams,
    shared: ValidatedSharedContext,
    input_forms: &ClaimStageInputForms,
) -> Result<
    BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    ClaimStageCompositionRefusal,
> {
    let plan = &plan_params.plan_parameters;
    let FirstFinderDependencyPolicy::Independent = plan.first_finder_dependency();
    let plan_namespace = plan.caip2_namespace();

    let voucher_desc = input_forms.slots.get(&ClaimStageInputSlot::Voucher).ok_or(
        ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::Voucher,
        },
    )?;
    let ClaimStageInputFormDescriptor::Voucher {
        voucher_form,
        proof_class: _,
        replay_mode,
        claim_set_root_form,
        single_use_material_kind,
    } = *voucher_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::Voucher,
            descriptor_slot: voucher_desc.input_slot(),
        });
    };

    if replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier {
        return Err(ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
            slot: ClaimStageInputSlot::Voucher,
            expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            actual_mode: replay_mode,
        });
    }

    if single_use_material_kind != PublicSingleUseMaterialKind::ClaimVoucher {
        return Err(ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
            slot: ClaimStageInputSlot::Voucher,
            expected_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_kind: single_use_material_kind,
        });
    }

    let expected_voucher_form = match plan_namespace {
        Caip2ChainNamespace::Eip155 => ClaimVoucherFormDescriptor::BaseDualSigned,
        Caip2ChainNamespace::ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
    };
    if voucher_form != expected_voucher_form {
        return Err(ClaimStageCompositionRefusal::VoucherChainFormMismatch {
            plan_namespace,
            expected_voucher_form,
            actual_voucher_form: voucher_form,
        });
    }

    match claim_set_root_form {
        MerkleRootForm::ClaimSet { .. } => {}
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. } => {
            return Err(ClaimStageCompositionRefusal::InvalidClaimSetRootForm {
                actual_form: claim_set_root_form,
            });
        }
    }

    let (parameter_set_form, digest_form) =
        validate_claimant_parameter_set(plan_params, shared.chain_forms, input_forms)?;

    let anchor_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::ClaimantPqAnchor)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::ClaimantPqAnchor,
        })?;
    let ClaimStageInputFormDescriptor::ClaimantPqAnchor { signer_scheme, .. } = *anchor_desc else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::ClaimantPqAnchor,
            descriptor_slot: anchor_desc.input_slot(),
        });
    };
    if signer_scheme != SignatureSchemeId::MlDsa87 {
        return Err(ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
            actual_scheme: signer_scheme,
        });
    }

    let verifier_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::VerifierKey)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::VerifierKey,
        })?;
    let ClaimStageInputFormDescriptor::VerifierKey {
        handshake_form,
        verifier_scheme,
        key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
    } = *verifier_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::VerifierKey,
            descriptor_slot: verifier_desc.input_slot(),
        });
    };
    if !handshake_form.admits_scheme(verifier_scheme) {
        return Err(
            ClaimStageCompositionRefusal::VerifierKeyFormDisallowsScheme {
                handshake_form,
                verifier_scheme,
            },
        );
    }
    if !verifier_scheme_compatible_with_voucher(voucher_form, verifier_scheme) {
        return Err(
            ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form,
                verifier_scheme,
            },
        );
    }

    let mut output_slots = BTreeMap::from([(
        ClaimStageOutputSlot::AuthorityReceipt,
        ClaimStageOutputFormDescriptor::AuthorityReceipt {
            voucher_form,
            principal_form: voucher_form.principal_form(),
            claimant_parameter_set_form: parameter_set_form,
            parameter_set_digest_form: digest_form,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            execution_scope: plan.execution_scope(),
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            outcome_record_version: plan.outcome_record_version(),
        },
    )]);

    match plan.issuance_handover_policy() {
        IssuanceHandoverPolicy::None => {}
        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof => {
            let (issuance_secret_form, envelope_algebra) =
                validate_handover_slots(plan_params, shared.chain_forms, input_forms)?;
            output_slots.insert(
                ClaimStageOutputSlot::HandoverAcceptance,
                ClaimStageOutputFormDescriptor::HandoverAcceptance {
                    issuance_secret_form,
                    handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    envelope_algebra,
                    custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                },
            );
        }
    }

    Ok(output_slots)
}
