//! Incompatible custody-form and companion protocol-binding acceptance refusal checks for [`super::run_signature_consumer_contract`] (`CR-03`, `X33`).

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureProtocolFormBinding, SignatureSignInputForms,
    SignatureSigningCustodyForm, accept_signature_forms,
};
use crate::declaration::{
    SignatureLayerRole, SignatureMessageFormDescriptor, SignatureOperationKind,
    SigningKeyFormDescriptor,
};

use super::interface_contract::{
    InternalContractCountReturn, InternalContractUnitReturn, SignatureContractCheckKind,
    SignatureContractRunnerParams, SignatureContractViolation,
};
use super::mock_shrinking::stage_plan_for_message;

pub(super) fn expect_acceptance_refusal(
    params: &SignatureAcceptanceParams,
    payload: SignatureAcceptancePayload,
) -> InternalContractUnitReturn {
    if let Ok(accepted) =
        accept_signature_forms(&SignatureAcceptanceDeps {}, params.clone(), payload)
    {
        return Err(Box::new(
            SignatureContractViolation::ExpectedAcceptanceRefusalSucceeded {
                check_kind: SignatureContractCheckKind::ConsumerUnacceptedFormDescriptors,
                accepted,
            },
        ));
    }
    Ok(())
}

fn is_expected_protocol_binding_compatible(
    layer_role: SignatureLayerRole,
    scheme_id: SignatureSchemeId,
    binding: SignatureProtocolFormBinding,
) -> bool {
    match binding {
        SignatureProtocolFormBinding::HandshakeCommitment(form) => match form {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {
                layer_role == SignatureLayerRole::HandshakeAndContent
                    && form.admits_scheme(scheme_id)
            }
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {
                let layer_ok = match layer_role {
                    SignatureLayerRole::ClaimVoucherAttestation
                    | SignatureLayerRole::BaseChainAccountAndIntent
                    | SignatureLayerRole::ChainPqContractSigner
                    | SignatureLayerRole::UpstreamIngestAttestation => true,
                    SignatureLayerRole::HandshakeAndContent
                    | SignatureLayerRole::DidRfc9964Profile
                    | SignatureLayerRole::ChainPqNativeIntent
                    | SignatureLayerRole::PqAnchorRotationAndMigration => false,
                };
                layer_ok && form.admits_scheme(scheme_id)
            }
        },
        SignatureProtocolFormBinding::PqAnchorCommitment(form) => match form {
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
            | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
                layer_role == SignatureLayerRole::PqAnchorRotationAndMigration
                    && scheme_id.has_pq_rotation_and_migration_authority()
            }
        },
        SignatureProtocolFormBinding::DidAnchor(form) => {
            let scheme_ok = match scheme_id {
                SignatureSchemeId::MlDsa87 | SignatureSchemeId::MlDsa65 => true,
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            };
            layer_role == SignatureLayerRole::DidRfc9964Profile
                && form.verification_method_encoding().is_some()
                && scheme_ok
        }
        SignatureProtocolFormBinding::SignedIntent(form) => match form {
            SignedIntentFormDescriptor::EvmEip712 => {
                layer_role == SignatureLayerRole::BaseChainAccountAndIntent
                    && form.caip2_namespace() == Caip2ChainNamespace::Eip155
                    && form.principal_form() == PrincipalIdFormDescriptor::EvmBytes20
            }
            SignedIntentFormDescriptor::PqNativeMlDsa87 => {
                layer_role == SignatureLayerRole::ChainPqNativeIntent
                    && form.caip2_namespace() == Caip2ChainNamespace::ChainPq
                    && form.principal_form() == PrincipalIdFormDescriptor::ProtocolBytes64
                    && scheme_id.has_pq_rotation_and_migration_authority()
            }
        },
        SignatureProtocolFormBinding::ClaimVoucher(form) => {
            if layer_role != SignatureLayerRole::ClaimVoucherAttestation {
                return false;
            }
            match form {
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    form.principal_form() == PrincipalIdFormDescriptor::EvmBytes20
                }
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                    form.principal_form() == PrincipalIdFormDescriptor::ProtocolBytes64
                        && scheme_id.has_pq_rotation_and_migration_authority()
                }
            }
        }
        SignatureProtocolFormBinding::PrincipalWidth(principal_form) => match principal_form {
            PrincipalIdFormDescriptor::EvmBytes20 => match layer_role {
                SignatureLayerRole::BaseChainAccountAndIntent
                | SignatureLayerRole::ClaimVoucherAttestation => true,
                SignatureLayerRole::HandshakeAndContent
                | SignatureLayerRole::DidRfc9964Profile
                | SignatureLayerRole::ChainPqNativeIntent
                | SignatureLayerRole::ChainPqContractSigner
                | SignatureLayerRole::PqAnchorRotationAndMigration
                | SignatureLayerRole::UpstreamIngestAttestation => false,
            },
            PrincipalIdFormDescriptor::ProtocolBytes64 => match layer_role {
                SignatureLayerRole::BaseChainAccountAndIntent => false,
                SignatureLayerRole::HandshakeAndContent
                | SignatureLayerRole::DidRfc9964Profile
                | SignatureLayerRole::ClaimVoucherAttestation
                | SignatureLayerRole::ChainPqNativeIntent
                | SignatureLayerRole::ChainPqContractSigner
                | SignatureLayerRole::PqAnchorRotationAndMigration
                | SignatureLayerRole::UpstreamIngestAttestation => true,
            },
        },
    }
}

pub(super) fn check_incompatible_custody_and_protocol_bindings(
    runner_params: &SignatureContractRunnerParams,
    base_sk_form: SigningKeyFormDescriptor,
    base_msg_form: SignatureMessageFormDescriptor,
) -> InternalContractCountReturn {
    let base_sign_plan = stage_plan_for_message(base_msg_form, SignatureOperationKind::Sign);
    let accept_params = SignatureAcceptanceParams {
        declaration: runner_params.declaration.clone(),
        plan_params: base_sign_plan,
        collaborator_set: runner_params.declaration.collaborator_set(),
    };
    let declared_len = base_sk_form.encoded_byte_length();
    let bad_custody_forms = [
        SignatureSigningCustodyForm::Persistent {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: declared_len,
            },
        },
        SignatureSigningCustodyForm::SingleUse {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: base_sk_form.secret_form_descriptor(),
            },
        },
        SignatureSigningCustodyForm::SingleUse {
            single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                secret_form: base_sk_form.secret_form_descriptor(),
            },
        },
        SignatureSigningCustodyForm::SingleUse {
            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: declared_len,
            },
        },
    ];

    let mut count: usize = 0;
    for custody in bad_custody_forms {
        expect_acceptance_refusal(
            &accept_params,
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                    signing_key_form: base_sk_form,
                    signing_custody_form: custody,
                    message_form: base_msg_form,
                }),
                protocol_binding: None,
                provenance: None,
            },
        )?;
        count = count.saturating_add(1);
    }

    let valid_input_forms = SignatureInputForms::Sign(SignatureSignInputForms {
        signing_key_form: base_sk_form,
        signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(base_sk_form),
        message_form: base_msg_form,
    });
    let mut all_bindings: Vec<SignatureProtocolFormBinding> = Vec::new();
    all_bindings.extend(
        PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::PrincipalWidth),
    );
    all_bindings.extend(
        HandshakeKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::HandshakeCommitment),
    );
    all_bindings.extend(
        PqKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::PqAnchorCommitment),
    );
    all_bindings.extend(
        DidDocumentAnchorFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::DidAnchor),
    );
    all_bindings.extend(
        SignedIntentFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::SignedIntent),
    );
    all_bindings.extend(
        ClaimVoucherFormDescriptor::ALL
            .into_iter()
            .map(SignatureProtocolFormBinding::ClaimVoucher),
    );

    let layer_role = base_msg_form.layer_role();
    let scheme_id = runner_params.declaration.scheme_id();
    for binding in all_bindings {
        if !is_expected_protocol_binding_compatible(layer_role, scheme_id, binding) {
            expect_acceptance_refusal(
                &accept_params,
                SignatureAcceptancePayload {
                    input_forms: valid_input_forms,
                    protocol_binding: Some(binding),
                    provenance: None,
                },
            )?;
            count = count.saturating_add(1);
        }
    }

    Ok(count)
}
