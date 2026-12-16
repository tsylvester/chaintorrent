//! Unit tests for recipient `GenerateKeys`/`VerifyPop` `accept_envelope` output projections.

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputForms, EnvelopeMemberDeclarationConstructorParamsOverrides,
    EnvelopeOutputForms, EnvelopeStagePlanParams, RecipientGenerateKeysInputFormsOverrides,
    RecipientGenerateKeysOutputForms, RecipientGenerateKeysPlanParamsOverrides,
    RecipientVerifyPopInputFormsOverrides, RecipientVerifyPopOutputForms,
    RecipientVerifyPopPlanParamsOverrides, VerifiedPopFormDescriptor,
    build_envelope_member_declaration, build_recipient_generate_keys_input_forms,
    build_recipient_generate_keys_plan_params, build_recipient_verify_pop_input_forms,
    build_recipient_verify_pop_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides, accept_envelope,
    build_envelope_acceptance_deps, build_envelope_acceptance_params,
    build_envelope_acceptance_payload,
};

/// Covers: IC-05, LC-08, BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS, BRANCH-ACCEPT-RECIPIENT-VERIFY-POP
/// Contract: accept_envelope projects recipient public-key, CustodyProtected secret-key, and registration PoP forms on RecipientGenerateKeys and projects VerifiedPopFormDescriptor::RecipientRegistration inheriting algebra, principal_form, and signer_commitment_form on RecipientVerifyPop.
/// Arrange: four-case table covering MlweCat3 on ChainPq (GenerateKeys), DualMlweElgamalBls12_381 on ChainPq (VerifyPop), ElgamalBls12_381Halo2curves on Evm (GenerateKeys), and ElgamalBn254Arkworks on Evm with AnySchemeSigner (VerifyPop).
/// Act: evaluate accept_envelope on all four recipient key-generation and PoP-verification stages.
/// Assert: every case returns Ok matching its independent RecipientGenerateKeysOutputForms or RecipientVerifyPopOutputForms literal.
#[test]
fn accept_envelope_projects_recipient_generate_keys_and_verify_pop_output_forms() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "mlwe_cat3_generate_keys_on_chain_pq",
            "BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlweCat3),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
                    build_recipient_generate_keys_plan_params(
                        RecipientGenerateKeysPlanParamsOverrides {
                            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                    build_recipient_generate_keys_input_forms(
                        RecipientGenerateKeysInputFormsOverrides {
                            recipient_principal_form: Some(
                                PrincipalIdFormDescriptor::ProtocolBytes64,
                            ),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            EnvelopeOutputForms::RecipientGenerateKeys(RecipientGenerateKeysOutputForms {
                public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            }),
        ),
        (
            "dual_mlwe_bls12_381_verify_pop_on_chain_pq",
            "BRANCH-ACCEPT-RECIPIENT-VERIFY-POP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        ..Default::default()
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                        ),
                        pop_statement_form: Some(PopStatementFormDescriptor::AlternativeDDualPop),
                        recipient_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientVerifyPop(RecipientVerifyPopOutputForms {
                verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                    algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                },
            }),
        ),
        (
            "elgamal_bls12_381_halo2curves_generate_keys_on_evm",
            "BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Halo2curves),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(Default::default()),
            EnvelopeOutputForms::RecipientGenerateKeys(RecipientGenerateKeysOutputForms {
                public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                secret_key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                pop_statement_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            }),
        ),
        (
            "elgamal_bn254_arkworks_verify_pop_on_evm_any_scheme_signer",
            "BRANCH-ACCEPT-RECIPIENT-VERIFY-POP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                        signer_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                        ),
                        pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
                        signer_key_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientVerifyPop(RecipientVerifyPopOutputForms {
                verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                    algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                },
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_envelope(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Ok(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_projects_recipient_generate_keys_and_verify_pop_output_forms
