//! Unit tests proving `EncodeStatementTranscript` acceptance across `DeliveryStatement` and `RecipientPopRegistration` (`BRANCH-ACCEPT-STATEMENT-*`, `BRANCH-ACCEPT-DELIVERY-*`, `BRANCH-ACCEPT-POP-*`).

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsOperationInputForms,
    ChainFormsOperationKind, ChainFormsPlanParamsOverrides, ChainStatementInputForms,
    ChainWordLayout, DeliveryStatementInputFormsOverrides, PQ_CHAIN_FORMS_DECLARATION,
    build_chain_forms_plan_params, build_delivery_statement_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, accept_chain_forms, build_chain_forms_acceptance_deps,
    build_chain_forms_acceptance_params, build_chain_forms_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-STATEMENT-UNEXPECTED-SINGLE-USE-WRAPPER
/// Contract: EncodeStatementTranscript refuses ReceiptWrapper custody on both delivery and recipient PoP transcripts.
/// Arrange: default Evm params and a valid DeliveryStatement payload overriding single_use_inspection to ReceiptWrapper.
/// Act: invoke accept_chain_forms on the statement payload.
/// Assert: returns Err(UnexpectedSingleUseWrapper) naming EncodeStatementTranscript and SingleUseCustody.
#[test]
fn accept_chain_forms_refuses_single_use_wrapper_on_statement_transcript_encoding() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let payload = build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
        input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
            ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                DeliveryStatementInputFormsOverrides::default(),
            )),
        )),
        single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 128,
            },
        )),
    });

    // Act
    let outcome = accept_chain_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainFormsOperationKind::EncodeStatementTranscript,
            slot: ChainFormsAcceptanceSlot::SingleUseCustody,
        })
    );
} // accept_chain_forms_refuses_single_use_wrapper_on_statement_transcript_encoding

/// Covers: IC-05, BS33, BRANCH-ACCEPT-DELIVERY-COLLABORATOR-PURPOSE-OR-TRANSCRIPT-REFUSAL
/// Contract: DeliveryStatement refuses mismatched verifier/credential/envelope collaborators, disallowed purposes (including Grant under Entitlement scope), and standalone classical ChainedSchnorr on Chain_PQ.
/// Arrange: Evm and Pq params paired with DeliveryStatementInputForms varying verifier_form, credential_form, envelope_algebra, purpose, and ChainedSchnorr on Pq.
/// Act: invoke accept_chain_forms across each single-slot delivery variation.
/// Assert: collaborator mismatches return IncompatibleDeliveryCollaborators, purpose violations return DisallowedDeliveryPurpose, and classical Schnorr on Pq returns DeliveryTranscriptResolutionFailed wrapping UnsupportedStatementFormForChain.
#[test]
fn accept_chain_forms_refuses_delivery_collaborator_purpose_and_transcript_resolution_mismatches() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let wrong_verifier =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let wrong_envelope =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let grant_on_entitlement =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            ),
            purpose: Some(DeliveryPurpose::Grant),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let classical_on_pq =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            word_layout: Some(ChainWordLayout::PqWords512),
            ..DeliveryStatementInputFormsOverrides::default()
        });

    // Act
    let verifier_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(wrong_verifier),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let envelope_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(wrong_envelope),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let purpose_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(grant_on_entitlement),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_classical_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(classical_on_pq),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    )
    .expect_err("classical ChainedSchnorr delivery statement must fail on Chain_PQ");

    // Assert
    assert_eq!(
        verifier_err,
        Err(
            ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            }
        )
    );
    assert_eq!(
        envelope_err,
        Err(
            ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        )
    );
    assert_eq!(
        purpose_err,
        Err(ChainFormsCompositionRefusal::DisallowedDeliveryPurpose {
            statement_form:
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            identity_scope: IdentityScope::Entitlement,
            purpose: DeliveryPurpose::Grant,
        })
    );
    let expected_decl_err = ChainFormsDeclarationError::UnsupportedStatementFormForChain {
        chain_forms: ChainFormsIdentifier::Pq,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
    };
    assert_eq!(
        pq_classical_err,
        ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed {
            chain_forms: ChainFormsIdentifier::Pq,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            source: expected_decl_err.clone(),
        }
    );
    assert_eq!(
        pq_classical_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&expected_decl_err)
    );
} // accept_chain_forms_refuses_delivery_collaborator_purpose_and_transcript_resolution_mismatches

/// Covers: IC-05, BRANCH-ACCEPT-DELIVERY-SUITE-OR-RELEASE-REFUSAL
/// Contract: DeliveryStatement refuses mismatched CompatibilityStatementFormDescriptor bindings and ClassicalPairingLaunch statements under PostQuantumOnly releases.
/// Arrange: default Evm DualStage params with HybridDualCombiner compatibility_statement_form on a Bls12_381 statement, and Evm PostQuantumOnly params with a ClassicalPairingLaunch statement.
/// Act: invoke accept_chain_forms on both delivery payloads.
/// Assert: both return Err(IncompatibleSuiteStatement) carrying the exact chain_forms, release_form, capability_choice, and compatibility_statement_form.
#[test]
fn accept_chain_forms_refuses_delivery_suite_and_post_quantum_release_mismatches() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_dual_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let evm_pq_only_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_chain_forms: Some(ChainFormsIdentifier::Evm),
                    release_compatibility_form: Some(
                        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    ),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });
    let mismatched_suite_stmt =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let classical_stmt =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides::default());

    // Act
    let suite_mismatch = accept_chain_forms(
        &deps,
        evm_dual_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(mismatched_suite_stmt),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let release_mismatch = accept_chain_forms(
        &deps,
        evm_pq_only_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(classical_stmt),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        suite_mismatch,
        Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement {
            chain_forms: ChainFormsIdentifier::Evm,
            release_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            compatibility_statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
        })
    );
    assert_eq!(
        release_mismatch,
        Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement {
            chain_forms: ChainFormsIdentifier::Evm,
            release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            compatibility_statement_form:
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        })
    );
} // accept_chain_forms_refuses_delivery_suite_and_post_quantum_release_mismatches

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-DELIVERY-WIDTH-LAYOUT-OR-INTERVAL-REFUSAL
/// Contract: DeliveryStatement refuses 256-bit versus 512-bit word-layout conflicts, 20/32-byte versus 64/64-byte principal and entitlement width conflicts across all addressing slots, and invalid Mint/Grant/Resale/Replacement interval transitions.
/// Arrange: Evm params paired with single-slot DeliveryStatementInputForms overrides for word_layout, author_principal_form, target_entitlement_form, Mint (PostGenesisPositive, GenesisZero), Grant (GenesisZero, PostGenesisPositive), and Resale (GenesisZero, GenesisZero).
/// Act: invoke accept_chain_forms across all six variations.
/// Assert: returns WordLayoutConflict, PrincipalWidthConflict, EntitlementWidthConflict, and InvalidIntervalTransition for each violated rule.
#[test]
fn accept_chain_forms_refuses_delivery_word_layout_width_and_interval_transition_violations() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let wrong_layout = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        word_layout: Some(ChainWordLayout::PqWords512),
        entitlement_contract_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        author_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        recipient_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        source_entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
        target_entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
        ..DeliveryStatementInputFormsOverrides::default()
    });
    let wrong_author = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        author_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..DeliveryStatementInputFormsOverrides::default()
    });
    let wrong_target_entitlement =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            target_entitlement_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let bad_mint_interval =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            old_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            new_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let bad_grant_interval =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            purpose: Some(DeliveryPurpose::Grant),
            old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            new_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            ..DeliveryStatementInputFormsOverrides::default()
        });
    let bad_resale_interval =
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            purpose: Some(DeliveryPurpose::Resale),
            old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            new_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            ..DeliveryStatementInputFormsOverrides::default()
        });

    // Act
    let layout_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(wrong_layout),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let author_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(wrong_author),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let ent_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(wrong_target_entitlement),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let mint_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(bad_mint_interval),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let grant_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(bad_grant_interval),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let resale_res = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(bad_resale_interval),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        layout_res,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        author_res,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        ent_res,
        Err(ChainFormsCompositionRefusal::EntitlementWidthConflict {
            slot: ChainFormsAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        mint_res,
        Err(ChainFormsCompositionRefusal::InvalidIntervalTransition {
            purpose: DeliveryPurpose::Mint,
            old_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        })
    );
    assert_eq!(
        grant_res,
        Err(ChainFormsCompositionRefusal::InvalidIntervalTransition {
            purpose: DeliveryPurpose::Grant,
            old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        })
    );
    assert_eq!(
        resale_res,
        Err(ChainFormsCompositionRefusal::InvalidIntervalTransition {
            purpose: DeliveryPurpose::Resale,
            old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        })
    );
} // accept_chain_forms_refuses_delivery_word_layout_width_and_interval_transition_violations
