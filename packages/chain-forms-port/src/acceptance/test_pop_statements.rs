//! Unit tests proving `RecipientPopRegistration` statement-transcript acceptance and refusals (`BRANCH-ACCEPT-POP-RESOLUTION-SUITE-WIDTH-OR-ANCHOR-REFUSAL`, `BRANCH-ACCEPT-POP-STATEMENT-VALID`).

use std::error::Error;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsOperationInputForms,
    ChainFormsOperationOutputForms, ChainFormsPlanParamsOverrides,
    ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout, PQ_CHAIN_FORMS_DECLARATION,
    RecipientPopInputFormsOverrides, build_chain_forms_plan_params,
    build_recipient_pop_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    accept_chain_forms, build_chain_forms_acceptance_deps, build_chain_forms_acceptance_params,
    build_chain_forms_acceptance_payload,
};

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-POP-RESOLUTION-SUITE-WIDTH-OR-ANCHOR-REFUSAL
/// Contract: RecipientPopRegistration refuses off-chain Q17g pairwise PoPs, standalone classical Schnorr PoPs on Chain_PQ, suite/release mismatches, word-layout and principal-width conflicts, and non-initial PQ anchors.
/// Arrange: Evm DualStage, Evm PostQuantumOnly, and Pq params paired with RecipientPopInputForms varying pop_form, compatibility_statement_form, word_layout, principal_form, and pq_anchor_form.
/// Act: invoke accept_chain_forms across each single-slot PoP refusal case.
/// Assert: returns PopTranscriptResolutionFailed (downcasting Error::source to PairwisePopDisallowedOnChain and UnsupportedPopFormForChain), IncompatibleSuiteStatement, WordLayoutConflict, PrincipalWidthConflict, and InadmissiblePqAnchorForm.
#[test]
fn accept_chain_forms_refuses_invalid_recipient_pop_registration_slots() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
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
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });

    // Act
    let pairwise_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                        pop_form: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
                        ..RecipientPopInputFormsOverrides::default()
                    }),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    )
    .expect_err("Q17g pairwise PoP must be refused on-chain");
    let pq_classical_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                        pop_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                        word_layout: Some(ChainWordLayout::PqWords512),
                        ..RecipientPopInputFormsOverrides::default()
                    }),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    )
    .expect_err("classical Schnorr PoP must be refused on Chain_PQ");
    let release_err = accept_chain_forms(
        &deps,
        evm_pq_only_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides::default()),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let layout_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                        pop_form: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                        word_layout: Some(ChainWordLayout::PqWords512),
                        principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        ..RecipientPopInputFormsOverrides::default()
                    }),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let width_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..RecipientPopInputFormsOverrides::default()
                    }),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let anchor_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                        pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                        ..RecipientPopInputFormsOverrides::default()
                    }),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    let expected_pairwise = ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
        pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
    };
    assert_eq!(
        pairwise_err,
        ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
            chain_forms: ChainFormsIdentifier::Evm,
            pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            source: expected_pairwise.clone(),
        }
    );
    assert_eq!(
        pairwise_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&expected_pairwise)
    );

    let expected_pq_pop = ChainFormsDeclarationError::UnsupportedPopFormForChain {
        chain_forms: ChainFormsIdentifier::Pq,
        pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
    };
    assert_eq!(
        pq_classical_err,
        ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
            chain_forms: ChainFormsIdentifier::Pq,
            pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            source: expected_pq_pop.clone(),
        }
    );
    assert_eq!(
        pq_classical_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&expected_pq_pop)
    );

    assert_eq!(
        release_err,
        Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement {
            chain_forms: ChainFormsIdentifier::Evm,
            release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            compatibility_statement_form:
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        })
    );
    assert_eq!(
        layout_err,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        width_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        anchor_err,
        Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
} // accept_chain_forms_refuses_invalid_recipient_pop_registration_slots

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-POP-STATEMENT-VALID
/// Contract: RecipientPopRegistration under FoldDeclarationOnly computes EvmClassicalSchnorr, EvmMlweT1ShortKey, PqMlweT1ShortKey, and PqAlternativeDDual recipient PoP transcript forms when resolution, suite/release admission, layout, width, and InitialMlDsa87Anchor hold.
/// Arrange: Evm DualStage params with SchnorrBls12_381Pop and Pq PostQuantumOnly params with AlternativeDDualPop.
/// Act: invoke accept_chain_forms on both valid RecipientPopRegistration payloads.
/// Assert: returns Ok(StatementTranscript(RecipientPop(EvmClassicalSchnorr))) and Ok(StatementTranscript(RecipientPop(PqAlternativeDDual))).
#[test]
fn accept_chain_forms_admits_valid_evm_and_pq_recipient_pop_statements() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        plan_params: Some(build_chain_forms_plan_params(
            ChainFormsPlanParamsOverrides {
                expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainFormsPlanParamsOverrides::default()
            },
        )),
    });
    let pq_pop = build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
        pop_form: Some(PopStatementFormDescriptor::AlternativeDDualPop),
        word_layout: Some(ChainWordLayout::PqWords512),
        ..RecipientPopInputFormsOverrides::default()
    });

    // Act
    let evm_out = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(
                    build_recipient_pop_input_forms(RecipientPopInputFormsOverrides::default()),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_out = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(pq_pop),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        evm_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
            ),
        ))
    );
    assert_eq!(
        pq_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::PqAlternativeDDual,
            ),
        ))
    );
} // accept_chain_forms_admits_valid_evm_and_pq_recipient_pop_statements
