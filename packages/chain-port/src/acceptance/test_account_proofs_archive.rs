//! Unit tests proving `accept_chain` for `ReadAccountAndEnvelopeKeys`.

use std::error::Error;

use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainIdentityFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ChainInputForms, ChainOperation, ChainOutputForms, ChainStagePlanParamsOverrides,
    ReadAccountAndEnvelopeKeysInputFormsOverrides, ReadAccountAndEnvelopeKeysOutputForms,
    build_chain_stage_plan_params, build_read_account_and_envelope_keys_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-ACCOUNT-IDENTITY-ANCHOR-OR-POP-REFUSAL
/// Contract: ReadAccountAndEnvelopeKeys refuses wrong identity form, wrong principal width, inadmissible handshake/PQ/DID anchors, pairwise or chain-inadmissible envelope keys, ChainPopTranscriptFormDescriptor::resolve failures (retaining source), and PoP algebra mismatch.
/// Arrange: Base and ChainPq ReadAccountAndEnvelopeKeys fixtures exercising each refusal trigger.
/// Act: invoke accept_chain across every invalid fixture and downcast the ChainFormsDeclaration source.
/// Assert: returns exact ChainFormsMemberDisagreement, PrincipalWidthConflict, InadmissibleKeyOrAnchorCommitmentForm, InadmissibleEnvelopeOrPopForm, IncompatibleSuiteOrReleaseCapability, and ChainFormsDeclaration errors.
#[test]
fn accept_chain_account_and_envelope_keys_refuses_identity_width_anchor_did_and_pop_violations() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAccountAndEnvelopeKeys),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAccountAndEnvelopeKeys),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let bad_identity = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        account_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_handshake = accept_chain(
        &deps,
        pq_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        handshake_key_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_anchor = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_did_anchor = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        did_anchor_form: Some(
                            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                        ),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pairwise_key = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        envelope_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_classical_key = accept_chain(
        &deps,
        pq_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        envelope_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                        ),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pop_resolve = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pop_algebra_mismatch = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        pop_statement_form: Some(PopStatementFormDescriptor::AlternativeDDualPop),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_identity,
        Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ChainFormsSelection,
            expected_chain_forms: ChainFormsIdentifier::Evm,
            actual_chain_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_principal,
        Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_handshake,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::HandshakeCommitment,
            }
        )
    );
    assert_eq!(
        bad_pq_anchor,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::PostQuantumAnchor,
            }
        )
    );
    assert_eq!(
        bad_did_anchor,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::DidDocumentAnchor,
            }
        )
    );
    assert_eq!(
        bad_pairwise_key,
        Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        bad_pq_classical_key,
        Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
                chain: ChainIdentifier::ChainPq,
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    let pop_err = bad_pop_resolve.expect_err("classical Schnorr PoP must fail on ChainPq");
    assert_eq!(
        pop_err,
        ChainCompositionRefusal::ChainFormsDeclaration {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            source: ChainFormsDeclarationError::UnsupportedPopFormForChain {
                chain_forms: ChainFormsIdentifier::Pq,
                pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            },
        }
    );
    assert_eq!(
        pop_err
            .source()
            .and_then(|err| err.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&ChainFormsDeclarationError::UnsupportedPopFormForChain {
            chain_forms: ChainFormsIdentifier::Pq,
            pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        })
    );
    assert_eq!(
        bad_pop_algebra_mismatch,
        Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain: ChainIdentifier::Base,
        })
    );
} // accept_chain_account_and_envelope_keys_refuses_identity_width_anchor_did_and_pop_violations

/// Covers: IC-05, BRANCH-ACCEPT-ACCOUNT-AND-ENVELOPE-KEYS-VALID
/// Contract: ReadAccountAndEnvelopeKeys computes ReadAccountAndEnvelopeKeysOutputForms inheriting all eight descriptors when identity, principal, anchors, envelope key, and PoP alignment hold.
/// Arrange: valid ChainPq ReadAccountAndEnvelopeKeys params and payload.
/// Act: invoke accept_chain.
/// Assert: returns exact ReadAccountAndEnvelopeKeysOutputForms.
#[test]
fn accept_chain_account_and_envelope_keys_computes_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAccountAndEnvelopeKeys),
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let input = build_read_account_and_envelope_keys_input_forms(
        ReadAccountAndEnvelopeKeysInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
        },
    );
    let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(input)),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let result = accept_chain(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(ChainOutputForms::ReadAccountAndEnvelopeKeys(
            ReadAccountAndEnvelopeKeysOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                identity_form: ChainIdentityFormDescriptor::PqBytes64Native,
                account_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_key_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            }
        ))
    );
} // accept_chain_account_and_envelope_keys_computes_valid_output_forms
