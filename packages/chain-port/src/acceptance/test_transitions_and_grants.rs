//! Unit tests proving `accept_chain` for `ReadEntitlementTransitionsAndLocks` and `ReadGrantRequestsBatch`.

use std::collections::BTreeSet;
use std::error::Error;

use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsIdentifier};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainInputForms, ChainMemberDeclarationOverrides,
    ChainOperation, ChainOutputForms, ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksOutputForms, ReadGrantRequestsBatchInputFormsOverrides,
    ReadGrantRequestsBatchOutputForms, build_base_service_capabilities,
    build_chain_member_declaration, build_chain_stage_plan_params,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-TRANSITIONS-KEY-STATEMENT-VERIFIER-OR-PAYMENT-REFUSAL
/// Contract: ReadEntitlementTransitionsAndLocks refuses width conflicts, pairwise envelope keys, chain/release-inadmissible envelope capabilities, ChainDeliveryTranscriptFormDescriptor::resolve failures (retaining ChainFormsDeclarationError source), collaborator mismatches, and unsupported verifier or payment-asset forms.
/// Arrange: Base and ChainPq ReadEntitlementTransitionsAndLocks fixtures covering each refusal trigger.
/// Act: invoke accept_chain over each failure mode and downcast the ChainFormsDeclaration source.
/// Assert: returns exact PrincipalWidthConflict, EntitlementWidthConflict, InadmissibleEnvelopeOrPopForm, IncompatibleSuiteOrReleaseCapability, ChainFormsDeclaration (with downcasted source), IncompatibleDeliveryStatementCollaborators, UnsupportedServiceVerifierForm, and UnsupportedServicePaymentAssetForm.
#[test]
fn accept_chain_entitlement_transitions_refuses_width_envelope_transcript_collaborator_verifier_and_payment_violations()
 {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: Some(build_chain_member_declaration(
            ChainMemberDeclarationOverrides {
                service_capabilities: Some(ChainServiceCapabilities::Base(
                    build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                        admitted_verifier_forms: Some(BTreeSet::from([
                            VerifierForm::Lnp22VeCat5RegimeB,
                        ])),
                        admitted_payment_asset_forms: Some(BTreeSet::from([
                            PaymentAssetIdFormDescriptor::Caip19Native,
                        ])),
                        ..BaseServiceCapabilitiesOverrides::default()
                    }),
                )),
                ..ChainMemberDeclarationOverrides::default()
            },
        )),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadEntitlementTransitionsAndLocks),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadEntitlementTransitionsAndLocks),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                expected_verifier_form: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_entitlement = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        entitlement_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pairwise = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        envelope_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                        ),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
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
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        envelope_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_transcript = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        delivery_statement_form: Some(
                            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                        ),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_collaborators = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_service_verifier = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        envelope_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                        ),
                        delivery_statement_form: Some(
                            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
                        ),
                        verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_payment = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        payment_asset_form: Some(PaymentAssetIdFormDescriptor::Digest),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_principal,
        Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_entitlement,
        Err(ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_pairwise,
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
    let transcript_err =
        bad_pq_transcript.expect_err("ChainedSchnorr delivery statement must fail on ChainPq");
    assert_eq!(
        transcript_err,
        ChainCompositionRefusal::ChainFormsDeclaration {
            slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement,
            source: ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                chain_forms: ChainFormsIdentifier::Pq,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            },
        }
    );
    assert_eq!(
        transcript_err
            .source()
            .and_then(|err| err.downcast_ref::<ChainFormsDeclarationError>()),
        Some(
            &ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                chain_forms: ChainFormsIdentifier::Pq,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            }
        )
    );
    assert_eq!(
        bad_collaborators,
        Err(
            ChainCompositionRefusal::IncompatibleDeliveryStatementCollaborators {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }
        )
    );
    assert_eq!(
        bad_service_verifier,
        Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain: ChainIdentifier::Base,
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        })
    );
    assert_eq!(
        bad_payment,
        Err(
            ChainCompositionRefusal::UnsupportedServicePaymentAssetForm {
                chain: ChainIdentifier::Base,
                payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
            }
        )
    );
} // accept_chain_entitlement_transitions_refuses_width_envelope_transcript_collaborator_verifier_and_payment_violations

/// Covers: IC-05, BRANCH-ACCEPT-TRANSITIONS-AND-LOCKS-VALID
/// Contract: ReadEntitlementTransitionsAndLocks computes ReadEntitlementTransitionsAndLocksOutputForms preserving all eight descriptors when addressing widths, recipient-delivery envelope key, transcript resolution, collaborator parity, and service capabilities hold.
/// Arrange: valid ChainPq ReadEntitlementTransitionsAndLocks params and payload.
/// Act: invoke accept_chain.
/// Assert: returns exact ReadEntitlementTransitionsAndLocksOutputForms.
#[test]
fn accept_chain_entitlement_transitions_computes_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadEntitlementTransitionsAndLocks),
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let input = build_read_entitlement_transitions_and_locks_input_forms(
        ReadEntitlementTransitionsAndLocksInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
        },
    );
    let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadEntitlementTransitionsAndLocks(input)),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let result = accept_chain(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(ChainOutputForms::ReadEntitlementTransitionsAndLocks(
            ReadEntitlementTransitionsAndLocksOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                delivery_statement_form:
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
            }
        ))
    );
} // accept_chain_entitlement_transitions_computes_valid_output_forms

/// Covers: IC-05, BRANCH-ACCEPT-GRANT-REQUESTS-WIDTH-OR-ROOT-REFUSAL, BRANCH-ACCEPT-GRANT-REQUESTS-VALID
/// Contract: ReadGrantRequestsBatch refuses requester/entitlement width conflicts, PlaintextAbsent, non-Plaintext roots, and non-CtMerkle512_4kV1 roots on ChainPq, and computes carries_ct_jmt_state_proof accurately when valid.
/// Arrange: Base and ChainPq ReadGrantRequestsBatch fixtures exercising width conflicts, PlaintextAbsent, Blake3Bao1k on ChainPq, and valid Base/ChainPq inputs.
/// Act: invoke accept_chain over invalid and valid cases.
/// Assert: refusals return exact PrincipalWidthConflict, EntitlementWidthConflict, and InadmissibleMerkleCommitmentForm; valid outputs set carries_ct_jmt_state_proof to false on Base and true on ChainPq.
#[test]
fn accept_chain_grant_requests_enforces_widths_and_roots_and_computes_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadGrantRequestsBatch),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadGrantRequestsBatch),
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let absent_root = MerkleRootForm::PlaintextAbsent {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let pq_blake3_root = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let valid_base_input = build_read_grant_requests_batch_input_forms(
        ReadGrantRequestsBatchInputFormsOverrides::default(),
    );
    let valid_pq_input =
        build_read_grant_requests_batch_input_forms(ReadGrantRequestsBatchInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..ReadGrantRequestsBatchInputFormsOverrides::default()
        });

    // Act
    let bad_req_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(
                build_read_grant_requests_batch_input_forms(
                    ReadGrantRequestsBatchInputFormsOverrides {
                        requester_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..ReadGrantRequestsBatchInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_entitlement = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(
                build_read_grant_requests_batch_input_forms(
                    ReadGrantRequestsBatchInputFormsOverrides {
                        fulfilling_entitlement_form: Some(
                            EntitlementIdFormDescriptor::ProtocolBytes64,
                        ),
                        ..ReadGrantRequestsBatchInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_absent = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(
                build_read_grant_requests_batch_input_forms(
                    ReadGrantRequestsBatchInputFormsOverrides {
                        asset_root_form: Some(absent_root),
                        ..ReadGrantRequestsBatchInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_root = accept_chain(
        &deps,
        pq_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(
                build_read_grant_requests_batch_input_forms(
                    ReadGrantRequestsBatchInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        asset_root_form: Some(pq_blake3_root),
                        ..ReadGrantRequestsBatchInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let ok_base = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(valid_base_input)),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let ok_pq = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadGrantRequestsBatch(valid_pq_input)),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_req_principal,
        Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_entitlement,
        Err(ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_absent,
        Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::Base,
            root_form: absent_root,
        })
    );
    assert_eq!(
        bad_pq_root,
        Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::ChainPq,
            root_form: pq_blake3_root,
        })
    );
    assert_eq!(
        ok_base,
        Ok(ChainOutputForms::ReadGrantRequestsBatch(
            ReadGrantRequestsBatchOutputForms {
                chain_identifier: ChainIdentifier::Base,
                asset_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                requester_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                fulfilling_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                carries_ct_jmt_state_proof: false,
            }
        ))
    );
    assert_eq!(
        ok_pq,
        Ok(ChainOutputForms::ReadGrantRequestsBatch(
            ReadGrantRequestsBatchOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                asset_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                requester_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                fulfilling_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                carries_ct_jmt_state_proof: true,
            }
        ))
    );
} // accept_chain_grant_requests_enforces_widths_and_roots_and_computes_valid_output_forms
