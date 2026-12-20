//! Unit tests proving `accept_chain` for `EvaluateAuthorization` and `EvaluateAuthorizationBatch`.

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    ChainInputForms, ChainOperation, ChainOutputForms, ChainStagePlanParamsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationBatchOutputForms,
    EvaluateAuthorizationInputFormsOverrides, EvaluateAuthorizationOutputForms,
    build_chain_stage_plan_params, build_evaluate_authorization_batch_input_forms,
    build_evaluate_authorization_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-AUTHORIZATION-WIDTH-SCHEME-OR-HANDSHAKE-REFUSAL
/// Contract: EvaluateAuthorization and EvaluateAuthorizationBatch refuse wrong principal width, wrong entitlement width, non-CtMerkle512_4kV1 asset-root scheme on ChainPq, AnySchemeSigner, and LaunchStageHandshake on ChainPq or PostQuantumOnly.
/// Arrange: Base and ChainPq single and batch authorization fixtures violating each width, commitment-scheme, and handshake rule.
/// Act: invoke accept_chain over each refusal trigger.
/// Assert: returns exact PrincipalWidthConflict, EntitlementWidthConflict, InadmissibleCommitmentScheme, and InadmissibleKeyOrAnchorCommitmentForm errors.
#[test]
fn accept_chain_authorization_single_and_batch_refuse_width_scheme_and_handshake_violations() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_single = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let pq_batch = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EvaluateAuthorizationBatch),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let bad_principal = accept_chain(
        &deps,
        base_single.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EvaluateAuthorization(
                build_evaluate_authorization_input_forms(
                    EvaluateAuthorizationInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..EvaluateAuthorizationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_entitlement = accept_chain(
        &deps,
        base_single.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EvaluateAuthorization(
                build_evaluate_authorization_input_forms(
                    EvaluateAuthorizationInputFormsOverrides {
                        entitlement_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                        ..EvaluateAuthorizationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_any_signer = accept_chain(
        &deps,
        base_single,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EvaluateAuthorization(
                build_evaluate_authorization_input_forms(
                    EvaluateAuthorizationInputFormsOverrides {
                        handshake_key_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        ..EvaluateAuthorizationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_scheme = accept_chain(
        &deps,
        pq_batch.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EvaluateAuthorizationBatch(
                build_evaluate_authorization_batch_input_forms(
                    EvaluateAuthorizationBatchInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        asset_root_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                        ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_launch_handshake = accept_chain(
        &deps,
        pq_batch,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EvaluateAuthorizationBatch(
                build_evaluate_authorization_batch_input_forms(
                    EvaluateAuthorizationBatchInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        handshake_key_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..EvaluateAuthorizationBatchInputFormsOverrides::default()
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
        bad_any_signer,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::HandshakeCommitment,
            }
        )
    );
    assert_eq!(
        bad_pq_scheme,
        Err(ChainCompositionRefusal::InadmissibleCommitmentScheme {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::ChainPq,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        bad_pq_launch_handshake,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::HandshakeCommitment,
            }
        )
    );
} // accept_chain_authorization_single_and_batch_refuse_width_scheme_and_handshake_violations

/// Covers: IC-05, BRANCH-ACCEPT-AUTHORIZATION-VALID
/// Contract: EvaluateAuthorization and EvaluateAuthorizationBatch compute output forms preserving all input descriptors and setting carries_ct_jmt_state_proof to false on Base and true on ChainPq.
/// Arrange: valid Base EvaluateAuthorization (LaunchStageHandshake under DualStage) and ChainPq EvaluateAuthorizationBatch (PostQuantumOrHybridHandshake under PostQuantumOnly).
/// Act: invoke accept_chain for both fixtures.
/// Assert: returns exact EvaluateAuthorizationOutputForms (carries_ct_jmt_state_proof = false) and EvaluateAuthorizationBatchOutputForms (carries_ct_jmt_state_proof = true).
#[test]
fn accept_chain_authorization_single_and_batch_compute_output_forms_with_ct_jmt_flag() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let base_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                asset_root_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                handshake_key_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EvaluateAuthorizationBatch),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_input_forms(
                EvaluateAuthorizationBatchInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::ChainPq),
                    ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                },
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let base_out = accept_chain(&deps, base_params, base_payload);
    let pq_out = accept_chain(&deps, pq_params, pq_payload);

    // Assert
    assert_eq!(
        base_out,
        Ok(ChainOutputForms::EvaluateAuthorization(
            EvaluateAuthorizationOutputForms {
                chain_identifier: ChainIdentifier::Base,
                asset_root_scheme: CommitmentSchemeId::Blake3Bao1k,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                handshake_key_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                carries_ct_jmt_state_proof: false,
            }
        ))
    );
    assert_eq!(
        pq_out,
        Ok(ChainOutputForms::EvaluateAuthorizationBatch(
            EvaluateAuthorizationBatchOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                handshake_key_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                carries_ct_jmt_state_proof: true,
            }
        ))
    );
} // accept_chain_authorization_single_and_batch_compute_output_forms_with_ct_jmt_flag
