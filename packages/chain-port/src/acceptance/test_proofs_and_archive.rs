//! Unit tests proving `accept_chain` for `VerifyStateAndEventProofs` and `RecoverArchiveEnvelope`.

use chain_forms_port::declaration::ChainWordLayout;
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::declaration::{
    ChainInputForms, ChainOperation, ChainOutputForms, ChainStagePlanParamsOverrides,
    RecoverArchiveEnvelopeInputFormsOverrides, RecoverArchiveEnvelopeOutputForms,
    VerifyStateAndEventProofsInputFormsOverrides, VerifyStateAndEventProofsOutputForms,
    build_chain_stage_plan_params, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-PROOFS-CHAIN-WIDTH-OR-TIER-REFUSAL, BRANCH-ACCEPT-PROOFS-VALID
/// Contract: VerifyStateAndEventProofs refuses principal/layout conflicts, pricing/floor violations, empty proof selection, and CT-JMT state proofs on Base, and computes VerifyStateAndEventProofsOutputForms when valid.
/// Arrange: Base and ChainPq VerifyStateAndEventProofs fixtures across invalid and valid cases.
/// Act: invoke accept_chain across all refusal triggers plus valid Base receipt-only and valid ChainPq dual-proof payloads.
/// Assert: invalid cases return exact PrincipalWidthConflict, WordLayoutConflict, PricedDeploymentRequiresSoftOrHigherTier, InsufficientSettlementTier, and InadmissibleProofTransportOperation; valid cases return exact VerifyStateAndEventProofsOutputForms.
#[test]
fn accept_chain_verify_proofs_enforces_widths_tiers_and_ct_jmt_eligibility() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::VerifyStateAndEventProofs),
                is_priced_deployment: Some(true),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::VerifyStateAndEventProofs),
                expected_chain: Some(ChainIdentifier::ChainPq),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let valid_base_input = build_verify_state_and_event_proofs_input_forms(
        VerifyStateAndEventProofsInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            reference_tier: Some(SettlementTierIdentifier::Hard),
            includes_ct_jmt_state_proofs: Some(false),
            includes_receipt_event_proofs: Some(true),
            ..VerifyStateAndEventProofsInputFormsOverrides::default()
        },
    );
    let valid_pq_input = build_verify_state_and_event_proofs_input_forms(
        VerifyStateAndEventProofsInputFormsOverrides::default(),
    );

    // Act
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::Base),
                        target_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        includes_ct_jmt_state_proofs: Some(false),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_layout = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::Base),
                        word_layout: Some(ChainWordLayout::PqWords512),
                        includes_ct_jmt_state_proofs: Some(false),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_priced_included = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::Base),
                        reference_tier: Some(SettlementTierIdentifier::Included),
                        includes_ct_jmt_state_proofs: Some(false),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_floor = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::Base),
                        reference_tier: Some(SettlementTierIdentifier::Soft),
                        includes_ct_jmt_state_proofs: Some(false),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_empty_proofs = accept_chain(
        &deps,
        pq_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        includes_ct_jmt_state_proofs: Some(false),
                        includes_receipt_event_proofs: Some(false),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_base_ct_jmt = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::Base),
                        includes_ct_jmt_state_proofs: Some(true),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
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
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(valid_base_input)),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let ok_pq = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::VerifyStateAndEventProofs(valid_pq_input)),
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
        bad_layout,
        Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        bad_priced_included,
        Err(
            ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier {
                slot: ChainAcceptanceSlot::SettlementTier,
                attempted_tier: SettlementTierIdentifier::Included,
            }
        )
    );
    assert_eq!(
        bad_floor,
        Err(ChainCompositionRefusal::InsufficientSettlementTier {
            slot: ChainAcceptanceSlot::SettlementTier,
            attempted_tier: SettlementTierIdentifier::Soft,
            required_floor: SettlementTierIdentifier::Hard,
        })
    );
    assert_eq!(
        bad_empty_proofs,
        Err(
            ChainCompositionRefusal::InadmissibleProofTransportOperation {
                chain: ChainIdentifier::ChainPq,
                slot: ChainAcceptanceSlot::ProofTransportPacket,
            }
        )
    );
    assert_eq!(
        bad_base_ct_jmt,
        Err(
            ChainCompositionRefusal::InadmissibleProofTransportOperation {
                chain: ChainIdentifier::Base,
                slot: ChainAcceptanceSlot::ProofTransportPacket,
            }
        )
    );
    assert_eq!(
        ok_base,
        Ok(ChainOutputForms::VerifyStateAndEventProofs(
            VerifyStateAndEventProofsOutputForms {
                chain_identifier: ChainIdentifier::Base,
                target_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                word_layout: ChainWordLayout::EvmWords256,
                reference_tier: SettlementTierIdentifier::Hard,
                includes_ct_jmt_state_proofs: false,
                includes_receipt_event_proofs: true,
            }
        ))
    );
    assert_eq!(
        ok_pq,
        Ok(ChainOutputForms::VerifyStateAndEventProofs(
            VerifyStateAndEventProofsOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                target_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                word_layout: ChainWordLayout::PqWords512,
                reference_tier: SettlementTierIdentifier::Hard,
                includes_ct_jmt_state_proofs: true,
                includes_receipt_event_proofs: true,
            }
        ))
    );
} // accept_chain_verify_proofs_enforces_widths_tiers_and_ct_jmt_eligibility

/// Covers: IC-05, BRANCH-ACCEPT-ARCHIVE-RECOVERY-ROLE-SOURCE-OR-ENVELOPE-FORM-REFUSAL, BRANCH-ACCEPT-ARCHIVE-RECOVERY-VALID
/// Contract: RecoverArchiveEnvelope refuses width conflicts, pairwise channel roles/members/envelopes, inadmissible capabilities, wrong archive source kind or unadmitted forms, and plan expectation disagreements, and sets carries_tx_envelope_inclusion_proof accurately when valid.
/// Arrange: Base and ChainPq RecoverArchiveEnvelope fixtures covering every refusal mode plus valid Base and ChainPq recovery inputs.
/// Act: invoke accept_chain over invalid and valid cases.
/// Assert: refusals return exact PrincipalWidthConflict, EntitlementWidthConflict, InadmissibleEnvelopeOrPopForm, IncompatibleSuiteOrReleaseCapability, InadmissibleArchiveEnvelopeSourceOrForm, and PlanExpectationViolated; valid outputs set carries_tx_envelope_inclusion_proof to false on Base and true on ChainPq.
#[test]
fn accept_chain_recover_archive_envelope_enforces_role_source_and_form_rules() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::RecoverArchiveEnvelope),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::RecoverArchiveEnvelope),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let valid_base_input = build_recover_archive_envelope_input_forms(
        RecoverArchiveEnvelopeInputFormsOverrides::default(),
    );
    let valid_pq_input =
        build_recover_archive_envelope_input_forms(RecoverArchiveEnvelopeInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..RecoverArchiveEnvelopeInputFormsOverrides::default()
        });

    // Act
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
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
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        entitlement_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_role = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        channel_role: Some(EnvelopeChannelRole::PairwiseDevicePairing),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_member = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        envelope_member: Some(EnvelopeIdentifier::MlKem1024),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_pq_classical = accept_chain(
        &deps,
        pq_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        envelope_member: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                        envelope_form: Some(
                            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_source = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        source_kind: Some(
                            ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
                        ),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_plan_expectation = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        envelope_member: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                        envelope_form: Some(
                            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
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
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(valid_base_input)),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let ok_pq = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(valid_pq_input)),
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
        bad_role,
        Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        bad_member,
        Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        bad_pq_classical,
        Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
                chain: ChainIdentifier::ChainPq,
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        bad_source,
        Err(
            ChainCompositionRefusal::InadmissibleArchiveEnvelopeSourceOrForm {
                chain: ChainIdentifier::Base,
                source_kind: ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            }
        )
    );
    assert_eq!(
        bad_plan_expectation,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
        })
    );
    assert_eq!(
        ok_base,
        Ok(ChainOutputForms::RecoverArchiveEnvelope(
            RecoverArchiveEnvelopeOutputForms {
                chain_identifier: ChainIdentifier::Base,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                envelope_member: EnvelopeIdentifier::MlweCat5,
                channel_role: EnvelopeChannelRole::RecipientDelivery,
                source_kind: ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                carries_tx_envelope_inclusion_proof: false,
            }
        ))
    );
    assert_eq!(
        ok_pq,
        Ok(ChainOutputForms::RecoverArchiveEnvelope(
            RecoverArchiveEnvelopeOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                envelope_member: EnvelopeIdentifier::MlweCat5,
                channel_role: EnvelopeChannelRole::RecipientDelivery,
                source_kind: ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                carries_tx_envelope_inclusion_proof: true,
            }
        ))
    );
} // accept_chain_recover_archive_envelope_enforces_role_source_and_form_rules
