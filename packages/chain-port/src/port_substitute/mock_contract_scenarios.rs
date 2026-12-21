//! Scenario-port construction helpers for [`super::mock_contract_builders`] across all sixteen [`super::ChainPortScenarioSlot`] variants (`XA-06`, `EC-08`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::sync::Arc;

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainContractTargetScope, ChainMemberDeclarationOverrides,
    ChainNamespaceTargetScope, ChainOperation, MIN_QUORUM_ENDPOINT_COUNT, build_chain_access_scope,
    build_chain_member_declaration,
};
use crate::error::{
    BaseAdmittedReleaseForm, ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    ValidUnreachableEndpointsParams, VerifiedQuorumReadinessDeficit, VerifiedUnreachableEndpoints,
    ZeroAgreeingQuorumReadinessParams,
};
use crate::ledger_views::{
    AccountDeviceSignerEntryOverrides, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluationOverrides, ChainAccountStateViewOverrides, ChainIdentifier,
    build_account_device_signer_entry, build_authorization_item_evaluation,
    build_chain_account_state_view,
};
use crate::port::IChainPort;

use super::interface::{ChainPortScenarioSlot, ChainSubstituteTransferStage};
use super::interface_contract::ChainPortContractPayload;
use super::interface_state::{
    ChainSubstituteActivePosture, ChainSubstituteDivergentOverlay,
    ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
    ChainSubstituteTierTimeline, ChainSubstituteTierTimelineConstructorParams,
};
use super::mock::{
    DEFAULT_HEAD_TIMESTAMP, DEFAULT_OBSERVED_NOW, DEFAULT_TAU_SOFT_SECONDS,
    default_full_declaration_for_chain, default_inspection_for_reference, default_tls_form_for,
};
use super::mock_state::{
    ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
    build_chain_port_substitute, build_chain_substitute_initial_state,
};

fn build_pre_fold_fault_port(
    chain: ChainIdentifier,
    failure: ValidServiceDeclarationFailure,
    attach_member_source: bool,
) -> Arc<dyn IChainPort> {
    Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(build_chain_substitute_initial_state(
            ChainSubstituteInitialStateOverrides {
                chain_identifier: Some(chain),
                active_posture: Some(ChainSubstituteActivePosture::PreFoldFault {
                    failure,
                    attach_member_source,
                }),
                ..ChainSubstituteInitialStateOverrides::default()
            },
        )),
        ..ChainPortSubstituteOverrides::default()
    }))
}

pub(super) fn build_scenario_port_for_slot(
    chain: ChainIdentifier,
    slot: ChainPortScenarioSlot,
    payload: &ChainPortContractPayload,
) -> Arc<dyn IChainPort> {
    let decl = default_full_declaration_for_chain(chain);
    let three = NonZeroU8::new(MIN_QUORUM_ENDPOINT_COUNT)
        .expect("MIN_QUORUM_ENDPOINT_COUNT (3) is nonzero");
    match slot {
        ChainPortScenarioSlot::PreFoldUnreachable => build_pre_fold_fault_port(
            chain,
            ValidServiceDeclarationFailure::EndpointUnreachable {
                chain_identifier: chain,
                counts: VerifiedUnreachableEndpoints::from_valid(ValidUnreachableEndpointsParams {
                    configured_endpoint_count: three,
                }),
            },
            true,
        ),
        ChainPortScenarioSlot::PreFoldTlsRejected => build_pre_fold_fault_port(
            chain,
            ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier: chain,
                expected_profile_form: default_tls_form_for(&decl),
            },
            false,
        ),
        ChainPortScenarioSlot::PreFoldChainIdMismatch => build_pre_fold_fault_port(
            chain,
            ValidServiceDeclarationFailure::ChainIdMismatch {
                expected_chain: chain,
                observed_chain_id: Some(999_999),
            },
            false,
        ),
        ChainPortScenarioSlot::PreFoldContractBindingInvalid => build_pre_fold_fault_port(
            chain,
            ValidServiceDeclarationFailure::ContractBindingInvalid(
                ValidInvalidContractBinding::UnconfiguredSlot {
                    chain_identifier: chain,
                },
            ),
            false,
        ),
        ChainPortScenarioSlot::PreFoldCapabilityPolicy => {
            let failure = match chain {
                ChainIdentifier::Base => ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                    release_form: Some(BaseAdmittedReleaseForm::DualStage),
                    hash_card_form: None,
                    declaration_error: None,
                },
                ChainIdentifier::ChainPq => {
                    ValidServiceDeclarationFailure::ChainPqCapabilityPolicy {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                        hash_card_form: None,
                        declaration_error: None,
                    }
                }
            };
            build_pre_fold_fault_port(chain, failure, false)
        }
        ChainPortScenarioSlot::PreFoldQuorumReadiness => build_pre_fold_fault_port(
            chain,
            ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
                chain_identifier: chain,
                deficit: VerifiedQuorumReadinessDeficit::from_valid(
                    ZeroAgreeingQuorumReadinessParams {
                        configured_endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
                    },
                ),
            },
            false,
        ),
        ChainPortScenarioSlot::PostAdmissionTransportFault => {
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        active_posture: Some(ChainSubstituteActivePosture::TransportUnavailable),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::NarrowedHolderScope => {
            let narrowed_scope = build_chain_access_scope(ChainAccessScopeOverrides {
                chain_identifier: Some(chain),
                caip2_chain_id: Some(decl.service_capabilities().caip2_chain_id().clone()),
                allowed_operations: Some(BTreeSet::from([
                    ChainOperation::ReadServiceDeclaration,
                    ChainOperation::EvaluateAuthorization,
                ])),
                contract_scope: Some(ChainContractTargetScope::RegistryBoundDefaultsOnly),
                namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
                permits_archive_history_reads: Some(false),
            });
            let narrowed_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
                identifier: Some(chain),
                access_scope: Some(narrowed_scope),
                ..ChainMemberDeclarationOverrides::default()
            });
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        member_declaration: Some(narrowed_decl),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::IncludedTierPending => {
            let pending_eval =
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(payload.included_tier_attempt.clone()),
                    declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                    valid_until_unix_seconds: Some(None),
                    outcome: Some(AuthorizationEvaluationOutcome::PendingSettlement {
                        required_minimum_tier: SettlementTierIdentifier::Soft,
                    }),
                });
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        authorization_evaluations: Some(vec![pending_eval]),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::SoftTierTransferStop => {
            let denied_eval =
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(payload.soft_tier_transfer_attempt.clone()),
                    declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                    valid_until_unix_seconds: Some(None),
                    outcome: Some(AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
                        active_interval: None,
                    }),
                });
            let lifecycle = ChainSubstituteEntitlementLifecycleRecord::try_new(
                ChainSubstituteEntitlementLifecycleRecordConstructorParams {
                    chain_identifier: chain,
                    entitlement_contract: payload
                        .soft_tier_transfer_attempt
                        .entitlement_contract()
                        .clone(),
                    entitlement_id: payload.soft_tier_transfer_attempt.entitlement_id().clone(),
                    stage: ChainSubstituteTransferStage::ObservedPreHardStop,
                    observed_at_reference: payload.soft_tier_transfer_reference,
                    hard_destruction_reference: None,
                    active_evaluation: denied_eval.clone(),
                    pre_hard_authorized_backup: None,
                },
            )
            .expect("soft-tier pre-Hard stop lifecycle record satisfies EC-08");
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        entitlement_lifecycles: Some(vec![lifecycle]),
                        authorization_evaluations: Some(vec![denied_eval]),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::HardTierTransferDestroy => {
            let denied_eval =
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(payload.hard_tier_transfer_attempt.clone()),
                    declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                    valid_until_unix_seconds: Some(None),
                    outcome: Some(AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
                        active_interval: None,
                    }),
                });
            let lifecycle = ChainSubstituteEntitlementLifecycleRecord::try_new(
                ChainSubstituteEntitlementLifecycleRecordConstructorParams {
                    chain_identifier: chain,
                    entitlement_contract: payload
                        .hard_tier_transfer_attempt
                        .entitlement_contract()
                        .clone(),
                    entitlement_id: payload.hard_tier_transfer_attempt.entitlement_id().clone(),
                    stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                    observed_at_reference: payload.hard_tier_transfer_reference,
                    hard_destruction_reference: Some(payload.hard_tier_transfer_reference),
                    active_evaluation: denied_eval.clone(),
                    pre_hard_authorized_backup: None,
                },
            )
            .expect("hard-tier destruction lifecycle record satisfies EC-08");
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        entitlement_lifecycles: Some(vec![lifecycle]),
                        authorization_evaluations: Some(vec![denied_eval]),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::SettledTierMonotonic => {
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                chain_identifier: Some(chain),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::PreHardReorgSupersession => {
            let superseded_ref = payload.pre_hard_reorg_checkpoint;
            let superseded_insp =
                default_inspection_for_reference(superseded_ref, DEFAULT_OBSERVED_NOW, None);
            let replacement = payload.active_reference;
            let reorg_entry = ChainSubstituteSupersededReorgEntry::try_new(
                ChainSubstituteSupersededReorgEntryConstructorParams {
                    superseded_reference: superseded_ref,
                    superseded_inspection: superseded_insp,
                    replacement_reference: Some(replacement),
                },
            )
            .expect("pre-Hard reorg entry satisfies XA-06/EC-08");
            let timeline = ChainSubstituteTierTimeline::try_new(
                ChainSubstituteTierTimelineConstructorParams {
                    chain_identifier: chain,
                    chain_id_number: replacement.chain_id_number(),
                    tier_heads: BTreeMap::from([(replacement.settlement_tier(), replacement)]),
                    canonical_inspections: vec![default_inspection_for_reference(
                        replacement,
                        DEFAULT_OBSERVED_NOW,
                        None,
                    )],
                    superseded_reorgs: vec![reorg_entry],
                },
            )
            .expect("reorg timeline satisfies invariants");
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        tier_timeline: Some(timeline),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::RevokedDeviceDenial => {
            let revoked_key = payload.revoked_device_attempt.bound_handshake_key().clone();
            let active_control =
                build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
                    chain_identifier: Some(chain),
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    has_control_branch_permission: Some(true),
                    has_pq_rotation_authority: Some(true),
                    revoked_at_unix_seconds: Some(None),
                    ..AccountDeviceSignerEntryOverrides::default()
                });
            let revoked_signer =
                build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
                    chain_identifier: Some(chain),
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    handshake_key_commitment: Some(revoked_key),
                    has_control_branch_permission: Some(false),
                    has_pq_rotation_authority: Some(false),
                    admitted_at_unix_seconds: Some(DEFAULT_HEAD_TIMESTAMP.saturating_sub(100)),
                    revoked_at_unix_seconds: Some(Some(DEFAULT_HEAD_TIMESTAMP.saturating_sub(10))),
                    ..AccountDeviceSignerEntryOverrides::default()
                });
            let account = build_chain_account_state_view(ChainAccountStateViewOverrides {
                settlement_reference: Some(*payload.revoked_device_attempt.settlement_reference()),
                account_principal: Some(payload.revoked_device_attempt.holder_principal().clone()),
                device_signers: Some(vec![active_control, revoked_signer]),
                ..ChainAccountStateViewOverrides::default()
            });
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        accounts_by_principal: Some(BTreeMap::from([(
                            payload.revoked_device_attempt.holder_principal().clone(),
                            account,
                        )])),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::StaleBeyondTauSoftNode => {
            let stale_ref = payload.stale_checkpoint;
            let stale_insp = default_inspection_for_reference(
                stale_ref,
                payload.stale_observed_now_unix_seconds,
                None,
            );
            let timeline = ChainSubstituteTierTimeline::try_new(
                ChainSubstituteTierTimelineConstructorParams {
                    chain_identifier: chain,
                    chain_id_number: stale_ref.chain_id_number(),
                    tier_heads: BTreeMap::from([(stale_ref.settlement_tier(), stale_ref)]),
                    canonical_inspections: vec![stale_insp.clone()],
                    superseded_reorgs: Vec::new(),
                },
            )
            .expect("stale timeline satisfies invariants");
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        active_posture: Some(ChainSubstituteActivePosture::StalledHeadReference {
                            stalled_head: stale_ref,
                            canonical_inspection: stale_insp,
                        }),
                        tier_timeline: Some(timeline),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
        ChainPortScenarioSlot::DivergentOrInvalidProofNode => {
            let conflicting_eval =
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(payload.divergent_attempt.clone()),
                    declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                    valid_until_unix_seconds: Some(None),
                    outcome: Some(AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
                        active_interval: None,
                    }),
                });
            let overlay = ChainSubstituteDivergentOverlay {
                target_reference: payload.divergent_reference,
                conflicting_evaluation: Some(conflicting_eval),
                conflicting_batch_page: None,
                conflicting_interval_state: None,
                corrupt_proof_verification: chain.requires_ct_jmt_and_receipt_proofs(),
            };
            Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
                initial_state: Some(build_chain_substitute_initial_state(
                    ChainSubstituteInitialStateOverrides {
                        chain_identifier: Some(chain),
                        active_posture: Some(ChainSubstituteActivePosture::DivergentOverlay(
                            Box::new(overlay),
                        )),
                        ..ChainSubstituteInitialStateOverrides::default()
                    },
                )),
                ..ChainPortSubstituteOverrides::default()
            }))
        }
    }
}
