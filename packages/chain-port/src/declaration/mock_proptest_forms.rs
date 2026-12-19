//! Deterministic multi-sample `proptest` strategies for all thirteen [`ChainInputForms`] and [`ChainOutputForms`] variants across Stage-1 `Base` (`20`/`32` B) and Stage-2 `Chain_PQ` (`64` B).

use chain_forms_port::declaration::ChainIdentityFormDescriptor;
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use proptest::prelude::{Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, IntervalIndexFormDescriptor,
    PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier, arb_chain_identifier};

use super::interface::{BaseRecipientArchiveEnvelopeForm, ChainPqRecipientArchiveEnvelopeForm};
use super::interface_error::{ChainInputFormsStrategy, ChainOutputFormsStrategy};
use super::interface_forms_and_tables::{
    CurrentSettlementReferenceInputForms, CurrentSettlementReferenceOutputForms,
    EstimateFeeAndResourcesInputForms, EstimateFeeAndResourcesOutputForms,
    EvaluateAuthorizationBatchInputForms, EvaluateAuthorizationBatchOutputForms,
    EvaluateAuthorizationInputForms, EvaluateAuthorizationOutputForms,
    InspectReferenceTierInputForms, InspectReferenceTierOutputForms,
    ReadAccountAndEnvelopeKeysInputForms, ReadAccountAndEnvelopeKeysOutputForms,
    ReadAssetSupplyAndParameterSetsInputForms, ReadAssetSupplyAndParameterSetsOutputForms,
    ReadDeploymentAndLocatorsInputForms, ReadDeploymentAndLocatorsOutputForms,
    ReadEntitlementTransitionsAndLocksInputForms, ReadEntitlementTransitionsAndLocksOutputForms,
    ReadGrantRequestsBatchInputForms, ReadGrantRequestsBatchOutputForms,
    ReadServiceDeclarationInputForms, ReadServiceDeclarationOutputForms,
    RecoverArchiveEnvelopeInputForms, RecoverArchiveEnvelopeOutputForms,
    VerifyStateAndEventProofsInputForms, VerifyStateAndEventProofsOutputForms,
};
use super::interface_slot_tables::{ChainInputForms, ChainOutputForms};
use super::mock_proptest_member_and_plan::arb_resource_estimation_input_form;

fn identity_form_for_chain(chain: ChainIdentifier) -> ChainIdentityFormDescriptor {
    match chain {
        ChainIdentifier::Base => ChainIdentityFormDescriptor::EvmBytes20,
        ChainIdentifier::ChainPq => ChainIdentityFormDescriptor::PqBytes64Native,
    }
}

fn merkle_root_forms() -> Vec<MerkleRootForm> {
    vec![
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    ]
}

fn ciphertext_locator_forms() -> Vec<SwarmLocatorForm> {
    vec![
        SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    ]
}

fn sidecar_locator_forms() -> Vec<SwarmLocatorForm> {
    vec![
        SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    ]
}

/// Emits all thirteen [`ChainInputForms`] variants across Stage-1 `Base` (`20`/`32` B) and Stage-2 `Chain_PQ` (`64` B).
pub fn arb_chain_input_forms() -> ChainInputFormsStrategy {
    let recipient_members = vec![
        EnvelopeIdentifier::MlweCat5,
        EnvelopeIdentifier::MlweCat3,
        EnvelopeIdentifier::DualMlweElgamalBls12_381,
    ];
    let recipient_pk_forms = vec![
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
    ];
    let recipient_pop_forms = vec![
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        PopStatementFormDescriptor::AlternativeDDualPop,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ];
    prop_oneof![
        (
            arb_chain_identifier(),
            select(TlsProfileDescriptorFormDescriptor::ALL.to_vec()),
        )
            .prop_map(|(chain_identifier, tls_profile_form)| {
                ChainInputForms::ReadServiceDeclaration(ReadServiceDeclarationInputForms {
                    chain_identifier,
                    expected_chain_forms: chain_identifier.chain_forms_identifier(),
                    tls_profile_form,
                })
            }),
        (
            arb_chain_identifier(),
            select(SettlementTierIdentifier::ALL.to_vec()),
        )
            .prop_map(|(chain_identifier, target_settlement_tier)| {
                ChainInputForms::CurrentSettlementReference(CurrentSettlementReferenceInputForms {
                    chain_identifier,
                    word_layout: chain_identifier.word_layout(),
                    target_settlement_tier,
                })
            }),
        (
            arb_chain_identifier(),
            select(SettlementTierIdentifier::ALL.to_vec()),
            any::<bool>(),
        )
            .prop_map(
                |(chain_identifier, required_minimum_tier, is_priced_deployment)| {
                    ChainInputForms::InspectReferenceTier(InspectReferenceTierInputForms {
                        chain_identifier,
                        word_layout: chain_identifier.word_layout(),
                        required_minimum_tier,
                        is_priced_deployment,
                        requires_ct_jmt_and_receipt_proofs: chain_identifier
                            .requires_ct_jmt_and_receipt_proofs(),
                    })
                }
            ),
        (
            arb_chain_identifier(),
            select(CommitmentSchemeId::ALL.to_vec()),
            select(HandshakeKeyCommitmentFormDescriptor::ALL.to_vec()),
            select(IntervalIndexFormDescriptor::ALL.to_vec()),
        )
            .prop_map(
                |(chain_identifier, asset_root_scheme, handshake_key_form, interval_form)| {
                    ChainInputForms::EvaluateAuthorization(EvaluateAuthorizationInputForms {
                        chain_identifier,
                        asset_root_scheme,
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        principal_form: chain_identifier.principal_form(),
                        entitlement_form: chain_identifier.entitlement_form(),
                        handshake_key_form,
                        interval_form,
                    })
                }
            ),
        (
            arb_chain_identifier(),
            select(CommitmentSchemeId::ALL.to_vec()),
            select(HandshakeKeyCommitmentFormDescriptor::ALL.to_vec()),
            select(IntervalIndexFormDescriptor::ALL.to_vec()),
        )
            .prop_map(
                |(chain_identifier, asset_root_scheme, handshake_key_form, interval_form)| {
                    ChainInputForms::EvaluateAuthorizationBatch(
                        EvaluateAuthorizationBatchInputForms {
                            chain_identifier,
                            asset_root_scheme,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            principal_form: chain_identifier.principal_form(),
                            entitlement_form: chain_identifier.entitlement_form(),
                            handshake_key_form,
                            interval_form,
                        },
                    )
                }
            ),
        (
            arb_chain_identifier(),
            select(CompatibilityStatementFormDescriptor::ALL.to_vec()),
            select(DeploymentHashCardFormDescriptor::ALL.to_vec()),
            select(PieceGeometryForm::ALL.to_vec()),
            select(ContentTermsFormDescriptor::ALL.to_vec()),
            select(ciphertext_locator_forms()),
            select(sidecar_locator_forms()),
        )
            .prop_map(
                |(
                    chain_identifier,
                    compatibility_statement_form,
                    hash_card_form,
                    piece_geometry_form,
                    content_terms_form,
                    ciphertext_locator_form,
                    sidecar_locator_form,
                )| {
                    ChainInputForms::ReadDeploymentAndLocators(
                        ReadDeploymentAndLocatorsInputForms {
                            chain_identifier,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            compatibility_statement_form,
                            hash_card_form,
                            piece_geometry_form,
                            content_terms_form,
                            ciphertext_locator_form,
                            sidecar_locator_form,
                        },
                    )
                }
            ),
        (
            arb_chain_identifier(),
            select(merkle_root_forms()),
            any::<bool>(),
            select(PqKeyCommitmentFormDescriptor::ALL.to_vec()),
            select(ContentTermsFormDescriptor::ALL.to_vec()),
            select(ParameterSetFormDescriptor::ALL.to_vec()),
        )
            .prop_map(
                |(
                    chain_identifier,
                    asset_root_form,
                    uses_alias_lookup,
                    pq_anchor_form,
                    content_terms_form,
                    parameter_set_form,
                )| {
                    ChainInputForms::ReadAssetSupplyAndParameterSets(
                        ReadAssetSupplyAndParameterSetsInputForms {
                            chain_identifier,
                            asset_root_form,
                            uses_alias_lookup,
                            principal_form: chain_identifier.principal_form(),
                            pq_anchor_form,
                            content_terms_form,
                            parameter_set_form,
                            claim_voucher_form: chain_identifier.claim_voucher_form(),
                        },
                    )
                }
            ),
        (
            arb_chain_identifier(),
            select(IntervalIndexFormDescriptor::ALL.to_vec()),
            select(recipient_pk_forms.clone()),
            select(DeliveryStatementFormDescriptor::ALL.to_vec()),
            select(VerifierForm::ALL.to_vec()),
            select(PaymentAssetIdFormDescriptor::ALL.to_vec()),
        )
            .prop_map(
                |(
                    chain_identifier,
                    interval_form,
                    envelope_public_key_form,
                    delivery_statement_form,
                    verifier_form,
                    payment_asset_form,
                )| {
                    ChainInputForms::ReadEntitlementTransitionsAndLocks(
                        ReadEntitlementTransitionsAndLocksInputForms {
                            chain_identifier,
                            principal_form: chain_identifier.principal_form(),
                            entitlement_form: chain_identifier.entitlement_form(),
                            interval_form,
                            envelope_public_key_form,
                            delivery_statement_form,
                            verifier_form,
                            payment_asset_form,
                        },
                    )
                }
            ),
        (arb_chain_identifier(), select(merkle_root_forms())).prop_map(
            |(chain_identifier, asset_root_form)| {
                ChainInputForms::ReadGrantRequestsBatch(ReadGrantRequestsBatchInputForms {
                    chain_identifier,
                    asset_root_form,
                    requester_principal_form: chain_identifier.principal_form(),
                    fulfilling_entitlement_form: chain_identifier.entitlement_form(),
                })
            }
        ),
        (
            arb_chain_identifier(),
            select(HandshakeKeyCommitmentFormDescriptor::ALL.to_vec()),
            select(PqKeyCommitmentFormDescriptor::ALL.to_vec()),
            select(DidDocumentAnchorFormDescriptor::ALL.to_vec()),
            select(recipient_pk_forms),
            select(recipient_pop_forms),
        )
            .prop_map(
                |(
                    chain_identifier,
                    handshake_key_form,
                    pq_anchor_form,
                    did_anchor_form,
                    envelope_public_key_form,
                    pop_statement_form,
                )| {
                    ChainInputForms::ReadAccountAndEnvelopeKeys(
                        ReadAccountAndEnvelopeKeysInputForms {
                            chain_identifier,
                            identity_form: identity_form_for_chain(chain_identifier),
                            account_principal_form: chain_identifier.principal_form(),
                            handshake_key_form,
                            pq_anchor_form,
                            did_anchor_form,
                            envelope_public_key_form,
                            pop_statement_form,
                        },
                    )
                }
            ),
        (
            arb_chain_identifier(),
            select(SettlementTierIdentifier::ALL.to_vec()),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(
                |(
                    chain_identifier,
                    reference_tier,
                    includes_ct_jmt_state_proofs,
                    includes_receipt_event_proofs,
                )| {
                    ChainInputForms::VerifyStateAndEventProofs(
                        VerifyStateAndEventProofsInputForms {
                            chain_identifier,
                            target_principal_form: chain_identifier.principal_form(),
                            word_layout: chain_identifier.word_layout(),
                            reference_tier,
                            includes_ct_jmt_state_proofs,
                            includes_receipt_event_proofs,
                        },
                    )
                }
            ),
        (
            arb_chain_identifier(),
            select(IntervalIndexFormDescriptor::ALL.to_vec()),
            select(recipient_members),
            select(BaseRecipientArchiveEnvelopeForm::ALL.to_vec()),
            select(ChainPqRecipientArchiveEnvelopeForm::ALL.to_vec()),
        )
            .prop_map(
                |(chain_identifier, interval_form, envelope_member, base_env, pq_env)| {
                    let (source_kind, envelope_form) = match chain_identifier {
                        ChainIdentifier::Base => (
                            ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
                            base_env.into_envelope_form(),
                        ),
                        ChainIdentifier::ChainPq => (
                            ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
                            pq_env.into_envelope_form(),
                        ),
                    };
                    ChainInputForms::RecoverArchiveEnvelope(RecoverArchiveEnvelopeInputForms {
                        chain_identifier,
                        principal_form: chain_identifier.principal_form(),
                        entitlement_form: chain_identifier.entitlement_form(),
                        interval_form,
                        envelope_member,
                        channel_role: EnvelopeChannelRole::RecipientDelivery,
                        source_kind,
                        envelope_form,
                    })
                }
            ),
        (
            arb_chain_identifier(),
            select(IntentActionKind::ALL.to_vec()),
            arb_resource_estimation_input_form(),
            any::<bool>(),
        )
            .prop_map(
                |(chain_identifier, action_kind, target_form, includes_sponsorship_evaluation)| {
                    ChainInputForms::EstimateFeeAndResources(EstimateFeeAndResourcesInputForms {
                        chain_identifier,
                        word_layout: chain_identifier.word_layout(),
                        acting_principal_form: chain_identifier.principal_form(),
                        action_kind,
                        target_form,
                        includes_sponsorship_evaluation,
                    })
                }
            ),
    ]
    .boxed()
}

/// Emits all thirteen [`ChainOutputForms`] variants across Stage-1 `Base` (`20`/`32` B) and Stage-2 `Chain_PQ` (`64` B).
pub fn arb_chain_output_forms() -> ChainOutputFormsStrategy {
    arb_chain_input_forms()
        .prop_map(|input_forms| match input_forms {
            ChainInputForms::ReadServiceDeclaration(f) => {
                ChainOutputForms::ReadServiceDeclaration(ReadServiceDeclarationOutputForms {
                    chain_identifier: f.chain_identifier,
                    chain_forms: f.expected_chain_forms,
                    word_layout: f.chain_identifier.word_layout(),
                    identity_form: identity_form_for_chain(f.chain_identifier),
                    principal_form: f.chain_identifier.principal_form(),
                    entitlement_form: f.chain_identifier.entitlement_form(),
                    tls_profile_form: f.tls_profile_form,
                })
            }
            ChainInputForms::CurrentSettlementReference(f) => {
                ChainOutputForms::CurrentSettlementReference(
                    CurrentSettlementReferenceOutputForms {
                        chain_identifier: f.chain_identifier,
                        word_layout: f.word_layout,
                        settlement_tier: f.target_settlement_tier,
                    },
                )
            }
            ChainInputForms::InspectReferenceTier(f) => {
                ChainOutputForms::InspectReferenceTier(InspectReferenceTierOutputForms {
                    chain_identifier: f.chain_identifier,
                    word_layout: f.word_layout,
                    effective_minimum_tier: f.required_minimum_tier,
                    is_priced_deployment: f.is_priced_deployment,
                    requires_ct_jmt_and_receipt_proofs: f.requires_ct_jmt_and_receipt_proofs,
                })
            }
            ChainInputForms::EvaluateAuthorization(f) => {
                ChainOutputForms::EvaluateAuthorization(EvaluateAuthorizationOutputForms {
                    chain_identifier: f.chain_identifier,
                    asset_root_scheme: f.asset_root_scheme,
                    deployment_id_form: f.deployment_id_form,
                    principal_form: f.principal_form,
                    entitlement_form: f.entitlement_form,
                    handshake_key_form: f.handshake_key_form,
                    interval_form: f.interval_form,
                    carries_ct_jmt_state_proof: f
                        .chain_identifier
                        .requires_ct_jmt_and_receipt_proofs(),
                })
            }
            ChainInputForms::EvaluateAuthorizationBatch(f) => {
                ChainOutputForms::EvaluateAuthorizationBatch(
                    EvaluateAuthorizationBatchOutputForms {
                        chain_identifier: f.chain_identifier,
                        asset_root_scheme: f.asset_root_scheme,
                        deployment_id_form: f.deployment_id_form,
                        principal_form: f.principal_form,
                        entitlement_form: f.entitlement_form,
                        handshake_key_form: f.handshake_key_form,
                        interval_form: f.interval_form,
                        carries_ct_jmt_state_proof: f
                            .chain_identifier
                            .requires_ct_jmt_and_receipt_proofs(),
                    },
                )
            }
            ChainInputForms::ReadDeploymentAndLocators(f) => {
                ChainOutputForms::ReadDeploymentAndLocators(ReadDeploymentAndLocatorsOutputForms {
                    chain_identifier: f.chain_identifier,
                    deployment_id_form: f.deployment_id_form,
                    compatibility_statement_form: f.compatibility_statement_form,
                    hash_card_form: f.hash_card_form,
                    piece_geometry_form: f.piece_geometry_form,
                    content_terms_form: f.content_terms_form,
                    ciphertext_locator_form: f.ciphertext_locator_form,
                    sidecar_locator_form: f.sidecar_locator_form,
                })
            }
            ChainInputForms::ReadAssetSupplyAndParameterSets(f) => {
                ChainOutputForms::ReadAssetSupplyAndParameterSets(
                    ReadAssetSupplyAndParameterSetsOutputForms {
                        chain_identifier: f.chain_identifier,
                        asset_root_form: f.asset_root_form,
                        principal_form: f.principal_form,
                        pq_anchor_form: f.pq_anchor_form,
                        content_terms_form: f.content_terms_form,
                        parameter_set_form: f.parameter_set_form,
                        claim_voucher_form: f.claim_voucher_form,
                    },
                )
            }
            ChainInputForms::ReadEntitlementTransitionsAndLocks(f) => {
                ChainOutputForms::ReadEntitlementTransitionsAndLocks(
                    ReadEntitlementTransitionsAndLocksOutputForms {
                        chain_identifier: f.chain_identifier,
                        principal_form: f.principal_form,
                        entitlement_form: f.entitlement_form,
                        interval_form: f.interval_form,
                        envelope_public_key_form: f.envelope_public_key_form,
                        delivery_statement_form: f.delivery_statement_form,
                        verifier_form: f.verifier_form,
                        payment_asset_form: f.payment_asset_form,
                    },
                )
            }
            ChainInputForms::ReadGrantRequestsBatch(f) => {
                ChainOutputForms::ReadGrantRequestsBatch(ReadGrantRequestsBatchOutputForms {
                    chain_identifier: f.chain_identifier,
                    asset_root_form: f.asset_root_form,
                    requester_principal_form: f.requester_principal_form,
                    fulfilling_entitlement_form: f.fulfilling_entitlement_form,
                    carries_ct_jmt_state_proof: f
                        .chain_identifier
                        .requires_ct_jmt_and_receipt_proofs(),
                })
            }
            ChainInputForms::ReadAccountAndEnvelopeKeys(f) => {
                ChainOutputForms::ReadAccountAndEnvelopeKeys(
                    ReadAccountAndEnvelopeKeysOutputForms {
                        chain_identifier: f.chain_identifier,
                        identity_form: f.identity_form,
                        account_principal_form: f.account_principal_form,
                        handshake_key_form: f.handshake_key_form,
                        pq_anchor_form: f.pq_anchor_form,
                        did_anchor_form: f.did_anchor_form,
                        envelope_public_key_form: f.envelope_public_key_form,
                        pop_statement_form: f.pop_statement_form,
                    },
                )
            }
            ChainInputForms::VerifyStateAndEventProofs(f) => {
                ChainOutputForms::VerifyStateAndEventProofs(VerifyStateAndEventProofsOutputForms {
                    chain_identifier: f.chain_identifier,
                    target_principal_form: f.target_principal_form,
                    word_layout: f.word_layout,
                    reference_tier: f.reference_tier,
                    includes_ct_jmt_state_proofs: f.includes_ct_jmt_state_proofs,
                    includes_receipt_event_proofs: f.includes_receipt_event_proofs,
                })
            }
            ChainInputForms::RecoverArchiveEnvelope(f) => {
                ChainOutputForms::RecoverArchiveEnvelope(RecoverArchiveEnvelopeOutputForms {
                    chain_identifier: f.chain_identifier,
                    principal_form: f.principal_form,
                    entitlement_form: f.entitlement_form,
                    interval_form: f.interval_form,
                    envelope_member: f.envelope_member,
                    channel_role: f.channel_role,
                    source_kind: f.source_kind,
                    envelope_form: f.envelope_form,
                    carries_tx_envelope_inclusion_proof: f
                        .chain_identifier
                        .requires_ct_jmt_and_receipt_proofs(),
                })
            }
            ChainInputForms::EstimateFeeAndResources(f) => {
                ChainOutputForms::EstimateFeeAndResources(EstimateFeeAndResourcesOutputForms {
                    chain_identifier: f.chain_identifier,
                    word_layout: f.word_layout,
                    acting_principal_form: f.acting_principal_form,
                    action_kind: f.action_kind,
                    target_form: f.target_form,
                    includes_sponsorship_evaluation: f.includes_sponsorship_evaluation,
                })
            }
        })
        .boxed()
}
