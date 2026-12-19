//! Reusable `test-support` builders for grant-request, account, proof, archive-recovery, and resource-estimation `*InputForms` / `*OutputForms` bundles, [`ChainOutputSlotInheritance`], and [`ChainOperationSlotDeclaration`].

use chain_forms_port::declaration::{
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor, ChainWordLayout,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};

use super::interface::{ChainCrossSlotRelation, ChainInputSlot, ChainOperation, ChainOutputSlot};
use super::interface_forms_and_tables::{
    EstimateFeeAndResourcesInputForms, EstimateFeeAndResourcesOutputForms,
    ReadAccountAndEnvelopeKeysInputForms, ReadAccountAndEnvelopeKeysOutputForms,
    ReadGrantRequestsBatchInputForms, ReadGrantRequestsBatchOutputForms,
    RecoverArchiveEnvelopeInputForms, RecoverArchiveEnvelopeOutputForms,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputForms,
    VerifyStateAndEventProofsOutputForms,
};
use super::interface_slot_tables::{ChainOperationSlotDeclaration, ChainOutputSlotInheritance};
use super::mock_forms::default_identity_form;

/// Optional field overrides for [`build_read_grant_requests_batch_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadGrantRequestsBatchInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_form: Option<MerkleRootForm>,
    pub requester_principal_form: Option<PrincipalIdFormDescriptor>,
    pub fulfilling_entitlement_form: Option<EntitlementIdFormDescriptor>,
}

/// Builds valid [`ReadGrantRequestsBatchInputForms`].
#[must_use]
pub fn build_read_grant_requests_batch_input_forms(
    overrides: ReadGrantRequestsBatchInputFormsOverrides,
) -> ReadGrantRequestsBatchInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadGrantRequestsBatchInputForms {
        chain_identifier,
        asset_root_form: overrides
            .asset_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        requester_principal_form: overrides
            .requester_principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        fulfilling_entitlement_form: overrides
            .fulfilling_entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
    }
}

/// Optional field overrides for [`build_read_grant_requests_batch_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadGrantRequestsBatchOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_form: Option<MerkleRootForm>,
    pub requester_principal_form: Option<PrincipalIdFormDescriptor>,
    pub fulfilling_entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub carries_ct_jmt_state_proof: Option<bool>,
}

/// Builds valid [`ReadGrantRequestsBatchOutputForms`].
#[must_use]
pub fn build_read_grant_requests_batch_output_forms(
    overrides: ReadGrantRequestsBatchOutputFormsOverrides,
) -> ReadGrantRequestsBatchOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadGrantRequestsBatchOutputForms {
        chain_identifier,
        asset_root_form: overrides
            .asset_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        requester_principal_form: overrides
            .requester_principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        fulfilling_entitlement_form: overrides
            .fulfilling_entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        carries_ct_jmt_state_proof: overrides
            .carries_ct_jmt_state_proof
            .unwrap_or_else(|| chain_identifier.requires_ct_jmt_and_receipt_proofs()),
    }
}

/// Optional field overrides for [`build_read_account_and_envelope_keys_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAccountAndEnvelopeKeysInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub identity_form: Option<ChainIdentityFormDescriptor>,
    pub account_principal_form: Option<PrincipalIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
}

/// Builds valid [`ReadAccountAndEnvelopeKeysInputForms`].
#[must_use]
pub fn build_read_account_and_envelope_keys_input_forms(
    overrides: ReadAccountAndEnvelopeKeysInputFormsOverrides,
) -> ReadAccountAndEnvelopeKeysInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadAccountAndEnvelopeKeysInputForms {
        chain_identifier,
        identity_form: overrides
            .identity_form
            .unwrap_or_else(|| default_identity_form(chain_identifier)),
        account_principal_form: overrides
            .account_principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        handshake_key_form: overrides
            .handshake_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_anchor_form: overrides
            .did_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
    }
}

/// Optional field overrides for [`build_read_account_and_envelope_keys_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAccountAndEnvelopeKeysOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub identity_form: Option<ChainIdentityFormDescriptor>,
    pub account_principal_form: Option<PrincipalIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
}

/// Builds valid [`ReadAccountAndEnvelopeKeysOutputForms`].
#[must_use]
pub fn build_read_account_and_envelope_keys_output_forms(
    overrides: ReadAccountAndEnvelopeKeysOutputFormsOverrides,
) -> ReadAccountAndEnvelopeKeysOutputForms {
    let input = build_read_account_and_envelope_keys_input_forms(
        ReadAccountAndEnvelopeKeysInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            identity_form: overrides.identity_form,
            account_principal_form: overrides.account_principal_form,
            handshake_key_form: overrides.handshake_key_form,
            pq_anchor_form: overrides.pq_anchor_form,
            did_anchor_form: overrides.did_anchor_form,
            envelope_public_key_form: overrides.envelope_public_key_form,
            pop_statement_form: overrides.pop_statement_form,
        },
    );
    ReadAccountAndEnvelopeKeysOutputForms {
        chain_identifier: input.chain_identifier,
        identity_form: input.identity_form,
        account_principal_form: input.account_principal_form,
        handshake_key_form: input.handshake_key_form,
        pq_anchor_form: input.pq_anchor_form,
        did_anchor_form: input.did_anchor_form,
        envelope_public_key_form: input.envelope_public_key_form,
        pop_statement_form: input.pop_statement_form,
    }
}

/// Optional field overrides for [`build_verify_state_and_event_proofs_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyStateAndEventProofsInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub target_principal_form: Option<PrincipalIdFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub reference_tier: Option<SettlementTierIdentifier>,
    pub includes_ct_jmt_state_proofs: Option<bool>,
    pub includes_receipt_event_proofs: Option<bool>,
}

/// Builds valid [`VerifyStateAndEventProofsInputForms`].
#[must_use]
pub fn build_verify_state_and_event_proofs_input_forms(
    overrides: VerifyStateAndEventProofsInputFormsOverrides,
) -> VerifyStateAndEventProofsInputForms {
    let chain_identifier = overrides
        .chain_identifier
        .unwrap_or(ChainIdentifier::ChainPq);
    VerifyStateAndEventProofsInputForms {
        chain_identifier,
        target_principal_form: overrides
            .target_principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        reference_tier: overrides
            .reference_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        includes_ct_jmt_state_proofs: overrides.includes_ct_jmt_state_proofs.unwrap_or(true),
        includes_receipt_event_proofs: overrides.includes_receipt_event_proofs.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_verify_state_and_event_proofs_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyStateAndEventProofsOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub target_principal_form: Option<PrincipalIdFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub reference_tier: Option<SettlementTierIdentifier>,
    pub includes_ct_jmt_state_proofs: Option<bool>,
    pub includes_receipt_event_proofs: Option<bool>,
}

/// Builds valid [`VerifyStateAndEventProofsOutputForms`].
#[must_use]
pub fn build_verify_state_and_event_proofs_output_forms(
    overrides: VerifyStateAndEventProofsOutputFormsOverrides,
) -> VerifyStateAndEventProofsOutputForms {
    let input = build_verify_state_and_event_proofs_input_forms(
        VerifyStateAndEventProofsInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            target_principal_form: overrides.target_principal_form,
            word_layout: overrides.word_layout,
            reference_tier: overrides.reference_tier,
            includes_ct_jmt_state_proofs: overrides.includes_ct_jmt_state_proofs,
            includes_receipt_event_proofs: overrides.includes_receipt_event_proofs,
        },
    );
    VerifyStateAndEventProofsOutputForms {
        chain_identifier: input.chain_identifier,
        target_principal_form: input.target_principal_form,
        word_layout: input.word_layout,
        reference_tier: input.reference_tier,
        includes_ct_jmt_state_proofs: input.includes_ct_jmt_state_proofs,
        includes_receipt_event_proofs: input.includes_receipt_event_proofs,
    }
}

/// Optional field overrides for [`build_recover_archive_envelope_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverArchiveEnvelopeInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub envelope_member: Option<EnvelopeIdentifier>,
    pub channel_role: Option<EnvelopeChannelRole>,
    pub source_kind: Option<ArchiveEnvelopeSourceKind>,
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
}

/// Builds valid [`RecoverArchiveEnvelopeInputForms`].
#[must_use]
pub fn build_recover_archive_envelope_input_forms(
    overrides: RecoverArchiveEnvelopeInputFormsOverrides,
) -> RecoverArchiveEnvelopeInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let default_source = match chain_identifier {
        ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
    };
    RecoverArchiveEnvelopeInputForms {
        chain_identifier,
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
        envelope_member: overrides
            .envelope_member
            .unwrap_or(EnvelopeIdentifier::MlweCat5),
        channel_role: overrides
            .channel_role
            .unwrap_or(EnvelopeChannelRole::RecipientDelivery),
        source_kind: overrides.source_kind.unwrap_or(default_source),
        envelope_form: overrides
            .envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
    }
}

/// Optional field overrides for [`build_recover_archive_envelope_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverArchiveEnvelopeOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub envelope_member: Option<EnvelopeIdentifier>,
    pub channel_role: Option<EnvelopeChannelRole>,
    pub source_kind: Option<ArchiveEnvelopeSourceKind>,
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    pub carries_tx_envelope_inclusion_proof: Option<bool>,
}

/// Builds valid [`RecoverArchiveEnvelopeOutputForms`].
#[must_use]
pub fn build_recover_archive_envelope_output_forms(
    overrides: RecoverArchiveEnvelopeOutputFormsOverrides,
) -> RecoverArchiveEnvelopeOutputForms {
    let input =
        build_recover_archive_envelope_input_forms(RecoverArchiveEnvelopeInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            principal_form: overrides.principal_form,
            entitlement_form: overrides.entitlement_form,
            interval_form: overrides.interval_form,
            envelope_member: overrides.envelope_member,
            channel_role: overrides.channel_role,
            source_kind: overrides.source_kind,
            envelope_form: overrides.envelope_form,
        });
    RecoverArchiveEnvelopeOutputForms {
        chain_identifier: input.chain_identifier,
        principal_form: input.principal_form,
        entitlement_form: input.entitlement_form,
        interval_form: input.interval_form,
        envelope_member: input.envelope_member,
        channel_role: input.channel_role,
        source_kind: input.source_kind,
        envelope_form: input.envelope_form,
        carries_tx_envelope_inclusion_proof: overrides
            .carries_tx_envelope_inclusion_proof
            .unwrap_or_else(|| input.chain_identifier.requires_ct_jmt_and_receipt_proofs()),
    }
}

/// Optional field overrides for [`build_estimate_fee_and_resources_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EstimateFeeAndResourcesInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub acting_principal_form: Option<PrincipalIdFormDescriptor>,
    pub action_kind: Option<IntentActionKind>,
    pub target_form: Option<ResourceEstimationInputForm>,
    pub includes_sponsorship_evaluation: Option<bool>,
}

/// Builds valid [`EstimateFeeAndResourcesInputForms`].
#[must_use]
pub fn build_estimate_fee_and_resources_input_forms(
    overrides: EstimateFeeAndResourcesInputFormsOverrides,
) -> EstimateFeeAndResourcesInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let default_target = match chain_identifier {
        ChainIdentifier::Base => ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        ChainIdentifier::ChainPq => ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
    };
    EstimateFeeAndResourcesInputForms {
        chain_identifier,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        acting_principal_form: overrides
            .acting_principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Deliver),
        target_form: overrides.target_form.unwrap_or(default_target),
        includes_sponsorship_evaluation: overrides.includes_sponsorship_evaluation.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_estimate_fee_and_resources_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EstimateFeeAndResourcesOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub acting_principal_form: Option<PrincipalIdFormDescriptor>,
    pub action_kind: Option<IntentActionKind>,
    pub target_form: Option<ResourceEstimationInputForm>,
    pub includes_sponsorship_evaluation: Option<bool>,
}

/// Builds valid [`EstimateFeeAndResourcesOutputForms`].
#[must_use]
pub fn build_estimate_fee_and_resources_output_forms(
    overrides: EstimateFeeAndResourcesOutputFormsOverrides,
) -> EstimateFeeAndResourcesOutputForms {
    let input =
        build_estimate_fee_and_resources_input_forms(EstimateFeeAndResourcesInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            word_layout: overrides.word_layout,
            acting_principal_form: overrides.acting_principal_form,
            action_kind: overrides.action_kind,
            target_form: overrides.target_form,
            includes_sponsorship_evaluation: overrides.includes_sponsorship_evaluation,
        });
    EstimateFeeAndResourcesOutputForms {
        chain_identifier: input.chain_identifier,
        word_layout: input.word_layout,
        acting_principal_form: input.acting_principal_form,
        action_kind: input.action_kind,
        target_form: input.target_form,
        includes_sponsorship_evaluation: input.includes_sponsorship_evaluation,
    }
}

/// Optional field overrides for [`build_chain_output_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainOutputSlotInheritanceOverrides {
    pub output_slot: Option<ChainOutputSlot>,
    pub inherited_from_inputs: Option<&'static [ChainInputSlot]>,
}

/// Builds a valid [`ChainOutputSlotInheritance`].
#[must_use]
pub fn build_chain_output_slot_inheritance(
    overrides: ChainOutputSlotInheritanceOverrides,
) -> ChainOutputSlotInheritance {
    ChainOutputSlotInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(ChainOutputSlot::CurrentReference),
        inherited_from_inputs: overrides
            .inherited_from_inputs
            .unwrap_or(&[ChainInputSlot::TargetSettlementTier]),
    }
}

/// Optional field overrides for [`build_chain_operation_slot_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainOperationSlotDeclarationOverrides {
    pub operation: Option<ChainOperation>,
    pub input_slots: Option<&'static [ChainInputSlot]>,
    pub single_use_consumed_input_slots: Option<&'static [ChainInputSlot]>,
    pub borrowed_single_use_inspection_slots: Option<&'static [ChainInputSlot]>,
    pub output_slots: Option<&'static [ChainOutputSlot]>,
    pub cross_slot_relations: Option<&'static [ChainCrossSlotRelation]>,
    pub output_inheritances: Option<&'static [ChainOutputSlotInheritance]>,
}

const DEFAULT_INHERITANCES: [ChainOutputSlotInheritance; 1] = [ChainOutputSlotInheritance {
    output_slot: ChainOutputSlot::CurrentReference,
    inherited_from_inputs: &[ChainInputSlot::TargetSettlementTier],
}];

/// Builds a valid [`ChainOperationSlotDeclaration`].
#[must_use]
pub fn build_chain_operation_slot_declaration(
    overrides: ChainOperationSlotDeclarationOverrides,
) -> ChainOperationSlotDeclaration {
    ChainOperationSlotDeclaration {
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::CurrentSettlementReference),
        input_slots: overrides
            .input_slots
            .unwrap_or(&[ChainInputSlot::TargetSettlementTier]),
        single_use_consumed_input_slots: overrides.single_use_consumed_input_slots.unwrap_or(&[]),
        borrowed_single_use_inspection_slots: overrides
            .borrowed_single_use_inspection_slots
            .unwrap_or(&[]),
        output_slots: overrides
            .output_slots
            .unwrap_or(&[ChainOutputSlot::CurrentReference]),
        cross_slot_relations: overrides.cross_slot_relations.unwrap_or(&[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
        ]),
        output_inheritances: overrides
            .output_inheritances
            .unwrap_or(&DEFAULT_INHERITANCES),
    }
}
