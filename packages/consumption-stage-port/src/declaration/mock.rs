//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for form descriptors and output-field inheritance in [`super`], re-exporting context, policy, plan, declaration, carrier, input, output, and payload builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    AcquisitionSourceKind, AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
    ConsumptionInputSlot, ConsumptionOutputInheritance, DecryptAndZeroizationFormDescriptor,
    DecryptAndZeroizationFormParams, PieceAcquisitionReceiptFormDescriptor,
    PieceAcquisitionReceiptFormParams, PreDecapsulationReceiptFormDescriptor,
    PreDecapsulationReceiptFormParams,
};

pub use super::mock_carriers::{
    AttemptAuthorizationOutputOverrides, AttemptAuthorizationResultOverrides,
    AuthorizeAttemptInputOverrides, ConsumptionStagePayloadOverrides,
    DecryptedPieceGroupOutputOverrides, EvaluateIntervalZeroizationInputOverrides,
    MemoryOnlySingleUseDecryptSecretErrorOverrides,
    MemoryOnlySingleUseDecryptSecretParamsOverrides, UnwrapAndDecryptGroupInputOverrides,
    build_attempt_authorization_output, build_attempt_authorization_result,
    build_authorize_attempt_input, build_consumption_stage_payload,
    build_decrypted_piece_group_output, build_evaluate_interval_zeroization_input,
    build_memory_only_single_use_decrypt_secret, build_memory_only_single_use_decrypt_secret_error,
    build_memory_only_single_use_decrypt_secret_params, build_unwrap_and_decrypt_group_input,
};
pub use super::mock_context_and_policies::{
    AttemptContextConstructorParamsOverrides, AttemptContextFormSummaryOverrides,
    ConsumptionStageExecutionContextParamsOverrides,
    HardZeroizationPolicyConstructorParamsOverrides, IntervalTransitionParamsOverrides,
    PendingSettlementBackoffParamsOverrides, QuorumNodeTallyParamsOverrides,
    QuorumViewPolicyConstructorParamsOverrides, SettlementReferenceConstructorParamsOverrides,
    UnverifiedAbsentPlaintextSliceConstructorParamsOverrides, build_attempt_context,
    build_attempt_context_constructor_params, build_attempt_context_form_summary,
    build_consumption_stage_execution_context, build_consumption_stage_execution_context_params,
    build_hard_zeroization_policy, build_hard_zeroization_policy_constructor_params,
    build_interval_transition_params, build_pending_settlement_backoff_bounds,
    build_pending_settlement_backoff_params, build_quorum_node_tally_params,
    build_quorum_view_policy, build_quorum_view_policy_constructor_params,
    build_settlement_reference, build_settlement_reference_constructor_params,
    build_unverified_absent_plaintext_slice,
    build_unverified_absent_plaintext_slice_constructor_params,
};
pub use super::mock_plan_and_declaration::{
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides,
    build_consumption_stage_member_declaration,
    build_consumption_stage_member_declaration_constructor_params,
    build_consumption_stage_plan_params, build_consumption_stage_plan_params_constructor_params,
};

pub(super) const DEFAULT_PIECE_GROUP_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };

pub(super) const DEFAULT_ENCAPSULATED_KEY_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
        },
    };

/// Optional field overrides for [`build_pre_decapsulation_receipt_form_params`] and [`build_pre_decapsulation_receipt_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PreDecapsulationReceiptFormParamsOverrides {
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement compatibility-statement form descriptor.
    pub statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement release compatibility-set form descriptor.
    pub release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement group-index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement sidecar-entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement sidecar Merkle root form descriptor.
    pub sidecar_root_form: Option<MerkleRootForm>,
    /// Optional replacement settlement chain-forms profile identifier.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
}

/// Builds valid [`PreDecapsulationReceiptFormParams`].
#[must_use]
pub fn build_pre_decapsulation_receipt_form_params(
    overrides: PreDecapsulationReceiptFormParamsOverrides,
) -> PreDecapsulationReceiptFormParams {
    PreDecapsulationReceiptFormParams {
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        statement_form: overrides
            .statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        release_set_form: overrides
            .release_set_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        sidecar_root_form: overrides
            .sidecar_root_form
            .unwrap_or(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
    }
}

/// Builds a real validated [`PreDecapsulationReceiptFormDescriptor`] via [`PreDecapsulationReceiptFormDescriptor::try_new`].
#[must_use]
pub fn build_pre_decapsulation_receipt_form_descriptor(
    overrides: PreDecapsulationReceiptFormParamsOverrides,
) -> PreDecapsulationReceiptFormDescriptor {
    PreDecapsulationReceiptFormDescriptor::try_new(build_pre_decapsulation_receipt_form_params(
        overrides,
    ))
    .expect("built PreDecapsulationReceiptFormParams satisfy pre-decapsulation alignment")
}

/// Optional field overrides for [`build_piece_acquisition_receipt_form_params`] and [`build_piece_acquisition_receipt_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PieceAcquisitionReceiptFormParamsOverrides {
    /// Optional replacement commitment scheme identifier.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement Option C1 plaintext disclosure mode.
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement ciphertext Merkle verified-slice form descriptor.
    pub ciphertext_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Optional replacement sidecar Merkle verified-slice form descriptor.
    pub sidecar_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Optional replacement plaintext Merkle root form descriptor.
    pub plaintext_root_form: Option<MerkleRootForm>,
    /// Optional replacement `Option<MerkleOutboardForm>`.
    pub plaintext_outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `Option<MerkleVerificationSecretForm>`.
    pub verification_secret_form: Option<Option<MerkleVerificationSecretForm>>,
    /// Optional replacement ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement acquisition source classification.
    pub source_kind: Option<AcquisitionSourceKind>,
}

/// Builds valid [`PieceAcquisitionReceiptFormParams`].
#[must_use]
pub fn build_piece_acquisition_receipt_form_params(
    overrides: PieceAcquisitionReceiptFormParamsOverrides,
) -> PieceAcquisitionReceiptFormParams {
    let commitment_scheme = overrides
        .commitment_scheme
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let plaintext_disclosure_mode = overrides
        .plaintext_disclosure_mode
        .unwrap_or(PlaintextRootDisclosureMode::Public);
    let (default_root_form, default_outboard_form, default_secret_form) =
        match plaintext_disclosure_mode {
            PlaintextRootDisclosureMode::Public => (
                MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                Some(MerkleOutboardForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                None,
            ),
            PlaintextRootDisclosureMode::Keyed => (
                MerkleRootForm::PlaintextKeyed {
                    scheme_id: commitment_scheme,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                Some(MerkleOutboardForm::PlaintextKeyed {
                    scheme_id: commitment_scheme,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                Some(MerkleVerificationSecretForm {
                    scheme_id: commitment_scheme,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
            ),
            PlaintextRootDisclosureMode::Absent => (
                MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                None,
                None,
            ),
        };
    PieceAcquisitionReceiptFormParams {
        commitment_scheme,
        plaintext_disclosure_mode,
        ciphertext_slice_form: overrides.ciphertext_slice_form.unwrap_or(
            MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: commitment_scheme,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        sidecar_slice_form: overrides.sidecar_slice_form.unwrap_or(
            MerkleVerifiedSliceForm::Sidecar {
                scheme_id: commitment_scheme,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        plaintext_root_form: overrides.plaintext_root_form.unwrap_or(default_root_form),
        plaintext_outboard_form: overrides
            .plaintext_outboard_form
            .unwrap_or(default_outboard_form),
        verification_secret_form: overrides
            .verification_secret_form
            .unwrap_or(default_secret_form),
        ciphertext_locator_form: overrides.ciphertext_locator_form.unwrap_or(
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: commitment_scheme,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        sidecar_locator_form: overrides.sidecar_locator_form.unwrap_or(
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: commitment_scheme,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        source_kind: overrides
            .source_kind
            .unwrap_or(AcquisitionSourceKind::MultiHomedCombined),
    }
}

/// Builds a real validated [`PieceAcquisitionReceiptFormDescriptor`] via [`PieceAcquisitionReceiptFormDescriptor::try_new`].
#[must_use]
pub fn build_piece_acquisition_receipt_form_descriptor(
    overrides: PieceAcquisitionReceiptFormParamsOverrides,
) -> PieceAcquisitionReceiptFormDescriptor {
    PieceAcquisitionReceiptFormDescriptor::try_new(build_piece_acquisition_receipt_form_params(
        overrides,
    ))
    .expect("built PieceAcquisitionReceiptFormParams satisfy Option C1 acquisition invariants")
}

/// Optional field overrides for [`build_attempt_authorization_form_params`] and [`build_attempt_authorization_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttemptAuthorizationFormParamsOverrides {
    /// Optional replacement chain-forms profile identifier.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement entitlement form descriptor.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement interval form descriptor.
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement bound handshake-key form descriptor.
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement device-key form descriptor.
    pub device_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement minimum settlement tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement deployment pricing flag.
    pub is_priced: Option<bool>,
    /// Optional replacement `Chain_PQ` state/receipt proof requirement flag.
    pub require_chain_pq_state_and_receipt_proofs: Option<bool>,
}

/// Builds valid [`AttemptAuthorizationFormParams`].
#[must_use]
pub fn build_attempt_authorization_form_params(
    overrides: AttemptAuthorizationFormParamsOverrides,
) -> AttemptAuthorizationFormParams {
    let chain_forms = overrides
        .chain_forms
        .unwrap_or(SuiteChainFormsIdentifier::ChainPq);
    let default_chain_pq_proofs = match chain_forms {
        SuiteChainFormsIdentifier::Evm => false,
        SuiteChainFormsIdentifier::ChainPq => true,
    };
    AttemptAuthorizationFormParams {
        chain_forms,
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_forms.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_forms.entitlement_form()),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
        handshake_key_form: overrides
            .handshake_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        device_key_form: overrides
            .device_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        min_settlement_tier: overrides
            .min_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        is_priced: overrides.is_priced.unwrap_or(true),
        require_chain_pq_state_and_receipt_proofs: overrides
            .require_chain_pq_state_and_receipt_proofs
            .unwrap_or(default_chain_pq_proofs),
    }
}

/// Builds a real validated [`AttemptAuthorizationFormDescriptor`] via [`AttemptAuthorizationFormDescriptor::try_new`].
#[must_use]
pub fn build_attempt_authorization_form_descriptor(
    overrides: AttemptAuthorizationFormParamsOverrides,
) -> AttemptAuthorizationFormDescriptor {
    AttemptAuthorizationFormDescriptor::try_new(build_attempt_authorization_form_params(overrides))
        .expect("built AttemptAuthorizationFormParams satisfy chain-form and tier invariants")
}

/// Optional field overrides for [`build_decrypt_and_zeroization_form_params`] and [`build_decrypt_and_zeroization_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecryptAndZeroizationFormParamsOverrides {
    /// Optional replacement credential-KEM form identifier.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement recipient envelope form descriptor.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement recipient envelope secret-key form descriptor.
    pub envelope_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement credential product form descriptor.
    pub credential_product_form: Option<CredentialProductFormDescriptor>,
    /// Optional replacement capsule form descriptor.
    pub capsule_form: Option<CapsuleFormDescriptor>,
    /// Optional replacement encapsulated-key form descriptor.
    pub encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement wrapped piece-group key form descriptor.
    pub wrapped_key_form: Option<WrappedPieceGroupKeyFormDescriptor>,
    /// Optional replacement memory-only single-use decrypt input form descriptor.
    pub single_use_decrypt_input_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement attempt-stop settlement tier.
    pub stop_attempts_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement decrypt-material zeroization tier.
    pub zeroization_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`DecryptAndZeroizationFormParams`].
#[must_use]
pub fn build_decrypt_and_zeroization_form_params(
    overrides: DecryptAndZeroizationFormParamsOverrides,
) -> DecryptAndZeroizationFormParams {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let envelope_form = overrides
        .envelope_form
        .unwrap_or_else(|| EnvelopeProductFormDescriptor::from_credential_form(credential_form));
    let envelope_secret_key_form = overrides.envelope_secret_key_form.unwrap_or_else(|| {
        EnvelopeSecretKeyFormDescriptor::from_algebra(envelope_form.envelope_algebra())
    });
    DecryptAndZeroizationFormParams {
        credential_form,
        envelope_form,
        envelope_secret_key_form,
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        credential_product_form: overrides
            .credential_product_form
            .unwrap_or(CredentialProductFormDescriptor::C12MpCat5Asset),
        capsule_form: overrides
            .capsule_form
            .unwrap_or(CapsuleFormDescriptor::C12MpCat5Asset),
        encapsulated_key_form: overrides
            .encapsulated_key_form
            .unwrap_or(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        wrapped_key_form: overrides
            .wrapped_key_form
            .unwrap_or(WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour),
        single_use_decrypt_input_form: overrides
            .single_use_decrypt_input_form
            .unwrap_or(DEFAULT_PIECE_GROUP_SINGLE_USE_FORM),
        stop_attempts_tier: overrides
            .stop_attempts_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        zeroization_tier: overrides
            .zeroization_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
    }
}

/// Builds a real validated [`DecryptAndZeroizationFormDescriptor`] via [`DecryptAndZeroizationFormDescriptor::try_new`].
#[must_use]
pub fn build_decrypt_and_zeroization_form_descriptor(
    overrides: DecryptAndZeroizationFormParamsOverrides,
) -> DecryptAndZeroizationFormDescriptor {
    DecryptAndZeroizationFormDescriptor::try_new(build_decrypt_and_zeroization_form_params(
        overrides,
    ))
    .expect("built DecryptAndZeroizationFormParams satisfy recipient and HARD-tier invariants")
}

/// Optional field overrides for [`build_consumption_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionOutputInheritanceOverrides {
    /// Optional replacement deployment identifier provenance slot.
    pub deployment_id_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement parameter-set provenance slot.
    pub parameter_set_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement piece-geometry provenance slot.
    pub piece_geometry_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement credential provenance slot.
    pub credential_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement attempt-context provenance slot.
    pub attempt_context_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement plaintext-root provenance slot.
    pub plaintext_root_slot: Option<ConsumptionInputSlot>,
    /// Optional replacement `Option<ConsumptionInputSlot>` for plaintext-outboard provenance.
    pub plaintext_outboard_slot: Option<Option<ConsumptionInputSlot>>,
}

/// Builds valid [`ConsumptionOutputInheritance`].
#[must_use]
pub fn build_consumption_output_inheritance(
    overrides: ConsumptionOutputInheritanceOverrides,
) -> ConsumptionOutputInheritance {
    ConsumptionOutputInheritance {
        deployment_id_slot: overrides
            .deployment_id_slot
            .unwrap_or(ConsumptionInputSlot::HashCard),
        parameter_set_slot: overrides
            .parameter_set_slot
            .unwrap_or(ConsumptionInputSlot::ParameterSet),
        piece_geometry_slot: overrides
            .piece_geometry_slot
            .unwrap_or(ConsumptionInputSlot::PieceGeometry),
        credential_slot: overrides
            .credential_slot
            .unwrap_or(ConsumptionInputSlot::Credential),
        attempt_context_slot: overrides
            .attempt_context_slot
            .unwrap_or(ConsumptionInputSlot::AttemptContext),
        plaintext_root_slot: overrides
            .plaintext_root_slot
            .unwrap_or(ConsumptionInputSlot::MerkleRoot),
        plaintext_outboard_slot: overrides
            .plaintext_outboard_slot
            .unwrap_or(Some(ConsumptionInputSlot::PlaintextOutboard)),
    }
}
