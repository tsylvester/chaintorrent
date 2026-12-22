//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    AttemptContextFormSummary, AttemptContextFormSummaryOverrides, ConsumptionInputSlot,
    ConsumptionOutputFormDescriptor, ConsumptionOutputInheritanceOverrides,
    ConsumptionStageMemberDeclaration, ConsumptionStagePlanParams,
    DecryptAndZeroizationFormParamsOverrides, PieceAcquisitionReceiptFormParamsOverrides,
    PreDecapsulationReceiptFormParamsOverrides, build_attempt_context_form_summary,
    build_consumption_output_inheritance, build_decrypt_and_zeroization_form_descriptor,
    build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor,
};

use super::interface::{
    AuthorizeAttemptInputForms, ConsumptionStageAcceptanceReturn, ConsumptionStageInputForms,
    EvaluateIntervalZeroizationInputForms, UnwrapAndDecryptGroupInputForms,
};

const DEFAULT_MEMORY_ONLY_PIECE_GROUP_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };

fn default_plan_aligned_attempt_context_form() -> AttemptContextFormSummary {
    build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
        interval_index_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
        ..Default::default()
    })
}

/// Optional field overrides for [`build_authorize_attempt_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizeAttemptInputFormsOverrides {
    /// Optional replacement set of distinct [`AttemptContextFormSummary`] values.
    pub attempt_context_forms: Option<BTreeSet<AttemptContextFormSummary>>,
}

/// Builds valid [`AuthorizeAttemptInputForms`] aligned with default plan parameters and member declaration.
#[must_use]
pub fn build_authorize_attempt_input_forms(
    overrides: AuthorizeAttemptInputFormsOverrides,
) -> AuthorizeAttemptInputForms {
    AuthorizeAttemptInputForms {
        attempt_context_forms: overrides
            .attempt_context_forms
            .unwrap_or_else(|| BTreeSet::from([default_plan_aligned_attempt_context_form()])),
    }
}

/// Optional field overrides for [`build_unwrap_and_decrypt_group_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapAndDecryptGroupInputFormsOverrides {
    /// Optional replacement attempt context form summary.
    pub attempt_context_form: Option<AttemptContextFormSummary>,
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement release compatibility-set form descriptor.
    pub release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement group-index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement header-sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement sidecar Merkle root form descriptor.
    pub sidecar_root_form: Option<MerkleRootForm>,
    /// Optional replacement ciphertext Merkle verified-slice form descriptor.
    pub ciphertext_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Optional replacement sidecar Merkle verified-slice form descriptor.
    pub sidecar_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Optional replacement Option C1 plaintext Merkle root form descriptor.
    pub plaintext_root_form: Option<MerkleRootForm>,
    /// Optional replacement `Option<MerkleOutboardForm>` (`Some(None)` clears; `Some(Some(f))` sets).
    pub plaintext_outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `Option<MerkleVerificationSecretForm>` (`Some(None)` clears; `Some(Some(f))` sets).
    pub verification_secret_form: Option<Option<MerkleVerificationSecretForm>>,
    /// Optional replacement ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement credential-KEM parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement recipient credential-envelope form descriptor.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement recipient envelope secret-key form descriptor.
    pub envelope_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement set of distinct single-use decrypt input forms.
    pub single_use_decrypt_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
}

/// Builds valid [`UnwrapAndDecryptGroupInputForms`] aligned with default `C12MpCat5Asset` `ChainPq` `Public` plan parameters and member declaration.
#[must_use]
pub fn build_unwrap_and_decrypt_group_input_forms(
    overrides: UnwrapAndDecryptGroupInputFormsOverrides,
) -> UnwrapAndDecryptGroupInputForms {
    let default_envelope_form =
        EnvelopeProductFormDescriptor::from_credential_form(CredentialForm::C12MpCat5Asset);
    let default_secret_key_form =
        EnvelopeSecretKeyFormDescriptor::from_algebra(default_envelope_form.envelope_algebra());
    UnwrapAndDecryptGroupInputForms {
        attempt_context_form: overrides
            .attempt_context_form
            .unwrap_or_else(default_plan_aligned_attempt_context_form),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        compatibility_statement_form: overrides
            .compatibility_statement_form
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
        ciphertext_slice_form: overrides.ciphertext_slice_form.unwrap_or(
            MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        sidecar_slice_form: overrides.sidecar_slice_form.unwrap_or(
            MerkleVerifiedSliceForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        plaintext_root_form: overrides.plaintext_root_form.unwrap_or(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        plaintext_outboard_form: overrides.plaintext_outboard_form.unwrap_or(Some(
            MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        )),
        verification_secret_form: overrides.verification_secret_form.unwrap_or(None),
        ciphertext_locator_form: overrides.ciphertext_locator_form.unwrap_or(
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        sidecar_locator_form: overrides.sidecar_locator_form.unwrap_or(
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        envelope_form: overrides.envelope_form.unwrap_or(default_envelope_form),
        envelope_secret_key_form: overrides
            .envelope_secret_key_form
            .unwrap_or(default_secret_key_form),
        single_use_decrypt_forms: overrides
            .single_use_decrypt_forms
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_MEMORY_ONLY_PIECE_GROUP_SINGLE_USE_FORM])),
    }
}

/// Optional field overrides for [`build_evaluate_interval_zeroization_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateIntervalZeroizationInputFormsOverrides {
    /// Optional replacement attempt context form summary.
    pub attempt_context_form: Option<AttemptContextFormSummary>,
    /// Optional replacement set of distinct live `MemoryOnly` single-use decrypt forms.
    pub live_single_use_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
}

/// Builds valid [`EvaluateIntervalZeroizationInputForms`] aligned with default plan parameters and member declaration.
#[must_use]
pub fn build_evaluate_interval_zeroization_input_forms(
    overrides: EvaluateIntervalZeroizationInputFormsOverrides,
) -> EvaluateIntervalZeroizationInputForms {
    EvaluateIntervalZeroizationInputForms {
        attempt_context_form: overrides
            .attempt_context_form
            .unwrap_or_else(default_plan_aligned_attempt_context_form),
        live_single_use_forms: overrides
            .live_single_use_forms
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_MEMORY_ONLY_PIECE_GROUP_SINGLE_USE_FORM])),
    }
}

/// Standalone production-typed function mock matching [`super::AdmitConsumptionStageCompositionFn`] with zero extra parameters, returning built default [`ConsumptionOutputFormDescriptor::DecryptedPieceGroup`].
pub fn mock_admit_consumption_stage_composition(
    _declaration: &ConsumptionStageMemberDeclaration,
    _plan_params: &ConsumptionStagePlanParams,
    _input_forms: &ConsumptionStageInputForms,
) -> ConsumptionStageAcceptanceReturn {
    let pre_decap = build_pre_decapsulation_receipt_form_descriptor(
        PreDecapsulationReceiptFormParamsOverrides::default(),
    );
    let acquisition_form = build_piece_acquisition_receipt_form_descriptor(
        PieceAcquisitionReceiptFormParamsOverrides::default(),
    );
    let decrypt_form = build_decrypt_and_zeroization_form_descriptor(
        DecryptAndZeroizationFormParamsOverrides::default(),
    );
    let inheritance = build_consumption_output_inheritance(ConsumptionOutputInheritanceOverrides {
        deployment_id_slot: Some(ConsumptionInputSlot::HashCard),
        parameter_set_slot: Some(ConsumptionInputSlot::ParameterSet),
        piece_geometry_slot: Some(ConsumptionInputSlot::PieceGeometry),
        credential_slot: Some(ConsumptionInputSlot::Credential),
        attempt_context_slot: Some(ConsumptionInputSlot::AttemptContext),
        plaintext_root_slot: Some(ConsumptionInputSlot::MerkleRoot),
        plaintext_outboard_slot: Some(Some(ConsumptionInputSlot::PlaintextOutboard)),
    });
    Ok(ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
        acquisition_form,
        decrypt_form,
        piece_geometry_form: pre_decap.piece_geometry_form(),
        plaintext_output_form: acquisition_form.emitted_plaintext_output_form(),
        inheritance,
    })
}
