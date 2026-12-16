//! Reusable `test-support` owned-object `*Overrides`, `build_*` builders, and `mock_accept_cipher_forms` for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, CounterLayout, ExtentWireWidth,
    GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES, CipherIdentifier,
    CipherInheritedProperty, CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherKeyCustodyMode, CipherKeySlotFormDescriptor,
    CipherMemberDeclaration, CipherOperation, CipherOutputInheritanceRule, CipherOutputSlot,
    CipherPlanParams, CipherPlanParamsOverrides, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES,
    build_cipher_plan_params,
};

use super::interface::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload,
    AcceptCipherFormsReturn, CipherAcceptedOutputForms, CipherCommittedIvProvenance,
    CipherDagProvenance, CipherOutputSliceProvenance, CipherProvenanceId,
    CipherProvenanceIdConstructorParams, CipherSuiteExpectations,
};

const DEFAULT_DEPLOYMENT_PROVENANCE_RAW_ID: u64 = 1;
const DEFAULT_GROUP_INDEX_PROVENANCE_RAW_ID: u64 = 2;
const DEFAULT_GEOMETRY_PROVENANCE_RAW_ID: u64 = 3;

const DEFAULT_PIECE_GEOMETRY_FORM: PieceGeometryForm = PieceGeometryForm::FieldFrame {
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    extent_width: ExtentWireWidth::SixtyFour,
};

const DEFAULT_KEY_WRAPPER_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::PieceGroupKey {
    declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
};

const DEFAULT_KEY_VIEW_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::PieceGroupKey {
    declared_byte_length: AES_256_KEY_BYTES,
};

const DEFAULT_OUTPUT_INHERITANCE_RULES: [CipherOutputInheritanceRule; 3] = [
    CipherOutputInheritanceRule {
        output_slot: CipherOutputSlot::OutputSlice,
        property: CipherInheritedProperty::CounterLayout,
        source_input_slot: CipherInputSlot::InputSlice,
    },
    CipherOutputInheritanceRule {
        output_slot: CipherOutputSlot::OutputSlice,
        property: CipherInheritedProperty::DeploymentIdentity,
        source_input_slot: CipherInputSlot::InputSlice,
    },
    CipherOutputInheritanceRule {
        output_slot: CipherOutputSlot::OutputSlice,
        property: CipherInheritedProperty::GroupSliceSpan,
        source_input_slot: CipherInputSlot::InputSlice,
    },
];

/// Optional field overrides for [`build_cipher_provenance_id_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherProvenanceIdConstructorParamsOverrides {
    /// Optional replacement `raw_id` (`1_u64` by default).
    pub raw_id: Option<u64>,
}

/// Builds valid [`CipherProvenanceIdConstructorParams`] (`raw_id == 1` by default).
pub fn build_cipher_provenance_id_constructor_params(
    overrides: CipherProvenanceIdConstructorParamsOverrides,
) -> CipherProvenanceIdConstructorParams {
    CipherProvenanceIdConstructorParams {
        raw_id: overrides
            .raw_id
            .unwrap_or(DEFAULT_DEPLOYMENT_PROVENANCE_RAW_ID),
    }
}

/// Optional field overrides for [`build_cipher_provenance_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherProvenanceIdOverrides {
    /// Optional replacement non-zero `raw_id` (`1_u64` by default).
    pub raw_id: Option<u64>,
}

/// Builds a valid non-zero [`CipherProvenanceId`] (`1_u64` by default).
pub fn build_cipher_provenance_id(overrides: CipherProvenanceIdOverrides) -> CipherProvenanceId {
    let params = build_cipher_provenance_id_constructor_params(
        CipherProvenanceIdConstructorParamsOverrides {
            raw_id: overrides.raw_id,
        },
    );
    CipherProvenanceId {
        id: NonZeroU64::new(params.raw_id).unwrap_or(NonZeroU64::MIN),
    }
}

/// Optional field overrides for [`build_cipher_dag_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherDagProvenanceOverrides {
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement [`GroupIndexForm`].
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement `piece_geometry_source`.
    pub piece_geometry_source: Option<CipherProvenanceId>,
    /// Optional replacement `iv_deployment_source`.
    pub iv_deployment_source: Option<CipherProvenanceId>,
    /// Optional replacement `key_deployment_source`.
    pub key_deployment_source: Option<CipherProvenanceId>,
    /// Optional replacement `slice_deployment_source`.
    pub slice_deployment_source: Option<CipherProvenanceId>,
    /// Optional replacement `key_group_index_source`.
    pub key_group_index_source: Option<CipherProvenanceId>,
    /// Optional replacement `slice_group_index_source`.
    pub slice_group_index_source: Option<CipherProvenanceId>,
    /// Optional replacement `slice_geometry_window_source`.
    pub slice_geometry_window_source: Option<CipherProvenanceId>,
}

/// Builds a valid cross-slot-consistent [`CipherDagProvenance`].
pub fn build_cipher_dag_provenance(overrides: CipherDagProvenanceOverrides) -> CipherDagProvenance {
    let default_deployment_source = build_cipher_provenance_id(CipherProvenanceIdOverrides {
        raw_id: Some(DEFAULT_DEPLOYMENT_PROVENANCE_RAW_ID),
    });
    let default_group_source = build_cipher_provenance_id(CipherProvenanceIdOverrides {
        raw_id: Some(DEFAULT_GROUP_INDEX_PROVENANCE_RAW_ID),
    });
    let default_geometry_source = build_cipher_provenance_id(CipherProvenanceIdOverrides {
        raw_id: Some(DEFAULT_GEOMETRY_PROVENANCE_RAW_ID),
    });
    CipherDagProvenance {
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        group_index_form: overrides
            .group_index_form
            .unwrap_or(GroupIndexForm::FieldFrame),
        piece_geometry_source: overrides
            .piece_geometry_source
            .unwrap_or(default_geometry_source),
        iv_deployment_source: overrides
            .iv_deployment_source
            .unwrap_or(default_deployment_source),
        key_deployment_source: overrides
            .key_deployment_source
            .unwrap_or(default_deployment_source),
        slice_deployment_source: overrides
            .slice_deployment_source
            .unwrap_or(default_deployment_source),
        key_group_index_source: overrides
            .key_group_index_source
            .unwrap_or(default_group_source),
        slice_group_index_source: overrides
            .slice_group_index_source
            .unwrap_or(default_group_source),
        slice_geometry_window_source: overrides
            .slice_geometry_window_source
            .unwrap_or(default_geometry_source),
    }
}

/// Optional field overrides for [`build_cipher_output_slice_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherOutputSliceProvenanceOverrides {
    /// Optional replacement [`CipherOutputSlot`].
    pub output_slot: Option<CipherOutputSlot>,
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement [`GroupIndexForm`].
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement `deployment_source`.
    pub deployment_source: Option<CipherProvenanceId>,
    /// Optional replacement `group_index_source`.
    pub group_index_source: Option<CipherProvenanceId>,
    /// Optional replacement `geometry_window_source`.
    pub geometry_window_source: Option<CipherProvenanceId>,
}

/// Builds a valid [`CipherOutputSliceProvenance`] aligned with [`build_cipher_dag_provenance`] defaults.
pub fn build_cipher_output_slice_provenance(
    overrides: CipherOutputSliceProvenanceOverrides,
) -> CipherOutputSliceProvenance {
    CipherOutputSliceProvenance {
        output_slot: overrides
            .output_slot
            .unwrap_or(CipherOutputSlot::OutputSlice),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        group_index_form: overrides
            .group_index_form
            .unwrap_or(GroupIndexForm::FieldFrame),
        deployment_source: overrides.deployment_source.unwrap_or_else(|| {
            build_cipher_provenance_id(CipherProvenanceIdOverrides {
                raw_id: Some(DEFAULT_DEPLOYMENT_PROVENANCE_RAW_ID),
            })
        }),
        group_index_source: overrides.group_index_source.unwrap_or_else(|| {
            build_cipher_provenance_id(CipherProvenanceIdOverrides {
                raw_id: Some(DEFAULT_GROUP_INDEX_PROVENANCE_RAW_ID),
            })
        }),
        geometry_window_source: overrides.geometry_window_source.unwrap_or_else(|| {
            build_cipher_provenance_id(CipherProvenanceIdOverrides {
                raw_id: Some(DEFAULT_GEOMETRY_PROVENANCE_RAW_ID),
            })
        }),
    }
}

/// Optional field overrides for [`build_cipher_committed_iv_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherCommittedIvProvenanceOverrides {
    /// Optional replacement [`CipherOutputSlot`].
    pub output_slot: Option<CipherOutputSlot>,
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement `deployment_source`.
    pub deployment_source: Option<CipherProvenanceId>,
}

/// Builds a valid [`CipherCommittedIvProvenance`] aligned with [`build_cipher_dag_provenance`] defaults.
pub fn build_cipher_committed_iv_provenance(
    overrides: CipherCommittedIvProvenanceOverrides,
) -> CipherCommittedIvProvenance {
    CipherCommittedIvProvenance {
        output_slot: overrides
            .output_slot
            .unwrap_or(CipherOutputSlot::CommittedInitializationVector),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        deployment_source: overrides.deployment_source.unwrap_or_else(|| {
            build_cipher_provenance_id(CipherProvenanceIdOverrides {
                raw_id: Some(DEFAULT_DEPLOYMENT_PROVENANCE_RAW_ID),
            })
        }),
    }
}

/// Optional field overrides for [`build_cipher_suite_expectations`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherSuiteExpectationsOverrides {
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement [`SuiteCanonicalCodecIdentifier`].
    pub geometry_codec: Option<SuiteCanonicalCodecIdentifier>,
    /// Optional replacement [`SuiteExtentWireWidthIdentifier`].
    pub geometry_extent_width: Option<SuiteExtentWireWidthIdentifier>,
}

/// Builds valid [`CipherSuiteExpectations`] (`Aes256Ctr`, `FieldFrame`, `SixtyFour` by default).
pub fn build_cipher_suite_expectations(
    overrides: CipherSuiteExpectationsOverrides,
) -> CipherSuiteExpectations {
    CipherSuiteExpectations {
        payload_cipher: overrides
            .payload_cipher
            .unwrap_or(SuitePayloadCipherIdentifier::Aes256Ctr),
        geometry_codec: overrides
            .geometry_codec
            .unwrap_or(SuiteCanonicalCodecIdentifier::FieldFrame),
        geometry_extent_width: overrides
            .geometry_extent_width
            .unwrap_or(SuiteExtentWireWidthIdentifier::SixtyFour),
    }
}

/// Unit overrides struct for [`build_accept_cipher_forms_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AcceptCipherFormsDepsOverrides {}

/// Builds [`AcceptCipherFormsDeps`].
pub fn build_accept_cipher_forms_deps(
    _overrides: AcceptCipherFormsDepsOverrides,
) -> AcceptCipherFormsDeps {
    AcceptCipherFormsDeps {}
}

/// Optional field overrides for [`build_accept_cipher_forms_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AcceptCipherFormsParamsOverrides {
    /// Optional replacement [`CipherMemberDeclaration`].
    pub declaration: Option<CipherMemberDeclaration>,
    /// Optional replacement [`CipherPlanParams`].
    pub plan_params: Option<CipherPlanParams>,
    /// Optional replacement `Option<CipherSuiteExpectations>` (`Some(default)` by default).
    pub suite_expectations: Option<Option<CipherSuiteExpectations>>,
}

/// Builds valid [`AcceptCipherFormsParams`] (`Aes256Ctr`, `Encrypt`, `SixtyFourIvSixtyFour`, `MultiUseDeployment`, `MultiUseInMemory` by default).
pub fn build_accept_cipher_forms_params(
    overrides: AcceptCipherFormsParamsOverrides,
) -> AcceptCipherFormsParams {
    AcceptCipherFormsParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| CipherIdentifier::Aes256Ctr.declaration()),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cipher_plan_params(CipherPlanParamsOverrides::default())),
        suite_expectations: overrides.suite_expectations.unwrap_or_else(|| {
            Some(build_cipher_suite_expectations(
                CipherSuiteExpectationsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_accept_cipher_forms_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AcceptCipherFormsPayloadOverrides {
    /// Optional replacement [`PieceGeometryForm`].
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement [`CipherIvSlotFormDescriptor`].
    pub iv_slot_form: Option<CipherIvSlotFormDescriptor>,
    /// Optional replacement [`CipherIvFormDescriptor`].
    pub iv_form: Option<CipherIvFormDescriptor>,
    /// Optional replacement `Option<SingleUseFormDescriptor>` on the IV slot (`None` by default under `MultiUseDeployment`).
    pub declared_iv_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement [`CipherKeySlotFormDescriptor`].
    pub key_slot_form: Option<CipherKeySlotFormDescriptor>,
    /// Optional replacement [`PieceGroupKeyFormDescriptor`].
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement `Option<SecretFormDescriptor>` on the key slot (`Some(PieceGroupKey { 161 })` by default).
    pub declared_key_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `Option<SingleUseFormDescriptor>` on the key slot (`None` by default under `MultiUseInMemory`).
    pub declared_key_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement [`CipherSliceFormDescriptor`].
    pub input_slice_form: Option<CipherSliceFormDescriptor>,
    /// Optional replacement `Option<CipherDagProvenance>` (`Some(default)` by default).
    pub dag_provenance: Option<Option<CipherDagProvenance>>,
}

/// Builds a valid [`AcceptCipherFormsPayload`] aligned with [`build_accept_cipher_forms_params`] defaults.
pub fn build_accept_cipher_forms_payload(
    overrides: AcceptCipherFormsPayloadOverrides,
) -> AcceptCipherFormsPayload {
    AcceptCipherFormsPayload {
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(DEFAULT_PIECE_GEOMETRY_FORM),
        iv_slot_form: overrides
            .iv_slot_form
            .unwrap_or(CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
        iv_form: overrides
            .iv_form
            .unwrap_or(CipherIvFormDescriptor::SixtyFourBit),
        declared_iv_single_use_form: overrides.declared_iv_single_use_form.unwrap_or(None),
        key_slot_form: overrides
            .key_slot_form
            .unwrap_or(CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        declared_key_secret_form: overrides
            .declared_key_secret_form
            .unwrap_or(Some(DEFAULT_KEY_WRAPPER_SECRET_FORM)),
        declared_key_single_use_form: overrides.declared_key_single_use_form.unwrap_or(None),
        input_slice_form: overrides
            .input_slice_form
            .unwrap_or(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
        dag_provenance: overrides.dag_provenance.unwrap_or_else(|| {
            Some(build_cipher_dag_provenance(
                CipherDagProvenanceOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_cipher_accepted_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherAcceptedOutputFormsOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub member: Option<CipherIdentifier>,
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub suite_payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement [`CipherOperation`].
    pub operation: Option<CipherOperation>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement [`CipherIvCustodyMode`].
    pub iv_custody_mode: Option<CipherIvCustodyMode>,
    /// Optional replacement [`CipherKeyCustodyMode`].
    pub key_custody_mode: Option<CipherKeyCustodyMode>,
    /// Optional replacement `accepted_piece_geometry_form`.
    pub accepted_piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement `accepted_iv_slot_form`.
    pub accepted_iv_slot_form: Option<CipherIvSlotFormDescriptor>,
    /// Optional replacement `accepted_iv_form`.
    pub accepted_iv_form: Option<CipherIvFormDescriptor>,
    /// Optional replacement `accepted_iv_byte_length`.
    pub accepted_iv_byte_length: Option<usize>,
    /// Optional replacement `accepted_iv_single_use_form`.
    pub accepted_iv_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `consumes_single_use_initialization_vector`.
    pub consumes_single_use_initialization_vector: Option<bool>,
    /// Optional replacement `accepted_key_slot_form`.
    pub accepted_key_slot_form: Option<CipherKeySlotFormDescriptor>,
    /// Optional replacement `accepted_piece_group_key_form`.
    pub accepted_piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement `accepted_key_byte_length`.
    pub accepted_key_byte_length: Option<usize>,
    /// Optional replacement `accepted_key_wrapper_secret_form`.
    pub accepted_key_wrapper_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement `accepted_key_view_secret_form`.
    pub accepted_key_view_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement `accepted_key_single_use_form`.
    pub accepted_key_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `consumes_single_use_piece_group_key`.
    pub consumes_single_use_piece_group_key: Option<bool>,
    /// Optional replacement `accepted_input_slice_form`.
    pub accepted_input_slice_form: Option<CipherSliceFormDescriptor>,
    /// Optional replacement `emitted_output_slice_form`.
    pub emitted_output_slice_form: Option<CipherSliceFormDescriptor>,
    /// Optional replacement `output_inheritance_rules`.
    pub output_inheritance_rules: Option<[CipherOutputInheritanceRule; 3]>,
    /// Optional replacement `emitted_committed_iv_form`.
    pub emitted_committed_iv_form: Option<Option<CipherIvFormDescriptor>>,
    /// Optional replacement `committed_iv_inheritance_rules`.
    pub committed_iv_inheritance_rules: Option<Option<[CipherOutputInheritanceRule; 2]>>,
    /// Optional replacement `block_byte_length`.
    pub block_byte_length: Option<u32>,
    /// Optional replacement `max_blocks`.
    pub max_blocks: Option<u128>,
    /// Optional replacement `max_counter_value`.
    pub max_counter_value: Option<u64>,
    /// Optional replacement `max_addressable_bytes`.
    pub max_addressable_bytes: Option<u128>,
    /// Optional replacement `max_slice_payload_bytes`.
    pub max_slice_payload_bytes: Option<u32>,
    /// Optional replacement `emitted_output_provenance`.
    pub emitted_output_provenance: Option<Option<CipherOutputSliceProvenance>>,
    /// Optional replacement `emitted_committed_iv_provenance`.
    pub emitted_committed_iv_provenance: Option<Option<CipherCommittedIvProvenance>>,
}

/// Builds a valid [`CipherAcceptedOutputForms`] aligned with default `Aes256Ctr` `Encrypt` `SixtyFourIvSixtyFour` `MultiUseDeployment` `MultiUseInMemory` inputs.
pub fn build_cipher_accepted_output_forms(
    overrides: CipherAcceptedOutputFormsOverrides,
) -> CipherAcceptedOutputForms {
    CipherAcceptedOutputForms {
        member: overrides.member.unwrap_or(CipherIdentifier::Aes256Ctr),
        suite_payload_cipher: overrides
            .suite_payload_cipher
            .unwrap_or(SuitePayloadCipherIdentifier::Aes256Ctr),
        operation: overrides.operation.unwrap_or(CipherOperation::Encrypt),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        iv_custody_mode: overrides
            .iv_custody_mode
            .unwrap_or(CipherIvCustodyMode::MultiUseDeployment),
        key_custody_mode: overrides
            .key_custody_mode
            .unwrap_or(CipherKeyCustodyMode::MultiUseInMemory),
        accepted_piece_geometry_form: overrides
            .accepted_piece_geometry_form
            .unwrap_or(DEFAULT_PIECE_GEOMETRY_FORM),
        accepted_iv_slot_form: overrides
            .accepted_iv_slot_form
            .unwrap_or(CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
        accepted_iv_form: overrides
            .accepted_iv_form
            .unwrap_or(CipherIvFormDescriptor::SixtyFourBit),
        accepted_iv_byte_length: overrides
            .accepted_iv_byte_length
            .unwrap_or(AES_CTR_64_IV_BYTES),
        accepted_iv_single_use_form: overrides.accepted_iv_single_use_form.unwrap_or(None),
        consumes_single_use_initialization_vector: overrides
            .consumes_single_use_initialization_vector
            .unwrap_or(false),
        accepted_key_slot_form: overrides
            .accepted_key_slot_form
            .unwrap_or(CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
        accepted_piece_group_key_form: overrides
            .accepted_piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        accepted_key_byte_length: overrides
            .accepted_key_byte_length
            .unwrap_or(AES_256_KEY_BYTES),
        accepted_key_wrapper_secret_form: overrides
            .accepted_key_wrapper_secret_form
            .unwrap_or(DEFAULT_KEY_WRAPPER_SECRET_FORM),
        accepted_key_view_secret_form: overrides
            .accepted_key_view_secret_form
            .unwrap_or(DEFAULT_KEY_VIEW_SECRET_FORM),
        accepted_key_single_use_form: overrides.accepted_key_single_use_form.unwrap_or(None),
        consumes_single_use_piece_group_key: overrides
            .consumes_single_use_piece_group_key
            .unwrap_or(false),
        accepted_input_slice_form: overrides
            .accepted_input_slice_form
            .unwrap_or(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
        emitted_output_slice_form: overrides
            .emitted_output_slice_form
            .unwrap_or(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        output_inheritance_rules: overrides
            .output_inheritance_rules
            .unwrap_or(DEFAULT_OUTPUT_INHERITANCE_RULES),
        emitted_committed_iv_form: overrides.emitted_committed_iv_form.unwrap_or(None),
        committed_iv_inheritance_rules: overrides.committed_iv_inheritance_rules.unwrap_or(None),
        block_byte_length: overrides.block_byte_length.unwrap_or(CIPHER_BLOCK_BYTES),
        max_blocks: overrides.max_blocks.unwrap_or(AES_CTR_64_64_MAX_BLOCKS),
        max_counter_value: overrides
            .max_counter_value
            .unwrap_or(AES_CTR_64_64_MAX_COUNTER_VALUE),
        max_addressable_bytes: overrides
            .max_addressable_bytes
            .unwrap_or(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
        max_slice_payload_bytes: overrides
            .max_slice_payload_bytes
            .unwrap_or(MAX_CIPHER_SLICE_BYTES),
        emitted_output_provenance: overrides.emitted_output_provenance.unwrap_or_else(|| {
            Some(build_cipher_output_slice_provenance(
                CipherOutputSliceProvenanceOverrides::default(),
            ))
        }),
        emitted_committed_iv_provenance: overrides.emitted_committed_iv_provenance.unwrap_or(None),
    }
}

/// Standalone function mock implementing [`super::AcceptCipherFormsFn`] with default accepted output forms.
pub fn mock_accept_cipher_forms(
    _deps: &AcceptCipherFormsDeps,
    _params: AcceptCipherFormsParams,
    _payload: AcceptCipherFormsPayload,
) -> AcceptCipherFormsReturn {
    Ok(build_cipher_accepted_output_forms(
        CipherAcceptedOutputFormsOverrides::default(),
    ))
}
