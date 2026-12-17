//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`] boundary structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyViewOverrides,
    build_piece_group_key_product, build_piece_group_key_view,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, PayloadCipherIv, PayloadCipherIvOverrides, SuitePayloadCipherIdentifier,
    build_payload_cipher_iv,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth, GroupIndex,
    GroupIndexConstructorParamsOverrides, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryProductOverrides, PieceGeometryView,
    build_addressable_extent, build_group_index, build_piece_geometry,
    build_piece_geometry_product,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherCounterWindowOverrides, CipherIdentifier, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParamsOverrides,
    CipherIvViewOverrides, CipherKeyCustodyMode, CipherOperation, CipherPlanParams,
    CipherPlanParamsOverrides, CipherSliceFormDescriptor, CipherSlicePayloadKind,
    CipherSliceProduct, CipherSliceProductConstructorParamsOverrides, CipherSliceViewOverrides,
    build_cipher_counter_window, build_cipher_iv_product, build_cipher_iv_view,
    build_cipher_plan_params, build_cipher_slice_product, build_cipher_slice_view,
};

use super::interface::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherOutput,
    CipherPortParams, CipherPortPayload,
};

const DEFAULT_PORT_DEPLOYMENT_ID_BYTE: u8 = 0x11;
const DEFAULT_PORT_IV_BYTE: u8 = 0x5C;
const DEFAULT_PORT_KEY_BYTE: u8 = 0x81;
const DEFAULT_PORT_PLAINTEXT_SLICE_BYTE: u8 = 0xA3;
const DEFAULT_PORT_CIPHERTEXT_SLICE_BYTE: u8 = 0x3A;
const DEFAULT_PORT_SLICE_BYTES_U32: u32 = CIPHER_BLOCK_BYTES.saturating_mul(2);
const DEFAULT_PORT_SLICE_BYTES_USIZE: usize = 32;

const fn default_counter_layout_for_suite(
    suite_cipher: SuitePayloadCipherIdentifier,
) -> CounterLayout {
    match suite_cipher {
        SuitePayloadCipherIdentifier::Aes256Ctr => CounterLayout::SixtyFourIvSixtyFour,
    }
}

fn build_shared_deployment_id() -> DeploymentId {
    build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([DEFAULT_PORT_DEPLOYMENT_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        })),
    })
}

fn build_shared_group_index() -> GroupIndex {
    build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) })
}

fn build_shared_piece_geometry(counter_layout: CounterLayout) -> PieceGeometry {
    build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: None,
        piece_group_size: None,
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(counter_layout),
                total_bytes: None,
            },
        )),
    })
}

fn build_shared_piece_geometry_product(geometry: PieceGeometry) -> PieceGeometryProduct {
    build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::FieldFrame {
            counter_layout: geometry.counter_layout(),
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        view: Some(PieceGeometryView { geometry }),
    })
}

fn build_shared_payload_cipher_iv(counter_layout: CounterLayout) -> PayloadCipherIv {
    build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(counter_layout),
        bytes: Some(vec![DEFAULT_PORT_IV_BYTE; AES_CTR_64_IV_BYTES]),
    })
}

fn build_shared_cipher_iv_product(
    deployment_id: DeploymentId,
    initialization_vector: PayloadCipherIv,
) -> CipherIvProduct {
    let form_descriptor =
        CipherIvFormDescriptor::from_counter_layout(initialization_vector.counter_layout());
    build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(build_cipher_iv_view(CipherIvViewOverrides {
            deployment_id: Some(deployment_id),
            initialization_vector: Some(initialization_vector),
        })),
    })
}

fn build_shared_piece_group_key_product(
    deployment_id: DeploymentId,
    group_index: GroupIndex,
    counter_layout: CounterLayout,
) -> PieceGroupKeyProduct {
    let key_material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        }),
        secret_bytes: Some(vec![DEFAULT_PORT_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES]),
    });
    debug_assert_eq!(
        key_material.form_descriptor().material_kind(),
        SecretMaterialKind::PieceGroupKey
    );
    debug_assert_eq!(
        key_material.form_descriptor().custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    let form_descriptor = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        CounterLayout::NinetySixIvThirtyTwo => PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
    };
    build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
            deployment_id: Some(deployment_id),
            group_index: Some(group_index),
            counter_layout: Some(counter_layout),
            key_material: Some(key_material),
        })),
    })
}

fn build_shared_aligned_slice_product(
    payload_kind: CipherSlicePayloadKind,
    deployment_id: DeploymentId,
    geometry: PieceGeometry,
    initialization_vector: PayloadCipherIv,
    group_index: GroupIndex,
    fill_byte: u8,
) -> CipherSliceProduct {
    let window = build_cipher_counter_window(CipherCounterWindowOverrides {
        geometry: Some(geometry),
        initialization_vector: Some(initialization_vector),
        group_index: Some(group_index),
        group_byte_offset: Some(0),
        slice_byte_length: Some(DEFAULT_PORT_SLICE_BYTES_U32),
    });
    let form_descriptor = CipherSliceFormDescriptor::resolve(payload_kind, window.counter_layout());
    build_cipher_slice_product(CipherSliceProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
            payload_kind: Some(payload_kind),
            counter_layout: Some(window.counter_layout()),
            deployment_id: Some(deployment_id),
            group_index: Some(window.group_index()),
            group_byte_offset: Some(window.group_byte_offset()),
            starting_block_index: Some(window.starting_block_index()),
            is_final_deployment_slice: Some(window.is_final_deployment_slice()),
            slice_bytes: Some(vec![fill_byte; DEFAULT_PORT_SLICE_BYTES_USIZE]),
        })),
    })
}

/// Optional field overrides for [`build_cipher_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherPortParamsOverrides {
    /// Optional replacement [`CipherPlanParams`].
    pub plan_params: Option<CipherPlanParams>,
}

/// Builds valid [`CipherPortParams`] coordinated with [`build_cipher_input`] and [`build_cipher_output`] (`Encrypt`, `SixtyFourIvSixtyFour`, `MultiUseDeployment`, `MultiUseInMemory` by default).
#[must_use]
pub fn build_cipher_port_params(overrides: CipherPortParamsOverrides) -> CipherPortParams {
    let counter_layout =
        default_counter_layout_for_suite(CipherIdentifier::Aes256Ctr.suite_payload_cipher());
    CipherPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_cipher_plan_params(CipherPlanParamsOverrides {
                operation: Some(CipherOperation::Encrypt),
                counter_layout: Some(counter_layout),
                iv_custody_mode: Some(CipherIvCustodyMode::MultiUseDeployment),
                key_custody_mode: Some(CipherKeyCustodyMode::MultiUseInMemory),
            })
        }),
    }
}

/// Optional field overrides for [`build_cipher_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherInputOverrides {
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement [`CipherIvSlotInput`].
    pub initialization_vector: Option<CipherIvSlotInput>,
    /// Optional replacement [`CipherKeySlotInput`].
    pub piece_group_key: Option<CipherKeySlotInput>,
    /// Optional replacement [`CipherSliceProduct`].
    pub input_slice: Option<CipherSliceProduct>,
}

/// Builds a cross-slot consistent move-only [`CipherInput`] coordinated with [`build_cipher_port_params`] and [`build_cipher_output`].
#[must_use]
pub fn build_cipher_input(overrides: CipherInputOverrides) -> CipherInput {
    let counter_layout =
        default_counter_layout_for_suite(CipherIdentifier::Aes256Ctr.suite_payload_cipher());
    let deployment_id = build_shared_deployment_id();
    let group_index = build_shared_group_index();
    let geometry = build_shared_piece_geometry(counter_layout);
    let payload_iv = build_shared_payload_cipher_iv(counter_layout);
    CipherInput {
        piece_geometry: overrides
            .piece_geometry
            .unwrap_or_else(|| build_shared_piece_geometry_product(geometry)),
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            CipherIvSlotInput::MultiUseDeployment(build_shared_cipher_iv_product(
                deployment_id.clone(),
                payload_iv,
            ))
        }),
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            CipherKeySlotInput::MultiUseInMemory(build_shared_piece_group_key_product(
                deployment_id.clone(),
                group_index,
                counter_layout,
            ))
        }),
        input_slice: overrides.input_slice.unwrap_or_else(|| {
            build_shared_aligned_slice_product(
                CipherSlicePayloadKind::Plaintext,
                deployment_id,
                geometry,
                payload_iv,
                group_index,
                DEFAULT_PORT_PLAINTEXT_SLICE_BYTE,
            )
        }),
    }
}

/// Optional field overrides for [`build_cipher_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`CipherInvocationEnvelope`].
    pub envelope: Option<CipherInvocationEnvelope>,
}

/// Builds a valid move-only [`CipherPortPayload`] defaulting to [`CipherInvocationEnvelope::Fresh`] over [`build_cipher_input`].
#[must_use]
pub fn build_cipher_port_payload(overrides: CipherPortPayloadOverrides) -> CipherPortPayload {
    CipherPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CipherInvocationEnvelope::Fresh(Box::new(build_cipher_input(
                CipherInputOverrides::default(),
            )))
        }),
    }
}

/// Optional field overrides for [`build_cipher_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherOutputOverrides {
    /// Optional replacement [`CipherSliceProduct`].
    pub output_slice: Option<CipherSliceProduct>,
    /// Optional replacement `committed_cipher_iv` (`Some(Some(iv))` sets a committed [`CipherIvProduct`]; `None` keeps the `MultiUseDeployment` default `None`).
    pub committed_cipher_iv: Option<Option<CipherIvProduct>>,
    /// Optional replacement `piece_group_key_commit_receipt` (`Some(Some(receipt))` sets a [`SingleUseCommitReceipt`]; `None` keeps the `MultiUseInMemory` default `None`).
    pub piece_group_key_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
    /// Optional replacement `initialization_vector_commit_receipt` (`Some(Some(receipt))` sets a [`SingleUseCommitReceipt`]; `None` keeps the `MultiUseDeployment` default `None`).
    pub initialization_vector_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds a valid [`CipherOutput`] coordinated with [`build_cipher_port_params`] and [`build_cipher_input`] (`Ciphertext` output slice with `None` single-use commit artifacts by default).
#[must_use]
pub fn build_cipher_output(overrides: CipherOutputOverrides) -> CipherOutput {
    let counter_layout =
        default_counter_layout_for_suite(CipherIdentifier::Aes256Ctr.suite_payload_cipher());
    let deployment_id = build_shared_deployment_id();
    let group_index = build_shared_group_index();
    let geometry = build_shared_piece_geometry(counter_layout);
    let payload_iv = build_shared_payload_cipher_iv(counter_layout);
    CipherOutput {
        output_slice: overrides.output_slice.unwrap_or_else(|| {
            build_shared_aligned_slice_product(
                CipherSlicePayloadKind::Ciphertext,
                deployment_id,
                geometry,
                payload_iv,
                group_index,
                DEFAULT_PORT_CIPHERTEXT_SLICE_BYTE,
            )
        }),
        committed_cipher_iv: overrides.committed_cipher_iv.unwrap_or(None),
        piece_group_key_commit_receipt: overrides.piece_group_key_commit_receipt.unwrap_or(None),
        initialization_vector_commit_receipt: overrides
            .initialization_vector_commit_receipt
            .unwrap_or(None),
    }
}
