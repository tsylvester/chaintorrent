//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for counter blocks, counter windows, plan parameters, member declarations, and keyed-digest parameters.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIv, PayloadCipherIvOverrides,
    SuitePayloadCipherIdentifier, build_payload_cipher_iv,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, GroupIndex,
    GroupIndexConstructorParamsOverrides, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    PieceGeometryForm, build_addressable_extent, build_group_index, build_piece_geometry,
};

use super::interface::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_96_32_MAX_COUNTER_VALUE,
    CIPHER_BLOCK_BYTES, CipherCounterBlock, CipherCounterBlockConstructorParams,
    CipherCounterWindow, CipherCrashRepetitionBehavior, CipherCrossSlotRelation,
    CipherEffectPosture, CipherIdentifier, CipherInheritedProperty, CipherInnerSelectionPolicy,
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherMemberDeclaration,
    CipherMemberDeclarationConstructorParams, CipherOperation, CipherOutputInheritanceRule,
    CipherOutputSlot, CipherPlanParams, CipherPublicKeyedDigestParams,
    CipherSingleUseKeyedDigestParams, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES,
    ResolveCipherCounterWindowParams,
};

pub use super::mock_conformance::run_cipher_declaration_form_conformance;
pub use super::mock_malformed::{
    arb_malformed_cipher_iv_product, arb_malformed_cipher_slice_product,
    arb_malformed_single_use_cipher_iv_product,
};
pub use super::mock_products::{
    CipherDeclarationConformanceDepsOverrides, CipherDeclarationConformanceParamsOverrides,
    CipherDeclarationConformancePayloadOverrides,
    CipherDeclarationConformanceSuccessReturnOverrides, CipherDeclarationRegressionCaseOverrides,
    CipherIvProductConstructorParamsOverrides, CipherIvReceiptParamsOverrides,
    CipherIvViewOverrides, CipherSliceProductConstructorParamsOverrides,
    CipherSliceReceiptParamsOverrides, CipherSliceViewOverrides,
    RelatedCipherWindowAndSliceSampleOverrides, SingleUseCipherIvCommitErrorOverrides,
    SingleUseCipherIvCommitOutcomeOverrides, SingleUseCipherIvProductConstructorParamsOverrides,
    build_cipher_declaration_conformance_deps, build_cipher_declaration_conformance_params,
    build_cipher_declaration_conformance_payload,
    build_cipher_declaration_conformance_success_return, build_cipher_declaration_regression_case,
    build_cipher_iv_product, build_cipher_iv_product_constructor_params,
    build_cipher_iv_receipt_params, build_cipher_iv_view, build_cipher_slice_product,
    build_cipher_slice_product_constructor_params, build_cipher_slice_receipt_params,
    build_cipher_slice_view, build_related_cipher_window_and_slice_sample,
    build_single_use_cipher_iv_commit_error, build_single_use_cipher_iv_commit_outcome,
    build_single_use_cipher_iv_product, build_single_use_cipher_iv_product_constructor_params,
    mock_run_cipher_declaration_form_conformance,
};
pub use super::mock_proptest::{
    arb_cipher_iv_product, arb_cipher_iv_product_for_form, arb_cipher_slice_product,
    arb_cipher_slice_product_for_form, arb_related_cipher_window_and_slice_sample,
    arb_single_use_cipher_iv_product, arb_single_use_cipher_iv_product_for_form,
};

pub(super) const DEFAULT_CIPHER_IV_BYTE: u8 = 0x5C;
pub(super) const DEFAULT_SLICE_PAYLOAD_BYTE: u8 = 0xA3;
pub(super) const DEFAULT_SLICE_PAYLOAD_BYTES: u32 = CIPHER_BLOCK_BYTES * 2;

pub(super) fn build_iv_for_layout(counter_layout: CounterLayout, fill: u8) -> PayloadCipherIv {
    let width = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(counter_layout),
        bytes: Some(vec![fill.max(1); width]),
    })
}

/// Optional field overrides for [`build_cipher_counter_block_constructor_params`] and [`build_cipher_counter_block`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherCounterBlockConstructorParamsOverrides {
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement `block_counter`.
    pub block_counter: Option<u64>,
}

/// Builds valid [`CipherCounterBlockConstructorParams`] (`SixtyFourIvSixtyFour`, block counter `0` by default).
pub fn build_cipher_counter_block_constructor_params(
    overrides: CipherCounterBlockConstructorParamsOverrides,
) -> CipherCounterBlockConstructorParams {
    CipherCounterBlockConstructorParams {
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            build_iv_for_layout(CounterLayout::SixtyFourIvSixtyFour, DEFAULT_CIPHER_IV_BYTE)
        }),
        block_counter: overrides.block_counter.unwrap_or(0),
    }
}

/// Builds a real [`CipherCounterBlock`] via [`CipherCounterBlock::try_new`].
pub fn build_cipher_counter_block(
    overrides: CipherCounterBlockConstructorParamsOverrides,
) -> CipherCounterBlock {
    CipherCounterBlock::try_new(build_cipher_counter_block_constructor_params(overrides))
        .expect("built CipherCounterBlockConstructorParams satisfy CipherCounterBlock invariants")
}

/// Optional field overrides for [`build_resolve_cipher_counter_window_params`] (omitting handed `geometry`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolveCipherCounterWindowParamsOverrides {
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement [`GroupIndex`].
    pub group_index: Option<GroupIndex>,
    /// Optional replacement `16`-byte-aligned `group_byte_offset`.
    pub group_byte_offset: Option<u32>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
}

/// Builds [`ResolveCipherCounterWindowParams`] taking handed `&PieceGeometry` ahead of `overrides`.
pub fn build_resolve_cipher_counter_window_params<'a>(
    geometry: &'a PieceGeometry,
    overrides: ResolveCipherCounterWindowParamsOverrides,
) -> ResolveCipherCounterWindowParams<'a> {
    let default_len = if geometry.addressable_extent().total_bytes() > 0 {
        let total = geometry.addressable_extent().total_bytes();
        let group_cap = u128::from(geometry.piece_group_size().bytes());
        let first_group_len = u32::try_from(total.min(group_cap)).unwrap_or(CIPHER_BLOCK_BYTES);
        DEFAULT_SLICE_PAYLOAD_BYTES.min(first_group_len).max(1)
    } else {
        DEFAULT_SLICE_PAYLOAD_BYTES
    };
    ResolveCipherCounterWindowParams {
        geometry,
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            build_iv_for_layout(geometry.counter_layout(), DEFAULT_CIPHER_IV_BYTE)
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        group_byte_offset: overrides.group_byte_offset.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(default_len),
    }
}

/// Optional field overrides for [`build_cipher_counter_window`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherCounterWindowOverrides {
    /// Optional replacement [`PieceGeometry`] against which the window is resolved.
    pub geometry: Option<PieceGeometry>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement [`GroupIndex`].
    pub group_index: Option<GroupIndex>,
    /// Optional replacement `16`-byte-aligned `group_byte_offset`.
    pub group_byte_offset: Option<u32>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
}

/// Builds a real [`CipherCounterWindow`] via [`CipherCounterWindow::resolve`].
pub fn build_cipher_counter_window(overrides: CipherCounterWindowOverrides) -> CipherCounterWindow {
    let inferred_layout = overrides
        .geometry
        .map(|g| g.counter_layout())
        .or_else(|| {
            overrides
                .initialization_vector
                .map(|iv| iv.counter_layout())
        })
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    let geometry = overrides.geometry.unwrap_or_else(|| {
        build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: None,
            piece_group_size: None,
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(inferred_layout),
                    total_bytes: None,
                },
            )),
        })
    });
    let params = build_resolve_cipher_counter_window_params(
        &geometry,
        ResolveCipherCounterWindowParamsOverrides {
            initialization_vector: overrides.initialization_vector,
            group_index: overrides.group_index,
            group_byte_offset: overrides.group_byte_offset,
            slice_byte_length: overrides.slice_byte_length,
        },
    );
    CipherCounterWindow::resolve(params)
        .expect("built ResolveCipherCounterWindowParams satisfy CipherCounterWindow invariants")
}

/// Optional field overrides for [`build_cipher_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherPlanParamsOverrides {
    /// Optional replacement [`CipherOperation`].
    pub operation: Option<CipherOperation>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement [`CipherIvCustodyMode`].
    pub iv_custody_mode: Option<CipherIvCustodyMode>,
    /// Optional replacement [`CipherKeyCustodyMode`].
    pub key_custody_mode: Option<CipherKeyCustodyMode>,
}

/// Builds valid [`CipherPlanParams`] (`Encrypt`, `SixtyFourIvSixtyFour`, `MultiUseDeployment`, `MultiUseInMemory` by default).
pub fn build_cipher_plan_params(overrides: CipherPlanParamsOverrides) -> CipherPlanParams {
    CipherPlanParams {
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
    }
}

/// Optional field overrides for [`build_cipher_output_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherOutputInheritanceRuleOverrides {
    /// Optional replacement [`CipherOutputSlot`].
    pub output_slot: Option<CipherOutputSlot>,
    /// Optional replacement [`CipherInheritedProperty`].
    pub property: Option<CipherInheritedProperty>,
    /// Optional replacement [`CipherInputSlot`].
    pub source_input_slot: Option<CipherInputSlot>,
}

/// Builds a [`CipherOutputInheritanceRule`] (`OutputSlice` inheriting `CounterLayout` from `InputSlice` by default).
pub fn build_cipher_output_inheritance_rule(
    overrides: CipherOutputInheritanceRuleOverrides,
) -> CipherOutputInheritanceRule {
    CipherOutputInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(CipherOutputSlot::OutputSlice),
        property: overrides
            .property
            .unwrap_or(CipherInheritedProperty::CounterLayout),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(CipherInputSlot::InputSlice),
    }
}

/// Optional field overrides for [`build_cipher_member_declaration_constructor_params`] and [`build_cipher_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub identifier: Option<CipherIdentifier>,
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub suite_payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement `key_byte_length`.
    pub key_byte_length: Option<usize>,
    /// Optional replacement `block_byte_length`.
    pub block_byte_length: Option<u32>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement `max_blocks`.
    pub max_blocks: Option<u128>,
    /// Optional replacement `max_counter_value`.
    pub max_counter_value: Option<u64>,
    /// Optional replacement `max_addressable_bytes`.
    pub max_addressable_bytes: Option<u128>,
    /// Optional replacement `max_slice_payload_bytes`.
    pub max_slice_payload_bytes: Option<u32>,
    /// Optional replacement accepted [`PieceGeometryForm`] set.
    pub accepted_piece_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement accepted [`CipherIvFormDescriptor`] set.
    pub accepted_iv_forms: Option<BTreeSet<CipherIvFormDescriptor>>,
    /// Optional replacement accepted `Encrypt` [`CipherIvSlotFormDescriptor`] set.
    pub accepted_encrypt_iv_slot_forms: Option<BTreeSet<CipherIvSlotFormDescriptor>>,
    /// Optional replacement accepted `Decrypt` [`CipherIvSlotFormDescriptor`] set.
    pub accepted_decrypt_iv_slot_forms: Option<BTreeSet<CipherIvSlotFormDescriptor>>,
    /// Optional replacement accepted [`CipherKeySlotFormDescriptor`] set.
    pub accepted_key_slot_forms: Option<BTreeSet<CipherKeySlotFormDescriptor>>,
    /// Optional replacement accepted `Encrypt` [`CipherSliceFormDescriptor`] set.
    pub accepted_encrypt_input_slice_forms: Option<BTreeSet<CipherSliceFormDescriptor>>,
    /// Optional replacement accepted `Decrypt` [`CipherSliceFormDescriptor`] set.
    pub accepted_decrypt_input_slice_forms: Option<BTreeSet<CipherSliceFormDescriptor>>,
    /// Optional replacement required [`CipherCrossSlotRelation`] set.
    pub required_cross_slot_relations: Option<BTreeSet<CipherCrossSlotRelation>>,
    /// Optional replacement [`CipherOutputInheritanceRule`] set.
    pub output_inheritance_rules: Option<BTreeSet<CipherOutputInheritanceRule>>,
    /// Optional replacement [`CipherInnerSelectionPolicy`].
    pub inner_selection_policy: Option<CipherInnerSelectionPolicy>,
    /// Optional replacement [`CipherEffectPosture`].
    pub effect_posture: Option<CipherEffectPosture>,
    /// Optional replacement [`CipherCrashRepetitionBehavior`].
    pub crash_repetition_behavior: Option<CipherCrashRepetitionBehavior>,
    /// Optional replacement `can_raise_post_admission_refusal`.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds valid [`CipherMemberDeclarationConstructorParams`] aligned with `counter_layout` (`SixtyFourIvSixtyFour` `Aes256Ctr` by default).
pub fn build_cipher_member_declaration_constructor_params(
    overrides: CipherMemberDeclarationConstructorParamsOverrides,
) -> CipherMemberDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(CipherIdentifier::Aes256Ctr);
    let counter_layout = overrides
        .counter_layout
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    let default_max_counter = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_64_MAX_COUNTER_VALUE,
        CounterLayout::NinetySixIvThirtyTwo => u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE),
    };
    let iv_form = CipherIvFormDescriptor::from_counter_layout(counter_layout);
    let default_geometry_forms: BTreeSet<PieceGeometryForm> = PieceGeometryForm::ALL
        .into_iter()
        .filter(|form| form.counter_layout() == counter_layout)
        .collect();
    let default_iv_forms = BTreeSet::from([iv_form]);
    let default_encrypt_iv_slot_forms = BTreeSet::from([
        CipherIvSlotFormDescriptor::resolve(CipherIvCustodyMode::MultiUseDeployment, iv_form),
        CipherIvSlotFormDescriptor::resolve(CipherIvCustodyMode::SingleUseAllocation, iv_form),
    ]);
    let default_decrypt_iv_slot_forms = BTreeSet::from([CipherIvSlotFormDescriptor::resolve(
        CipherIvCustodyMode::MultiUseDeployment,
        iv_form,
    )]);
    let default_key_slot_forms: BTreeSet<CipherKeySlotFormDescriptor> =
        CipherKeySlotFormDescriptor::ALL
            .into_iter()
            .filter(|form| form.counter_layout() == counter_layout)
            .collect();
    let default_encrypt_slice_forms = BTreeSet::from([CipherSliceFormDescriptor::resolve(
        CipherOperation::Encrypt.input_slice_kind(),
        counter_layout,
    )]);
    let default_decrypt_slice_forms = BTreeSet::from([CipherSliceFormDescriptor::resolve(
        CipherOperation::Decrypt.input_slice_kind(),
        counter_layout,
    )]);
    let default_relations: BTreeSet<CipherCrossSlotRelation> =
        CipherCrossSlotRelation::ALL.into_iter().collect();
    let default_inheritance = BTreeSet::from([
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
        CipherOutputInheritanceRule {
            output_slot: CipherOutputSlot::CommittedInitializationVector,
            property: CipherInheritedProperty::CounterLayout,
            source_input_slot: CipherInputSlot::InitializationVector,
        },
        CipherOutputInheritanceRule {
            output_slot: CipherOutputSlot::CommittedInitializationVector,
            property: CipherInheritedProperty::DeploymentIdentity,
            source_input_slot: CipherInputSlot::InitializationVector,
        },
    ]);
    CipherMemberDeclarationConstructorParams {
        identifier,
        suite_payload_cipher: overrides
            .suite_payload_cipher
            .unwrap_or_else(|| identifier.suite_payload_cipher()),
        key_byte_length: overrides.key_byte_length.unwrap_or(AES_256_KEY_BYTES),
        block_byte_length: overrides.block_byte_length.unwrap_or(CIPHER_BLOCK_BYTES),
        counter_layout,
        max_blocks: overrides
            .max_blocks
            .unwrap_or_else(|| counter_layout.max_blocks()),
        max_counter_value: overrides.max_counter_value.unwrap_or(default_max_counter),
        max_addressable_bytes: overrides
            .max_addressable_bytes
            .unwrap_or_else(|| counter_layout.max_addressable_bytes()),
        max_slice_payload_bytes: overrides
            .max_slice_payload_bytes
            .unwrap_or(MAX_CIPHER_SLICE_BYTES),
        accepted_piece_geometry_forms: overrides
            .accepted_piece_geometry_forms
            .unwrap_or(default_geometry_forms),
        accepted_iv_forms: overrides.accepted_iv_forms.unwrap_or(default_iv_forms),
        accepted_encrypt_iv_slot_forms: overrides
            .accepted_encrypt_iv_slot_forms
            .unwrap_or(default_encrypt_iv_slot_forms),
        accepted_decrypt_iv_slot_forms: overrides
            .accepted_decrypt_iv_slot_forms
            .unwrap_or(default_decrypt_iv_slot_forms),
        accepted_key_slot_forms: overrides
            .accepted_key_slot_forms
            .unwrap_or(default_key_slot_forms),
        accepted_encrypt_input_slice_forms: overrides
            .accepted_encrypt_input_slice_forms
            .unwrap_or(default_encrypt_slice_forms),
        accepted_decrypt_input_slice_forms: overrides
            .accepted_decrypt_input_slice_forms
            .unwrap_or(default_decrypt_slice_forms),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or(default_relations),
        output_inheritance_rules: overrides
            .output_inheritance_rules
            .unwrap_or(default_inheritance),
        inner_selection_policy: overrides
            .inner_selection_policy
            .unwrap_or(CipherInnerSelectionPolicy::None),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(CipherEffectPosture::PureInProcessTransform),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Builds a real [`CipherMemberDeclaration`] via [`CipherMemberDeclaration::try_new`].
pub fn build_cipher_member_declaration(
    overrides: CipherMemberDeclarationConstructorParamsOverrides,
) -> CipherMemberDeclaration {
    CipherMemberDeclaration::try_new(build_cipher_member_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built CipherMemberDeclarationConstructorParams satisfy CipherMemberDeclaration invariants",
    )
}

/// Unit overrides struct for [`build_cipher_public_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherPublicKeyedDigestParamsOverrides;

/// Builds [`CipherPublicKeyedDigestParams`] taking handed `secret`, `digest_key`, and `context` borrows ahead of `overrides`.
pub fn build_cipher_public_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CipherPublicKeyedDigestParamsOverrides,
) -> CipherPublicKeyedDigestParams<'a> {
    CipherPublicKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Unit overrides struct for [`build_cipher_single_use_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherSingleUseKeyedDigestParamsOverrides;

/// Builds [`CipherSingleUseKeyedDigestParams`] taking handed `digest_key` and `context` borrows ahead of `overrides`.
pub fn build_cipher_single_use_keyed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CipherSingleUseKeyedDigestParamsOverrides,
) -> CipherSingleUseKeyedDigestParams<'a> {
    CipherSingleUseKeyedDigestParams {
        digest_key,
        context,
    }
}
