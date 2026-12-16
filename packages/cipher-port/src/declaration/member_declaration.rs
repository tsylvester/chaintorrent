//! Static `CipherMemberDeclaration` constructor invariant enforcement, canonical `Aes256Ctr` declaration, and slot-admission predicates (`CR-01`).

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, CounterLayout, ExtentWireWidth,
    PieceGeometryForm,
};

use super::interface::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_96_32_MAX_COUNTER_VALUE,
    CIPHER_BLOCK_BYTES, CipherCrashRepetitionBehavior, CipherCrossSlotRelation,
    CipherDeclarationError, CipherDeclarationInvariantViolation, CipherEffectPosture,
    CipherIdentifier, CipherInheritedProperty, CipherInnerSelectionPolicy, CipherInputSlot,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeySlotFormDescriptor,
    CipherMemberDeclaration, CipherMemberDeclarationConstructorParams,
    CipherMemberDeclarationTryNewReturn, CipherOperation, CipherOutputInheritanceRule,
    CipherOutputSlot, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES, MIN_CIPHER_SLICE_BYTES,
};

fn canonical_required_cross_slot_relations() -> BTreeSet<CipherCrossSlotRelation> {
    CipherCrossSlotRelation::ALL.into_iter().collect()
}

fn canonical_output_inheritance_rules() -> BTreeSet<CipherOutputInheritanceRule> {
    BTreeSet::from([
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
    ])
}

/// Constructs the canonical validated static [`CipherMemberDeclaration`] for [`CipherIdentifier::Aes256Ctr`].
pub(super) fn canonical_aes_256_ctr_declaration() -> CipherMemberDeclaration {
    CipherMemberDeclaration {
        identifier: CipherIdentifier::Aes256Ctr,
        suite_payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
        key_byte_length: AES_256_KEY_BYTES,
        block_byte_length: CIPHER_BLOCK_BYTES,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        max_blocks: AES_CTR_64_64_MAX_BLOCKS,
        max_counter_value: AES_CTR_64_64_MAX_COUNTER_VALUE,
        max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        max_slice_payload_bytes: MAX_CIPHER_SLICE_BYTES,
        accepted_piece_geometry_forms: BTreeSet::from([
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
        ]),
        accepted_iv_forms: BTreeSet::from([CipherIvFormDescriptor::SixtyFourBit]),
        accepted_encrypt_iv_slot_forms: BTreeSet::from([
            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        ]),
        accepted_decrypt_iv_slot_forms: BTreeSet::from([
            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
        ]),
        accepted_key_slot_forms: BTreeSet::from([
            CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        ]),
        accepted_encrypt_input_slice_forms: BTreeSet::from([
            CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        ]),
        accepted_decrypt_input_slice_forms: BTreeSet::from([
            CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        ]),
        required_cross_slot_relations: canonical_required_cross_slot_relations(),
        output_inheritance_rules: canonical_output_inheritance_rules(),
        inner_selection_policy: CipherInnerSelectionPolicy::None,
        effect_posture: CipherEffectPosture::PureInProcessTransform,
        crash_repetition_behavior:
            CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation,
        can_raise_post_admission_refusal: true,
    }
}

impl CipherMemberDeclaration {
    /// Validates every static layout, counter-ceiling, slot-form, operation IV-custody, relation, inheritance, and pure-transform invariant.
    pub fn try_new(
        params: CipherMemberDeclarationConstructorParams,
    ) -> CipherMemberDeclarationTryNewReturn {
        let invalid = |reason| CipherDeclarationError::InvalidMemberDeclaration { reason };
        if params.suite_payload_cipher != params.identifier.suite_payload_cipher() {
            return Err(invalid(
                CipherDeclarationInvariantViolation::SuiteCipherMismatch,
            ));
        }
        if params.key_byte_length != AES_256_KEY_BYTES {
            return Err(invalid(
                CipherDeclarationInvariantViolation::KeyLengthMismatch,
            ));
        }
        if params.block_byte_length != CIPHER_BLOCK_BYTES {
            return Err(invalid(
                CipherDeclarationInvariantViolation::BlockLengthMismatch,
            ));
        }
        if params.max_blocks != params.counter_layout.max_blocks() {
            return Err(invalid(
                CipherDeclarationInvariantViolation::MaxBlocksMismatch,
            ));
        }
        let expected_max_counter = match params.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_64_MAX_COUNTER_VALUE,
            CounterLayout::NinetySixIvThirtyTwo => u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE),
        };
        if params.max_counter_value != expected_max_counter {
            return Err(invalid(
                CipherDeclarationInvariantViolation::MaxCounterMismatch,
            ));
        }
        if params.max_addressable_bytes != params.counter_layout.max_addressable_bytes() {
            return Err(invalid(
                CipherDeclarationInvariantViolation::MaxAddressableBytesMismatch,
            ));
        }
        if !(CIPHER_BLOCK_BYTES..=MAX_CIPHER_SLICE_BYTES).contains(&params.max_slice_payload_bytes)
        {
            return Err(invalid(
                CipherDeclarationInvariantViolation::SliceCeilingOutOfBounds,
            ));
        }
        if params.accepted_piece_geometry_forms.is_empty()
            || params.accepted_iv_forms.is_empty()
            || params.accepted_encrypt_iv_slot_forms.is_empty()
            || params.accepted_decrypt_iv_slot_forms.is_empty()
            || params.accepted_key_slot_forms.is_empty()
            || params.accepted_encrypt_input_slice_forms.is_empty()
            || params.accepted_decrypt_input_slice_forms.is_empty()
        {
            return Err(invalid(
                CipherDeclarationInvariantViolation::EmptyAcceptedForms,
            ));
        }
        let layout = params.counter_layout;
        let layout_mismatch = params
            .accepted_piece_geometry_forms
            .iter()
            .any(|f| f.counter_layout() != layout)
            || params
                .accepted_iv_forms
                .iter()
                .any(|f| f.counter_layout() != layout)
            || params
                .accepted_encrypt_iv_slot_forms
                .iter()
                .any(|f| f.counter_layout() != layout)
            || params
                .accepted_decrypt_iv_slot_forms
                .iter()
                .any(|f| f.counter_layout() != layout)
            || params
                .accepted_key_slot_forms
                .iter()
                .any(|f| f.counter_layout() != layout)
            || params.accepted_encrypt_input_slice_forms.iter().any(|f| {
                f.counter_layout() != layout
                    || f.payload_kind() != CipherOperation::Encrypt.input_slice_kind()
            })
            || params.accepted_decrypt_input_slice_forms.iter().any(|f| {
                f.counter_layout() != layout
                    || f.payload_kind() != CipherOperation::Decrypt.input_slice_kind()
            });
        if layout_mismatch {
            return Err(invalid(
                CipherDeclarationInvariantViolation::AcceptedFormLayoutMismatch,
            ));
        }
        let iv_custody_invalid = params
            .accepted_encrypt_iv_slot_forms
            .iter()
            .any(|f| !CipherOperation::Encrypt.admits_iv_custody_mode(f.custody_mode()))
            || params
                .accepted_decrypt_iv_slot_forms
                .iter()
                .any(|f| !CipherOperation::Decrypt.admits_iv_custody_mode(f.custody_mode()));
        if iv_custody_invalid {
            return Err(invalid(
                CipherDeclarationInvariantViolation::InvalidOperationIvCustodyAdmission,
            ));
        }
        if params.required_cross_slot_relations != canonical_required_cross_slot_relations() {
            return Err(invalid(
                CipherDeclarationInvariantViolation::MissingRequiredCrossSlotRelation,
            ));
        }
        if params.output_inheritance_rules != canonical_output_inheritance_rules() {
            return Err(invalid(
                CipherDeclarationInvariantViolation::MissingRequiredOutputInheritance,
            ));
        }
        if params.effect_posture.performs_irreversible_effect()
            || !params.can_raise_post_admission_refusal
        {
            return Err(invalid(
                CipherDeclarationInvariantViolation::InconsistentEffectPosture,
            ));
        }
        Ok(Self {
            identifier: params.identifier,
            suite_payload_cipher: params.suite_payload_cipher,
            key_byte_length: params.key_byte_length,
            block_byte_length: params.block_byte_length,
            counter_layout: params.counter_layout,
            max_blocks: params.max_blocks,
            max_counter_value: params.max_counter_value,
            max_addressable_bytes: params.max_addressable_bytes,
            max_slice_payload_bytes: params.max_slice_payload_bytes,
            accepted_piece_geometry_forms: params.accepted_piece_geometry_forms,
            accepted_iv_forms: params.accepted_iv_forms,
            accepted_encrypt_iv_slot_forms: params.accepted_encrypt_iv_slot_forms,
            accepted_decrypt_iv_slot_forms: params.accepted_decrypt_iv_slot_forms,
            accepted_key_slot_forms: params.accepted_key_slot_forms,
            accepted_encrypt_input_slice_forms: params.accepted_encrypt_input_slice_forms,
            accepted_decrypt_input_slice_forms: params.accepted_decrypt_input_slice_forms,
            required_cross_slot_relations: params.required_cross_slot_relations,
            output_inheritance_rules: params.output_inheritance_rules,
            inner_selection_policy: params.inner_selection_policy,
            effect_posture: params.effect_posture,
            crash_repetition_behavior: params.crash_repetition_behavior,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
        })
    }

    /// Returns the declared [`CipherIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> CipherIdentifier {
        self.identifier
    }

    /// Returns the compatibility-suite [`SuitePayloadCipherIdentifier`].
    #[must_use]
    pub const fn suite_payload_cipher(&self) -> SuitePayloadCipherIdentifier {
        self.suite_payload_cipher
    }

    /// Returns the symmetric key byte width (`32`).
    #[must_use]
    pub const fn key_byte_length(&self) -> usize {
        self.key_byte_length
    }

    /// Returns the cipher block byte width (`16`).
    #[must_use]
    pub const fn block_byte_length(&self) -> u32 {
        self.block_byte_length
    }

    /// Returns the governing [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the maximum non-wrapping `16`-byte block count (`2^64` on `64/64`).
    #[must_use]
    pub const fn max_blocks(&self) -> u128 {
        self.max_blocks
    }

    /// Returns the highest valid block counter value (`u64::MAX` on `64/64`).
    #[must_use]
    pub const fn max_counter_value(&self) -> u64 {
        self.max_counter_value
    }

    /// Returns the maximum non-wrapping addressable byte extent (`2^68` on `64/64`).
    #[must_use]
    pub const fn max_addressable_bytes(&self) -> u128 {
        self.max_addressable_bytes
    }

    /// Returns the per-call slice payload byte ceiling (`<= 4 MiB`).
    #[must_use]
    pub const fn max_slice_payload_bytes(&self) -> u32 {
        self.max_slice_payload_bytes
    }

    /// Borrows the accepted [`PieceGeometryForm`] set on [`CipherInputSlot::PieceGeometry`].
    #[must_use]
    pub const fn accepted_piece_geometry_forms(&self) -> &BTreeSet<PieceGeometryForm> {
        &self.accepted_piece_geometry_forms
    }

    /// Borrows the accepted [`CipherIvFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_iv_forms(&self) -> &BTreeSet<CipherIvFormDescriptor> {
        &self.accepted_iv_forms
    }

    /// Borrows the accepted [`CipherIvSlotFormDescriptor`] set under [`CipherOperation::Encrypt`].
    #[must_use]
    pub const fn accepted_encrypt_iv_slot_forms(&self) -> &BTreeSet<CipherIvSlotFormDescriptor> {
        &self.accepted_encrypt_iv_slot_forms
    }

    /// Borrows the accepted [`CipherIvSlotFormDescriptor`] set under [`CipherOperation::Decrypt`].
    #[must_use]
    pub const fn accepted_decrypt_iv_slot_forms(&self) -> &BTreeSet<CipherIvSlotFormDescriptor> {
        &self.accepted_decrypt_iv_slot_forms
    }

    /// Borrows the accepted [`CipherIvSlotFormDescriptor`] set for `operation`.
    #[must_use]
    pub const fn accepted_iv_slot_forms_for_operation(
        &self,
        operation: CipherOperation,
    ) -> &BTreeSet<CipherIvSlotFormDescriptor> {
        match operation {
            CipherOperation::Encrypt => &self.accepted_encrypt_iv_slot_forms,
            CipherOperation::Decrypt => &self.accepted_decrypt_iv_slot_forms,
        }
    }

    /// Borrows the accepted [`CipherKeySlotFormDescriptor`] set on [`CipherInputSlot::PieceGroupKey`].
    #[must_use]
    pub const fn accepted_key_slot_forms(&self) -> &BTreeSet<CipherKeySlotFormDescriptor> {
        &self.accepted_key_slot_forms
    }

    /// Borrows the accepted [`CipherSliceFormDescriptor`] set under [`CipherOperation::Encrypt`].
    #[must_use]
    pub const fn accepted_encrypt_input_slice_forms(&self) -> &BTreeSet<CipherSliceFormDescriptor> {
        &self.accepted_encrypt_input_slice_forms
    }

    /// Borrows the accepted [`CipherSliceFormDescriptor`] set under [`CipherOperation::Decrypt`].
    #[must_use]
    pub const fn accepted_decrypt_input_slice_forms(&self) -> &BTreeSet<CipherSliceFormDescriptor> {
        &self.accepted_decrypt_input_slice_forms
    }

    /// Borrows the accepted input [`CipherSliceFormDescriptor`] set for `operation`.
    #[must_use]
    pub const fn accepted_input_slice_forms_for_operation(
        &self,
        operation: CipherOperation,
    ) -> &BTreeSet<CipherSliceFormDescriptor> {
        match operation {
            CipherOperation::Encrypt => &self.accepted_encrypt_input_slice_forms,
            CipherOperation::Decrypt => &self.accepted_decrypt_input_slice_forms,
        }
    }

    /// Borrows the required [`CipherCrossSlotRelation`] set.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<CipherCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Borrows the declared [`CipherOutputInheritanceRule`] set.
    #[must_use]
    pub const fn output_inheritance_rules(&self) -> &BTreeSet<CipherOutputInheritanceRule> {
        &self.output_inheritance_rules
    }

    /// Returns the fixed [`CipherInnerSelectionPolicy`].
    #[must_use]
    pub const fn inner_selection_policy(&self) -> CipherInnerSelectionPolicy {
        self.inner_selection_policy
    }

    /// Returns the declared [`CipherEffectPosture`].
    #[must_use]
    pub const fn effect_posture(&self) -> CipherEffectPosture {
        self.effect_posture
    }

    /// Returns the declared [`CipherCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition_behavior(&self) -> CipherCrashRepetitionBehavior {
        self.crash_repetition_behavior
    }

    /// Returns whether post-admission runtime refusals can occur (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns `true` when `counter_layout` matches this member's declared layout.
    #[must_use]
    pub fn admits_counter_layout(&self, counter_layout: CounterLayout) -> bool {
        self.counter_layout == counter_layout
    }

    /// Returns `true` when `form` belongs to `accepted_piece_geometry_forms`.
    #[must_use]
    pub fn admits_piece_geometry_form(&self, form: PieceGeometryForm) -> bool {
        self.accepted_piece_geometry_forms.contains(&form)
    }

    /// Returns `true` when `form` belongs to `accepted_iv_forms`.
    #[must_use]
    pub fn admits_iv_form(&self, form: CipherIvFormDescriptor) -> bool {
        self.accepted_iv_forms.contains(&form)
    }

    /// Returns `true` when `form` belongs to the accepted IV slot forms for `operation`.
    #[must_use]
    pub fn admits_iv_slot_form(
        &self,
        operation: CipherOperation,
        form: CipherIvSlotFormDescriptor,
    ) -> bool {
        self.accepted_iv_slot_forms_for_operation(operation)
            .contains(&form)
    }

    /// Returns `true` when `form` belongs to `accepted_key_slot_forms`.
    #[must_use]
    pub fn admits_key_slot_form(&self, form: CipherKeySlotFormDescriptor) -> bool {
        self.accepted_key_slot_forms.contains(&form)
    }

    /// Returns `true` when `form` belongs to the accepted input slice forms for `operation`.
    #[must_use]
    pub fn admits_input_slice_form(
        &self,
        operation: CipherOperation,
        form: CipherSliceFormDescriptor,
    ) -> bool {
        self.accepted_input_slice_forms_for_operation(operation)
            .contains(&form)
    }

    /// Returns `true` when `slice_byte_length` lies in `MIN_CIPHER_SLICE_BYTES..=self.max_slice_payload_bytes`.
    #[must_use]
    pub const fn admits_slice_payload_byte_length(&self, slice_byte_length: u32) -> bool {
        slice_byte_length >= MIN_CIPHER_SLICE_BYTES
            && slice_byte_length <= self.max_slice_payload_bytes
    }
}
