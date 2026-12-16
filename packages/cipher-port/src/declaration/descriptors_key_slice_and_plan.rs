//! `CipherKeySlotFormDescriptor`, `CipherSliceFormDescriptor`, and `CipherPlanParams` projections and boundary admissions (`CR-01`).

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::piece_geometry::CounterLayout;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    AES_256_KEY_BYTES, CipherDeclarationDomain, CipherDeclarationError, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherKeySlotFormDescriptorAdmissionReturn, CipherOperation,
    CipherPlanParams, CipherSliceFormDescriptor, CipherSliceFormDescriptorAdmissionReturn,
    CipherSlicePayloadKind, MAX_CIPHER_SLICE_BYTES,
};

impl CipherKeySlotFormDescriptor {
    /// Complete ordered array of all four closed [`CipherKeySlotFormDescriptor`] variants.
    pub const ALL: [Self; 4] = [
        Self::MultiUseSixtyFourIvSixtyFour,
        Self::SingleUseSixtyFourIvSixtyFour,
        Self::MultiUseNinetySixIvThirtyTwo,
        Self::SingleUseNinetySixIvThirtyTwo,
    ];

    /// Total canonical lowercase snake-case spelling (`"cipher_key_slot_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour => {
                "cipher_key_slot_multi_use_aes256_ctr_64_iv_64_block"
            }
            Self::SingleUseSixtyFourIvSixtyFour => {
                "cipher_key_slot_single_use_aes256_ctr_64_iv_64_block"
            }
            Self::MultiUseNinetySixIvThirtyTwo => {
                "cipher_key_slot_multi_use_aes256_ctr_96_iv_32_block"
            }
            Self::SingleUseNinetySixIvThirtyTwo => {
                "cipher_key_slot_single_use_aes256_ctr_96_iv_32_block"
            }
        }
    }

    /// Admits boundary text into its owning [`CipherKeySlotFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CipherKeySlotFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::KeySlotForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour => 1,
            Self::SingleUseSixtyFourIvSixtyFour => 2,
            Self::MultiUseNinetySixIvThirtyTwo => 3,
            Self::SingleUseNinetySixIvThirtyTwo => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherKeySlotFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherKeySlotFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::KeySlotForm,
            wire_code,
        )
    }

    /// Resolves `(custody_mode, key_form)` onto its closed [`CipherKeySlotFormDescriptor`].
    #[must_use]
    pub const fn resolve(
        custody_mode: CipherKeyCustodyMode,
        key_form: PieceGroupKeyFormDescriptor,
    ) -> Self {
        match (custody_mode, key_form) {
            (
                CipherKeyCustodyMode::MultiUseInMemory,
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            ) => Self::MultiUseSixtyFourIvSixtyFour,
            (
                CipherKeyCustodyMode::SingleUseMoveOnly,
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            ) => Self::SingleUseSixtyFourIvSixtyFour,
            (
                CipherKeyCustodyMode::MultiUseInMemory,
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            ) => Self::MultiUseNinetySixIvThirtyTwo,
            (
                CipherKeyCustodyMode::SingleUseMoveOnly,
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            ) => Self::SingleUseNinetySixIvThirtyTwo,
        }
    }

    /// Projects the [`CipherKeyCustodyMode`] declared by this slot form.
    #[must_use]
    pub const fn custody_mode(self) -> CipherKeyCustodyMode {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour | Self::MultiUseNinetySixIvThirtyTwo => {
                CipherKeyCustodyMode::MultiUseInMemory
            }
            Self::SingleUseSixtyFourIvSixtyFour | Self::SingleUseNinetySixIvThirtyTwo => {
                CipherKeyCustodyMode::SingleUseMoveOnly
            }
        }
    }

    /// Projects the underlying [`PieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn piece_group_key_form(self) -> PieceGroupKeyFormDescriptor {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour | Self::SingleUseSixtyFourIvSixtyFour => {
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
            }
            Self::MultiUseNinetySixIvThirtyTwo | Self::SingleUseNinetySixIvThirtyTwo => {
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
            }
        }
    }

    /// Projects the [`CounterLayout`] governed by this key-slot form.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        self.piece_group_key_form().counter_layout()
    }

    /// Returns the required secret material kind ([`SecretMaterialKind::PieceGroupKey`]).
    #[must_use]
    pub const fn secret_material_kind(self) -> SecretMaterialKind {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour
            | Self::SingleUseSixtyFourIvSixtyFour
            | Self::MultiUseNinetySixIvThirtyTwo
            | Self::SingleUseNinetySixIvThirtyTwo => SecretMaterialKind::PieceGroupKey,
        }
    }

    /// Returns the required secret custody class ([`SecretCustodyClass::MemoryOnly`]).
    #[must_use]
    pub const fn secret_custody_class(self) -> SecretCustodyClass {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour
            | Self::SingleUseSixtyFourIvSixtyFour
            | Self::MultiUseNinetySixIvThirtyTwo
            | Self::SingleUseNinetySixIvThirtyTwo => SecretCustodyClass::MemoryOnly,
        }
    }

    /// Returns the symmetric key width in bytes ([`AES_256_KEY_BYTES`] = `32`).
    #[must_use]
    pub const fn key_byte_length(self) -> usize {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour
            | Self::SingleUseSixtyFourIvSixtyFour
            | Self::MultiUseNinetySixIvThirtyTwo
            | Self::SingleUseNinetySixIvThirtyTwo => AES_256_KEY_BYTES,
        }
    }
}

impl TryFrom<&str> for CipherKeySlotFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherKeySlotFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherKeySlotFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherKeySlotFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherSliceFormDescriptor {
    /// Complete ordered array of all four closed [`CipherSliceFormDescriptor`] variants.
    pub const ALL: [Self; 4] = [
        Self::PlaintextSixtyFourIvSixtyFour,
        Self::PlaintextNinetySixIvThirtyTwo,
        Self::CiphertextSixtyFourIvSixtyFour,
        Self::CiphertextNinetySixIvThirtyTwo,
    ];

    /// Total canonical lowercase snake-case spelling (`"cipher_slice_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PlaintextSixtyFourIvSixtyFour => "cipher_slice_plaintext_aes_ctr_64_iv_64_block",
            Self::PlaintextNinetySixIvThirtyTwo => "cipher_slice_plaintext_aes_ctr_96_iv_32_block",
            Self::CiphertextSixtyFourIvSixtyFour => {
                "cipher_slice_ciphertext_aes_ctr_64_iv_64_block"
            }
            Self::CiphertextNinetySixIvThirtyTwo => {
                "cipher_slice_ciphertext_aes_ctr_96_iv_32_block"
            }
        }
    }

    /// Admits boundary text into its owning [`CipherSliceFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CipherSliceFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::SliceForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PlaintextSixtyFourIvSixtyFour => 1,
            Self::PlaintextNinetySixIvThirtyTwo => 2,
            Self::CiphertextSixtyFourIvSixtyFour => 3,
            Self::CiphertextNinetySixIvThirtyTwo => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherSliceFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherSliceFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::SliceForm,
            wire_code,
        )
    }

    /// Resolves `(payload_kind, counter_layout)` onto its closed [`CipherSliceFormDescriptor`].
    #[must_use]
    pub const fn resolve(
        payload_kind: CipherSlicePayloadKind,
        counter_layout: CounterLayout,
    ) -> Self {
        match (payload_kind, counter_layout) {
            (CipherSlicePayloadKind::Plaintext, CounterLayout::SixtyFourIvSixtyFour) => {
                Self::PlaintextSixtyFourIvSixtyFour
            }
            (CipherSlicePayloadKind::Plaintext, CounterLayout::NinetySixIvThirtyTwo) => {
                Self::PlaintextNinetySixIvThirtyTwo
            }
            (CipherSlicePayloadKind::Ciphertext, CounterLayout::SixtyFourIvSixtyFour) => {
                Self::CiphertextSixtyFourIvSixtyFour
            }
            (CipherSlicePayloadKind::Ciphertext, CounterLayout::NinetySixIvThirtyTwo) => {
                Self::CiphertextNinetySixIvThirtyTwo
            }
        }
    }

    /// Projects the [`CipherSlicePayloadKind`] (`Plaintext` vs `Ciphertext`).
    #[must_use]
    pub const fn payload_kind(self) -> CipherSlicePayloadKind {
        match self {
            Self::PlaintextSixtyFourIvSixtyFour | Self::PlaintextNinetySixIvThirtyTwo => {
                CipherSlicePayloadKind::Plaintext
            }
            Self::CiphertextSixtyFourIvSixtyFour | Self::CiphertextNinetySixIvThirtyTwo => {
                CipherSlicePayloadKind::Ciphertext
            }
        }
    }

    /// Projects the [`CounterLayout`] governed by this slice form.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        match self {
            Self::PlaintextSixtyFourIvSixtyFour | Self::CiphertextSixtyFourIvSixtyFour => {
                CounterLayout::SixtyFourIvSixtyFour
            }
            Self::PlaintextNinetySixIvThirtyTwo | Self::CiphertextNinetySixIvThirtyTwo => {
                CounterLayout::NinetySixIvThirtyTwo
            }
        }
    }

    /// Returns the inclusive slice payload byte ceiling ([`MAX_CIPHER_SLICE_BYTES`] = `4 MiB`).
    #[must_use]
    pub const fn max_slice_payload_bytes(self) -> u32 {
        match self {
            Self::PlaintextSixtyFourIvSixtyFour
            | Self::PlaintextNinetySixIvThirtyTwo
            | Self::CiphertextSixtyFourIvSixtyFour
            | Self::CiphertextNinetySixIvThirtyTwo => MAX_CIPHER_SLICE_BYTES,
        }
    }
}

impl TryFrom<&str> for CipherSliceFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherSliceFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherSliceFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherSliceFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherPlanParams {
    /// Returns whether `self.operation` admits `self.iv_custody_mode`.
    #[must_use]
    pub const fn admits_operation_iv_custody(self) -> bool {
        self.operation.admits_iv_custody_mode(self.iv_custody_mode)
    }

    /// Projects the expected [`CipherIvFormDescriptor`] from `self.counter_layout`.
    #[must_use]
    pub const fn expected_iv_form(self) -> CipherIvFormDescriptor {
        CipherIvFormDescriptor::from_counter_layout(self.counter_layout)
    }

    /// Projects the expected [`CipherIvSlotFormDescriptor`] from `self.iv_custody_mode` and `self.counter_layout`.
    #[must_use]
    pub const fn expected_iv_slot_form(self) -> CipherIvSlotFormDescriptor {
        CipherIvSlotFormDescriptor::resolve(self.iv_custody_mode, self.expected_iv_form())
    }

    /// Projects the expected [`SingleUseFormDescriptor`] on the IV slot (`Some` under `SingleUseAllocation`, `None` under `MultiUseDeployment`).
    #[must_use]
    pub const fn expected_iv_single_use_form(self) -> Option<SingleUseFormDescriptor> {
        self.expected_iv_slot_form().expected_single_use_form()
    }

    /// Projects the expected [`CipherKeySlotFormDescriptor`] from `self.key_custody_mode` and `self.counter_layout`.
    #[must_use]
    pub const fn expected_key_slot_form(self) -> CipherKeySlotFormDescriptor {
        CipherKeySlotFormDescriptor::resolve(
            self.key_custody_mode,
            PieceGroupKeyFormDescriptor::from_counter_layout(self.counter_layout),
        )
    }

    /// Projects the expected input [`CipherSliceFormDescriptor`] from `self.operation` and `self.counter_layout`.
    #[must_use]
    pub const fn expected_input_slice_form(self) -> CipherSliceFormDescriptor {
        CipherSliceFormDescriptor::resolve(self.operation.input_slice_kind(), self.counter_layout)
    }

    /// Projects the emitted output [`CipherSliceFormDescriptor`] from `self.operation` and `self.counter_layout`.
    #[must_use]
    pub const fn emitted_output_slice_form(self) -> CipherSliceFormDescriptor {
        CipherSliceFormDescriptor::resolve(self.operation.output_slice_kind(), self.counter_layout)
    }

    /// Projects the optional committed [`CipherIvFormDescriptor`] (`Some` solely on `Encrypt` with `SingleUseAllocation`).
    #[must_use]
    pub const fn emitted_committed_iv_form(self) -> Option<CipherIvFormDescriptor> {
        match (self.operation, self.iv_custody_mode) {
            (CipherOperation::Encrypt, CipherIvCustodyMode::SingleUseAllocation) => {
                Some(self.expected_iv_form())
            }
            (
                CipherOperation::Encrypt | CipherOperation::Decrypt,
                CipherIvCustodyMode::MultiUseDeployment,
            )
            | (CipherOperation::Decrypt, CipherIvCustodyMode::SingleUseAllocation) => None,
        }
    }
}
