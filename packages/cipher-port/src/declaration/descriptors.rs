//! Closed bounded initialization-vector form descriptors (`CipherIvFormDescriptor`, `CipherIvSlotFormDescriptor`) and boundary admissions (`CR-01`).

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES};
use protocol_products::piece_geometry::CounterLayout;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    CIPHER_IV_64_ENCODED_BYTES, CIPHER_IV_96_ENCODED_BYTES, CipherDeclarationDomain,
    CipherDeclarationError, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvFormDescriptorAdmissionReturn, CipherIvSlotFormDescriptor,
    CipherIvSlotFormDescriptorAdmissionReturn,
};

impl CipherIvFormDescriptor {
    /// Complete ordered array of both closed [`CipherIvFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::SixtyFourBit, Self::NinetySixBit];

    /// Total canonical lowercase snake-case spelling (`"cipher_iv_64_bit"` or `"cipher_iv_96_bit"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SixtyFourBit => "cipher_iv_64_bit",
            Self::NinetySixBit => "cipher_iv_96_bit",
        }
    }

    /// Admits boundary text into its owning [`CipherIvFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CipherIvFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::IvForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SixtyFourBit => 1,
            Self::NinetySixBit => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherIvFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherIvFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::IvForm,
            wire_code,
        )
    }

    /// Total mapping from [`CounterLayout`] onto [`CipherIvFormDescriptor`].
    #[must_use]
    pub const fn from_counter_layout(counter_layout: CounterLayout) -> Self {
        match counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => Self::SixtyFourBit,
            CounterLayout::NinetySixIvThirtyTwo => Self::NinetySixBit,
        }
    }

    /// Projects the [`CounterLayout`] governed by this IV form.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        match self {
            Self::SixtyFourBit => CounterLayout::SixtyFourIvSixtyFour,
            Self::NinetySixBit => CounterLayout::NinetySixIvThirtyTwo,
        }
    }

    /// Raw initialization-vector width in bytes (`8` or `12`).
    #[must_use]
    pub const fn iv_byte_length(self) -> usize {
        match self {
            Self::SixtyFourBit => AES_CTR_64_IV_BYTES,
            Self::NinetySixBit => AES_CTR_96_IV_BYTES,
        }
    }

    /// Exact `V1` canonical product encoding byte width (`75` or `79`).
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::SixtyFourBit => CIPHER_IV_64_ENCODED_BYTES,
            Self::NinetySixBit => CIPHER_IV_96_ENCODED_BYTES,
        }
    }

    /// Projects the [`SingleUseFormDescriptor`] wrapping [`super::SingleUseCipherIvProduct`] allocations of this form.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: self.encoded_byte_length(),
        }
    }
}

impl TryFrom<&str> for CipherIvFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherIvFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherIvFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherIvFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherIvSlotFormDescriptor {
    /// Complete ordered array of all four closed [`CipherIvSlotFormDescriptor`] variants.
    pub const ALL: [Self; 4] = [
        Self::MultiUseSixtyFourIvSixtyFour,
        Self::SingleUseSixtyFourIvSixtyFour,
        Self::MultiUseNinetySixIvThirtyTwo,
        Self::SingleUseNinetySixIvThirtyTwo,
    ];

    /// Total canonical lowercase snake-case spelling (`"cipher_iv_slot_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour => "cipher_iv_slot_multi_use_aes_ctr_64_iv_64_block",
            Self::SingleUseSixtyFourIvSixtyFour => {
                "cipher_iv_slot_single_use_aes_ctr_64_iv_64_block"
            }
            Self::MultiUseNinetySixIvThirtyTwo => "cipher_iv_slot_multi_use_aes_ctr_96_iv_32_block",
            Self::SingleUseNinetySixIvThirtyTwo => {
                "cipher_iv_slot_single_use_aes_ctr_96_iv_32_block"
            }
        }
    }

    /// Admits boundary text into its owning [`CipherIvSlotFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CipherIvSlotFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::IvSlotForm,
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

    /// Admits a boundary `u8` wire code into its owning [`CipherIvSlotFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherIvSlotFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::IvSlotForm,
            wire_code,
        )
    }

    /// Resolves `(custody_mode, iv_form)` onto its closed [`CipherIvSlotFormDescriptor`].
    #[must_use]
    pub const fn resolve(
        custody_mode: CipherIvCustodyMode,
        iv_form: CipherIvFormDescriptor,
    ) -> Self {
        match (custody_mode, iv_form) {
            (CipherIvCustodyMode::MultiUseDeployment, CipherIvFormDescriptor::SixtyFourBit) => {
                Self::MultiUseSixtyFourIvSixtyFour
            }
            (CipherIvCustodyMode::SingleUseAllocation, CipherIvFormDescriptor::SixtyFourBit) => {
                Self::SingleUseSixtyFourIvSixtyFour
            }
            (CipherIvCustodyMode::MultiUseDeployment, CipherIvFormDescriptor::NinetySixBit) => {
                Self::MultiUseNinetySixIvThirtyTwo
            }
            (CipherIvCustodyMode::SingleUseAllocation, CipherIvFormDescriptor::NinetySixBit) => {
                Self::SingleUseNinetySixIvThirtyTwo
            }
        }
    }

    /// Projects the [`CipherIvCustodyMode`] declared by this slot form.
    #[must_use]
    pub const fn custody_mode(self) -> CipherIvCustodyMode {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour | Self::MultiUseNinetySixIvThirtyTwo => {
                CipherIvCustodyMode::MultiUseDeployment
            }
            Self::SingleUseSixtyFourIvSixtyFour | Self::SingleUseNinetySixIvThirtyTwo => {
                CipherIvCustodyMode::SingleUseAllocation
            }
        }
    }

    /// Projects the [`CipherIvFormDescriptor`] carried in this slot.
    #[must_use]
    pub const fn iv_form(self) -> CipherIvFormDescriptor {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour | Self::SingleUseSixtyFourIvSixtyFour => {
                CipherIvFormDescriptor::SixtyFourBit
            }
            Self::MultiUseNinetySixIvThirtyTwo | Self::SingleUseNinetySixIvThirtyTwo => {
                CipherIvFormDescriptor::NinetySixBit
            }
        }
    }

    /// Projects the [`CounterLayout`] governed by this slot form.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        self.iv_form().counter_layout()
    }

    /// Projects the raw initialization-vector width in bytes (`8` or `12`).
    #[must_use]
    pub const fn iv_byte_length(self) -> usize {
        self.iv_form().iv_byte_length()
    }

    /// Projects the `V1` canonical product encoding byte width (`75` or `79`).
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        self.iv_form().encoded_byte_length()
    }

    /// Projects the required [`SingleUseFormDescriptor`] (`None` on `MultiUse*`; `Some(...)` on `SingleUse*`).
    #[must_use]
    pub const fn expected_single_use_form(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::MultiUseSixtyFourIvSixtyFour | Self::MultiUseNinetySixIvThirtyTwo => None,
            Self::SingleUseSixtyFourIvSixtyFour | Self::SingleUseNinetySixIvThirtyTwo => {
                Some(self.iv_form().single_use_form_descriptor())
            }
        }
    }
}

impl TryFrom<&str> for CipherIvSlotFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherIvSlotFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherIvSlotFormDescriptor {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherIvSlotFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
