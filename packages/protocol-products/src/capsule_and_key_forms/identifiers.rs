//! Closed domain, encoding-version, and sidecar-wrapping-suite identifier implementations for [`super`].

use crate::credential_forms::CredentialForm;

use super::interface::{
    CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsDomainAdmissionReturn,
    CapsuleAndKeyFormsEncodingVersion, CapsuleAndKeyFormsEncodingVersionAdmissionReturn,
    InternalAdmissionReturn, SidecarWrapSuiteIdentifier, SidecarWrapSuiteIdentifierAdmissionReturn,
};
use super::interface_error::CapsuleAndKeyFormsError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: CapsuleAndKeyFormsDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: CapsuleAndKeyFormsDomain,
    candidate: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(CapsuleAndKeyFormsError::UnknownWireCode {
        domain,
        wire_code: candidate,
    })
}

impl CapsuleAndKeyFormsDomain {
    /// Complete ordered array of all eight closed [`CapsuleAndKeyFormsDomain`] variants.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::SidecarWrapSuite,
        Self::CapsuleForm,
        Self::EncapsulatedKeyForm,
        Self::PieceGroupKeyForm,
        Self::WrappedPieceGroupKeyForm,
        Self::SidecarEntryForm,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::SidecarWrapSuite => "sidecar_wrap_suite",
            Self::CapsuleForm => "capsule_form",
            Self::EncapsulatedKeyForm => "encapsulated_key_form",
            Self::PieceGroupKeyForm => "piece_group_key_form",
            Self::WrappedPieceGroupKeyForm => "wrapped_piece_group_key_form",
            Self::SidecarEntryForm => "sidecar_entry_form",
        }
    }

    /// Admits boundary text into its owning [`CapsuleAndKeyFormsDomain`] variant.
    pub fn try_from_name(name: &str) -> CapsuleAndKeyFormsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::SidecarWrapSuite => 3,
            Self::CapsuleForm => 4,
            Self::EncapsulatedKeyForm => 5,
            Self::PieceGroupKeyForm => 6,
            Self::WrappedPieceGroupKeyForm => 7,
            Self::SidecarEntryForm => 8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CapsuleAndKeyFormsDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CapsuleAndKeyFormsDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for CapsuleAndKeyFormsDomain {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> CapsuleAndKeyFormsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CapsuleAndKeyFormsDomain {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> CapsuleAndKeyFormsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CapsuleAndKeyFormsEncodingVersion {
    /// Complete ordered array of all closed [`CapsuleAndKeyFormsEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`CapsuleAndKeyFormsEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> CapsuleAndKeyFormsEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CapsuleAndKeyFormsEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CapsuleAndKeyFormsEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CapsuleAndKeyFormsEncodingVersion {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> CapsuleAndKeyFormsEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CapsuleAndKeyFormsEncodingVersion {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> CapsuleAndKeyFormsEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SidecarWrapSuiteIdentifier {
    /// Complete ordered array of both closed [`SidecarWrapSuiteIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Kmac256OptionH1, Self::Blake3KeyedClassical];

    /// Total canonical lowercase snake-case spelling for this sidecar wrapping suite.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kmac256OptionH1 => "kmac256_option_h1",
            Self::Blake3KeyedClassical => "blake3_keyed_classical",
        }
    }

    /// Admits boundary text into its owning [`SidecarWrapSuiteIdentifier`] variant.
    pub fn try_from_name(name: &str) -> SidecarWrapSuiteIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::SidecarWrapSuite,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Kmac256OptionH1 => 1,
            Self::Blake3KeyedClassical => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SidecarWrapSuiteIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SidecarWrapSuiteIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::SidecarWrapSuite,
            wire_code,
        )
    }

    /// Admits every [`CredentialForm`] under [`Self::Kmac256OptionH1`] and restricts [`Self::Blake3KeyedClassical`] strictly to pairing-only `BonehBoyen*` forms.
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        match self {
            Self::Kmac256OptionH1 => true,
            Self::Blake3KeyedClassical => {
                !credential_form.capability_choice().uses_lattice_algebra()
            }
        }
    }
}

impl TryFrom<&str> for SidecarWrapSuiteIdentifier {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> SidecarWrapSuiteIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SidecarWrapSuiteIdentifier {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> SidecarWrapSuiteIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
