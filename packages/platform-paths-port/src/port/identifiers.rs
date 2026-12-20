//! Closed-set `ALL` arrays, canonical snake-case spellings, nonzero `u8` wire codes, and boundary admissions for [`super`] port identifiers.

use super::interface_port::PlatformPathsPortProductError;
use super::interface_products::{
    InternalPortIdentifierAdmissionReturn, PlatformPathsPortDomain,
    PlatformPathsPortDomainAdmissionReturn, PlatformPathsProductEncodingVersion,
    PlatformPathsProductEncodingVersionAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PlatformPathsPortDomain,
    candidate: &str,
) -> InternalPortIdentifierAdmissionReturn<T> {
    for &member in all {
        if name_fn(member) == candidate {
            return Ok(member);
        }
    }
    Err(PlatformPathsPortProductError::UnrecognizedIdentifierName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: PlatformPathsPortDomain,
    wire_code: u8,
) -> InternalPortIdentifierAdmissionReturn<T> {
    for &member in all {
        if wire_fn(member) == wire_code {
            return Ok(member);
        }
    }
    Err(PlatformPathsPortProductError::OutOfRangeWireCode { domain, wire_code })
}

impl PlatformPathsPortDomain {
    /// Complete ordered array of both closed [`PlatformPathsPortDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::PortDomain, Self::ProductEncodingVersion];

    /// Returns the canonical lowercase snake-case spelling for this port domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PortDomain => "port_domain",
            Self::ProductEncodingVersion => "product_encoding_version",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this port domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PortDomain => 1_u8,
            Self::ProductEncodingVersion => 2_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsPortDomain`].
    pub fn try_from_name(name: &str) -> PlatformPathsPortDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::PortDomain, name)
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsPortDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsPortDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::PortDomain, wire_code)
    }
}

impl TryFrom<&str> for PlatformPathsPortDomain {
    type Error = PlatformPathsPortProductError;

    fn try_from(value: &str) -> PlatformPathsPortDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsPortDomain {
    type Error = PlatformPathsPortProductError;

    fn try_from(value: u8) -> PlatformPathsPortDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsProductEncodingVersion {
    /// Complete ordered array of all closed [`PlatformPathsProductEncodingVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsProductEncodingVersion`].
    pub fn try_from_name(name: &str) -> PlatformPathsProductEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsPortDomain::ProductEncodingVersion,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsProductEncodingVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsProductEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsPortDomain::ProductEncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsProductEncodingVersion {
    type Error = PlatformPathsPortProductError;

    fn try_from(value: &str) -> PlatformPathsProductEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsProductEncodingVersion {
    type Error = PlatformPathsPortProductError;

    fn try_from(value: u8) -> PlatformPathsProductEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
