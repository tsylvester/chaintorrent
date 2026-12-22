//! Closed-set `ALL` table, canonical snake-case spellings, nonzero wire codes, and boundary admissions for [`DownstreamRefusalPosture`] in [`super`].

use super::interface::{
    DownstreamRefusalPosture, DownstreamRefusalPostureAdmissionReturn, PaymentCompositionRefusal,
};

impl DownstreamRefusalPosture {
    /// Complete ordered slice of both closed [`DownstreamRefusalPosture`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Isolated, Self::UpstreamOfRefusal];

    /// Total canonical lowercase snake-case spelling for this downstream refusal posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::UpstreamOfRefusal => "upstream_of_refusal",
        }
    }

    /// Admits canonical boundary text into [`DownstreamRefusalPosture`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> DownstreamRefusalPostureAdmissionReturn {
        for &variant in &Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymentCompositionRefusal::UnknownPostureName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`, reserving `0_u8`) for this downstream refusal posture.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Isolated => 1,
            Self::UpstreamOfRefusal => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`DownstreamRefusalPosture`], refusing `0_u8` and out-of-range codes fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> DownstreamRefusalPostureAdmissionReturn {
        match wire_code {
            1 => Ok(Self::Isolated),
            2 => Ok(Self::UpstreamOfRefusal),
            _ => Err(PaymentCompositionRefusal::UnknownPostureWireCode { wire_code }),
        }
    }
}

impl TryFrom<&str> for DownstreamRefusalPosture {
    type Error = PaymentCompositionRefusal;

    fn try_from(value: &str) -> DownstreamRefusalPostureAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DownstreamRefusalPosture {
    type Error = PaymentCompositionRefusal;

    fn try_from(value: u8) -> DownstreamRefusalPostureAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
