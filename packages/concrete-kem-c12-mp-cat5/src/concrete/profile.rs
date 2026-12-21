//! Implementation of [`super::C12MpCat5ParameterProfile`] metadata, closed boundary admission, `Display`/`TryFrom`, and [`super::C12MpCat5ProfileAdmissionError`] diagnostics.

use lattice_capability::c12_mp_kem::C12MpPresetProfile;

use super::interface::{
    C12MpCat5ParameterProfile, C12MpCat5ParameterProfileAdmissionReturn,
    C12MpCat5ProfileAdmissionError,
};

impl C12MpCat5ParameterProfile {
    /// Returns the total canonical lowercase snake-case profile spelling (`E93`, `E94`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubgaussianFo => "cat5_subgaussian_fo",
            Self::CauchySchwarz => "cat5_cauchy_schwarz_zero_error",
            Self::PlantedBezoutNtt => "cat5_ntt_planted_bezout_zero_error",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=3_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SubgaussianFo => 1_u8,
            Self::CauchySchwarz => 2_u8,
            Self::PlantedBezoutNtt => 3_u8,
        }
    }

    /// Returns the Fujisaki–Okamoto ephemeral seed byte length (`32` on `SubgaussianFo | CauchySchwarz`, `64` on `PlantedBezoutNtt`).
    #[must_use]
    pub const fn fo_seed_byte_length(self) -> usize {
        match self {
            Self::SubgaussianFo | Self::CauchySchwarz => 32_usize,
            Self::PlantedBezoutNtt => 64_usize,
        }
    }

    /// Reports whether this profile erases `R_Z` via linear hints (`true` on `SubgaussianFo | CauchySchwarz`; `false` on `PlantedBezoutNtt`).
    #[must_use]
    pub const fn erases_rz_linear_hint(self) -> bool {
        match self {
            Self::SubgaussianFo | Self::CauchySchwarz => true,
            Self::PlantedBezoutNtt => false,
        }
    }

    /// Boundary text admission mapping canonical snake-case spellings onto [`Self`] and refusing unrecognized names closed.
    pub fn try_from_name(name: &str) -> C12MpCat5ParameterProfileAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpCat5ProfileAdmissionError::Name {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Boundary `u8` tag admission mapping `1_u8..=3_u8` onto [`Self`] and refusing `0_u8` or out-of-range tags closed.
    pub const fn try_from_tag(tag: u8) -> C12MpCat5ParameterProfileAdmissionReturn {
        match tag {
            1_u8 => Ok(Self::SubgaussianFo),
            2_u8 => Ok(Self::CauchySchwarz),
            3_u8 => Ok(Self::PlantedBezoutNtt),
            _ => Err(C12MpCat5ProfileAdmissionError::Tag { tag }),
        }
    }

    pub(super) const fn to_preset_profile(self) -> C12MpPresetProfile {
        match self {
            Self::SubgaussianFo => C12MpPresetProfile::Cat5SubgaussianFo,
            Self::CauchySchwarz => C12MpPresetProfile::Cat5CauchySchwarzZeroError,
            Self::PlantedBezoutNtt => C12MpPresetProfile::Cat5NttPlantedBezoutZeroError,
        }
    }
}

impl std::fmt::Display for C12MpCat5ParameterProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for C12MpCat5ParameterProfile {
    type Error = C12MpCat5ProfileAdmissionError;

    fn try_from(value: &str) -> C12MpCat5ParameterProfileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for C12MpCat5ParameterProfile {
    type Error = C12MpCat5ProfileAdmissionError;

    fn try_from(value: u8) -> C12MpCat5ParameterProfileAdmissionReturn {
        Self::try_from_tag(value)
    }
}

impl std::fmt::Display for C12MpCat5ProfileAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name { unrecognized_name } => write!(
                f,
                "unrecognized concrete-kem-c12-mp-cat5 parameter profile name '{unrecognized_name}'"
            ),
            Self::Tag { tag } => write!(
                f,
                "unrecognized concrete-kem-c12-mp-cat5 parameter profile tag {tag}"
            ),
        }
    }
}

impl std::error::Error for C12MpCat5ProfileAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Name { .. } | Self::Tag { .. } => None,
        }
    }
}
