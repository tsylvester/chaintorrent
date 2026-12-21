//! Closed-set identifier arrays, canonical spellings, wire codes, boundary admissions, and layout-syntax resolution for substitute domain and layout enums in [`super`].

use crate::declaration::PathSyntaxKind;

use super::interface_identifiers::{
    InternalSubstituteIdentifierAdmissionReturn, PlatformPathsSubstituteDomain,
    PlatformPathsSubstituteDomainAdmissionReturn, PlatformPathsSubstituteError,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteLayoutProfileAdmissionReturn,
    PlatformPathsSubstituteLayoutSelection, PosixSubstituteLayoutKind,
    PosixSubstituteLayoutKindAdmissionReturn, WindowsSubstituteLayoutKind,
    WindowsSubstituteLayoutKindAdmissionReturn,
};

pub(super) fn admit_name_from_slice<T: Copy>(
    all: &[T],
    domain: PlatformPathsSubstituteDomain,
    name_fn: fn(T) -> &'static str,
    name: &str,
) -> InternalSubstituteIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(PlatformPathsSubstituteError::UnrecognizedIdentifierName { domain })
}

impl PlatformPathsSubstituteDomain {
    /// Complete ordered array of all seven [`PlatformPathsSubstituteDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::SubstituteDomain,
        Self::LayoutProfile,
        Self::PosixLayoutKind,
        Self::WindowsLayoutKind,
        Self::OuterRefusalScenario,
        Self::PortVerificationMode,
        Self::PortContractStage,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this substitute identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubstituteDomain => "substitute_domain",
            Self::LayoutProfile => "layout_profile",
            Self::PosixLayoutKind => "posix_layout_kind",
            Self::WindowsLayoutKind => "windows_layout_kind",
            Self::OuterRefusalScenario => "outer_refusal_scenario",
            Self::PortVerificationMode => "port_verification_mode",
            Self::PortContractStage => "port_contract_stage",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this substitute identifier domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SubstituteDomain => 1_u8,
            Self::LayoutProfile => 2_u8,
            Self::PosixLayoutKind => 3_u8,
            Self::WindowsLayoutKind => 4_u8,
            Self::OuterRefusalScenario => 5_u8,
            Self::PortVerificationMode => 6_u8,
            Self::PortContractStage => 7_u8,
        }
    }

    /// Admits canonical boundary text into [`PlatformPathsSubstituteDomain`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsSubstituteDomainAdmissionReturn {
        admit_name_from_slice(&Self::ALL, Self::SubstituteDomain, Self::name, name)
    }

    /// Admits a nonzero `u8` wire code into [`PlatformPathsSubstituteDomain`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> PlatformPathsSubstituteDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SubstituteDomain),
            2_u8 => Ok(Self::LayoutProfile),
            3_u8 => Ok(Self::PosixLayoutKind),
            4_u8 => Ok(Self::WindowsLayoutKind),
            5_u8 => Ok(Self::OuterRefusalScenario),
            6_u8 => Ok(Self::PortVerificationMode),
            7_u8 => Ok(Self::PortContractStage),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: Self::SubstituteDomain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PlatformPathsSubstituteDomain {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PlatformPathsSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsSubstituteDomain {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PlatformPathsSubstituteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsSubstituteLayoutProfile {
    /// Complete ordered array of all four [`PlatformPathsSubstituteLayoutProfile`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::LinuxXdgFhs,
        Self::MacosLibrary,
        Self::WindowsDriveKnownFolders,
        Self::WindowsUncProfileShare,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this OS layout profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LinuxXdgFhs => "linux_xdg_fhs",
            Self::MacosLibrary => "macos_library",
            Self::WindowsDriveKnownFolders => "windows_drive_known_folders",
            Self::WindowsUncProfileShare => "windows_unc_profile_share",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this OS layout profile.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LinuxXdgFhs => 1_u8,
            Self::MacosLibrary => 2_u8,
            Self::WindowsDriveKnownFolders => 3_u8,
            Self::WindowsUncProfileShare => 4_u8,
        }
    }

    /// Returns the [`PathSyntaxKind`] required by this OS layout profile (`PosixAbsolute` vs `WindowsAbsolute`).
    #[must_use]
    pub const fn path_syntax(self) -> PathSyntaxKind {
        match self {
            Self::LinuxXdgFhs | Self::MacosLibrary => PathSyntaxKind::PosixAbsolute,
            Self::WindowsDriveKnownFolders | Self::WindowsUncProfileShare => {
                PathSyntaxKind::WindowsAbsolute
            }
        }
    }

    /// Admits canonical boundary text into [`PlatformPathsSubstituteLayoutProfile`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsSubstituteLayoutProfileAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::LayoutProfile,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PlatformPathsSubstituteLayoutProfile`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> PlatformPathsSubstituteLayoutProfileAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::LinuxXdgFhs),
            2_u8 => Ok(Self::MacosLibrary),
            3_u8 => Ok(Self::WindowsDriveKnownFolders),
            4_u8 => Ok(Self::WindowsUncProfileShare),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::LayoutProfile,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PlatformPathsSubstituteLayoutProfile {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PlatformPathsSubstituteLayoutProfileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsSubstituteLayoutProfile {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PlatformPathsSubstituteLayoutProfileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PosixSubstituteLayoutKind {
    /// Complete ordered array of both [`PosixSubstituteLayoutKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::LinuxXdgFhs, Self::MacosLibrary];

    /// Returns the distinct canonical lowercase snake-case spelling for this POSIX layout kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LinuxXdgFhs => "linux_xdg_fhs",
            Self::MacosLibrary => "macos_library",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this POSIX layout kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LinuxXdgFhs => 1_u8,
            Self::MacosLibrary => 2_u8,
        }
    }

    /// Widens this POSIX layout kind infallibly into [`PlatformPathsSubstituteLayoutProfile`].
    #[must_use]
    pub const fn into_layout_profile(self) -> PlatformPathsSubstituteLayoutProfile {
        match self {
            Self::LinuxXdgFhs => PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            Self::MacosLibrary => PlatformPathsSubstituteLayoutProfile::MacosLibrary,
        }
    }

    /// Admits canonical boundary text into [`PosixSubstituteLayoutKind`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PosixSubstituteLayoutKindAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::PosixLayoutKind,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PosixSubstituteLayoutKind`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> PosixSubstituteLayoutKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::LinuxXdgFhs),
            2_u8 => Ok(Self::MacosLibrary),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::PosixLayoutKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PosixSubstituteLayoutKind {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PosixSubstituteLayoutKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PosixSubstituteLayoutKind {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PosixSubstituteLayoutKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsSubstituteLayoutKind {
    /// Complete ordered array of both [`WindowsSubstituteLayoutKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::WindowsDriveKnownFolders, Self::WindowsUncProfileShare];

    /// Returns the distinct canonical lowercase snake-case spelling for this Windows layout kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WindowsDriveKnownFolders => "windows_drive_known_folders",
            Self::WindowsUncProfileShare => "windows_unc_profile_share",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this Windows layout kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::WindowsDriveKnownFolders => 1_u8,
            Self::WindowsUncProfileShare => 2_u8,
        }
    }

    /// Widens this Windows layout kind infallibly into [`PlatformPathsSubstituteLayoutProfile`].
    #[must_use]
    pub const fn into_layout_profile(self) -> PlatformPathsSubstituteLayoutProfile {
        match self {
            Self::WindowsDriveKnownFolders => {
                PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders
            }
            Self::WindowsUncProfileShare => {
                PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare
            }
        }
    }

    /// Admits canonical boundary text into [`WindowsSubstituteLayoutKind`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> WindowsSubstituteLayoutKindAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::WindowsLayoutKind,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`WindowsSubstituteLayoutKind`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> WindowsSubstituteLayoutKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::WindowsDriveKnownFolders),
            2_u8 => Ok(Self::WindowsUncProfileShare),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::WindowsLayoutKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsSubstituteLayoutKind {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> WindowsSubstituteLayoutKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsSubstituteLayoutKind {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> WindowsSubstituteLayoutKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsSubstituteLayoutSelection {
    /// Resolves the syntax-aligned [`PlatformPathsSubstituteLayoutProfile`] strictly from `path_syntax` without matching on `PlatformPathsIdentifier`.
    #[must_use]
    pub const fn resolve_for_syntax(
        self,
        path_syntax: PathSyntaxKind,
    ) -> PlatformPathsSubstituteLayoutProfile {
        match path_syntax {
            PathSyntaxKind::PosixAbsolute => self.posix_layout.into_layout_profile(),
            PathSyntaxKind::WindowsAbsolute => self.windows_layout.into_layout_profile(),
        }
    }
}
