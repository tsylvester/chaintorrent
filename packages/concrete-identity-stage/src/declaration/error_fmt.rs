//! Secret-free `Display` and `std::error::Error` implementations for [`super::AccountLifecycleDeclarationError`].

use std::error::Error;
use std::fmt;

use super::interface::AccountLifecycleDeclarationError;

impl fmt::Display for AccountLifecycleDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RevocationViewAgeExceedsSettingsCeiling {
                requested_seconds,
                settings_max_seconds,
            } => write!(
                f,
                "revocation view age {requested_seconds}s exceeds settings ceiling {settings_max_seconds}s"
            ),
            Self::RevocationTierBelowSettingsMinimum {
                requested_tier,
                settings_minimum_tier,
            } => write!(
                f,
                "revocation tier '{}' falls below settings minimum '{}'",
                requested_tier.name(),
                settings_minimum_tier.name()
            ),
            Self::CustodyUpgradeTargetOutOfSettingsWindow {
                target_version,
                min_version,
                max_target_version,
            } => write!(
                f,
                "custody upgrade target version {target_version} lies outside settings window ({min_version}, {max_target_version}]"
            ),
        }
    }
}

impl Error for AccountLifecycleDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
