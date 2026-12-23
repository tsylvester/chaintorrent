//! Closed-set `ALL` arrays, canonical spellings, wire codes, boundary admissions, and predicates for instrumentation, logging, trace export, and consent identifiers in [`super`].

use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use super::identifiers_core::{admit_by_name, admit_by_wire_code};
use super::interface_constants::SettingsDeclarationError;
use super::interface_identifiers::{
    ConsentItemIdentifier, ConsentItemIdentifierAdmissionReturn, ConsentTraceOperationKind,
    ConsentTraceOperationKindAdmissionReturn, InstrumentationLevelIdentifier,
    InstrumentationLevelIdentifierAdmissionReturn, LogLevelIdentifier,
    LogLevelIdentifierAdmissionReturn, SettingsDeclarationDomain, TraceExportTargetIdentifier,
    TraceExportTargetIdentifierAdmissionReturn,
};
use super::interface_setting_identifiers::SettingIdentifier;

impl InstrumentationLevelIdentifier {
    /// All `3` closed [`InstrumentationLevelIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Off, Self::LocalOnly, Self::Export];

    /// Returns the canonical lowercase snake-case spelling for this instrumentation level.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LocalOnly => "local_only",
            Self::Export => "export",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=3_u8`) for this instrumentation level.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Off => 1_u8,
            Self::LocalOnly => 2_u8,
            Self::Export => 3_u8,
        }
    }

    /// Admits canonical boundary text into [`InstrumentationLevelIdentifier`].
    pub fn try_from_name(name: &str) -> InstrumentationLevelIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::InstrumentationLevel,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`InstrumentationLevelIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> InstrumentationLevelIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::InstrumentationLevel,
            wire_code,
        )
    }
}

impl TryFrom<&str> for InstrumentationLevelIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> InstrumentationLevelIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for InstrumentationLevelIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> InstrumentationLevelIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TraceExportTargetIdentifier {
    /// All `3` closed [`TraceExportTargetIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::None, Self::OtlpGrpcTls13, Self::OtlpHttpTls13];

    /// Returns the canonical lowercase snake-case spelling for this trace export target.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OtlpGrpcTls13 => "otlp_grpc_tls13",
            Self::OtlpHttpTls13 => "otlp_http_tls13",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=3_u8`) for this trace export target.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::None => 1_u8,
            Self::OtlpGrpcTls13 => 2_u8,
            Self::OtlpHttpTls13 => 3_u8,
        }
    }

    /// Admits canonical boundary text into [`TraceExportTargetIdentifier`].
    pub fn try_from_name(name: &str) -> TraceExportTargetIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::TraceExportTarget,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`TraceExportTargetIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> TraceExportTargetIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::TraceExportTarget,
            wire_code,
        )
    }

    /// Returns `true` when remote export requires `0-RTT`-rejecting `XA-11` TLS 1.3.
    #[must_use]
    pub const fn requires_zero_rtt_rejecting_tls13(self) -> bool {
        match self {
            Self::None => false,
            Self::OtlpGrpcTls13 | Self::OtlpHttpTls13 => true,
        }
    }

    /// Returns `true` when TLS profile presence matches this export target's `XA-11` requirement.
    #[must_use]
    pub const fn admits_tls_profile_form(
        self,
        form: Option<TlsProfileDescriptorFormDescriptor>,
    ) -> bool {
        self.requires_zero_rtt_rejecting_tls13() == form.is_some()
    }
}

impl TryFrom<&str> for TraceExportTargetIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> TraceExportTargetIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TraceExportTargetIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> TraceExportTargetIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl LogLevelIdentifier {
    /// All `5` closed [`LogLevelIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    /// Returns the canonical lowercase snake-case spelling for this log level.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=5_u8`) for this log level.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Error => 1_u8,
            Self::Warn => 2_u8,
            Self::Info => 3_u8,
            Self::Debug => 4_u8,
            Self::Trace => 5_u8,
        }
    }

    /// Admits canonical boundary text into [`LogLevelIdentifier`].
    pub fn try_from_name(name: &str) -> LogLevelIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::LogLevel,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`LogLevelIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> LogLevelIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::LogLevel,
            wire_code,
        )
    }
}

impl TryFrom<&str> for LogLevelIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> LogLevelIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LogLevelIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> LogLevelIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ConsentItemIdentifier {
    /// All `10` closed [`ConsentItemIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 10] = [
        Self::AutomaticGrantRequests,
        Self::CiphertextPrefetch,
        Self::CacheOnlyMode,
        Self::FirstRunClosureDoublingDisclosure,
        Self::OsPermissionOrFirewall,
        Self::PackageManagerRedirect,
        Self::CustodyUserPresence,
        Self::RecoveryConfirmation,
        Self::PaidDogfoodFunding,
        Self::AccountLink,
    ];

    /// Returns the canonical lowercase snake-case spelling for this consent item.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AutomaticGrantRequests => "automatic_grant_requests",
            Self::CiphertextPrefetch => "ciphertext_prefetch",
            Self::CacheOnlyMode => "cache_only_mode",
            Self::FirstRunClosureDoublingDisclosure => "first_run_closure_doubling_disclosure",
            Self::OsPermissionOrFirewall => "os_permission_or_firewall",
            Self::PackageManagerRedirect => "package_manager_redirect",
            Self::CustodyUserPresence => "custody_user_presence",
            Self::RecoveryConfirmation => "recovery_confirmation",
            Self::PaidDogfoodFunding => "paid_dogfood_funding",
            Self::AccountLink => "account_link",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=10_u8`) for this consent item.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AutomaticGrantRequests => 1_u8,
            Self::CiphertextPrefetch => 2_u8,
            Self::CacheOnlyMode => 3_u8,
            Self::FirstRunClosureDoublingDisclosure => 4_u8,
            Self::OsPermissionOrFirewall => 5_u8,
            Self::PackageManagerRedirect => 6_u8,
            Self::CustodyUserPresence => 7_u8,
            Self::RecoveryConfirmation => 8_u8,
            Self::PaidDogfoodFunding => 9_u8,
            Self::AccountLink => 10_u8,
        }
    }

    /// Admits canonical boundary text into [`ConsentItemIdentifier`].
    pub fn try_from_name(name: &str) -> ConsentItemIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ConsentItem,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ConsentItemIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> ConsentItemIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ConsentItem,
            wire_code,
        )
    }

    /// Returns `true` for active MVP consent items and `false` solely on reserved unavailable `AccountLink` (`SI-19`).
    #[must_use]
    pub const fn is_available_in_mvp(self) -> bool {
        match self {
            Self::AutomaticGrantRequests
            | Self::CiphertextPrefetch
            | Self::CacheOnlyMode
            | Self::FirstRunClosureDoublingDisclosure
            | Self::OsPermissionOrFirewall
            | Self::PackageManagerRedirect
            | Self::CustodyUserPresence
            | Self::RecoveryConfirmation
            | Self::PaidDogfoodFunding => true,
            Self::AccountLink => false,
        }
    }

    /// Returns `true` when editable in MVP and `false` solely on reserved unavailable `AccountLink` (`SI-19`).
    #[must_use]
    pub const fn is_editable_in_mvp(self) -> bool {
        self.is_available_in_mvp()
    }

    /// Returns `true` when shown during onboarding/install (`SI-19`, `SI-20`, `ST-07`).
    #[must_use]
    pub const fn shown_at_install(self) -> bool {
        match self {
            Self::AutomaticGrantRequests
            | Self::CiphertextPrefetch
            | Self::CacheOnlyMode
            | Self::FirstRunClosureDoublingDisclosure
            | Self::OsPermissionOrFirewall
            | Self::PackageManagerRedirect => true,
            Self::CustodyUserPresence
            | Self::RecoveryConfirmation
            | Self::PaidDogfoodFunding
            | Self::AccountLink => false,
        }
    }

    /// Returns `true` when changing or confirming this consent item requires interactive `XA-02` local presence.
    #[must_use]
    pub const fn requires_local_presence(self) -> bool {
        match self {
            Self::AutomaticGrantRequests
            | Self::CiphertextPrefetch
            | Self::CacheOnlyMode
            | Self::OsPermissionOrFirewall
            | Self::PackageManagerRedirect
            | Self::CustodyUserPresence
            | Self::RecoveryConfirmation
            | Self::PaidDogfoodFunding => true,
            Self::FirstRunClosureDoublingDisclosure | Self::AccountLink => false,
        }
    }

    /// Returns the catalogue [`SettingIdentifier`] linked to this consent item, if any.
    #[must_use]
    pub const fn linked_setting(self) -> Option<SettingIdentifier> {
        match self {
            Self::AutomaticGrantRequests => Some(SettingIdentifier::AutomaticGrantRequests),
            Self::CiphertextPrefetch => Some(SettingIdentifier::PrefetchCiphertextPendingGrants),
            Self::CacheOnlyMode => Some(SettingIdentifier::CacheOnlyMode),
            Self::FirstRunClosureDoublingDisclosure => {
                Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay)
            }
            Self::OsPermissionOrFirewall => Some(SettingIdentifier::SeedingFirewallConsentPolicy),
            Self::PackageManagerRedirect => Some(SettingIdentifier::PackageManagerRedirectScope),
            Self::RecoveryConfirmation => Some(SettingIdentifier::IdentityRecoveryMethod),
            Self::AccountLink => Some(SettingIdentifier::ConsentWebsiteAccountLink),
            Self::CustodyUserPresence | Self::PaidDogfoodFunding => None,
        }
    }
}

impl TryFrom<&str> for ConsentItemIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ConsentItemIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ConsentItemIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ConsentItemIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ConsentTraceOperationKind {
    /// All `9` closed [`ConsentTraceOperationKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 9] = [
        Self::InitializeDefault,
        Self::InstallConsent,
        Self::UpdateSetting,
        Self::ResetSetting,
        Self::ImportSettings,
        Self::RestoreBackup,
        Self::RepointStoreRoot,
        Self::ReplayDisclosure,
        Self::RefusedReservedAccountLinkEdit,
    ];

    /// Returns the canonical lowercase snake-case spelling for this consent-trace operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InitializeDefault => "initialize_default",
            Self::InstallConsent => "install_consent",
            Self::UpdateSetting => "update_setting",
            Self::ResetSetting => "reset_setting",
            Self::ImportSettings => "import_settings",
            Self::RestoreBackup => "restore_backup",
            Self::RepointStoreRoot => "repoint_store_root",
            Self::ReplayDisclosure => "replay_disclosure",
            Self::RefusedReservedAccountLinkEdit => "refused_reserved_account_link_edit",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=9_u8`) for this consent-trace operation.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InitializeDefault => 1_u8,
            Self::InstallConsent => 2_u8,
            Self::UpdateSetting => 3_u8,
            Self::ResetSetting => 4_u8,
            Self::ImportSettings => 5_u8,
            Self::RestoreBackup => 6_u8,
            Self::RepointStoreRoot => 7_u8,
            Self::ReplayDisclosure => 8_u8,
            Self::RefusedReservedAccountLinkEdit => 9_u8,
        }
    }

    /// Admits canonical boundary text into [`ConsentTraceOperationKind`].
    pub fn try_from_name(name: &str) -> ConsentTraceOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ConsentTraceOperation,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ConsentTraceOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ConsentTraceOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ConsentTraceOperation,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ConsentTraceOperationKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ConsentTraceOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ConsentTraceOperationKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ConsentTraceOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
