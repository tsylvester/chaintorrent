//! Closed [`super::IpcOperationIdentifier`] canonical names, wire codes, boundary admission, and least-authority/presence/mutation classifications.

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    IpcCallerAuthorityTier, IpcDeclarationDomain, IpcDeclarationError, IpcOperationIdentifier,
    IpcOperationIdentifierAdmissionReturn,
};

impl IpcOperationIdentifier {
    /// Complete ordered slice of all thirty-four closed [`IpcOperationIdentifier`] variants (`1_u8..=34_u8`).
    pub const ALL: [Self; 34] = [
        Self::PackageResolve,
        Self::PackageStatus,
        Self::StatusHealth,
        Self::StatusJobs,
        Self::StatusArchive,
        Self::StatusFootprint,
        Self::StatusIndependence,
        Self::StatusDiagnostics,
        Self::SettingsSchema,
        Self::SettingsGet,
        Self::SettingsExport,
        Self::JobRepair,
        Self::SettingsSetUnprotected,
        Self::SettingsResetUnprotected,
        Self::SettingsSetPresenceRequired,
        Self::SettingsResetPresenceRequired,
        Self::SettingsImport,
        Self::JobCancel,
        Self::IdentityCreate,
        Self::IdentityImport,
        Self::IdentityRotatePqCommitment,
        Self::IdentityRegisterEnvelopeKeys,
        Self::IdentityConnectWallet,
        Self::IdentityExport,
        Self::IdentityUpgradeCustody,
        Self::DevicePair,
        Self::DeviceAdmit,
        Self::DeviceRescope,
        Self::DeviceRevoke,
        Self::EntitlementAcquire,
        Self::EntitlementTransfer,
        Self::PublishPackage,
        Self::ClaimSubmit,
        Self::AdminUninstall,
    ];

    /// Total canonical dot-delimited lowercase spelling for this IPC operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PackageResolve => "package.resolve",
            Self::PackageStatus => "package.status",
            Self::StatusHealth => "status.health",
            Self::StatusJobs => "status.jobs",
            Self::StatusArchive => "status.archive",
            Self::StatusFootprint => "status.footprint",
            Self::StatusIndependence => "status.independence",
            Self::StatusDiagnostics => "status.diagnostics",
            Self::SettingsSchema => "settings.schema",
            Self::SettingsGet => "settings.get",
            Self::SettingsExport => "settings.export",
            Self::JobRepair => "job.repair",
            Self::SettingsSetUnprotected => "settings.set_unprotected",
            Self::SettingsResetUnprotected => "settings.reset_unprotected",
            Self::SettingsSetPresenceRequired => "settings.set_presence_required",
            Self::SettingsResetPresenceRequired => "settings.reset_presence_required",
            Self::SettingsImport => "settings.import",
            Self::JobCancel => "job.cancel",
            Self::IdentityCreate => "identity.create",
            Self::IdentityImport => "identity.import",
            Self::IdentityRotatePqCommitment => "identity.rotate_pq_commitment",
            Self::IdentityRegisterEnvelopeKeys => "identity.register_envelope_keys",
            Self::IdentityConnectWallet => "identity.connect_wallet",
            Self::IdentityExport => "identity.export",
            Self::IdentityUpgradeCustody => "identity.upgrade_custody",
            Self::DevicePair => "device.pair",
            Self::DeviceAdmit => "device.admit",
            Self::DeviceRescope => "device.rescope",
            Self::DeviceRevoke => "device.revoke",
            Self::EntitlementAcquire => "entitlement.acquire",
            Self::EntitlementTransfer => "entitlement.transfer",
            Self::PublishPackage => "publish.package",
            Self::ClaimSubmit => "claim.submit",
            Self::AdminUninstall => "admin.uninstall",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=34_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PackageResolve => 1_u8,
            Self::PackageStatus => 2_u8,
            Self::StatusHealth => 3_u8,
            Self::StatusJobs => 4_u8,
            Self::StatusArchive => 5_u8,
            Self::StatusFootprint => 6_u8,
            Self::StatusIndependence => 7_u8,
            Self::StatusDiagnostics => 8_u8,
            Self::SettingsSchema => 9_u8,
            Self::SettingsGet => 10_u8,
            Self::SettingsExport => 11_u8,
            Self::JobRepair => 12_u8,
            Self::SettingsSetUnprotected => 13_u8,
            Self::SettingsResetUnprotected => 14_u8,
            Self::SettingsSetPresenceRequired => 15_u8,
            Self::SettingsResetPresenceRequired => 16_u8,
            Self::SettingsImport => 17_u8,
            Self::JobCancel => 18_u8,
            Self::IdentityCreate => 19_u8,
            Self::IdentityImport => 20_u8,
            Self::IdentityRotatePqCommitment => 21_u8,
            Self::IdentityRegisterEnvelopeKeys => 22_u8,
            Self::IdentityConnectWallet => 23_u8,
            Self::IdentityExport => 24_u8,
            Self::IdentityUpgradeCustody => 25_u8,
            Self::DevicePair => 26_u8,
            Self::DeviceAdmit => 27_u8,
            Self::DeviceRescope => 28_u8,
            Self::DeviceRevoke => 29_u8,
            Self::EntitlementAcquire => 30_u8,
            Self::EntitlementTransfer => 31_u8,
            Self::PublishPackage => 32_u8,
            Self::ClaimSubmit => 33_u8,
            Self::AdminUninstall => 34_u8,
        }
    }

    /// Admits exact canonical operation text into [`IpcOperationIdentifier`].
    pub fn try_from_name(name: &str) -> IpcOperationIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IpcDeclarationDomain::IpcOperation,
            name,
        )
    }

    /// Admits a nonzero wire code (`1_u8..=34_u8`) into [`IpcOperationIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcOperationIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IpcDeclarationDomain::IpcOperation,
            wire_code,
        )
    }

    /// Returns the minimum [`IpcCallerAuthorityTier`] required to invoke this operation.
    #[must_use]
    pub const fn required_authority_tier(self) -> IpcCallerAuthorityTier {
        match self {
            Self::PackageResolve | Self::PackageStatus => IpcCallerAuthorityTier::AnyLocalCaller,
            Self::StatusHealth
            | Self::StatusJobs
            | Self::StatusArchive
            | Self::StatusFootprint
            | Self::StatusIndependence
            | Self::StatusDiagnostics
            | Self::SettingsSchema
            | Self::SettingsGet
            | Self::SettingsExport
            | Self::JobRepair
            | Self::SettingsSetUnprotected
            | Self::SettingsResetUnprotected => IpcCallerAuthorityTier::ControlPrincipal,
            Self::SettingsSetPresenceRequired
            | Self::SettingsResetPresenceRequired
            | Self::SettingsImport
            | Self::JobCancel
            | Self::IdentityCreate
            | Self::IdentityImport
            | Self::IdentityRotatePqCommitment
            | Self::IdentityRegisterEnvelopeKeys
            | Self::IdentityConnectWallet
            | Self::IdentityExport
            | Self::IdentityUpgradeCustody
            | Self::DevicePair
            | Self::DeviceAdmit
            | Self::DeviceRescope
            | Self::DeviceRevoke
            | Self::EntitlementAcquire
            | Self::EntitlementTransfer
            | Self::PublishPackage
            | Self::ClaimSubmit
            | Self::AdminUninstall => IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        }
    }

    /// Returns `true` iff this operation requires interactive daemon-owned `XA-02` local-presence confirmation.
    #[must_use]
    pub const fn requires_local_presence(self) -> bool {
        match self.required_authority_tier() {
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
                false
            }
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => true,
        }
    }

    /// Returns `true` iff this operation mutates daemon/control state and requires an issue-time `StageIdempotencyKey`.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        match self {
            Self::PackageResolve
            | Self::PackageStatus
            | Self::StatusHealth
            | Self::StatusJobs
            | Self::StatusArchive
            | Self::StatusFootprint
            | Self::StatusIndependence
            | Self::StatusDiagnostics
            | Self::SettingsSchema
            | Self::SettingsGet
            | Self::SettingsExport => false,
            Self::JobRepair
            | Self::SettingsSetUnprotected
            | Self::SettingsResetUnprotected
            | Self::SettingsSetPresenceRequired
            | Self::SettingsResetPresenceRequired
            | Self::SettingsImport
            | Self::JobCancel
            | Self::IdentityCreate
            | Self::IdentityImport
            | Self::IdentityRotatePqCommitment
            | Self::IdentityRegisterEnvelopeKeys
            | Self::IdentityConnectWallet
            | Self::IdentityExport
            | Self::IdentityUpgradeCustody
            | Self::DevicePair
            | Self::DeviceAdmit
            | Self::DeviceRescope
            | Self::DeviceRevoke
            | Self::EntitlementAcquire
            | Self::EntitlementTransfer
            | Self::PublishPackage
            | Self::ClaimSubmit
            | Self::AdminUninstall => true,
        }
    }

    /// Returns `true` iff this operation requires a durable consent-trace mutation record.
    #[must_use]
    pub const fn requires_consent_trace_record(self) -> bool {
        match self {
            Self::PackageResolve
            | Self::PackageStatus
            | Self::StatusHealth
            | Self::StatusJobs
            | Self::StatusArchive
            | Self::StatusFootprint
            | Self::StatusIndependence
            | Self::StatusDiagnostics
            | Self::SettingsSchema
            | Self::SettingsGet
            | Self::SettingsExport
            | Self::JobRepair => false,
            Self::SettingsSetUnprotected
            | Self::SettingsResetUnprotected
            | Self::SettingsSetPresenceRequired
            | Self::SettingsResetPresenceRequired
            | Self::SettingsImport
            | Self::JobCancel
            | Self::IdentityCreate
            | Self::IdentityImport
            | Self::IdentityRotatePqCommitment
            | Self::IdentityRegisterEnvelopeKeys
            | Self::IdentityConnectWallet
            | Self::IdentityExport
            | Self::IdentityUpgradeCustody
            | Self::DevicePair
            | Self::DeviceAdmit
            | Self::DeviceRescope
            | Self::DeviceRevoke
            | Self::EntitlementAcquire
            | Self::EntitlementTransfer
            | Self::PublishPackage
            | Self::ClaimSubmit
            | Self::AdminUninstall => true,
        }
    }
}

impl TryFrom<&str> for IpcOperationIdentifier {
    type Error = IpcDeclarationError;

    fn try_from(value: &str) -> IpcOperationIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcOperationIdentifier {
    type Error = IpcDeclarationError;

    fn try_from(value: u8) -> IpcOperationIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
