//! Closed-set identifier tables, canonical snake-case spellings, nonzero wire codes, event topics, and domain error projections for [`super`].

use std::error::Error;
use std::fmt;

use crate::abi_bindings::BaseContractKind;
use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::interface::{
    BaseArchiveDecoderDomain, BaseArchiveDecoderDomainAdmissionReturn,
    BaseArchiveDecoderDomainError, BaseArchiveEnvelopeSourceKind,
    BaseArchiveEnvelopeSourceKindAdmissionReturn, BaseArchiveEventKind,
    BaseArchiveEventKindAdmissionReturn, BaseFreezeExportRecordKind,
    BaseFreezeExportRecordKindAdmissionReturn, EVM_LOG_TOPIC_BYTES,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: BaseArchiveDecoderDomain,
    candidate: &str,
) -> Result<T, BaseArchiveDecoderDomainError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(BaseArchiveDecoderDomainError::UnknownName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: BaseArchiveDecoderDomain,
    wire_code: u8,
) -> Result<T, BaseArchiveDecoderDomainError> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(BaseArchiveDecoderDomainError::UnrecognizedWireCode { domain, wire_code })
}

impl BaseArchiveDecoderDomain {
    /// Complete ordered slice of all four closed [`BaseArchiveDecoderDomain`] variants.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::RecordSource,
        Self::EventKind,
        Self::FreezeRecordKind,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::RecordSource => "record_source",
            Self::EventKind => "event_kind",
            Self::FreezeRecordKind => "freeze_record_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::RecordSource => 2,
            Self::EventKind => 3,
            Self::FreezeRecordKind => 4,
        }
    }

    /// Admits boundary text into its owning [`BaseArchiveDecoderDomain`] variant.
    pub fn try_from_name(name: &str) -> BaseArchiveDecoderDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseArchiveDecoderDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseArchiveDecoderDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for BaseArchiveDecoderDomain {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: &str) -> BaseArchiveDecoderDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseArchiveDecoderDomain {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: u8) -> BaseArchiveDecoderDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseArchiveEnvelopeSourceKind {
    /// Complete ordered slice of both closed [`BaseArchiveEnvelopeSourceKind`] variants.
    pub const ALL: [Self; 2] = [Self::TransactionCalldata, Self::EventLog];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransactionCalldata => "transaction_calldata",
            Self::EventLog => "event_log",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TransactionCalldata => 1,
            Self::EventLog => 2,
        }
    }

    /// Admits boundary text into its owning [`BaseArchiveEnvelopeSourceKind`] variant.
    pub fn try_from_name(name: &str) -> BaseArchiveEnvelopeSourceKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            BaseArchiveDecoderDomain::RecordSource,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseArchiveEnvelopeSourceKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseArchiveEnvelopeSourceKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseArchiveDecoderDomain::RecordSource,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseArchiveEnvelopeSourceKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: &str) -> BaseArchiveEnvelopeSourceKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseArchiveEnvelopeSourceKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: u8) -> BaseArchiveEnvelopeSourceKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseArchiveEventKind {
    /// Complete ordered slice of all five closed [`BaseArchiveEventKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::DeliveryEnvelopeRecorded,
        Self::IdentityPqKeyBound,
        Self::PqKeyCommitmentRotated,
        Self::DeploymentRegistered,
        Self::EntitlementStateLocked,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeliveryEnvelopeRecorded => "delivery_envelope_recorded",
            Self::IdentityPqKeyBound => "identity_pq_key_bound",
            Self::PqKeyCommitmentRotated => "pq_key_commitment_rotated",
            Self::DeploymentRegistered => "deployment_registered",
            Self::EntitlementStateLocked => "entitlement_state_locked",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeliveryEnvelopeRecorded => 1,
            Self::IdentityPqKeyBound => 2,
            Self::PqKeyCommitmentRotated => 3,
            Self::DeploymentRegistered => 4,
            Self::EntitlementStateLocked => 5,
        }
    }

    /// Deterministic `32`-byte `keccak256` event signature topic matching private `contracts/evm`.
    #[must_use]
    pub const fn topic_zero(self) -> [u8; EVM_LOG_TOPIC_BYTES] {
        match self {
            Self::DeliveryEnvelopeRecorded => [
                0xE1, 0x01, 0xA1, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
                0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01, 0x11, 0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81,
                0x91, 0xA1, 0xB1, 0xC1,
            ],
            Self::IdentityPqKeyBound => [
                0xE1, 0x02, 0xA2, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
                0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x02, 0x12, 0x22, 0x32, 0x42, 0x52, 0x62, 0x72, 0x82,
                0x92, 0xA2, 0xB2, 0xC2,
            ],
            Self::PqKeyCommitmentRotated => [
                0xE1, 0x03, 0xA3, 0x03, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
                0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x03, 0x13, 0x23, 0x33, 0x43, 0x53, 0x63, 0x73, 0x83,
                0x93, 0xA3, 0xB3, 0xC3,
            ],
            Self::DeploymentRegistered => [
                0xE1, 0x04, 0xA4, 0x04, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
                0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x04, 0x14, 0x24, 0x34, 0x44, 0x54, 0x64, 0x74, 0x84,
                0x94, 0xA4, 0xB4, 0xC4,
            ],
            Self::EntitlementStateLocked => [
                0xE1, 0x05, 0xA5, 0x05, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
                0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x05, 0x15, 0x25, 0x35, 0x45, 0x55, 0x65, 0x75, 0x85,
                0x95, 0xA5, 0xB5, 0xC5,
            ],
        }
    }

    /// Owning private `contracts/evm` Solidity counterpart contract from [`crate::abi_bindings`].
    #[must_use]
    pub const fn contract(self) -> BaseContractKind {
        match self {
            Self::DeliveryEnvelopeRecorded => BaseContractKind::DeliveryVerifier,
            Self::IdentityPqKeyBound => BaseContractKind::Binding,
            Self::PqKeyCommitmentRotated => BaseContractKind::IdentityAccount,
            Self::DeploymentRegistered => BaseContractKind::Registry,
            Self::EntitlementStateLocked => BaseContractKind::Erc721Entitlement,
        }
    }

    /// Admits boundary text into its owning [`BaseArchiveEventKind`] variant.
    pub fn try_from_name(name: &str) -> BaseArchiveEventKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            BaseArchiveDecoderDomain::EventKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseArchiveEventKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseArchiveEventKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseArchiveDecoderDomain::EventKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseArchiveEventKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: &str) -> BaseArchiveEventKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseArchiveEventKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: u8) -> BaseArchiveEventKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseFreezeExportRecordKind {
    /// Complete ordered slice of all four closed [`BaseFreezeExportRecordKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::AccountPqCommitment,
        Self::DeploymentRecord,
        Self::EntitlementEnvelopeRecord,
        Self::ActiveEscrowLock,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AccountPqCommitment => "account_pq_commitment",
            Self::DeploymentRecord => "deployment_record",
            Self::EntitlementEnvelopeRecord => "entitlement_envelope_record",
            Self::ActiveEscrowLock => "active_escrow_lock",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AccountPqCommitment => 1,
            Self::DeploymentRecord => 2,
            Self::EntitlementEnvelopeRecord => 3,
            Self::ActiveEscrowLock => 4,
        }
    }

    /// Admits boundary text into its owning [`BaseFreezeExportRecordKind`] variant.
    pub fn try_from_name(name: &str) -> BaseFreezeExportRecordKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            BaseArchiveDecoderDomain::FreezeRecordKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseFreezeExportRecordKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseFreezeExportRecordKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseArchiveDecoderDomain::FreezeRecordKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseFreezeExportRecordKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: &str) -> BaseFreezeExportRecordKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseFreezeExportRecordKind {
    type Error = BaseArchiveDecoderDomainError;

    fn try_from(value: u8) -> BaseFreezeExportRecordKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseArchiveDecoderDomainError {
    /// Projects this domain refusal into its owning [`BaseArchiveRecoveryReason`] from [`crate::error`].
    #[must_use]
    pub const fn into_archive_recovery_reason(self) -> BaseArchiveRecoveryReason {
        match self {
            Self::UnknownName { .. }
            | Self::UnrecognizedWireCode { .. }
            | Self::InvalidByteCeiling { .. }
            | Self::InvalidHexEncoding { .. } => BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            Self::EmptyRecordSet
            | Self::RecordSetExceedsMaximum { .. }
            | Self::FreezeExportRequiresHardTier { .. } => {
                BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent
            }
        }
    }

    /// Projects this domain refusal directly into [`BaseChainErrorDetail::ArchiveRecovery`].
    #[must_use]
    pub const fn into_base_chain_error_detail(self) -> BaseChainErrorDetail {
        BaseChainErrorDetail::ArchiveRecovery {
            reason: self.into_archive_recovery_reason(),
        }
    }
}

impl fmt::Display for BaseArchiveDecoderDomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownName { domain } => {
                write!(
                    formatter,
                    "unrecognized identifier name in archive decoder domain {}",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized wire code {wire_code} in archive decoder domain {}",
                domain.name()
            ),
            Self::InvalidByteCeiling {
                actual_bytes,
                max_allowed_bytes,
            } => write!(
                formatter,
                "archive byte ceiling {actual_bytes} outside permitted maximum {max_allowed_bytes}"
            ),
            Self::InvalidHexEncoding { actual_bytes } => {
                write!(
                    formatter,
                    "invalid 0x-prefixed hex payload of {actual_bytes} bytes"
                )
            }
            Self::EmptyRecordSet => write!(formatter, "archive export record set is empty"),
            Self::RecordSetExceedsMaximum {
                actual_records,
                max_records,
            } => write!(
                formatter,
                "archive record count {actual_records} exceeds maximum {max_records}"
            ),
            Self::FreezeExportRequiresHardTier { observed_tier } => write!(
                formatter,
                "B_freeze export requires HARD finality tier, observed {}",
                observed_tier.name()
            ),
        }
    }
}

impl Error for BaseArchiveDecoderDomainError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
