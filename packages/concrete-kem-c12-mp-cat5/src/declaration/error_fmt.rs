//! Secret-free [`std::fmt::Display`] formatting and [`std::error::Error`] source delegation for [`super::C12MpCat5DeclarationError`].

use std::collections::BTreeSet;

use entropy_port::declaration::EntropyDrawBounds;
use hashing_port::declaration::HashingOperationKind;
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use super::interface::{C12MpCat5DeclarationError, C12MpCat5InnerFamily};

fn write_inner_family_set(
    formatter: &mut std::fmt::Formatter<'_>,
    families: &BTreeSet<C12MpCat5InnerFamily>,
) -> std::fmt::Result {
    write!(formatter, "[")?;
    for (index, family) in families.iter().enumerate() {
        if index > 0 {
            write!(formatter, ", ")?;
        }
        write!(formatter, "{}", family.name())?;
    }
    write!(formatter, "]")
}

fn write_hashing_operations_set(
    formatter: &mut std::fmt::Formatter<'_>,
    operations: &BTreeSet<HashingOperationKind>,
) -> std::fmt::Result {
    write!(formatter, "[")?;
    for (index, operation) in operations.iter().enumerate() {
        if index > 0 {
            write!(formatter, ", ")?;
        }
        write!(formatter, "{}", operation.name())?;
    }
    write!(formatter, "]")
}

fn write_entropy_bounds(
    formatter: &mut std::fmt::Formatter<'_>,
    bounds: EntropyDrawBounds,
) -> std::fmt::Result {
    write!(
        formatter,
        "{}..={}",
        bounds.min_draw_byte_length(),
        bounds.max_draw_byte_length()
    )
}

impl std::fmt::Display for C12MpCat5DeclarationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized {} identifier spelling '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized {} wire code {wire_code}",
                domain.name()
            ),
            Self::MemberSelectionMismatch { expected, actual } => write!(
                formatter,
                "declaration member selection mismatch: expected '{}', received '{}'",
                expected.name(),
                actual.name()
            ),
            Self::InnerFamiliesSetMismatch { expected, actual } => {
                write!(formatter, "inner families set mismatch: expected ")?;
                write_inner_family_set(formatter, expected)?;
                write!(formatter, ", received ")?;
                write_inner_family_set(formatter, actual)
            }
            Self::InvalidEntropyDrawInterval {
                min_draw_bytes,
                max_draw_bytes,
            } => write!(
                formatter,
                "invalid inner entropy draw interval {min_draw_bytes}..={max_draw_bytes} bytes (expected 32..=512 bytes)"
            ),
            Self::EntropyHandleScopeDisagreement {
                expected_bounds,
                actual_bounds,
            } => {
                write!(formatter, "entropy handle scope disagreement: expected ")?;
                write_entropy_bounds(formatter, *expected_bounds)?;
                write!(formatter, " bytes, received ")?;
                write_entropy_bounds(formatter, *actual_bounds)?;
                write!(formatter, " bytes")
            }
            Self::EntropyDrawWidthOutOfScope {
                requested_draw_bytes,
                allowed_bounds,
            } => {
                write!(
                    formatter,
                    "requested entropy draw width {requested_draw_bytes} bytes falls outside allowed scope "
                )?;
                write_entropy_bounds(formatter, *allowed_bounds)?;
                write!(formatter, " bytes")
            }
            Self::UnexpectedHashingMember { expected, actual } => write!(
                formatter,
                "unexpected inner hashing member: expected '{}', received '{}'",
                expected.name(),
                actual.name()
            ),
            Self::InsufficientHashingSecurityTier { expected, actual } => write!(
                formatter,
                "insufficient inner hashing security tier: expected '{}', received '{}'",
                expected.name(),
                actual.name()
            ),
            Self::UnsupportedHashingCustomization { required_mode } => write!(
                formatter,
                "inner hashing member does not support required customization mode '{}'",
                required_mode.name()
            ),
            Self::UnsupportedHashingInputRole { required_role } => write!(
                formatter,
                "inner hashing member does not support required byte-input role '{}'",
                required_role.name()
            ),
            Self::HashingOperationsSetMismatch { expected, actual } => {
                write!(
                    formatter,
                    "inner hashing operations set mismatch: expected "
                )?;
                write_hashing_operations_set(formatter, expected)?;
                write!(formatter, ", received ")?;
                write_hashing_operations_set(formatter, actual)
            }
            Self::InvalidHashingXofCeilingFloor {
                expected_min_bytes,
                actual_min_bytes,
            } => write!(
                formatter,
                "invalid inner hashing xof ceiling floor: expected {expected_min_bytes} bytes, received {actual_min_bytes} bytes"
            ),
            Self::InsufficientHashingXofCeiling {
                required_min_bytes,
                actual_public_xof_bytes,
                actual_secret_xof_bytes,
            } => write!(
                formatter,
                "insufficient inner hashing xof ceiling: required at least {required_min_bytes} bytes, received public {actual_public_xof_bytes} bytes and secret {actual_secret_xof_bytes} bytes"
            ),
            Self::UnexpectedKdfMember { expected, actual } => write!(
                formatter,
                "unexpected inner kdf member: expected '{}', received '{}'",
                expected.name(),
                actual.name()
            ),
            Self::UnsupportedKdfOperationMode { required_mode } => write!(
                formatter,
                "inner kdf member does not support required operation mode '{}'",
                required_mode.name()
            ),
            Self::UnsupportedKdfDomainProfile { required_profile } => write!(
                formatter,
                "inner kdf member does not support required domain profile '{}'",
                required_profile.name()
            ),
            Self::InvalidKdfOutputWidth {
                expected_width,
                actual_width,
            } => write!(
                formatter,
                "invalid inner kdf output width: expected '{}' ({} bytes), received '{}' ({} bytes)",
                expected_width.kind().name(),
                expected_width.byte_length(),
                actual_width.kind().name(),
                actual_width.byte_length()
            ),
            Self::IncompatibleKdfOutputBounds {
                required_bytes,
                min_output_bytes,
                max_output_bytes,
            } => write!(
                formatter,
                "incompatible inner kdf output bounds {min_output_bytes}..={max_output_bytes} bytes: does not include required {required_bytes} bytes"
            ),
            Self::MissingKdfCrossSlotRelation { required_relation } => write!(
                formatter,
                "inner kdf member lacks required cross-slot relation '{}'",
                required_relation.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlementScope => write!(
                formatter,
                "holder-assisted '{}' delivery purpose is refused under '{}'",
                DeliveryPurpose::Grant.name(),
                IdentityScope::Entitlement.name()
            ),
            Self::UnsupportedIdentityScope { attempted_scope } => write!(
                formatter,
                "unsupported identity scope '{}' for asset-only member",
                attempted_scope.name()
            ),
            Self::IncompatibleOperationDeliveryPurpose {
                operation,
                delivery_purpose,
            } => {
                let purpose_name = match delivery_purpose {
                    Some(purpose) => purpose.name(),
                    None => "none",
                };
                write!(
                    formatter,
                    "incompatible kem operation '{}' and delivery purpose '{purpose_name}'",
                    operation.name()
                )
            }
            Self::KemDeclaration(inner) => std::fmt::Display::fmt(inner, formatter),
            Self::EntropyDeclaration(inner) => std::fmt::Display::fmt(inner, formatter),
        }
    }
}

impl std::error::Error for C12MpCat5DeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::KemDeclaration(inner) => Some(inner),
            Self::EntropyDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::MemberSelectionMismatch { .. }
            | Self::InnerFamiliesSetMismatch { .. }
            | Self::InvalidEntropyDrawInterval { .. }
            | Self::EntropyHandleScopeDisagreement { .. }
            | Self::EntropyDrawWidthOutOfScope { .. }
            | Self::UnexpectedHashingMember { .. }
            | Self::InsufficientHashingSecurityTier { .. }
            | Self::UnsupportedHashingCustomization { .. }
            | Self::UnsupportedHashingInputRole { .. }
            | Self::HashingOperationsSetMismatch { .. }
            | Self::InvalidHashingXofCeilingFloor { .. }
            | Self::InsufficientHashingXofCeiling { .. }
            | Self::UnexpectedKdfMember { .. }
            | Self::UnsupportedKdfOperationMode { .. }
            | Self::UnsupportedKdfDomainProfile { .. }
            | Self::InvalidKdfOutputWidth { .. }
            | Self::IncompatibleKdfOutputBounds { .. }
            | Self::MissingKdfCrossSlotRelation { .. }
            | Self::HolderAssistedGrantRefusedForEntitlementScope
            | Self::UnsupportedIdentityScope { .. }
            | Self::IncompatibleOperationDeliveryPurpose { .. } => None,
        }
    }
}
