//! Secret-free `Debug`, `Display`, outer `PartialEq`/`Eq`, and `std::error::Error` implementations for [`super`] errors.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::SeedHostIdentifier;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileOutputViolation, SeedHostReconcileValidationError,
    SeedHostStoreRecordIntegrityError,
};

impl Display for SeedHostReconcileValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized seed-host reconcile {} identifier '{}'",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized seed-host reconcile {} wire code {}",
                domain.name(),
                wire_code
            ),
            Self::ReadOnlyOperationNotReconcilable { operation } => write!(
                f,
                "read-only seed-host operation {} cannot be reconciled",
                operation.name()
            ),
            Self::SagaRunKeyScopeForbidden { scope_kind } => write!(
                f,
                "seed-host reconciliation forbids stage key scope {}",
                scope_kind.name()
            ),
            Self::ZeroReconcileStartTimestamp => {
                f.write_str("seed-host reconciliation start timestamp must be nonzero")
            }
            Self::SingleUseOrEncryptedOutcomeOutputForbidden {
                slot_index,
                custody_mode,
            } => write!(
                f,
                "seed-host reconciliation forbids {} outcome output slot {}",
                custody_mode.name(),
                slot_index
            ),
            Self::InvalidSingleUseTicketDescriptor { ticket_form } => write!(
                f,
                "invalid seed-host single-use ticket form descriptor {}",
                ticket_form
            ),
        }
    }
}

impl Error for SeedHostReconcileValidationError {}

impl Display for SeedHostStoreRecordIntegrityError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.active_fencing_token {
            Some(token) => write!(
                f,
                "seed-host store record integrity failure {} (fencing_token={}, custodied_slots={})",
                self.integrity_kind.name(),
                token.sequence(),
                self.custodied_slot_summaries.len()
            ),
            None => write!(
                f,
                "seed-host store record integrity failure {} (custodied_slots={})",
                self.integrity_kind.name(),
                self.custodied_slot_summaries.len()
            ),
        }
    }
}

impl Error for SeedHostStoreRecordIntegrityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.boundary_source.as_ref().map(|err| {
            let err_ref: &(dyn Error + 'static) = err;
            err_ref
        })
    }
}

impl Display for SeedHostReconcileOutputViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.slot {
            Some(slot) => write!(
                f,
                "seed-host emitted output violation {} on member {} operation {} slot {}",
                self.violation_kind.name(),
                self.member_id.name(),
                self.expected_output_form.operation().name(),
                slot.name()
            ),
            None => write!(
                f,
                "seed-host emitted output violation {} on member {} operation {}",
                self.violation_kind.name(),
                self.member_id.name(),
                self.expected_output_form.operation().name()
            ),
        }
    }
}

impl Error for SeedHostReconcileOutputViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.boundary_source.as_ref().map(|err| {
            let err_ref: &(dyn Error + 'static) = err;
            err_ref
        })
    }
}

impl PartialEq for SeedHostReconcileError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::UnselectedMember {
                    identifier: l_id,
                    declared_member_id: l_decl,
                },
                Self::UnselectedMember {
                    identifier: r_id,
                    declared_member_id: r_decl,
                },
            ) => l_id == r_id && l_decl == r_decl,
            (Self::Validation(l), Self::Validation(r)) => l == r,
            (Self::Acceptance(l), Self::Acceptance(r)) => l == r,
            (Self::IdempotencyStore(l), Self::IdempotencyStore(r)) => l == r,
            (Self::StoreRecordIntegrity(l), Self::StoreRecordIntegrity(r)) => l == r,
            (
                Self::SeedHostPort {
                    lease_context: l_ctx,
                    source: l_src,
                },
                Self::SeedHostPort {
                    lease_context: r_ctx,
                    source: r_src,
                },
            ) => l_ctx == r_ctx && l_src == r_src,
            (Self::EmittedOutputViolation(l), Self::EmittedOutputViolation(r)) => l == r,
            (
                Self::UnselectedMember { .. }
                | Self::Validation(_)
                | Self::Acceptance(_)
                | Self::IdempotencyStore(_)
                | Self::StoreRecordIntegrity(_)
                | Self::SeedHostPort { .. }
                | Self::EmittedOutputViolation(_),
                _,
            ) => false,
        }
    }
}

impl Eq for SeedHostReconcileError {}

impl Debug for SeedHostReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedMember {
                identifier,
                declared_member_id,
            } => f
                .debug_struct("UnselectedMember")
                .field("identifier", &identifier.name())
                .field(
                    "declared_member_id",
                    &declared_member_id.map(SeedHostIdentifier::name),
                )
                .finish(),
            Self::Validation(err) => f.debug_tuple("Validation").field(err).finish(),
            Self::Acceptance(err) => f.debug_tuple("Acceptance").field(err).finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::StoreRecordIntegrity(err) => {
                f.debug_tuple("StoreRecordIntegrity").field(err).finish()
            }
            Self::SeedHostPort {
                lease_context,
                source,
            } => f
                .debug_struct("SeedHostPort")
                .field("fencing_token", &lease_context.fencing_token.sequence())
                .field("source", source)
                .finish(),
            Self::EmittedOutputViolation(err) => {
                f.debug_tuple("EmittedOutputViolation").field(err).finish()
            }
        }
    }
}

impl Display for SeedHostReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedMember {
                identifier,
                declared_member_id: Some(declared),
            } => write!(
                f,
                "seed-host reconcile member {} miskeyed against declaration {}",
                identifier.name(),
                declared.name()
            ),
            Self::UnselectedMember {
                identifier,
                declared_member_id: None,
            } => write!(
                f,
                "seed-host reconcile member {} is not registered",
                identifier.name()
            ),
            Self::Validation(err) => Display::fmt(err, f),
            Self::Acceptance(err) => Display::fmt(err, f),
            Self::IdempotencyStore(err) => Display::fmt(err, f),
            Self::StoreRecordIntegrity(err) => Display::fmt(err, f),
            Self::SeedHostPort {
                lease_context,
                source,
            } => write!(
                f,
                "seed-host reconcile port call failed (fencing_token={}): {}",
                lease_context.fencing_token.sequence(),
                source
            ),
            Self::EmittedOutputViolation(err) => Display::fmt(err, f),
        }
    }
}

impl Error for SeedHostReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnselectedMember { .. } | Self::Validation(_) => None,
            Self::Acceptance(err) => Some(err),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::StoreRecordIntegrity(err) => Some(err.as_ref()),
            Self::SeedHostPort { source, .. } => Some(source.as_ref()),
            Self::EmittedOutputViolation(err) => Some(err.as_ref()),
        }
    }
}
