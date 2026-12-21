//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IngestCompositionRefusal`].

use std::error::Error;
use std::fmt;

use super::interface::IngestCompositionRefusal;

impl fmt::Display for IngestCompositionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberAndNamespaceAlignment {
                declared_source,
                requested_source,
                declared_namespace,
                requested_namespace,
            } => write!(
                f,
                "ingest member/namespace alignment mismatch: declared ({}, {}) vs requested ({}, {})",
                declared_source.name(),
                declared_namespace.name(),
                requested_source.name(),
                requested_namespace.name()
            ),
            Self::MissingDeclaredSingleUseSlot { slot } => write!(
                f,
                "ingest declaration omits required single-use slot declaration for {}",
                slot.name()
            ),
            Self::SingleUseCustodyForbidden {
                slot,
                forbidden_form,
            } => write!(
                f,
                "ingest read-only slot {} forbids single-use custody form {forbidden_form}",
                slot.name()
            ),
            Self::SecretMaterialForbidden {
                slot,
                secret_form,
                custody_class,
            } => write!(
                f,
                "ingest read-only slot {} forbids secret material {secret_form} ({})",
                slot.name(),
                custody_class.name()
            ),
            Self::DisallowedIdempotencyScope { scope_kind } => write!(
                f,
                "ingest read-only port refuses disallowed idempotency scope {}",
                scope_kind.name()
            ),
            Self::UnsupportedAttestationSchemePolicy { requested_policy } => write!(
                f,
                "ingest declaration does not admit attestation scheme policy {}",
                requested_policy.name()
            ),
            Self::DisallowedAttestationSignatureScheme {
                scheme_policy,
                disallowed_scheme,
            } => write!(
                f,
                "ingest attestation scheme policy {} refuses signature scheme {}",
                scheme_policy.name(),
                disallowed_scheme.name()
            ),
            Self::TarballCeilingOutsideDeclaration {
                requested_ceiling,
                min_declared,
                max_declared,
            } => write!(
                f,
                "ingest tarball ceiling {} bytes lies outside declared range {}..={} bytes",
                requested_ceiling.max_bytes(),
                min_declared.max_bytes(),
                max_declared.max_bytes()
            ),
            Self::DeadlineOutsideDeclaration {
                requested_deadline_millis,
                min_declared_millis,
                max_declared_millis,
            } => write!(
                f,
                "ingest deadline {requested_deadline_millis} ms lies outside declared range {min_declared_millis}..={max_declared_millis} ms"
            ),
            Self::RetryBudgetOutsideDeclaration {
                requested_attempts,
                max_declared_attempts,
                base_backoff_millis,
                deadline_millis,
            } => write!(
                f,
                "ingest retry budget ({requested_attempts} attempts, {base_backoff_millis} ms backoff) violates declared max {max_declared_attempts} attempts or {deadline_millis} ms deadline"
            ),
            Self::InvalidUpstreamTlsProfileForm { actual_form } => write!(
                f,
                "ingest upstream transport requires webpki TLS 1.3 profile, refused {}",
                actual_form.name()
            ),
            Self::NonPublicPlaintextDisclosureMode { actual_mode } => write!(
                f,
                "ingest public tarball intake requires public plaintext disclosure mode, refused {}",
                actual_mode.name()
            ),
            Self::NonCtMerkle512PlaintextScheme {
                slot,
                actual_scheme,
            } => match slot {
                Some(input_slot) => write!(
                    f,
                    "ingest input slot {} requires ct_merkle_512_4k_v1 plaintext commitment scheme, refused {}",
                    input_slot.name(),
                    actual_scheme.name()
                ),
                None => write!(
                    f,
                    "ingest stage plan requires ct_merkle_512_4k_v1 plaintext commitment scheme, refused {}",
                    actual_scheme.name()
                ),
            },
            Self::MissingRequiredCrossSlotRelation {
                operation_kind,
                missing_relation,
            } => write!(
                f,
                "ingest declaration omits cross-slot relation {} required for operation {}",
                missing_relation.name(),
                operation_kind.name()
            ),
            Self::MissingRequiredInnerSelection {
                operation_kind,
                missing_selection,
            } => write!(
                f,
                "ingest declaration omits inner family selection {} required for operation {}",
                missing_selection.name(),
                operation_kind.name()
            ),
            Self::InvalidOutputInheritance { inheritance } => write!(
                f,
                "ingest declaration carries invalid or missing output inheritance ({} -> {} via {})",
                inheritance.source_input_slot.name(),
                inheritance.output_slot.name(),
                inheritance.property.name()
            ),
            Self::OperationSlotMismatch {
                operation_kind,
                expected_slot,
                received_slot,
            } => write!(
                f,
                "ingest operation {} expects input slot {}, received {}",
                operation_kind.name(),
                expected_slot.name(),
                received_slot.name()
            ),
            Self::UnexpectedOutputFormOnInputSlot { slot } => write!(
                f,
                "ingest input slot {} received an output-side form descriptor",
                slot.name()
            ),
            Self::InputSlotTarballCeilingMismatch {
                plan_ceiling,
                slot_ceiling,
            } => write!(
                f,
                "ingest tarball fetch slot ceiling {} bytes disagrees with plan ceiling {} bytes",
                slot_ceiling.max_bytes(),
                plan_ceiling.max_bytes()
            ),
            Self::InputSlotCallBudgetMismatch {
                plan_budget,
                slot_budget,
            } => write!(
                f,
                "ingest tarball fetch slot call budget ({} ms, {} attempts, {} ms backoff) disagrees with plan budget ({} ms, {} attempts, {} ms backoff)",
                slot_budget.deadline_millis(),
                slot_budget.max_attempts(),
                slot_budget.base_backoff_millis(),
                plan_budget.deadline_millis(),
                plan_budget.max_attempts(),
                plan_budget.base_backoff_millis()
            ),
            Self::CrossSlotSchemePolicyMismatch {
                slot,
                plan_policy,
                slot_policy,
            } => write!(
                f,
                "ingest slot {} attestation scheme policy {} disagrees with plan policy {}",
                slot.name(),
                slot_policy.name(),
                plan_policy.name()
            ),
            Self::CrossSlotDescriptorFieldMismatch { slot } => write!(
                f,
                "ingest slot {} descriptor field disagrees with stage plan parameters",
                slot.name()
            ),
        }
    }
}

impl Error for IngestCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MemberAndNamespaceAlignment { .. }
            | Self::MissingDeclaredSingleUseSlot { .. }
            | Self::SingleUseCustodyForbidden { .. }
            | Self::SecretMaterialForbidden { .. }
            | Self::DisallowedIdempotencyScope { .. }
            | Self::UnsupportedAttestationSchemePolicy { .. }
            | Self::DisallowedAttestationSignatureScheme { .. }
            | Self::TarballCeilingOutsideDeclaration { .. }
            | Self::DeadlineOutsideDeclaration { .. }
            | Self::RetryBudgetOutsideDeclaration { .. }
            | Self::InvalidUpstreamTlsProfileForm { .. }
            | Self::NonPublicPlaintextDisclosureMode { .. }
            | Self::NonCtMerkle512PlaintextScheme { .. }
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::MissingRequiredInnerSelection { .. }
            | Self::InvalidOutputInheritance { .. }
            | Self::OperationSlotMismatch { .. }
            | Self::UnexpectedOutputFormOnInputSlot { .. }
            | Self::InputSlotTarballCeilingMismatch { .. }
            | Self::InputSlotCallBudgetMismatch { .. }
            | Self::CrossSlotSchemePolicyMismatch { .. }
            | Self::CrossSlotDescriptorFieldMismatch { .. } => None,
        }
    }
}
