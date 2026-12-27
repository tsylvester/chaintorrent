//! Public member-identity constants and parameter structs for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use cas_port::declaration::{CasIdentifier, CasInnerSelectionPolicy};

use crate::settings::FilesystemCasSettings;

/// Fixed family member identifier for the local atomic temp-then-rename filesystem CAS adapter.
pub const FILESYSTEM_CAS_IDENTIFIER: CasIdentifier = CasIdentifier::Filesystem;

/// Additive settlement outcome-record envelope version emitted for durable saga custody.
pub const FILESYSTEM_CAS_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Inner-call selection policy declaring a process-boundary leaf member over injected OS/storage/hashing ports.
pub const FILESYSTEM_CAS_INNER_SELECTION_POLICY: CasInnerSelectionPolicy =
    CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter;

/// Declares admission of bounded non-secret `SingleUseFormDescriptor::PublicUnscoped` CAS tickets while refusing all secret single-use forms (`PR-04`).
pub const FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT: bool = true;

/// Parameters for [`super::filesystem_cas_member_declaration_for_settings`] borrowing validated holder-scoped settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilesystemCasDeclarationForSettingsParams<'a> {
    /// Validated holder-scoped filesystem CAS settings narrowing quota mode, eviction policy, and tarball ceiling.
    pub settings: &'a FilesystemCasSettings,
}

/// Parameters for [`super::filesystem_cas_admits_single_use_ticket_form`] carrying a candidate single-use form descriptor (`PR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilesystemCasSingleUseTicketCheckParams {
    /// Candidate single-use form descriptor validated for secret exclusion and byte-length bounds.
    pub ticket_form: SingleUseFormDescriptor,
}
