//! Static member identity, inner-selection, path-depth, and custody-envelope constants and trusted four-slot declaration signature types for [`super`].

use boundary_wrappers::secret_wrapper::{MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH};
use filesystem_port::declaration::{
    FilesystemDeclarationReturn, FilesystemIdentifier, MAX_RELATIVE_PATH_DEPTH,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::settings::OsFilesystemSettings;

/// Fixed family member identifier owned by `adapter-filesystem-os` (`FilesystemIdentifier::Os`).
pub const OS_FILESYSTEM_MEMBER_IDENTIFIER: FilesystemIdentifier = FilesystemIdentifier::Os;

/// Static inner family selection count (`0_usize`), explicitly binding zero `idempotency-store-port` inner selections so the declaration graph stays strictly acyclic.
pub const OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT: usize = 0_usize;

/// Upper relative directory depth (`16_u8`, anchored to [`MAX_RELATIVE_PATH_DEPTH`]) declared on `NamedRelativeEntry` and `IdentityPartitioned` path descriptors.
pub const OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH: u8 = MAX_RELATIVE_PATH_DEPTH;

/// `256`-bit (`32`-byte) custody-protected key and seed width declared for `WrappingKey`, `HolderSeed`, and `PublisherDerivationSeed` descriptors.
pub const OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH: usize = 32_usize;

/// `512`-bit (`64`-byte, anchored to [`BYTES64_IDENTIFIER_BYTES`]) custody-protected secret width declared for `IdentitySigningKey`, `PostQuantumAnchorKey`, `RecipientEnvelopeSecret`, and `IssuanceSecret` descriptors.
pub const OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH: usize = BYTES64_IDENTIFIER_BYTES;

const _: () = assert!(
    OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH >= MIN_SECRET_BYTE_LENGTH
        && OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH <= MAX_SECRET_BYTE_LENGTH
);
const _: () = assert!(
    OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH >= MIN_SECRET_BYTE_LENGTH
        && OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH <= MAX_SECRET_BYTE_LENGTH
);

/// Fieldless collaborator slot for [`super::declare_os_filesystem`], holding zero external port handles because static declaration construction performs zero OS I/O and declares zero inner family selections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareOsFilesystemDeps {}

/// Fieldless trusted-parameter slot for [`super::declare_os_filesystem`], because every operational holder scope, call-deadline ceiling, and max-I/O ceiling arrives in [`DeclareOsFilesystemPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOsFilesystemParams {}

/// Trusted declaration payload for [`super::declare_os_filesystem`] carrying already-admitted holder-scoped [`OsFilesystemSettings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOsFilesystemPayload {
    /// Validated holder-scoped operating-system filesystem settings narrowed at configuration intake.
    pub settings: OsFilesystemSettings,
}

/// Two-arm return alias for [`super::declare_os_filesystem`], propagating [`filesystem_port::declaration::FilesystemDeclarationError`] unchanged.
pub type DeclareOsFilesystemReturn = FilesystemDeclarationReturn;

/// Named four-slot standalone function signature for [`super::declare_os_filesystem`].
pub type DeclareOsFilesystemFn = fn(
    &DeclareOsFilesystemDeps,
    DeclareOsFilesystemParams,
    DeclareOsFilesystemPayload,
) -> DeclareOsFilesystemReturn;
