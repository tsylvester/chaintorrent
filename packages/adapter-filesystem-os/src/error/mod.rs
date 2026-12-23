//! Uniquely owned thread-safe `OsFilesystemError` preserving unconsumed single-use and custody-secret wrappers while confining operating-system I/O and permission failures over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`filesystem_port::declaration`], [`filesystem_port::error`], and [`filesystem_port::port`].
//!
//! This error folder of `adapter-filesystem-os` defines the adapter's uniquely owned, thread-safe (`Send + Sync + 'static`, zero `Arc` or `Rc`), secret-free member error `OsFilesystemError` together with its closed OS lifecycle phase, confined I/O failure, principal-permission violation, and failure-kind identifiers, upstream-preserving `OsFilesystemFailureDetail`, disposition-narrowed `OsFilesystemTypedDisposition`, and lossless lifting into `FilesystemError` from [`filesystem_port::error`].
//! Operating-system `std::io::Error` values are confined at the boundary into closed `OsIoFailureKind` values and optional `i32` OS codes so no raw `std::io::Error`, OS path buffer, POSIX mode integer, Windows ACL handle, or raw secret byte enters the member error or breaks `PartialEq` and `Eq` on typed reference downcasting (`FilesystemError::downcast_member_source_ref::<OsFilesystemError>()`).
//! Because `adapter-filesystem-os` declares zero inner family selections (`OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT == 0` in [`crate::declaration`]), `OsFilesystemError` carries zero inner family errors while surfacing `FilesystemDeclarationError`, `FilesystemPortError`, `SecretWrapperError`, `SingleUseWrapperError`, and `IdempotencyPrimitiveError` intact via `std::error::Error::source`.
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//!
//! Requirements:
//! - `SI-05@v2`
//! - `PR-04@v2`
//!
//! Architectural surface and owned types:
//! - Member identity constant:
//!   - `OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER` (`FilesystemIdentifier` = `OS_FILESYSTEM_MEMBER_IDENTIFIER` = `FilesystemIdentifier::Os` from [`crate::declaration`] and [`filesystem_port::declaration`]): fixed adapter member identity bound to every `OsFilesystemError` instance.
//! - Closed domain, lifecycle-phase, confined-I/O, permission-violation, and failure-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` refused so zero-initialized or cleared bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `OsFilesystemErrorDomain` (`OsFilesystemErrorDomainAdmissionReturn`; variants `Domain`, `Phase`, `IoFailureKind`, `PermissionViolationKind`, `FailureKind`; spellings `"domain"`, `"phase"`, `"io_failure_kind"`, `"permission_violation_kind"`, `"failure_kind"`; wire codes `1_u8..=5_u8`) typing unknown-name and invalid-wire-code refusals without storing closed-set domain names as raw text.
//!   - `OsFilesystemPhase` (`OsFilesystemPhaseAdmissionReturn`; variants `PathResolution`, `DirectoryCreation`, `PermissionVerification`, `EntryRead`, `StagingWrite`, `StagingSync`, `ProvisionalBackup`, `AtomicRename`, `ParentDirectorySync`, `BackupRetirement`, `ProvisionalRollback`, `EntryRemoval`, `DeadlineEnforcement`; lowercase snake-case spellings; wire codes `1_u8..=13_u8`) identifying the exact adapter lifecycle phase where an OS I/O, confinement, or deadline failure occurred so diagnostics name the failed capability without leaking OS paths or secret material.
//!   - `OsIoFailureKind` (`OsIoFailureKindAdmissionReturn`; variants `NotFound`, `PermissionDenied`, `AlreadyExists`, `InvalidInput`, `InvalidData`, `TimedOut`, `Interrupted`, `WouldBlock`, `WriteZero`, `UnexpectedEof`, `StorageFull`, `ReadOnlyFilesystem`, `NotADirectory`, `IsADirectory`, `DirectoryNotEmpty`, `CrossesDevices`, `InvalidFilename`, `Unsupported`, `Other`; lowercase snake-case spellings; wire codes `1_u8..=19_u8`), exposing `fn from_io_error_kind(kind: std::io::ErrorKind) -> Self` to confine Rust's `#[non_exhaustive]` `std::io::ErrorKind` into a totally ordered closed set via exact equality comparisons without wildcard `match` arms.
//!   - `OsPermissionViolationKind` (`OsPermissionViolationKindAdmissionReturn`; variants `ForeignPrincipalOwner`, `OverPermissiveAccessMode`, `ImmutableWriteSealMissing`, `AclEnforcementUnsupported`, `PermissionApplicationDenied`; lowercase snake-case spellings; wire codes `1_u8..=5_u8`) classifying `SI-05` principal-only directory/file access and `PR-04` immutable write-seal refusals without exposing POSIX mode integers or Windows ACL handles.
//!   - `OsFilesystemFailureKind` (`OsFilesystemFailureKindAdmissionReturn`; variants `IoOperation`, `PermissionPosture`, `SymlinkOrReparsePoint`, `UnexpectedEntryKind`, `RootConfinementEscape`, `CrossVolumeStagingMove`, `HolderScopeMismatch`, `WritePayloadExceedsMaxIo`, `ReadEntryExceedsMaxIo`, `MerkleCommitmentMismatch`, `MissingTargetEntry`, `IdempotentTargetContentMismatch`, `MissingProvisionalBackup`, `MissingStagingArtifact`, `ResumeByteLengthMismatch`, `CallDeadlineExceeded`, `BlockingTaskJoin`, `Declaration`, `Port`, `SecretWrapper`, `SingleUseWrapper`, `IdempotencyPrimitive`; lowercase snake-case spellings; wire codes `1_u8..=22_u8`) projecting `OsFilesystemFailureDetail` onto a unit closed-set identifier for secret-free diagnostics and instrumentation.
//! - Secret-free identifier admission error `OsFilesystemErrorAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero shared variant prefix or suffix) enumerating `UnrecognizedName { domain: OsFilesystemErrorDomain, unrecognized_name: String }` and `InvalidWireCode { domain: OsFilesystemErrorDomain, wire_code: u8 }`, with `Error::source` returning `None`.
//! - Confined failure detail and OS I/O extraction boundary:
//!   - `OsIoFailureParams<'a>` (`Debug`; `{ pub phase: OsFilesystemPhase, pub io_error: &'a std::io::Error }`) borrowing `std::io::Error` strictly at the confinement boundary so `std::io::Error` never crosses into owned error fields.
//!   - `OsFilesystemFailureDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw OS handles, path strings, or secret bytes, zero shared variant prefix or suffix) in exact 1-to-1 bijection with `OsFilesystemFailureKind`, exposing `const fn kind(&self) -> OsFilesystemFailureKind`, `fn from_io_error(params: OsIoFailureParams<'_>) -> Self`, and `fn source_error(&self) -> Option<&(dyn std::error::Error + 'static)>`:
//!     - Adapter-local OS, confinement, and permission (`SI-05`) variants (`source_error` returning `None`): `IoOperation { phase: OsFilesystemPhase, io_kind: OsIoFailureKind, optional_raw_os_error: Option<i32> }`, `PermissionPosture { permission_form: PrincipalPermissionFormDescriptor, violation: OsPermissionViolationKind }`, `SymlinkOrReparsePoint { path_form_kind: FilesystemPathFormKind, phase: OsFilesystemPhase }`, `UnexpectedEntryKind { expected_kind: FilesystemEntryKind, phase: OsFilesystemPhase }`, `RootConfinementEscape { path_form_kind: FilesystemPathFormKind, phase: OsFilesystemPhase }`, `CrossVolumeStagingMove { phase: OsFilesystemPhase }`, and `HolderScopeMismatch { adapter_scope: FilesystemHolderScope, requested_scope: FilesystemHolderScope }`;
//!     - Adapter-local content-addressing, atomic-commit (`PR-04`), rollback, resume, and deadline variants (`source_error` returning `None`): `WritePayloadExceedsMaxIo { actual_bytes: u64, max_io_bytes: u64 }`, `ReadEntryExceedsMaxIo { actual_bytes: u64, max_io_bytes: u64 }`, `MerkleCommitmentMismatch { path_form_kind: FilesystemPathFormKind }`, `MissingTargetEntry { path_form_kind: FilesystemPathFormKind }`, `IdempotentTargetContentMismatch { path_form_kind: FilesystemPathFormKind }`, `MissingProvisionalBackup { rollback_mode: CompensableRollbackMode }`, `MissingStagingArtifact { artifact_role: StagingArtifactRole }`, `ResumeByteLengthMismatch { expected_bytes: u64, actual_bytes: u64 }`, `CallDeadlineExceeded { deadline_millis: u64, phase: OsFilesystemPhase }`, and `BlockingTaskJoin { phase: OsFilesystemPhase }`;
//!     - Upstream error-preserving variants (`source_error` returning `Some(err)` intact, named by distinguishing callee noun): `Declaration(FilesystemDeclarationError)` from [`filesystem_port::declaration`], `Port(FilesystemPortError)` from [`filesystem_port::port`], `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`], and `IdempotencyPrimitive(IdempotencyPrimitiveError)` from [`boundary_wrappers::idempotency_primitives`].
//! - Disposition-narrowed pre-custody recovery sum and uniquely owned member error:
//!   - `OsFilesystemTypedDisposition` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero `Arc` or `Rc`, zero shared variant prefix or suffix) enumerating `PreCustody { disposition: FilesystemPreCustodyDisposition, optional_recovered_inputs: Option<FilesystemRecoveredInputs> }` and `SettledOrInFlight { disposition: FilesystemPostCustodyDisposition }` over the narrowed disposition subsets and move-only `FilesystemRecoveredInputs` from [`filesystem_port::error`] (making recovered single-use or secret wrappers structurally unrepresentable on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), with `const fn disposition(&self) -> FilesystemDisposition` and `const fn recovered_inputs(&self) -> Option<&FilesystemRecoveredInputs>`.
//!   - `OsFilesystemErrorNewParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`; `{ pub holder_scope: FilesystemHolderScope, pub operation_kind: FilesystemOperationKind, pub typed_disposition: OsFilesystemTypedDisposition, pub detail: OsFilesystemFailureDetail }`), `OsFilesystemErrorWrapParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub stage_context: FilesystemStageErrorContext }`), and `OsFilesystemErrorDecomposedParts` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`; `{ pub error_without_recovered_inputs: OsFilesystemError, pub optional_recovered_inputs: Option<FilesystemRecoveredInputs> }`).
//!   - `OsFilesystemError` (pointer-sized: `std::mem::size_of::<OsFilesystemError>() == std::mem::size_of::<usize>()`, `< 128` bytes so `Result<_, OsFilesystemError>` returns across `adapter-filesystem-os` stay within `clippy::result_large_err` bounds; `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`, zero `Arc` or `Rc`) holding its private `member_identifier: FilesystemIdentifier` (`OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER`), `holder_scope: FilesystemHolderScope`, `operation_kind: FilesystemOperationKind`, `typed_disposition: OsFilesystemTypedDisposition`, and `detail: OsFilesystemFailureDetail` fields behind a uniquely owned private `Box<OsFilesystemErrorState>` (with `const fn` inspectors dereferencing `&*self.state`):
//!     - Constructed infallibly via `OsFilesystemError::new(params: OsFilesystemErrorNewParams) -> OsFilesystemError` (every invariant holds by construction via `OsFilesystemTypedDisposition`, with zero runtime checks or panics);
//!     - Exposes non-consuming inspectors (`member_identifier`, `holder_scope`, `operation_kind`, `disposition`, `detail`, `failure_kind`, `recovered_inputs`, `has_recovered_inputs`, `has_unconsumed_single_use_inputs`) and `std::error::Error::source` delegating to `OsFilesystemFailureDetail::source_error`;
//!     - Exposes consuming move recovery via `into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs>` and `into_parts(self) -> OsFilesystemErrorDecomposedParts`, plus infallible lifting into `FilesystemError` via `into_filesystem_error(self, params: OsFilesystemErrorWrapParams) -> FilesystemError` (lifting `optional_recovered_inputs` out of the boxed `OsFilesystemError` onto `FilesystemError` on `PreCustody` so `FilesystemError::into_recovered_inputs` yields all unconsumed single-use and custody-secret wrappers while `FilesystemError::downcast_member_source_ref::<OsFilesystemError>()` recovers the exact member error intact for whole-error equality assertions);
//!     - Formats `Debug` and `Display` strictly from non-secret closed-set spellings, bounded counts, and `FilesystemRecoveredInputs`'s form-descriptor-only rendering (never reading raw secret or single-use bytes), and implements `PartialEq` and `Eq` over all fields (delegating recovered-wrapper comparison to `FilesystemRecoveredInputs::eq`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, re-exported from `mod.rs`):
//!   - Builders for every owned struct (with zero enum builders on closed sums `OsFilesystemErrorDomain`, `OsFilesystemPhase`, `OsIoFailureKind`, `OsPermissionViolationKind`, `OsFilesystemFailureKind`, `OsFilesystemFailureDetail`, `OsFilesystemTypedDisposition`, and `OsFilesystemErrorAdmissionError`): `OsIoFailureParamsOverrides` + `build_os_io_failure_params` (taking handed `&'a std::io::Error` ahead of `overrides`), `OsFilesystemErrorNewParamsOverrides` + `build_os_filesystem_error_new_params`, `OsFilesystemErrorWrapParamsOverrides` + `build_os_filesystem_error_wrap_params` (defaulting `stage_context` via `build_filesystem_stage_error_context` from [`filesystem_port::error`] with `optional_member_identifier: Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER)`), `OsFilesystemErrorDecomposedPartsOverrides` + `build_os_filesystem_error_decomposed_parts`, and `OsFilesystemErrorOverrides` + `build_os_filesystem_error`.
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom<&str>`, and `TryFrom<u8>` across `OsFilesystemErrorDomain`, `OsFilesystemPhase`, `OsIoFailureKind`, `OsPermissionViolationKind`, and `OsFilesystemFailureKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `OsFilesystemErrorDomain`, `OsFilesystemPhase`, `OsIoFailureKind`, `OsPermissionViolationKind`, or `OsFilesystemFailureKind` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`1_u8..=N`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches the spelling of a variant in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` selects the unique matching closed-set variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant spelling in the target identifier's `ALL` slice.
//!   Decision: scan exhausts `ALL` without match and rejects the unrecognized text fail-closed at the boundary.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(OsFilesystemErrorAdmissionError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the unique matching closed-set variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target identifier's highest declared code.
//!   Decision: scan exhausts `ALL` without match and rejects the zero or out-of-range code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(OsFilesystemErrorAdmissionError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`OsIoFailureKind::from_io_error_kind` and `OsFilesystemFailureDetail::from_io_error`):
//! - `BRANCH-IO-KIND-KNOWN-CLASSIFICATION`: Condition: `kind` equals one of the `18` named `std::io::ErrorKind` categories (`NotFound`, `PermissionDenied`, `AlreadyExists`, `InvalidInput`, `InvalidData`, `TimedOut`, `Interrupted`, `WouldBlock`, `WriteZero`, `UnexpectedEof`, `StorageFull`, `ReadOnlyFilesystem`, `NotADirectory`, `IsADirectory`, `DirectoryNotEmpty`, `CrossesDevices`, `InvalidFilename`, or `Unsupported`).
//!   Decision: exact equality table lookup (avoiding wildcard `match` on `#[non_exhaustive]` `std::io::ErrorKind`) maps each category to its corresponding closed `OsIoFailureKind` variant without retaining `std::io::ErrorKind`.
//!   Dependency: none.
//!   Outcome: returns the matching closed `OsIoFailureKind`.
//! - `BRANCH-IO-KIND-OTHER-FALLBACK`: Condition: `kind` equals `std::io::ErrorKind::Other` or any unclassified `#[non_exhaustive]` `std::io::ErrorKind` variant.
//!   Decision: equality table scan completes without a narrower category match and classifies the OS failure as `OsIoFailureKind::Other` without exposing `std::io::ErrorKind`.
//!   Dependency: none.
//!   Outcome: returns `OsIoFailureKind::Other`.
//! - `BRANCH-DETAIL-FROM-IO-ERROR`: Condition: `OsFilesystemFailureDetail::from_io_error(params)` is invoked with `OsIoFailureParams { phase, io_error }`.
//!   Decision: classifies `params.io_error.kind()` through `OsIoFailureKind::from_io_error_kind`, captures `params.io_error.raw_os_error()` as `Option<i32>`, and drops any borrow of `std::io::Error` without copying OS error text or OS paths.
//!   Dependency: `OsIoFailureKind::from_io_error_kind`, `std::io::Error::kind`, and `std::io::Error::raw_os_error`.
//!   Outcome: returns `OsFilesystemFailureDetail::IoOperation { phase: params.phase, io_kind, optional_raw_os_error }`.
//!
//! Branches (`OsFilesystemFailureDetail` (`kind`, `source_error`, `Display`) and `OsFilesystemErrorAdmissionError` (`Display`, `std::error::Error::source`)):
//! - `BRANCH-DETAIL-KIND-PROJECTION`: Condition: `OsFilesystemFailureDetail::kind(&self)` is called across all `22` closed variants.
//!   Decision: exhaustive `match` with zero wildcard arms projects each `OsFilesystemFailureDetail` variant onto its corresponding `OsFilesystemFailureKind`.
//!   Dependency: none.
//!   Outcome: returns `OsFilesystemFailureKind`.
//! - `BRANCH-DETAIL-SOURCE-ERROR-UPSTREAM`: Condition: `self` is `Declaration(err)`, `Port(err)`, `SecretWrapper(err)`, `SingleUseWrapper(err)`, or `IdempotencyPrimitive(err)`.
//!   Decision: exhaustive `match` surfaces the carried upstream typed error unchanged by shared reference as `&(dyn std::error::Error + 'static)`.
//!   Dependency: none.
//!   Outcome: `source_error` returns `Some(err)`.
//! - `BRANCH-DETAIL-SOURCE-ERROR-LOCAL`: Condition: `self` is any of the `17` adapter-local failure variants (`IoOperation` through `BlockingTaskJoin`).
//!   Decision: exhaustive `match` reports no underlying Rust error trait object because OS I/O and permission failures are confined to owned closed-set facts and optional `i32` codes.
//!   Dependency: none.
//!   Outcome: `source_error` returns `None`.
//! - `BRANCH-DETAIL-AND-ADMISSION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `OsFilesystemFailureDetail` or `OsFilesystemErrorAdmissionError` variant is formatted via `std::fmt::Display`, or `OsFilesystemErrorAdmissionError::source` is queried.
//!   Decision: exhaustive `match` renders only closed-set `.name()` spellings, bounded byte/millisecond/OS-code counts, and carried upstream error `Display` outputs without raw OS paths or raw secret bytes; `OsFilesystemErrorAdmissionError::source` returns `None`.
//!   Dependency: `OsFilesystemPhase::name`, `OsIoFailureKind::name`, `OsPermissionViolationKind::name`, `OsFilesystemErrorDomain::name`, `FilesystemHolderScope::name`, `FilesystemPathFormKind::name`, `PrincipalPermissionFormDescriptor::name`, and `FilesystemDeclarationError::fmt` from [`filesystem_port::declaration`], `FilesystemEntryKind::name`, `CompensableRollbackMode::name`, `StagingArtifactRole::name`, and `FilesystemPortError::fmt` from [`filesystem_port::port`], `SecretWrapperError::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapperError::fmt` from [`boundary_wrappers::single_use_wrapper`], and `IdempotencyPrimitiveError::fmt` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result` (and `None` for `OsFilesystemErrorAdmissionError::source`).
//!
//! Branches (`OsFilesystemTypedDisposition::disposition` and `OsFilesystemTypedDisposition::recovered_inputs`):
//! - `BRANCH-TYPED-DISPOSITION-PRE-CUSTODY`: Condition: `self` is `OsFilesystemTypedDisposition::PreCustody { disposition, optional_recovered_inputs }`.
//!   Decision: exhaustive `match` widens `disposition` via `FilesystemPreCustodyDisposition::into_disposition` (`ValueRefusal` or `PreEffectFailure`) and exposes `optional_recovered_inputs.as_ref()`.
//!   Dependency: `FilesystemPreCustodyDisposition::into_disposition` from [`filesystem_port::error`].
//!   Outcome: `disposition` returns `FilesystemDisposition::ValueRefusal` or `FilesystemDisposition::PreEffectFailure`, and `recovered_inputs` returns `Option<&FilesystemRecoveredInputs>`.
//! - `BRANCH-TYPED-DISPOSITION-SETTLED-OR-IN-FLIGHT`: Condition: `self` is `OsFilesystemTypedDisposition::SettledOrInFlight { disposition }`.
//!   Decision: exhaustive `match` widens `disposition` via `FilesystemPostCustodyDisposition::into_disposition` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and yields `None` for `recovered_inputs` because post-custody failures carry zero recoverable wrappers by construction.
//!   Dependency: `FilesystemPostCustodyDisposition::into_disposition` from [`filesystem_port::error`].
//!   Outcome: `disposition` returns `FilesystemDisposition::SettledPostEffectFailure` or `FilesystemDisposition::AmbiguousInFlightFailure`, and `recovered_inputs` returns `None`.
//!
//! Branches (`OsFilesystemError::new`, inspectors, `std::error::Error::source`, `into_recovered_inputs`, `into_parts`, `into_filesystem_error`, `Debug`, `Display`, and `PartialEq`):
//! - `BRANCH-ERROR-NEW-AND-INSPECTORS@v2`: Condition: `OsFilesystemError::new(params)` is invoked with any `OsFilesystemErrorNewParams` (`holder_scope`, `operation_kind`, `typed_disposition`, `detail`) and inspected via `member_identifier`, `holder_scope`, `operation_kind`, `disposition`, `detail`, `failure_kind`, `recovered_inputs`, `has_recovered_inputs`, `has_unconsumed_single_use_inputs`, `std::error::Error::source`, or `std::mem::size_of::<OsFilesystemError>()`.
//!   Decision: binds `member_identifier` to `OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER` (`OS_FILESYSTEM_MEMBER_IDENTIFIER` = `FilesystemIdentifier::Os` from [`crate::declaration`]) with zero inner family selections (`OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT == 0`) and boxes the private `OsFilesystemErrorState` fields behind a uniquely owned `Box<OsFilesystemErrorState>` (zero `Arc` or `Rc`) with zero runtime checks so `std::mem::size_of::<OsFilesystemError>() == std::mem::size_of::<usize>()` (`< 128` bytes, keeping `Result<_, OsFilesystemError>` returns within `clippy::result_large_err` bounds).
//!   Delegates `disposition` and `recovered_inputs` to `OsFilesystemTypedDisposition`, `failure_kind` to `OsFilesystemFailureDetail::kind`, `has_unconsumed_single_use_inputs` to `FilesystemRecoveredInputs::has_single_use_inputs`, and `Error::source` to `OsFilesystemFailureDetail::source_error`.
//!   Dependency: `OS_FILESYSTEM_MEMBER_IDENTIFIER` from [`crate::declaration`], `OsFilesystemTypedDisposition::{disposition, recovered_inputs}`, `OsFilesystemFailureDetail::{kind, source_error}`, and `FilesystemRecoveredInputs::has_single_use_inputs` from [`filesystem_port::error`].
//!   Outcome: returns pointer-sized, uniquely owned `Send + Sync + 'static` `OsFilesystemError` (`std::mem::size_of::<OsFilesystemError>() == std::mem::size_of::<usize>()`) and accurate non-consuming projections.
//! - `BRANCH-ERROR-INTO-RECOVERED-INPUTS-AND-INTO-PARTS-PRE-CUSTODY`: Condition: `self.typed_disposition` is `OsFilesystemTypedDisposition::PreCustody { disposition, optional_recovered_inputs }`, consumed via `into_recovered_inputs(self)` or `into_parts(self)`.
//!   Decision: exhaustive `match` moves `optional_recovered_inputs` out by value without cloning single-use or secret wrappers; `into_parts` preserves `member_identifier`, `holder_scope`, `operation_kind`, `PreCustody { disposition, optional_recovered_inputs: None }`, and `detail` intact inside `error_without_recovered_inputs`.
//!   Dependency: none.
//!   Outcome: `into_recovered_inputs` returns `optional_recovered_inputs` (`Some(FilesystemRecoveredInputs)` or `None`), and `into_parts` returns `OsFilesystemErrorDecomposedParts { error_without_recovered_inputs, optional_recovered_inputs }`.
//! - `BRANCH-ERROR-INTO-RECOVERED-INPUTS-AND-INTO-PARTS-POST-CUSTODY`: Condition: `self.typed_disposition` is `OsFilesystemTypedDisposition::SettledOrInFlight { disposition }`, consumed via `into_recovered_inputs(self)` or `into_parts(self)`.
//!   Decision: exhaustive `match` yields `None` for recovered inputs and preserves `self` unchanged inside `OsFilesystemErrorDecomposedParts::error_without_recovered_inputs`.
//!   Dependency: none.
//!   Outcome: `into_recovered_inputs` returns `None`, and `into_parts` returns `OsFilesystemErrorDecomposedParts { error_without_recovered_inputs: self, optional_recovered_inputs: None }`.
//! - `BRANCH-ERROR-INTO-FILESYSTEM-ERROR-PRE-CUSTODY`: Condition: `self.typed_disposition` is `OsFilesystemTypedDisposition::PreCustody { disposition, optional_recovered_inputs }`, lifted via `into_filesystem_error(self, params)`.
//!   Decision: exhaustive `match` moves `optional_recovered_inputs` out of `self`, constructs `error_without_recovered_inputs` carrying `PreCustody { disposition, optional_recovered_inputs: None }`, boxes `error_without_recovered_inputs` into `BoxedFilesystemMemberError`, and calls `FilesystemError::new` with `FilesystemTypedFailure::PreCustodyMember { disposition, source, optional_recovered_inputs }` so callers recover both `OsFilesystemError` via `FilesystemError::downcast_member_source_ref::<OsFilesystemError>()` and all unconsumed single-use or custody-secret wrappers via `FilesystemError::into_recovered_inputs()`.
//!   Dependency: `FilesystemError::new`, `FilesystemErrorNewParams`, and `FilesystemTypedFailure::PreCustodyMember` from [`filesystem_port::error`].
//!   Outcome: returns `FilesystemError` carrying `disposition.into_disposition()`, `params.stage_context`, downcastable `OsFilesystemError` source, and moved `optional_recovered_inputs`.
//! - `BRANCH-ERROR-INTO-FILESYSTEM-ERROR-POST-CUSTODY`: Condition: `self.typed_disposition` is `OsFilesystemTypedDisposition::SettledOrInFlight { disposition }`, lifted via `into_filesystem_error(self, params)`.
//!   Decision: exhaustive `match` boxes `self` into `BoxedFilesystemMemberError` and calls `FilesystemError::new` with `FilesystemTypedFailure::PostCustodyMember { disposition, source }` carrying zero recovered inputs.
//!   Dependency: `FilesystemError::new`, `FilesystemErrorNewParams`, and `FilesystemTypedFailure::PostCustodyMember` from [`filesystem_port::error`].
//!   Outcome: returns `FilesystemError` carrying `disposition.into_disposition()`, `params.stage_context`, downcastable `OsFilesystemError` source, and `None` recovered inputs.
//! - `BRANCH-ERROR-DEBUG-DISPLAY-AND-EQUALITY`: Condition: `OsFilesystemError` is formatted via `std::fmt::Debug` or `std::fmt::Display` or compared via `PartialEq::eq`.
//!   Decision: `Debug` and `Display` render `member_identifier.name()`, `holder_scope.name()`, `operation_kind.name()`, `disposition().name()`, secret-free `detail`, and form-descriptor-only `FilesystemRecoveredInputs` metadata without reading raw secret bytes or OS path strings; `PartialEq` compares `member_identifier`, `holder_scope`, `operation_kind`, `typed_disposition` (delegating wrapper comparison to `FilesystemRecoveredInputs::eq`), and `detail`.
//!   Dependency: `FilesystemIdentifier::name`, `FilesystemHolderScope::name`, and `FilesystemOperationKind::name` from [`filesystem_port::declaration`], `FilesystemDisposition::name` and `FilesystemRecoveredInputs::{fmt, eq}` from [`filesystem_port::error`], and `OsFilesystemFailureDetail::{fmt, eq}`.
//!   Outcome: writes secret-free diagnostic output and returns exact equality results across production and `test-support` configurations.
//!
//! Branches (canonical closed-set ordering across `OsFilesystemErrorDomain`, `OsFilesystemPhase`, `OsIoFailureKind`, `OsPermissionViolationKind`, and `OsFilesystemFailureKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifier enums in `error` are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) ranks every variant strictly in declaration order matching its `ALL` slice and ascending nonzero `wire_code` (`1_u8..=N`).
//!   Dependency: `Ord::cmp` and `<Identifier>::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice, `wire_code`, and `BTreeSet` traversal strictly ascending.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders):
//! - `BRANCH-TEST-SUPPORT-BUILDERS`: Condition: unit tests or downstream `test-support` consumers invoke `build_os_io_failure_params`, `build_os_filesystem_error_new_params`, `build_os_filesystem_error_wrap_params`, `build_os_filesystem_error_decomposed_parts`, or `build_os_filesystem_error`.
//!   Decision: constructs valid default and override-customized owned structs through `OsFilesystemError::new`, handing `&'a std::io::Error` ahead of `OsIoFailureParamsOverrides` on `build_os_io_failure_params` and defaulting `stage_context` through `build_filesystem_stage_error_context` from [`filesystem_port::error`] with `optional_member_identifier: Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER)`.
//!   Dependency: `OsFilesystemError::new`, `OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER`, and `build_filesystem_stage_error_context` from [`filesystem_port::error`].
//!   Outcome: returns valid owned error and parameter instances satisfying every declared invariant.

mod detail;
mod identifiers;
mod interface;
mod interface_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod mock;

use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
};
use filesystem_port::error::{
    BoxedFilesystemMemberError, FilesystemDisposition, FilesystemError, FilesystemErrorNewParams,
    FilesystemRecoveredInputs, FilesystemTypedFailure,
};

pub use self::interface::{
    OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, OsFilesystemError, OsFilesystemErrorAdmissionError,
    OsFilesystemErrorDecomposedParts, OsFilesystemErrorDomain,
    OsFilesystemErrorDomainAdmissionReturn, OsFilesystemErrorNewParams,
    OsFilesystemErrorWrapParams, OsFilesystemFailureDetail, OsFilesystemFailureKind,
    OsFilesystemFailureKindAdmissionReturn, OsFilesystemPhase, OsFilesystemPhaseAdmissionReturn,
    OsFilesystemTypedDisposition, OsIoFailureKind, OsIoFailureKindAdmissionReturn,
    OsIoFailureParams, OsPermissionViolationKind, OsPermissionViolationKindAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OsFilesystemErrorDecomposedPartsOverrides, OsFilesystemErrorNewParamsOverrides,
    OsFilesystemErrorOverrides, OsFilesystemErrorWrapParamsOverrides, OsIoFailureParamsOverrides,
    build_os_filesystem_error, build_os_filesystem_error_decomposed_parts,
    build_os_filesystem_error_new_params, build_os_filesystem_error_wrap_params,
    build_os_io_failure_params,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_detail;
#[cfg(test)]
mod test_member_error;
#[cfg(test)]
mod test_member_error_lifting;

impl OsFilesystemTypedDisposition {
    /// Widens the narrowed pre-custody or post-custody disposition into [`FilesystemDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> FilesystemDisposition {
        match self {
            Self::PreCustody { disposition, .. } => disposition.into_disposition(),
            Self::SettledOrInFlight { disposition } => disposition.into_disposition(),
        }
    }

    /// Borrows any pre-custody [`FilesystemRecoveredInputs`], always returning `None` on post-custody failures.
    #[must_use]
    pub const fn recovered_inputs(&self) -> Option<&FilesystemRecoveredInputs> {
        match self {
            Self::PreCustody {
                optional_recovered_inputs,
                ..
            } => optional_recovered_inputs.as_ref(),
            Self::SettledOrInFlight { .. } => None,
        }
    }
}

impl OsFilesystemError {
    /// Constructs a uniquely owned, thread-safe [`OsFilesystemError`] infallibly with zero runtime checks.
    #[must_use]
    pub fn new(params: OsFilesystemErrorNewParams) -> Self {
        Self {
            member_identifier: OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER,
            holder_scope: params.holder_scope,
            operation_kind: params.operation_kind,
            typed_disposition: params.typed_disposition,
            detail: params.detail,
        }
    }

    /// Returns the fixed adapter member identifier ([`OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER`]).
    #[must_use]
    pub const fn member_identifier(&self) -> FilesystemIdentifier {
        self.member_identifier
    }

    /// Returns the least-authority [`FilesystemHolderScope`] confining the failed operation.
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the closed [`FilesystemOperationKind`] of the failed operation.
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.operation_kind
    }

    /// Returns the widened concrete-independent [`FilesystemDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> FilesystemDisposition {
        self.typed_disposition.disposition()
    }

    /// Borrows the secret-free confined [`OsFilesystemFailureDetail`].
    #[must_use]
    pub const fn detail(&self) -> &OsFilesystemFailureDetail {
        &self.detail
    }

    /// Projects [`OsFilesystemError::detail`] onto its closed unit [`OsFilesystemFailureKind`].
    #[must_use]
    pub const fn failure_kind(&self) -> OsFilesystemFailureKind {
        self.detail.kind()
    }

    /// Borrows any pre-custody [`FilesystemRecoveredInputs`] carried by this member error without consuming `self`.
    #[must_use]
    pub const fn recovered_inputs(&self) -> Option<&FilesystemRecoveredInputs> {
        self.typed_disposition.recovered_inputs()
    }

    /// Returns `true` when this member error carries pre-custody [`FilesystemRecoveredInputs`].
    #[must_use]
    pub const fn has_recovered_inputs(&self) -> bool {
        self.typed_disposition.recovered_inputs().is_some()
    }

    /// Returns `true` when this member error carries at least one unconsumed single-use wrapper or deployment identifier.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        match self.typed_disposition.recovered_inputs() {
            Some(recovered) => recovered.has_single_use_inputs(),
            None => false,
        }
    }

    /// Consumes `self` and moves out any pre-custody [`FilesystemRecoveredInputs`].
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        match self.typed_disposition {
            OsFilesystemTypedDisposition::PreCustody {
                optional_recovered_inputs,
                ..
            } => optional_recovered_inputs,
            OsFilesystemTypedDisposition::SettledOrInFlight { .. } => None,
        }
    }

    /// Decomposes `self` by move into [`OsFilesystemErrorDecomposedParts`], extracting pre-custody wrappers while preserving all other fields intact.
    #[must_use]
    pub fn into_parts(self) -> OsFilesystemErrorDecomposedParts {
        let Self {
            member_identifier,
            holder_scope,
            operation_kind,
            typed_disposition,
            detail,
        } = self;
        match typed_disposition {
            OsFilesystemTypedDisposition::PreCustody {
                disposition,
                optional_recovered_inputs,
            } => OsFilesystemErrorDecomposedParts {
                error_without_recovered_inputs: Self {
                    member_identifier,
                    holder_scope,
                    operation_kind,
                    typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                        disposition,
                        optional_recovered_inputs: None,
                    },
                    detail,
                },
                optional_recovered_inputs,
            },
            OsFilesystemTypedDisposition::SettledOrInFlight { disposition } => {
                OsFilesystemErrorDecomposedParts {
                    error_without_recovered_inputs: Self {
                        member_identifier,
                        holder_scope,
                        operation_kind,
                        typed_disposition: OsFilesystemTypedDisposition::SettledOrInFlight {
                            disposition,
                        },
                        detail,
                    },
                    optional_recovered_inputs: None,
                }
            }
        }
    }

    /// Lifts `self` infallibly into [`FilesystemError`], moving pre-custody wrappers onto the outer [`FilesystemError`] while boxing the recovered-input-free [`OsFilesystemError`] for reference downcasting.
    #[must_use]
    pub fn into_filesystem_error(self, params: OsFilesystemErrorWrapParams) -> FilesystemError {
        let Self {
            member_identifier,
            holder_scope,
            operation_kind,
            typed_disposition,
            detail,
        } = self;
        let failure = match typed_disposition {
            OsFilesystemTypedDisposition::PreCustody {
                disposition,
                optional_recovered_inputs,
            } => {
                let error_without_recovered_inputs = Self {
                    member_identifier,
                    holder_scope,
                    operation_kind,
                    typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                        disposition,
                        optional_recovered_inputs: None,
                    },
                    detail,
                };
                let source: BoxedFilesystemMemberError = Box::new(error_without_recovered_inputs);
                FilesystemTypedFailure::PreCustodyMember {
                    disposition,
                    source,
                    optional_recovered_inputs,
                }
            }
            OsFilesystemTypedDisposition::SettledOrInFlight { disposition } => {
                let source: BoxedFilesystemMemberError = Box::new(Self {
                    member_identifier,
                    holder_scope,
                    operation_kind,
                    typed_disposition: OsFilesystemTypedDisposition::SettledOrInFlight {
                        disposition,
                    },
                    detail,
                });
                FilesystemTypedFailure::PostCustodyMember {
                    disposition,
                    source,
                }
            }
        };
        FilesystemError::new(FilesystemErrorNewParams {
            stage_context: params.stage_context,
            failure,
        })
    }
}

impl std::fmt::Debug for OsFilesystemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsFilesystemError")
            .field("member_identifier", &self.member_identifier.name())
            .field("holder_scope", &self.holder_scope.name())
            .field("operation_kind", &self.operation_kind.name())
            .field("disposition", &self.disposition().name())
            .field("detail", &self.detail)
            .field("recovered_inputs", &self.recovered_inputs())
            .finish()
    }
}

impl std::fmt::Display for OsFilesystemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "OsFilesystemError(member={}, holder_scope={}, operation={}, disposition={}, detail={}, recovered_inputs=",
            self.member_identifier.name(),
            self.holder_scope.name(),
            self.operation_kind.name(),
            self.disposition().name(),
            self.detail
        )?;
        match self.recovered_inputs() {
            Some(recovered) => write!(f, "{recovered})"),
            None => f.write_str("none)"),
        }
    }
}

impl std::error::Error for OsFilesystemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.detail.source_error()
    }
}

impl PartialEq for OsFilesystemError {
    fn eq(&self, other: &Self) -> bool {
        self.member_identifier == other.member_identifier
            && self.holder_scope == other.holder_scope
            && self.operation_kind == other.operation_kind
            && self.typed_disposition == other.typed_disposition
            && self.detail == other.detail
    }
}

impl Eq for OsFilesystemError {}
