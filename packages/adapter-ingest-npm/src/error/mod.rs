//! Uniquely owned thread-safe `NpmIngestError` confining HTTP and TLS handles locally while preserving inner `HashingError` and `SignatureError` unchanged and recovering unconsumed single-use inputs by move over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`hashing_port::declaration`], [`hashing_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`package_host_port::declaration`], [`ingest_port::declaration`], [`ingest_port::error`], and [`ingest_port::port`].
//!
//! This adapter-error folder owns the uniquely owned, thread-safe member error (`NpmIngestError`) for `adapter-ingest-npm` (`IngestIdentifier::Npm`, `PackageNamespaceIdentifier::Npm` from [`package_host_port::declaration`]).
//! It confines all private HTTP, `0-RTT`-rejecting WebPKI TLS 1.3, socket, and JSON parsing vendor handles (`hyper`, `http`, `rustls`, `tokio`, `serde_json`) strictly inside closed vendor-free failure classifications so zero vendor types or raw secret bytes cross the `adapter-ingest-npm` boundary (`FF-01`, `XA-04`).
//! It preserves inner `HashingError` from [`hashing_port::error`] (`HashingIdentifier::CtMerkle` from [`hashing_port::declaration`], `FF-01`) and inner `SignatureError` from [`signature_port::error`] (`SignatureIdentifier::{P256, P384}` on `SignatureLayerRole::UpstreamIngestAttestation` from [`signature_port::declaration`], `LC08`, `S30`) unchanged for `std::error::Error::source` traversal and typed reference inspection, and lifts every failure into `IngestError` from [`ingest_port::error`] while returning any unconsumed `SingleUseWrapper` inputs from [`boundary_wrappers::single_use_wrapper`] by move and rendering secrets strictly by `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `XA-04`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed enum variants):
//! - Closed vendor-free failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved so zeroed memory never aliases a valid variant):
//!   - `NpmUpstreamTransportFailureKind` (`TlsHandshakeOrZeroRttRejected`, `ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, `UpstreamGatewayUnavailable`, `UnexpectedHttpStatus`, `MalformedUpstreamResponse`; spellings `"tls_handshake_or_zero_rtt_rejected"`, `"connect_timeout"`, `"read_deadline_elapsed"`, `"upstream_rate_limited"`, `"upstream_gateway_unavailable"`, `"unexpected_http_status"`, `"malformed_upstream_response"`; wire codes `1_u8..=7_u8`):
//!     Exposes `const fn transient_failure_kind(self) -> Option<IngestTransientFailureKind>` mapping `ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, and `UpstreamGatewayUnavailable` onto their matching `IngestTransientFailureKind` from [`ingest_port::declaration`] and returning `None` on non-retryable TLS, unexpected HTTP status, and malformed upstream framing failures (`FF-01`, `XA-04`).
//!   - `NpmAttestationFailureReason` (`DisallowedScheme`, `UntrustedOrInactiveSourceKey`, `InvalidOrForgedSignature`, `StatementPreimageMismatch`; spellings `"disallowed_scheme"`, `"untrusted_or_inactive_source_key"`, `"invalid_or_forged_signature"`, `"statement_preimage_mismatch"`; wire codes `1_u8..=4_u8`) classifying `LC08`/`S30`/`PC-02` release-attestation refusals without exposing vendor signature types.
//!   - `NpmEscrowFailureReason` (`DeadRootConflict`, `IdentityFormMismatch`; spellings `"dead_root_conflict"`, `"identity_form_mismatch"`; wire codes `1_u8..=2_u8`) classifying `PC-02` zero-maintainer-commitment escrow-provenance refusals.
//! - Uniquely owned thread-safe member error `NpmIngestError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and zero vendor HTTP/TLS/JSON error types):
//!   - `InnerHashing { operation: IngestOperationKind, member: HashingIdentifier, error: HashingError }` preserving inner `HashingError` from [`hashing_port::error`] unchanged (`FF-01`, `XA-04`).
//!   - `InnerSignature { operation: IngestOperationKind, member: SignatureIdentifier, layer_role: SignatureLayerRole, error: SignatureError }` preserving inner `SignatureError` from [`signature_port::error`] unchanged (`FF-01`, `LC08`, `S30`, `XA-04`).
//!   - `UpstreamTransport { operation: IngestOperationKind, failure_kind: NpmUpstreamTransportFailureKind, http_status: Option<u16>, attempts_made: u8 }` confining private HTTP, `rustls` TLS 1.3 `0-RTT`-rejection, socket, and JSON parsing failures locally (`FF-01`, `XA-04`).
//!   - `UpstreamNotFound { alias_key: PackageAliasKey }` recording non-retryable upstream HTTP `404` absence over `PackageAliasKey` from [`package_host_port::declaration`] (`FF-01`, `XA-04`).
//!   - `RetryBudgetExhausted { last_failure: IngestTransientFailureKind, attempts_made: u8, budget: IngestCallBudget }` recording bounded retry or deadline exhaustion over `IngestTransientFailureKind` and `IngestCallBudget` from [`ingest_port::declaration`] (`FF-01`, `XA-04`).
//!   - `TarballSizeOrLengthRefused { actual_bytes: u64, declared_content_length: Option<u64>, ceiling: UpstreamTarballSizeCeiling }` recording `0`-byte, truncated/over-read `Content-Length`, or over-ceiling tarball refusals over `UpstreamTarballSizeCeiling` from [`ingest_port::declaration`] (`FF-01`, `XA-04`).
//!   - `AttestationPolicyOrKeyRefused { policy: IngestAttestationSchemePolicy, reason: NpmAttestationFailureReason }` recording `LC08`/`S30`/`PC-02` attestation policy, `SourceKey` lifecycle, or signature refusals (`FF-01`, `PC-02`, `LC08`, `S30`, `XA-04`).
//!   - `EscrowProvenanceRefused { reason: NpmEscrowFailureReason }` recording `PC-02` zero-maintainer-commitment escrow-provenance refusals (`PC-02`, `XA-04`).
//!   - `DeclarationOrProduct(IngestDeclarationError)` preserving `IngestDeclarationError` from [`ingest_port::declaration`] unchanged (`FF-01`, `PC-02`, `LC08`, `S30`, `XA-04`).
//!   - `PackageHostDeclaration(PackageHostDeclarationError)` preserving `PackageHostDeclarationError` from [`package_host_port::declaration`] unchanged (`FF-01`, `XA-04`).
//!   - `PortValidation(IngestPortValidationError)` preserving pre-decode `IngestPortValidationError` from [`ingest_port::port`] unchanged (`FF-01`, `PC-02`, `LC08`, `S30`, `XA-04`).
//!   - `MemberDeclaration(NpmIngestDeclarationError)` preserving `NpmIngestDeclarationError` from [`crate::declaration`] unchanged (`FF-01`, `PC-02`, `LC08`, `S30`, `XA-04`).
//! - Move-only family-error lifting parameter struct `NpmIngestIntoFamilyErrorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`, `Eq`):
//!   - `{ pub operation_kind: IngestOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper> }` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   - Rationale: `adapter-ingest-npm` declares `IngestEffectPosture::ReadOnlyNonIrreversible` with `None` single-use slots in [`crate::declaration`], yet carrying `unconsumed_single_use_inputs` by move through `NpmIngestIntoFamilyErrorParams` guarantees that any misrouted `SingleUseWrapper` passed into a pre-effect refusal path returns intact to the caller on `IngestError` without dropping or leaking secret bytes (`XA-04`).
//! - Projections, typed inner-error accessors, and consuming family-error lifting on `NpmIngestError`:
//!   - `const fn namespace(&self) -> PackageNamespaceIdentifier` returning `PackageNamespaceIdentifier::Npm` from [`package_host_port::declaration`].
//!   - `fn disposition(&self) -> PreEffectIngestDisposition`, `fn failed_capability(&self) -> IngestFailedCapability`, and `fn recovery_action(&self) -> IngestRecoveryAction` projecting concrete-independent pre-effect metadata from [`ingest_port::error`] (`XA-04`).
//!   - `const fn operation_kind(&self) -> Option<IngestOperationKind>`, `const fn inner_hashing_error(&self) -> Option<&HashingError>`, and `const fn inner_signature_error(&self) -> Option<&SignatureError>`.
//!   - `fn into_ingest_error(self, params: NpmIngestIntoFamilyErrorParams) -> IngestError` lifting `PortValidation` via `IngestPortValidationError::into_ingest_error` from [`ingest_port::port`] and lifting all other variants as uniquely owned opaque member sources via `IngestError::from_pre_effect_member_source` from [`ingest_port::error`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builder `NpmIngestIntoFamilyErrorParamsOverrides` and `build_npm_ingest_into_family_error_params` for the owned struct `NpmIngestIntoFamilyErrorParams` (zero enum builders).
//!
//! Branches (canonical closed-set ordering across `NpmUpstreamTransportFailureKind`, `NpmAttestationFailureReason`, and `NpmEscrowFailureReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` slices on `NpmUpstreamTransportFailureKind`, `NpmAttestationFailureReason`, and `NpmEscrowFailureReason` are compared across adjacent pairs via `PartialOrd`/`Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` and nonzero `wire_code` order (`1_u8..=N_u8`).
//!   Dependency: `Ord::cmp`, `<Identifier>::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//!
//! Branches (`NpmUpstreamTransportFailureKind`, `NpmAttestationFailureReason`, and `NpmEscrowFailureReason` `name`, `wire_code`, and `transient_failure_kind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `NpmUpstreamTransportFailureKind`, `NpmAttestationFailureReason`, or `NpmEscrowFailureReason` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or nonzero `u8` wire code (`XA-04`).
//! - `BRANCH-TRANSPORT-TRANSIENT-RETRY-ELIGIBLE`: Condition: `NpmUpstreamTransportFailureKind::transient_failure_kind(self)` is called on `ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, or `UpstreamGatewayUnavailable`.
//!   Decision: exhaustive `match` maps each declared transient transport failure to its corresponding `IngestTransientFailureKind` from [`ingest_port::declaration`] (`FF-01`).
//!   Dependency: none.
//!   Outcome: returns `Some(IngestTransientFailureKind)`.
//! - `BRANCH-TRANSPORT-NON-RETRYABLE`: Condition: `NpmUpstreamTransportFailureKind::transient_failure_kind(self)` is called on `TlsHandshakeOrZeroRttRejected`, `UnexpectedHttpStatus`, or `MalformedUpstreamResponse`.
//!   Decision: exhaustive `match` excludes TLS/certificate/`0-RTT` refusals, non-retryable HTTP status codes, and malformed framing from bounded retry (`FF-01`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`NpmIngestError::disposition`, `failed_capability`, `recovery_action`, `operation_kind`, `namespace`, `inner_hashing_error`, and `inner_signature_error`):
//! - `BRANCH-CLASSIFY-INNER-HASHING`: Condition: `self` is `NpmIngestError::InnerHashing { operation, error, .. }`.
//!   Decision: maps `HashingDisposition::PreEffectFailure` to `PreEffectIngestDisposition::PreEffectFailure` and all other `HashingDisposition` variants to `PreEffectIngestDisposition::ValueRefusal`, sets `failed_capability` to `IngestFailedCapability::TarballIntegrity`, sets `recovery_action` to `IngestRecoveryAction::InspectPackageSpecifierAndLockfile`, projects `Some(*operation)`, and borrows `Some(error)` via `inner_hashing_error` (`FF-01`, `XA-04`).
//!   Dependency: `HashingError::disposition` from [`hashing_port::error`].
//!   Outcome: returns the exact pre-effect disposition, `TarballIntegrity`, `InspectPackageSpecifierAndLockfile`, `Some(operation)`, `Some(&HashingError)`, and `None` from `inner_signature_error`.
//! - `BRANCH-CLASSIFY-INNER-SIGNATURE`: Condition: `self` is `NpmIngestError::InnerSignature { operation, error, .. }`.
//!   Decision: maps `SignatureDisposition::PreEffectFailure` to `PreEffectIngestDisposition::PreEffectFailure` and all other `SignatureDisposition` variants to `PreEffectIngestDisposition::ValueRefusal`, sets `failed_capability` to `IngestFailedCapability::AttestationVerification`, sets `recovery_action` to `IngestRecoveryAction::InspectPackageSpecifierAndLockfile`, projects `Some(*operation)`, and borrows `Some(error)` via `inner_signature_error` (`FF-01`, `LC08`, `S30`, `XA-04`).
//!   Dependency: `SignatureError::disposition` from [`signature_port::error`].
//!   Outcome: returns the exact pre-effect disposition, `AttestationVerification`, `InspectPackageSpecifierAndLockfile`, `Some(operation)`, `Some(&SignatureError)`, and `None` from `inner_hashing_error`.
//! - `BRANCH-CLASSIFY-UPSTREAM-TRANSPORT-AND-TARBALL`: Condition: `self` is `UpstreamTransport`, `UpstreamNotFound`, `RetryBudgetExhausted`, or `TarballSizeOrLengthRefused`.
//!   Decision: exhaustive `match` classifies `RetryBudgetExhausted` and transient `UpstreamTransport` as `PreEffectFailure` and non-transient `UpstreamTransport`, `UpstreamNotFound`, and `TarballSizeOrLengthRefused` as `ValueRefusal`; maps `TarballSizeOrLengthRefused` to `(TarballIntegrity, InspectPackageSpecifierAndLockfile)` and the upstream transport/absence/retry arms to `(UpstreamTransport, FallbackToSwarmGrantOrCache)` (`FF-01`, `XA-04`).
//!   Dependency: `NpmUpstreamTransportFailureKind::transient_failure_kind`.
//!   Outcome: returns the exact `(PreEffectIngestDisposition, IngestFailedCapability, IngestRecoveryAction)` metadata with zero TLS or digest bypass guidance, `Some(*operation)` on `UpstreamTransport` or `Some(IngestOperationKind::FetchUpstreamTarball)` on `UpstreamNotFound`, `RetryBudgetExhausted`, and `TarballSizeOrLengthRefused`, and `PackageNamespaceIdentifier::Npm`.
//! - `BRANCH-CLASSIFY-ATTESTATION-AND-ESCROW`: Condition: `self` is `AttestationPolicyOrKeyRefused` or `EscrowProvenanceRefused`.
//!   Decision: exhaustive `match` classifies both as `ValueRefusal`, maps `AttestationPolicyOrKeyRefused` to `AttestationVerification` (`RefreshGovernanceSourceKeys` on `UntrustedOrInactiveSourceKey`; `InspectPackageSpecifierAndLockfile` on `DisallowedScheme`, `InvalidOrForgedSignature`, and `StatementPreimageMismatch`, `FF-01`, `PC-02`, `LC08`, `S30`) and maps `EscrowProvenanceRefused` to `EscrowProvenanceBinding` (`MarkRootDeadAndBootstrapFreshAlias` on `DeadRootConflict`; `CorrectAdmittedPlanSelection` on `IdentityFormMismatch`, `PC-02`).
//!   Dependency: none.
//!   Outcome: returns the exact fail-closed `(PreEffectIngestDisposition, IngestFailedCapability, IngestRecoveryAction)` metadata and `Some(VerifyReleaseAttestation | BindEscrowProvenance)`.
//! - `BRANCH-CLASSIFY-DECLARATION-AND-PORT-VALIDATION`: Condition: `self` is `DeclarationOrProduct`, `PackageHostDeclaration`, `PortValidation`, or `MemberDeclaration`.
//!   Decision: exhaustive `match` maps `PortValidation(IngestPortValidationError::DisallowedIdempotencyScope { .. })` to `(PreEffectFailure, FamilyDispatch, CorrectAdmittedPlanSelection)` and delegates remaining `PortValidation` variants to `IngestPortValidationError::into_recoverable_refusal_detail` from [`ingest_port::port`], while classifying `DeclarationOrProduct`, `PackageHostDeclaration`, and `MemberDeclaration` as `ValueRefusal` with `ReceiptValidation` and `CorrectAdmittedPlanSelection` (and `operation_kind() == None`, `FF-01`, `PC-02`, `LC08`, `S30`, `XA-04`).
//!   Dependency: `IngestPortValidationError::into_recoverable_refusal_detail` from [`ingest_port::port`] and `RecoverableIngestRefusalDetail::{canonical_pre_effect_disposition, failed_capability, recovery_action}` from [`ingest_port::error`].
//!   Outcome: returns the exact pre-effect disposition, failed capability, fail-closed recovery action, `None` for `operation_kind`, and `PackageNamespaceIdentifier::Npm`.
//!
//! Branches (`NpmIngestError::into_ingest_error`):
//! - `BRANCH-LIFT-PORT-VALIDATION-REFUSAL`: Condition: `self` is `NpmIngestError::PortValidation(port_error)` lifted with `params: NpmIngestIntoFamilyErrorParams`.
//!   Decision: delegates directly to `port_error.into_ingest_error(PortValidationIntoIngestErrorParams { source_id: IngestIdentifier::Npm, operation_kind: params.operation_kind, stage_idempotency_key: params.stage_idempotency_key, unconsumed_single_use_inputs: params.unconsumed_single_use_inputs })` so pre-decode port refusals surface as canonical `IngestRefusalDetail` rather than opaque member sources (`XA-04`).
//!   Dependency: `IngestPortValidationError::into_ingest_error` from [`ingest_port::port`].
//!   Outcome: returns `IngestError` carrying `RecoverableIngestRefusalDetail` and all `params.unconsumed_single_use_inputs` moved intact.
//! - `BRANCH-LIFT-OPAQUE-MEMBER-SOURCE`: Condition: `self` is any non-`PortValidation` `NpmIngestError` variant (`InnerHashing`, `InnerSignature`, `UpstreamTransport`, `UpstreamNotFound`, `RetryBudgetExhausted`, `TarballSizeOrLengthRefused`, `AttestationPolicyOrKeyRefused`, `EscrowProvenanceRefused`, `DeclarationOrProduct`, `PackageHostDeclaration`, or `MemberDeclaration`) lifted with `params: NpmIngestIntoFamilyErrorParams`.
//!   Decision: reads `(self.disposition(), self.failed_capability(), self.recovery_action())`, boxes `self` unchanged as `Box<dyn std::error::Error + Send + Sync + 'static>`, and constructs `IngestError::from_pre_effect_member_source` moving `params.unconsumed_single_use_inputs` intact (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//!   Dependency: `IngestError::from_pre_effect_member_source` from [`ingest_port::error`].
//!   Outcome: returns `IngestError` carrying `NpmIngestError` as an opaque member source recoverable via `downcast_member_source::<NpmIngestError>()` (with nested `HashingError` and `SignatureError` preserved intact via `source()`) and all unconsumed `SingleUseWrapper` inputs moved intact.
//!
//! Branches (`NpmIngestError::fmt` for `std::fmt::Display`, `NpmIngestIntoFamilyErrorParams::fmt` for `std::fmt::Debug`, and `std::error::Error::source`):
//! - `BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `NpmIngestError` is formatted via `std::fmt::Display` or `std::fmt::Debug`, or `NpmIngestIntoFamilyErrorParams` is formatted via `std::fmt::Debug` (including when carrying secret-backed `SingleUseWrapper` entries or inner `HashingError`/`SignatureError` values).
//!   Decision: renders canonical identifier spellings (`name()`), bounded numeric metadata, and form-descriptor-only `SingleUseFormDescriptor` / `SecretFormDescriptor` summaries from [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::secret_wrapper`], never reading or emitting raw secret bytes and never suggesting TLS, digest, or attestation bypasses (`XA-04`).
//!   Dependency: `<Identifier>::name`, `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`], `HashingError::fmt` from [`hashing_port::error`], `SignatureError::fmt` from [`signature_port::error`].
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is queried on `NpmIngestError`.
//!   Decision: exhaustive `match` returns `Some(error)` on `InnerHashing`, `InnerSignature`, `DeclarationOrProduct`, `PackageHostDeclaration`, `PortValidation`, and `MemberDeclaration`, and `None` on standalone adapter refusal variants (`UpstreamTransport`, `UpstreamNotFound`, `RetryBudgetExhausted`, `TarballSizeOrLengthRefused`, `AttestationPolicyOrKeyRefused`, and `EscrowProvenanceRefused`) (`XA-04`).
//!   Dependency: none.
//!   Outcome: preserves standard `std::error::Error::source` chaining into inner `HashingError`, `SignatureError`, and declaration/validation errors unchanged without lossy conversion.
