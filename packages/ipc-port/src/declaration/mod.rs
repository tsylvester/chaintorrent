//! Local daemon IPC member identifier, pre-parse frame size bounds, least-authority control-principal and single-use `XA-02` local-presence confirmation boundary products, and static member declaration over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This folder sits at the root of `ipc-port` with zero process-boundary dependencies and owns the closed local IPC member identifier (`unix_socket`, `named_pipe`), pre-parse frame size bounds and bounded intake queue descriptors (`XA-01`), least-authority caller capability tiers and control-principal authentication forms (`XA-02`), single-use daemon-owned `XA-02` local-presence confirmation nonce and receipt products, canonical frame envelope products carrying `RO-04` correlation IDs and issue-time `StageIdempotencyKey`s on mutations, `XA-09` developer-machine supply-chain threat-surface declarations, and static `IpcMemberDeclaration` / `IpcPlanParameters` descriptors consumed by `ipc-port`'s sibling folders (`error`, `port`, `acceptance`, `call`, `port_substitute`), `adapter-ipc-{unix-socket,named-pipe}`, and `plan-orchestrator`.
//! Every boundary product pairs a closed bounded form descriptor with a private additive-versioned canonical encoding (`1`-byte closed `IpcEncodingVersion` wire tag prepended ahead of fixed little-endian and checked-length fields), is constructed in production exclusively through its form encoder (`try_new`), and is validated exclusively through its receipt-decoder conformance check (`decode_receipt` checking the accepted form descriptor before decoding bytes, paired with `decode_raw_bytes` / `decode_metadata_bytes` for untrusted wire intake and coverage-guided fuzzing in `fuzz/fuzz_targets/declaration.rs`).
//! Single-use `XA-02` local-presence nonces wrap inside `SingleUseWrapper` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce`) from [`boundary_wrappers::single_use_wrapper`], user-only token-file control credentials wrap inside memory-only `SecretWrapper` (`SecretMaterialKind::VerificationSecret`) from [`boundary_wrappers::secret_wrapper`], frame envelopes and mutations reuse `CORRELATION_ID_BYTE_LENGTH`, `MIN_ISSUED_AT_UNIX_MILLIS`, `StageIdempotencyKey`, and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`], and caller identities bind to `PrincipalId` and `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-09`
//!
//! Architectural surface and owned types:
//! - Framing, size-bound, queue-depth, nonce, TTL, credential, deadline, endpoint, and digest-transcript constants:
//!   - `IPC_ENCODING_VERSION_TAG_BYTES: usize = 1` — single leading `u8` additive encoding-version discriminant ahead of every canonical boundary product encoding without multi-byte endian ambiguity.
//!   - `IPC_FRAME_LENGTH_PREFIX_BYTES: usize = 4` — big-endian `u32` wire frame length prefix evaluated strictly before parsing untrusted frame bytes.
//!   - `IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES: usize = 41` — exact fixed `V1` frame envelope header width (`1` version + `1` direction + `1` authority_tier + `1` operation + `32` correlation_id + `1` has_idempotency_key + `4` payload_len) when no idempotency key is attached.
//!   - `IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES: usize = 105` — exact fixed `V1` `StageIdempotencyKey` wire block (`1` scope_tag + `32` correlation_id + `64` stage_identity_digest + `8` issued_at_unix_millis_le).
//!   - `IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES: usize = 146` — exact `41 + 105` maximum `V1` frame envelope header width when a mutation carries `StageIdempotencyKey`.
//!   - `MIN_PRE_PARSE_FRAME_BYTES: u32 = 256` — minimum admissible pre-parse frame bound strictly above `IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES` (`146`) so every admitted bound accommodates a full mutating envelope header plus minimal payload body.
//!   - `MAX_PRE_PARSE_FRAME_BYTES: u32 = 1_048_576` (`1 MiB`) — hard protocol ceiling on pre-parse IPC frame bounds matching `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`] so every admitted frame bounds pre-parse allocation and fingerprints in a single `InputFingerprint::from_components` pass without streaming fragmentation or extra hash crates.
//!   - `MAX_IPC_PAYLOAD_BODY_BYTES: usize = 1_048_430` (`1_048_576 - 146`) — exact maximum opaque canonical payload body length inside an `IpcFrameEnvelopeProduct` so `IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES + payload_body.len() <= MAX_PRE_PARSE_FRAME_BYTES`.
//!   - `MIN_INBOUND_QUEUE_DEPTH: u16 = 1` and `MAX_INBOUND_QUEUE_DEPTH: u16 = 1_024` — declared bounds for bounded outside-fed inbound IPC frame queues.
//!   - `MIN_PRESENCE_NONCE_BYTES: usize = 32` (`256`-bit entropy floor) and `MAX_PRESENCE_NONCE_BYTES: usize = 64` (`512`-bit ceiling) — exact bounds on single-use `XA-02` local-presence confirmation nonces preventing offline guessing or grinding while keeping confirmation records compact.
//!   - `MIN_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 5_000` (`5 s`) and `MAX_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 300_000` (`5 min`) — bounded interactive `XA-02` confirmation lifetime preventing stale or unbounded pending confirmations.
//!   - `MIN_CONTROL_AUTH_TOKEN_BYTES: usize = 32` (`256`-bit floor) and `MAX_CONTROL_AUTH_TOKEN_BYTES: usize = 64` (`512`-bit ceiling) — exact byte bounds for memory-only `SecretFormDescriptor::VerificationSecret` control tokens read from holder-permissioned user-only token files.
//!   - `MIN_IPC_DEADLINE_MILLIS: u64 = 100` and `MAX_IPC_DEADLINE_MILLIS: u64 = 60_000` — bounded per-call process-boundary deadline limits admitted by `IpcPlanParameters`.
//!   - `MAX_IPC_ENDPOINT_LABEL_BYTES: usize = 128` — bounded non-empty canonical ASCII logical endpoint label length (`[a-zA-Z0-9._-]` without leading/trailing `.` or `..`) preventing path traversal, NUL injection, or unbounded label allocation.
//!   - `IPC_DIGEST_HEADER_BYTES: usize = 2` (`[product_kind_tag, form_descriptor.wire_code()]`), `IPC_DIGEST_LENGTH_PREFIX_BYTES: usize = 4` (target-width-independent `u32` little-endian length prefix across 32-bit and 64-bit targets), `MAX_IPC_DIGEST_CONTEXT_BYTES: usize = 32_768` (`32 KiB`, leaving ample headroom below `SecretWrapper`'s `65_536`-byte and `SingleUseWrapper`'s `65_535`-byte context ceilings), `IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.ipc-port.declaration.digest.v1"` (`43` bytes, within `256`-byte `KMAC256` customization ceiling), and `IPC_FRAME_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.ipc-port.frame-envelope.v1"` (`39` bytes, domain-separating frame fingerprints in `InputFingerprint::from_components`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case or dot-delimited canonical `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Type>AdmissionReturn` (`Result<<Type>, IpcDeclarationError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (nonzero starting at `1_u8` with `0_u8` refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `IpcDeclarationDomain` (`IpcDeclarationDomainAdmissionReturn`; `Domain`, `IpcIdentifier`, `EncodingVersion`, `FrameDirection`, `CallerAuthorityTier`, `PrincipalAuthMechanism`, `PresenceConfirmationSurface`, `IpcOperation`, `SupplyChainThreat`, `SlotKind`, `InheritedProperty`, `CrossSlotRelation`, `FrameBoundForm`, `ControlPrincipalForm`, `PresenceNonceForm`, `PresenceReceiptForm`, `FrameEnvelopeForm`, `ALL: [Self; 17]`, wire codes `1_u8..=17_u8`) typing unknown-name, unknown-wire-code, empty-declaration-set, and receipt-form-mismatch refusals without holding closed-set names as text.
//!   - `IpcIdentifier` (`IpcIdentifierAdmissionReturn`; `UnixSocket` `"unix_socket"` `1_u8`, `NamedPipe` `"named_pipe"` `2_u8`, `ALL: [Self; 2]`) — the closed `ipc-port` family member identifier.
//!   - `IpcEncodingVersion` (`IpcEncodingVersionAdmissionReturn`; `V1` `"v1"` `1_u8`, `ALL: [Self; 1]`) — additive private canonical encoding version tag for `ipc-port/declaration` boundary products.
//!   - `IpcFrameDirection` (`IpcFrameDirectionAdmissionReturn`; `Inbound` `"inbound"` `1_u8`, `Outbound` `"outbound"` `2_u8`, `ALL: [Self; 2]`) — distinguishes untrusted outside-fed inbound IPC frames from daemon-emitted outbound IPC frames.
//!   - `IpcCallerAuthorityTier` (`IpcCallerAuthorityTierAdmissionReturn`; `AnyLocalCaller` `"any_local_caller"` `1_u8`, `ControlPrincipal` `"control_principal"` `2_u8`, `ControlPrincipalWithLocalPresence` `"control_principal_with_local_presence"` `3_u8`, `ALL: [Self; 3]`, ordered monotonically by increasing privilege) exposing `const fn satisfies_required_tier(self, required: IpcCallerAuthorityTier) -> bool`.
//!   - `IpcPrincipalAuthMechanism` (`IpcPrincipalAuthMechanismAdmissionReturn`; `UnauthenticatedLocal` `"unauthenticated_local"` `1_u8`, `OsPeerCredentials` `"os_peer_credentials"` `2_u8`, `UserOnlyTokenFile` `"user_only_token_file"` `3_u8`, `ALL: [Self; 3]`) exposing `const fn admits_authority_tier(self, tier: IpcCallerAuthorityTier) -> bool` (`UnauthenticatedLocal` admits `AnyLocalCaller` alone; `OsPeerCredentials` and `UserOnlyTokenFile` admit all three tiers) and `const fn requires_secret_token(self) -> bool` (`true` solely for `UserOnlyTokenFile`).
//!   - `IpcPresenceConfirmationSurface` (`IpcPresenceConfirmationSurfaceAdmissionReturn`; `DaemonDesktopDialog` `"daemon_desktop_dialog"` `1_u8`, `PlatformNativePrompt` `"platform_native_prompt"` `2_u8`, `ALL: [Self; 2]`) — closed daemon-owned interactive confirmation surfaces; IPC channels, remote heads, and project lifecycle scripts are structurally absent from this set so no IPC message can ever represent a valid `XA-02` presence confirmation.
//!   - `IpcOperationIdentifier` (`IpcOperationIdentifierAdmissionReturn`; `ALL: [Self; 34]`, wire codes `1_u8..=34_u8`):
//!     - `AnyLocalCaller` (`1_u8..=2_u8`): `PackageResolve` (`"package.resolve"`), `PackageStatus` (`"package.status"`).
//!     - `ControlPrincipal` (`3_u8..=14_u8`): `StatusHealth` (`"status.health"`), `StatusJobs` (`"status.jobs"`), `StatusArchive` (`"status.archive"`), `StatusFootprint` (`"status.footprint"`), `StatusIndependence` (`"status.independence"`), `StatusDiagnostics` (`"status.diagnostics"`), `SettingsSchema` (`"settings.schema"`), `SettingsGet` (`"settings.get"`), `SettingsExport` (`"settings.export"`), `JobRepair` (`"job.repair"`), `SettingsSetUnprotected` (`"settings.set_unprotected"`), `SettingsResetUnprotected` (`"settings.reset_unprotected"`).
//!     - `ControlPrincipalWithLocalPresence` (`15_u8..=34_u8`): `SettingsSetPresenceRequired` (`"settings.set_presence_required"`), `SettingsResetPresenceRequired` (`"settings.reset_presence_required"`), `SettingsImport` (`"settings.import"`), `JobCancel` (`"job.cancel"`), `IdentityCreate` (`"identity.create"`), `IdentityImport` (`"identity.import"`), `IdentityRotatePqCommitment` (`"identity.rotate_pq_commitment"`), `IdentityRegisterEnvelopeKeys` (`"identity.register_envelope_keys"`), `IdentityConnectWallet` (`"identity.connect_wallet"`), `IdentityExport` (`"identity.export"`), `IdentityUpgradeCustody` (`"identity.upgrade_custody"`), `DevicePair` (`"device.pair"`), `DeviceAdmit` (`"device.admit"`), `DeviceRescope` (`"device.rescope"`), `DeviceRevoke` (`"device.revoke"`), `EntitlementAcquire` (`"entitlement.acquire"`), `EntitlementTransfer` (`"entitlement.transfer"`), `PublishPackage` (`"publish.package"`), `ClaimSubmit` (`"claim.submit"`), `AdminUninstall` (`"admin.uninstall"`).
//!     - Exposes `const fn required_authority_tier(self) -> IpcCallerAuthorityTier`, `const fn requires_local_presence(self) -> bool`, `const fn is_mutating(self) -> bool`, and `const fn requires_consent_trace_record(self) -> bool`.
//!   - `IpcSupplyChainThreatKind` (`IpcSupplyChainThreatKindAdmissionReturn`; `SameUserProcessEscalation` `"same_user_process_escalation"` `1_u8`, `LocalPrivilegeEscalation` `"local_privilege_escalation"` `2_u8`, `UntrustedFrameAbuse` `"untrusted_frame_abuse"` `3_u8`, `PresenceReplayOrForgery` `"presence_replay_or_forgery"` `4_u8`, `ALL: [Self; 4]`) — closed `XA-09` developer-machine supply-chain threat surfaces countered by `ipc-port` controls.
//!   - `IpcSlotIdentifier` (`IpcSlotIdentifierAdmissionReturn`; `InboundFrame` `"inbound_frame"` `1_u8`, `CallerPrincipal` `"caller_principal"` `2_u8`, `PresenceNonce` `"presence_nonce"` `3_u8`, `PresenceReceipt` `"presence_receipt"` `4_u8`, `OutboundFrame` `"outbound_frame"` `5_u8`, `ALL: [Self; 5]`) — named input and output slots for `ipc-port` member declarations and acceptance checks.
//!   - `IpcInheritedPropertyKind` (`IpcInheritedPropertyKindAdmissionReturn`; `FrameSizeBound` `"frame_size_bound"` `1_u8`, `CallerAuthorityTier` `"caller_authority_tier"` `2_u8`, `PrincipalIdentityForm` `"principal_identity_form"` `3_u8`, `PresenceConfirmationSurface` `"presence_confirmation_surface"` `4_u8`, `CorrelationIdentity` `"correlation_identity"` `5_u8`, `ALL: [Self; 5]`) — input-to-output form property inheritance tags.
//!   - `IpcCrossSlotRelation` (`IpcCrossSlotRelationAdmissionReturn`; `InboundFrameTierBoundedByCallerPrincipal` `"inbound_frame_tier_bounded_by_caller_principal"` `1_u8`, `PresenceRequiredFrameRequiresNonceAndReceipt` `"presence_required_frame_requires_nonce_and_receipt"` `2_u8`, `PresenceReceiptMatchesCallerPrincipalForm` `"presence_receipt_matches_caller_principal_form"` `3_u8`, `OutboundFrameBoundedByDeclaredCeiling` `"outbound_frame_bounded_by_declared_ceiling"` `4_u8`, `ALL: [Self; 4]`) — required cross-slot invariants enforced by `ipc-port/acceptance` and the pre-run DAG fold.
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, never carrying runtime payload values):
//!   - `IpcFrameBoundFormDescriptor`: `LengthPrefixedBoundedFrame { max_inbound_frame_bytes: u32, max_outbound_frame_bytes: u32, max_inbound_queue_depth: u16 }` (`name()` `"length_prefixed_bounded_frame"`, `wire_code()` `1_u8`), exposing `validate(self) -> IpcFrameBoundValidationReturn` and `check_pre_parse_frame_size(self, params: PreParseFrameSizeCheckParams) -> PreParseFrameSizeCheckReturn` (`PreParseFrameSizeCheckParams { pub direction: IpcFrameDirection, pub declared_frame_bytes: u32 }`, `PreParseFrameSizeCheckReturn = Result<u32, IpcDeclarationError>`).
//!   - `IpcControlPrincipalFormDescriptor`: `PackageCallerOnly` (`"package_caller_only"`, `1_u8`), `ControlPrincipalPeerCreds { principal_form: PrincipalIdFormDescriptor, allows_local_presence_escalation: bool }` (`"control_principal_peer_creds"`, `2_u8`), and `ControlPrincipalTokenFile { principal_form: PrincipalIdFormDescriptor, token_secret_form: SecretFormDescriptor, allows_local_presence_escalation: bool }` (`"control_principal_token_file"`, `3_u8`), exposing `name`, `wire_code`, `auth_mechanism`, `max_authority_tier`, `principal_form`, `token_secret_form`, and `validate(self) -> IpcControlPrincipalFormValidationReturn`.
//!   - `IpcPresenceNonceFormDescriptor`: `DaemonIssuedPendingNonce { nonce_byte_length: usize, max_ttl_millis: u64, principal_form: PrincipalIdFormDescriptor, allowed_surface: IpcPresenceConfirmationSurface }` (`"daemon_issued_pending_nonce"`, `1_u8`), exposing `name`, `wire_code`, `validate(self) -> IpcPresenceNonceFormValidationReturn`, `encoded_byte_length(self) -> IpcPresenceNonceEncodedLengthReturn`, and `single_use_form_descriptor(self) -> IpcPresenceNonceSingleUseFormReturn` mapping to `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }`.
//!   - `IpcPresenceReceiptFormDescriptor`: `DaemonConfirmedPresenceReceipt { principal_form: PrincipalIdFormDescriptor, confirmation_surface: IpcPresenceConfirmationSurface }` (`"daemon_confirmed_presence_receipt"`, `1_u8`), exposing `name`, `wire_code`, `principal_form`, `confirmation_surface`, and `encoded_byte_length(self) -> IpcPresenceReceiptEncodedLengthReturn`.
//!   - `IpcFrameEnvelopeFormDescriptor`: `FramedOperationEnvelope { direction: IpcFrameDirection, frame_bound: IpcFrameBoundFormDescriptor, authority_tier: IpcCallerAuthorityTier, requires_idempotency_key: bool }` (`"framed_operation_envelope"`, `1_u8`), exposing `name`, `wire_code`, `direction`, `frame_bound`, `authority_tier`, `requires_idempotency_key`, and `validate(self) -> IpcFrameEnvelopeFormValidationReturn`.
//! - Validated endpoint label, inheritance rule, plan parameters, and static member declaration (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default` impls):
//!   - `IpcEndpointLabel` (private `String` validated via `IpcEndpointLabel::try_new(params: IpcEndpointLabelConstructorParams) -> IpcEndpointLabelReturn`, `as_str(&self) -> &str`).
//!   - `IpcSlotInheritanceRule { pub output_slot: IpcSlotIdentifier, pub source_slot: IpcSlotIdentifier, pub inherited_property: IpcInheritedPropertyKind }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `IpcPlanParameters` (holding `endpoint_label: IpcEndpointLabel`, `frame_bound: IpcFrameBoundFormDescriptor`, `allowed_operations: BTreeSet<IpcOperationIdentifier>`, `max_caller_authority_tier: IpcCallerAuthorityTier`, `required_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>`, `presence_ttl_millis: Option<u64>`, `request_deadline_millis: u64`; constructed exclusively via `IpcPlanParameters::try_new(params: IpcPlanParametersConstructorParams) -> IpcPlanParametersReturn`, exposing read-only accessors for each field).
//!   - `IpcMemberDeclaration` (holding `member_id: IpcIdentifier`, `accepted_frame_bounds: BTreeSet<IpcFrameBoundFormDescriptor>`, `accepted_principal_forms: BTreeSet<IpcControlPrincipalFormDescriptor>`, `accepted_presence_nonce_forms: BTreeSet<IpcPresenceNonceFormDescriptor>`, `accepted_presence_receipt_forms: BTreeSet<IpcPresenceReceiptFormDescriptor>`, `emitted_outbound_frame_forms: BTreeSet<IpcFrameEnvelopeFormDescriptor>`, `supported_operations: BTreeSet<IpcOperationIdentifier>`, `required_cross_slot_relations: BTreeSet<IpcCrossSlotRelation>`, `output_inheritance_rules: BTreeSet<IpcSlotInheritanceRule>`, `countered_threats: BTreeSet<IpcSupplyChainThreatKind>`, `performs_irreversible_effect: bool`, `can_raise_runtime_refusal: bool`, `refusal_can_follow_own_effect: bool`; constructed exclusively via `IpcMemberDeclaration::try_new(params: IpcMemberDeclarationConstructorParams) -> IpcMemberDeclarationReturn`, exposing read-only accessors for each field).
//! - Boundary product wrappers and typed views (private canonical encodings; production creation solely via `try_new`, decoding solely via `decode_receipt` / `decode_raw_bytes` / `decode_metadata_bytes`, zero raw-byte leakage in `Debug`/`Display`):
//!   - `SingleUsePresenceNonce` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, never shared via `Arc`/`Rc`; holds private `form_descriptor: IpcPresenceNonceFormDescriptor` and private `wrapper: SingleUseWrapper` over `PublicSingleUseMaterialKind::PresenceConfirmationNonce`):
//!     - `PresenceNonceView { pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub principal: PrincipalId, pub allowed_surface: IpcPresenceConfirmationSurface, pub issued_at_unix_millis: u64, pub expires_at_unix_millis: u64, pub nonce_bytes: Vec<u8> }`.
//!     - `try_new(params: SingleUsePresenceNonceConstructorParams) -> SingleUsePresenceNonceTryNewReturn`, `form_descriptor(&self) -> IpcPresenceNonceFormDescriptor`, `single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, borrow-only `decode_receipt(&self, params: PresenceNonceReceiptParams) -> PresenceNonceDecodeReceiptReturn`, untrusted `decode_raw_bytes(params: RawPresenceNonceDecodeParams<'_>) -> PresenceNonceDecodeReceiptReturn`, and borrow-only `keyed_digest(&self, params: PresenceNonceKeyedDigestParams<'_>) -> IpcKeyedDigestReturn` (product tag `1_u8`).
//!     - Consuming `commit(self, params: SingleUseCommitParams) -> SingleUsePresenceNonceCommitReturn` returning `SingleUsePresenceNonceCommitOutcome { pub commit_receipt: SingleUseCommitReceipt, pub view: PresenceNonceView }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) or move-only `SingleUsePresenceNonceCommitError` (exposing `reason(&self) -> &IpcDeclarationError`, `into_unconsumed(self) -> SingleUsePresenceNonce`, form-descriptor-only `Debug`/`Display`, `std::error::Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), alongside form-descriptor-only `Debug`/`Display` and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `SingleUsePresenceNonce`.
//!   - `IpcPresenceReceiptProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `form_descriptor: IpcPresenceReceiptFormDescriptor` and private `V1` canonical `encoding: Vec<u8>`):
//!     - `IpcPresenceReceiptView { pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub principal: PrincipalId, pub confirmation_surface: IpcPresenceConfirmationSurface, pub nonce_digest: KeyedDigest, pub confirmed_at_unix_millis: u64, pub consent_trace_recorded: bool }`.
//!     - `try_new(params: IpcPresenceReceiptConstructorParams) -> IpcPresenceReceiptTryNewReturn`, `form_descriptor(&self) -> IpcPresenceReceiptFormDescriptor`, `decode_receipt(&self, params: IpcPresenceReceiptParams) -> IpcPresenceReceiptDecodeReceiptReturn`, untrusted `decode_raw_bytes(params: RawIpcPresenceReceiptDecodeParams<'_>) -> IpcPresenceReceiptDecodeReceiptReturn`, and `keyed_digest(&self, params: IpcProductKeyedDigestParams<'_>) -> IpcKeyedDigestReturn` (product tag `2_u8`).
//!   - `IpcControlPrincipalProduct` (`Send + Sync + 'static`, `!Copy`, `!Clone`; holds private `form_descriptor: IpcControlPrincipalFormDescriptor`, private `V1` canonical metadata `encoding: Vec<u8>`, and private `auth_token: Option<SecretWrapper>` with form-descriptor-only `Debug` and `Display` so memory-only `VerificationSecret` token bytes never leak to logs or errors, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, `Eq`):
//!     - `IpcControlPrincipalView { pub authority_tier: IpcCallerAuthorityTier, pub auth_mechanism: IpcPrincipalAuthMechanism, pub principal: Option<PrincipalId>, pub auth_token: Option<SecretWrapper> }` (wrapping the secret-bearing control token in `SecretWrapper` with form-descriptor-only `Debug` and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) and secret-free `IpcControlPrincipalMetadataView { pub authority_tier: IpcCallerAuthorityTier, pub auth_mechanism: IpcPrincipalAuthMechanism, pub principal: Option<PrincipalId>, pub has_secret_auth_token: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) for untrusted wire metadata decoding.
//!     - `try_new(params: IpcControlPrincipalConstructorParams) -> IpcControlPrincipalTryNewReturn`, `form_descriptor(&self) -> IpcControlPrincipalFormDescriptor`, `decode_receipt(&self, params: IpcControlPrincipalReceiptParams) -> IpcControlPrincipalDecodeReceiptReturn` (the sole consumer accessor returning `IpcControlPrincipalView` with `auth_token: Option<SecretWrapper>` strictly after accepted-form conformance checking), untrusted `decode_metadata_bytes(params: RawIpcControlPrincipalMetadataDecodeParams<'_>) -> IpcControlPrincipalMetadataDecodeReturn`, and `keyed_digest(&self, params: IpcProductKeyedDigestParams<'_>) -> IpcKeyedDigestReturn` (product tag `3_u8`, incorporating `auth_token.keyed_digest` when present without copying raw secret bytes).
//!   - `IpcFrameEnvelopeProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `form_descriptor: IpcFrameEnvelopeFormDescriptor` and private `V1` canonical `encoding: Vec<u8>`):
//!     - `IpcFrameEnvelopeView { pub direction: IpcFrameDirection, pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub idempotency_key: Option<StageIdempotencyKey>, pub payload_body: Vec<u8> }`.
//!     - `try_new(params: IpcFrameEnvelopeConstructorParams) -> IpcFrameEnvelopeTryNewReturn`, `form_descriptor(&self) -> IpcFrameEnvelopeFormDescriptor`, `encoded_byte_length(&self) -> usize`, `decode_receipt(&self, params: IpcFrameEnvelopeReceiptParams) -> IpcFrameEnvelopeDecodeReceiptReturn`, untrusted `decode_raw_bytes(params: RawIpcFrameEnvelopeDecodeParams<'_>) -> IpcFrameEnvelopeDecodeReceiptReturn` (enforcing pre-parse frame size bounds strictly before parsing untrusted bytes), and `input_fingerprint(&self, params: IpcFrameFingerprintParams<'_>) -> IpcInputFingerprintReturn` (delegating to `InputFingerprint::from_components` under `IPC_FRAME_FINGERPRINT_CUSTOMIZATION` with zero intermediate copy).
//! - Uniquely owned, secret-free, thread-safe typed error `IpcDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes) enumerating:
//!   - Boundary admission and canonical wire decoding: `UnknownIdentifierName { domain: IpcDeclarationDomain }`, `UnknownWireCode { domain: IpcDeclarationDomain, wire_code: u8 }`, `EmptyEncodedBytes`, `UnsupportedEncodingVersion { version_tag: u8 }`, `TruncatedEncoding { expected_min_bytes: usize, actual_bytes: usize }`, `TrailingBytes { expected_bytes: usize, actual_bytes: usize }`, `InvalidBooleanFlag { flag_byte: u8 }`.
//!   - Pre-parse frame bounds and queue depth: `EmptyFrame`, `FrameBoundOutOfRange { direction: IpcFrameDirection, bound_bytes: u32, min_bytes: u32, max_bytes: u32 }`, `InboundQueueDepthOutOfRange { depth: u16, min_depth: u16, max_depth: u16 }`, `FrameSizeExceedsPreParseBound { direction: IpcFrameDirection, actual_bytes: u32, max_bound_bytes: u32 }`, `PayloadBodyExceedsCeiling { actual_bytes: usize, max_bytes: usize }`.
//!   - Endpoint labels and deadlines: `EmptyEndpointLabel`, `EndpointLabelExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidEndpointLabelByte { byte_index: usize }`, `EndpointLabelTraversalRefused`, `RequestDeadlineOutOfRange { deadline_millis: u64, min_millis: u64, max_millis: u64 }`.
//!   - Control-principal authentication and least authority: `ControlTokenMaterialKindInvalid { actual_kind: SecretMaterialKind }`, `ControlTokenLengthOutOfRange { declared_bytes: usize, min_bytes: usize, max_bytes: usize }`, `AuthorityTierExceedsFormMaximum { requested_tier: IpcCallerAuthorityTier, max_tier: IpcCallerAuthorityTier }`, `AuthMechanismMismatch { expected: IpcPrincipalAuthMechanism, actual: IpcPrincipalAuthMechanism }`, `AuthMechanismRefusesAuthorityTier { mechanism: IpcPrincipalAuthMechanism, tier: IpcCallerAuthorityTier }`, and `OperationExceedsAuthorityTier { operation: IpcOperationIdentifier, required_tier: IpcCallerAuthorityTier, actual_tier: IpcCallerAuthorityTier }`.
//!   - Principal-binding and token-presence conformance: `UnexpectedPrincipalForPackageCaller`, `MissingPrincipalForControlCaller`, `PrincipalFormMismatch { expected: PrincipalIdFormDescriptor, actual: PrincipalIdFormDescriptor }`, `UnexpectedAuthTokenForMechanism { mechanism: IpcPrincipalAuthMechanism }`, `MissingAuthTokenForTokenFile`, and `AuthTokenFormMismatch { expected: SecretFormDescriptor, actual: SecretFormDescriptor }`.
//!   - Presence nonce and confirmation receipt: `PresenceNonceLengthOutOfRange { declared_bytes: usize, min_bytes: usize, max_bytes: usize }`, `PresenceTtlOutOfRange { ttl_millis: u64, min_millis: u64, max_millis: u64 }`, `OperationDoesNotRequireLocalPresence { operation: IpcOperationIdentifier }`, `PresenceSurfaceMismatch { expected: IpcPresenceConfirmationSurface, actual: IpcPresenceConfirmationSurface }`, `ZeroCorrelationId`, `ZeroPresenceNonce`, `ZeroNonceDigest`, `ZeroTimestamp`, `PresenceExpiryNotAfterIssue { issued_at_unix_millis: u64, expires_at_unix_millis: u64 }`, `PresenceLifetimeExceedsFormTtl { actual_ttl_millis: u64, max_ttl_millis: u64 }`, `ConsentTraceNotRecorded`, `PresenceNonceCommitModeRefused { mode: SingleUseCommitMode }`.
//!   - Frame envelope, digest, and arithmetic conformance: `ReceiptFormMismatch { domain: IpcDeclarationDomain }`, `FrameDirectionMismatch { expected: IpcFrameDirection, actual: IpcFrameDirection }`, `IdempotencyKeyNotPermittedForAnyLocalCaller`, `IdempotencyKeyPolicyMismatch { operation: IpcOperationIdentifier, form_requires_key: bool }`, `MissingIdempotencyKeyForMutatingOperation { operation: IpcOperationIdentifier }`, `UnexpectedIdempotencyKeyForReadOnlyOperation { operation: IpcOperationIdentifier }`, `IdempotencyKeyCorrelationMismatch`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `ArithmeticOverflow`.
//!   - Plan parameters and static member declaration: `EmptyOperationSet`, `MissingPresenceSurfaceForEscalation`, `UnexpectedPresenceSurfaceWithoutEscalation`, `MissingPresenceTtlForEscalation`, `UnexpectedPresenceTtlWithoutEscalation`, `EmptyDeclarationSet { domain: IpcDeclarationDomain }`, `OutboundFrameFormMustBeOutbound`, `MissingRequiredCrossSlotRelation { relation: IpcCrossSlotRelation }`, `InvalidInheritanceRule { output_slot: IpcSlotIdentifier, source_slot: IpcSlotIdentifier }`, `MissingCounteredThreat { threat: IpcSupplyChainThreatKind }`, `IrreversibleEffectForbiddenOnIpc`, `RuntimeRefusalRequiredOnIpc`, `RefusalCannotFollowNonExistentEffect`.
//!   - Upstream typed error propagation (preserving upstream errors unchanged via `std::error::Error::source`): `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, multi-sample seeded `proptest` form builders, malformed-encoding generators with shrinking and persisted regression replay in `test.rs`, and coverage-guided `fuzz/fuzz_targets/declaration.rs`:
//!   - Owned-object builders with `Option`-override structs for every owned object and parameter struct (zero enum builders on closed sets and zero `Default` bounds on generic parameters).
//!   - Multi-sample deterministic seeded `proptest` form builders covering every closed form-descriptor variant, every declared parameter and payload bound, and seeded interior ranges for `SingleUsePresenceNonce`, `IpcPresenceReceiptProduct`, `IpcControlPrincipalProduct`, and `IpcFrameEnvelopeProduct`.
//!   - Malformed-encoding generators emitting corrupt wire encodings under valid form descriptors (empty bytes, unknown versions, truncated frames, trailing bytes, invalid wire codes, invalid boolean flags, oversized frames past pre-parse bounds, zeroed nonces/correlation IDs/digests, invalid timestamps, unrecorded consent trace, unauthorized operations, missing/unexpected idempotency keys) with shrinking and persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs`.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` feeding arbitrary untrusted bytes into `SingleUsePresenceNonce::decode_raw_bytes`, `IpcPresenceReceiptProduct::decode_raw_bytes`, `IpcControlPrincipalProduct::decode_metadata_bytes`, `IpcFrameEnvelopeProduct::decode_raw_bytes`, `IpcEndpointLabel::try_new`, and every closed-set `try_from_name` / `try_from_wire_code` boundary admission function, asserting zero panics and bounded typed `Result` outcomes.
//!
//! Branches (closed-set identifiers and closed bounded form descriptors canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `IpcDeclarationDomain`, `IpcIdentifier`, `IpcEncodingVersion`, `IpcFrameDirection`, `IpcCallerAuthorityTier`, `IpcPrincipalAuthMechanism`, `IpcPresenceConfirmationSurface`, `IpcOperationIdentifier`, `IpcSupplyChainThreatKind`, `IpcSlotIdentifier`, `IpcInheritedPropertyKind`, and `IpcCrossSlotRelation`, together with parameterized `IpcFrameBoundFormDescriptor`, `IpcControlPrincipalFormDescriptor`, `IpcPresenceNonceFormDescriptor`, `IpcPresenceReceiptFormDescriptor`, and `IpcFrameEnvelopeFormDescriptor` values across distinct variants and single-field differences, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` (`1_u8..=N_u8`) order and orders every parameterized form descriptor deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic form-descriptor ordering.
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name` / `TryFrom<&str>`, and `try_from_wire_code` / `TryFrom<u8>` across all twelve closed-set identifiers):
//! - `BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE-TOTAL`: Condition: `name(self)` and `wire_code(self)` are invoked on any variant of `IpcDeclarationDomain`, `IpcIdentifier`, `IpcEncodingVersion`, `IpcFrameDirection`, `IpcCallerAuthorityTier`, `IpcPrincipalAuthMechanism`, `IpcPresenceConfirmationSurface`, `IpcOperationIdentifier`, `IpcSupplyChainThreatKind`, `IpcSlotIdentifier`, `IpcInheritedPropertyKind`, or `IpcCrossSlotRelation`.
//!   Decision: exhaustive `match` maps every variant to its distinct canonical `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical spelling or distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-NAME-VALID`: Condition: `try_from_name(text)` (or `TryFrom<&str>::try_from`) receives an exact canonical spelling matching one variant of the target closed set.
//!   Decision: compares `text` against each member's declared canonical spelling and admits the matching variant.
//!   Dependency: each identifier's `try_from_name`.
//!   Outcome: returns `Ok(<Identifier>)` equal to the matching member.
//! - `BRANCH-IDENTIFIER-ADMIT-NAME-UNKNOWN`: Condition: `try_from_name(text)` (or `TryFrom<&str>::try_from`) receives empty, differently cased, whitespace-padded, or unrecognized text.
//!   Decision: rejects the untrusted boundary spelling fail-closed without allocating or echoing untrusted text.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::UnknownIdentifierName { domain })` for the identifier's `IpcDeclarationDomain`.
//! - `BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) receives a nonzero `wire_code` in `1_u8..=N_u8` matching one variant of the target closed set.
//!   Decision: maps the nonzero wire code to its unique closed-set variant.
//!   Dependency: each identifier's `try_from_wire_code`.
//!   Outcome: returns `Ok(<Identifier>)` equal to the matching member.
//! - `BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-UNKNOWN`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) receives `0_u8` or any `wire_code > N_u8`.
//!   Decision: refuses zeroed or unrecognized wire codes fail-closed at the decode boundary.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`IpcCallerAuthorityTier::satisfies_required_tier`):
//! - `BRANCH-AUTHORITY-TIER-SATISFIED`: Condition: `self` is greater than or equal to `required` in the monotonic privilege order (`AnyLocalCaller < ControlPrincipal < ControlPrincipalWithLocalPresence`).
//!   Decision: exhaustive `match` over `(self, required)` admits callers whose authority tier meets or exceeds `required`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-AUTHORITY-TIER-INSUFFICIENT`: Condition: `self` is strictly below `required` in the monotonic privilege order.
//!   Decision: exhaustive `match` over `(self, required)` refuses privilege escalation from `AnyLocalCaller` to `ControlPrincipal` / `ControlPrincipalWithLocalPresence` or from `ControlPrincipal` to `ControlPrincipalWithLocalPresence`.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`IpcPrincipalAuthMechanism::admits_authority_tier` and `IpcPrincipalAuthMechanism::requires_secret_token`):
//! - `BRANCH-AUTH-MECHANISM-UNAUTHENTICATED-ANY-CALLER`: Condition: `self` is `UnauthenticatedLocal` and `tier` is `AnyLocalCaller`.
//!   Decision: exhaustive `match` admits unauthenticated local callers solely for package queries (`package.resolve`, `package.status`).
//!   Dependency: none.
//!   Outcome: `admits_authority_tier` returns `true` and `requires_secret_token` returns `false`.
//! - `BRANCH-AUTH-MECHANISM-UNAUTHENTICATED-REFUSES-CONTROL`: Condition: `self` is `UnauthenticatedLocal` and `tier` is `ControlPrincipal` or `ControlPrincipalWithLocalPresence`.
//!   Decision: exhaustive `match` refuses unauthenticated callers from exercising control-principal or local-presence operations.
//!   Dependency: none.
//!   Outcome: `admits_authority_tier` returns `false`.
//! - `BRANCH-AUTH-MECHANISM-PEER-CREDS`: Condition: `self` is `OsPeerCredentials` and `tier` is any closed `IpcCallerAuthorityTier` variant.
//!   Decision: exhaustive `match` admits installing-user OS peer credentials across all tiers without requiring a secret token file.
//!   Dependency: none.
//!   Outcome: `admits_authority_tier` returns `true` and `requires_secret_token` returns `false`.
//! - `BRANCH-AUTH-MECHANISM-TOKEN-FILE`: Condition: `self` is `UserOnlyTokenFile` and `tier` is any closed `IpcCallerAuthorityTier` variant.
//!   Decision: exhaustive `match` admits holder-permissioned user-only token-file authentication across all tiers and marks secret token presentation mandatory.
//!   Dependency: none.
//!   Outcome: `admits_authority_tier` returns `true` and `requires_secret_token` returns `true`.
//!
//! Branches (`IpcOperationIdentifier::required_authority_tier`, `requires_local_presence`, `is_mutating`, and `requires_consent_trace_record`):
//! - `BRANCH-OPERATION-ANY-LOCAL-CALLER`: Condition: `self` is `PackageResolve` or `PackageStatus`.
//!   Decision: exhaustive `match` classifies package resolution and package status queries as `AnyLocalCaller`, read-only, no local presence, and no consent-trace mutation record.
//!   Dependency: none.
//!   Outcome: returns `AnyLocalCaller`, `requires_local_presence == false`, `is_mutating == false`, `requires_consent_trace_record == false`.
//! - `BRANCH-OPERATION-CONTROL-READ-ONLY`: Condition: `self` is `StatusHealth`, `StatusJobs`, `StatusArchive`, `StatusFootprint`, `StatusIndependence`, `StatusDiagnostics`, `SettingsSchema`, `SettingsGet`, or `SettingsExport`.
//!   Decision: exhaustive `match` classifies daemon status, diagnostics, and secret-free settings reads as `ControlPrincipal`, read-only, no local presence, and no consent-trace mutation record.
//!   Dependency: none.
//!   Outcome: returns `ControlPrincipal`, `requires_local_presence == false`, `is_mutating == false`, `requires_consent_trace_record == false`.
//! - `BRANCH-OPERATION-CONTROL-REPAIR`: Condition: `self` is `JobRepair`.
//!   Decision: exhaustive `match` classifies `job.repair` as `ControlPrincipal`, mutating (requiring an issue-time `StageIdempotencyKey`), no local presence, and no settings consent-trace mutation record.
//!   Dependency: none.
//!   Outcome: returns `ControlPrincipal`, `requires_local_presence == false`, `is_mutating == true`, `requires_consent_trace_record == false`.
//! - `BRANCH-OPERATION-CONTROL-UNPROTECTED-SETTINGS-MUTATION`: Condition: `self` is `SettingsSetUnprotected` or `SettingsResetUnprotected`.
//!   Decision: exhaustive `match` classifies non-presence-required identity/project settings mutations as `ControlPrincipal`, mutating, no local presence, and consent-trace recorded.
//!   Dependency: none.
//!   Outcome: returns `ControlPrincipal`, `requires_local_presence == false`, `is_mutating == true`, `requires_consent_trace_record == true`.
//! - `BRANCH-OPERATION-PRESENCE-REQUIRED`: Condition: `self` is `SettingsSetPresenceRequired`, `SettingsResetPresenceRequired`, `SettingsImport`, `JobCancel`, `IdentityCreate`, `IdentityImport`, `IdentityRotatePqCommitment`, `IdentityRegisterEnvelopeKeys`, `IdentityConnectWallet`, `IdentityExport`, `IdentityUpgradeCustody`, `DevicePair`, `DeviceAdmit`, `DeviceRescope`, `DeviceRevoke`, `EntitlementAcquire`, `EntitlementTransfer`, `PublishPackage`, `ClaimSubmit`, or `AdminUninstall`.
//!   Decision: exhaustive `match` classifies every machine-scoped/presence-required settings change, cancellation, identity/custody/device mutation, transfer, publish, claim, and uninstall operation as `ControlPrincipalWithLocalPresence`, mutating, local-presence required, and consent-trace recorded.
//!   Dependency: none.
//!   Outcome: returns `ControlPrincipalWithLocalPresence`, `requires_local_presence == true`, `is_mutating == true`, `requires_consent_trace_record == true`.
//!
//! Branches (`IpcFrameBoundFormDescriptor::name`, `wire_code`, `validate`, and `check_pre_parse_frame_size`):
//! - `BRANCH-FRAME-BOUND-DESCRIPTOR-METADATA`: Condition: `name(self)` or `wire_code(self)` is called on `IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame`.
//!   Decision: exhaustive `match` returns `"length_prefixed_bounded_frame"` and `1_u8`.
//!   Dependency: none.
//!   Outcome: returns canonical form name or wire code.
//! - `BRANCH-FRAME-BOUND-VALIDATE-INBOUND-OUT-OF-RANGE`: Condition: `max_inbound_frame_bytes < MIN_PRE_PARSE_FRAME_BYTES` (`256`) or `max_inbound_frame_bytes > MAX_PRE_PARSE_FRAME_BYTES` (`1_048_576`).
//!   Decision: rejects out-of-range inbound pre-parse frame size bound fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::FrameBoundOutOfRange { direction: IpcFrameDirection::Inbound, bound_bytes: max_inbound_frame_bytes, min_bytes: MIN_PRE_PARSE_FRAME_BYTES, max_bytes: MAX_PRE_PARSE_FRAME_BYTES })`.
//! - `BRANCH-FRAME-BOUND-VALIDATE-OUTBOUND-OUT-OF-RANGE`: Condition: inbound bound is valid and `max_outbound_frame_bytes < MIN_PRE_PARSE_FRAME_BYTES` or `max_outbound_frame_bytes > MAX_PRE_PARSE_FRAME_BYTES`.
//!   Decision: rejects out-of-range outbound pre-parse frame size bound fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::FrameBoundOutOfRange { direction: IpcFrameDirection::Outbound, bound_bytes: max_outbound_frame_bytes, min_bytes: MIN_PRE_PARSE_FRAME_BYTES, max_bytes: MAX_PRE_PARSE_FRAME_BYTES })`.
//! - `BRANCH-FRAME-BOUND-VALIDATE-QUEUE-OUT-OF-RANGE`: Condition: frame bounds are valid and `max_inbound_queue_depth < MIN_INBOUND_QUEUE_DEPTH` (`1`) or `max_inbound_queue_depth > MAX_INBOUND_QUEUE_DEPTH` (`1_024`).
//!   Decision: rejects zero or unbounded inbound queue depth fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::InboundQueueDepthOutOfRange { depth: max_inbound_queue_depth, min_depth: MIN_INBOUND_QUEUE_DEPTH, max_depth: MAX_INBOUND_QUEUE_DEPTH })`.
//! - `BRANCH-FRAME-BOUND-VALIDATE-VALID`: Condition: both frame bounds lie within `256..=1_048_576` and `max_inbound_queue_depth` lies within `1..=1_024`.
//!   Decision: admits the bounded frame descriptor.
//!   Dependency: none.
//!   Outcome: returns `Ok(self)`.
//! - `BRANCH-PRE-PARSE-CHECK-INVALID-DESCRIPTOR`: Condition: `self.validate()` returns `Err(err)`.
//!   Decision: refuses frame-size admission under an invalid frame-bound descriptor before checking frame bytes.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Err(err)`.
//! - `BRANCH-PRE-PARSE-CHECK-EMPTY-FRAME`: Condition: `self.validate()` succeeds and `params.declared_frame_bytes == 0`.
//!   Decision: refuses zero-length frames before parsing.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Err(IpcDeclarationError::EmptyFrame)`.
//! - `BRANCH-PRE-PARSE-CHECK-EXCEEDS-BOUND`: Condition: `self.validate()` succeeds and `params.declared_frame_bytes` exceeds `max_inbound_frame_bytes` (for `Inbound`) or `max_outbound_frame_bytes` (for `Outbound`).
//!   Decision: refuses oversized frames strictly before parsing or allocating payload views.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Err(IpcDeclarationError::FrameSizeExceedsPreParseBound { direction: params.direction, actual_bytes: params.declared_frame_bytes, max_bound_bytes })`.
//! - `BRANCH-PRE-PARSE-CHECK-ADMITTED`: Condition: `self.validate()` succeeds and `1 <= params.declared_frame_bytes <= max_bound_bytes`.
//!   Decision: admits the declared wire frame length for parsing.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Ok(params.declared_frame_bytes)`.
//!
//! Branches (`IpcControlPrincipalFormDescriptor::name`, `wire_code`, `auth_mechanism`, `max_authority_tier`, `principal_form`, `token_secret_form`, and `validate`):
//! - `BRANCH-PRINCIPAL-FORM-ACCESSORS`: Condition: `name`, `wire_code`, `auth_mechanism`, `max_authority_tier`, `principal_form`, or `token_secret_form` is called on `PackageCallerOnly`, `ControlPrincipalPeerCreds`, or `ControlPrincipalTokenFile`.
//!   Decision: exhaustive `match` maps each variant to its canonical spelling, distinct wire code (`1_u8..=3_u8`), auth mechanism (`UnauthenticatedLocal`, `OsPeerCredentials`, `UserOnlyTokenFile`), authority ceiling (`AnyLocalCaller`, `ControlPrincipal` when `!allows_local_presence_escalation`, or `ControlPrincipalWithLocalPresence` when `allows_local_presence_escalation`), optional `PrincipalIdFormDescriptor`, and optional `SecretFormDescriptor`.
//!   Dependency: none.
//!   Outcome: returns the variant's exact metadata without reading payload bytes.
//! - `BRANCH-PRINCIPAL-FORM-VALIDATE-TOKEN-KIND-INVALID`: Condition: `self` is `ControlPrincipalTokenFile` and `token_secret_form.material_kind() != SecretMaterialKind::VerificationSecret`.
//!   Decision: rejects non-verification secret material kinds so custody-protected identity keys or credentials cannot be conflated with control-principal IPC tokens.
//!   Dependency: `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(IpcDeclarationError::ControlTokenMaterialKindInvalid { actual_kind })`.
//! - `BRANCH-PRINCIPAL-FORM-VALIDATE-TOKEN-LENGTH-OUT-OF-RANGE`: Condition: `self` is `ControlPrincipalTokenFile`, `material_kind` is `VerificationSecret`, and `declared_byte_length` lies outside `MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES` (`32..=64`).
//!   Decision: refuses under-entropy or oversized token descriptors.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(IpcDeclarationError::ControlTokenLengthOutOfRange { declared_bytes, min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES, max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES })`.
//! - `BRANCH-PRINCIPAL-FORM-VALIDATE-VALID`: Condition: `self` is `PackageCallerOnly`, `ControlPrincipalPeerCreds`, or `ControlPrincipalTokenFile` with `VerificationSecret` length in `32..=64`.
//!   Decision: admits the control-principal form descriptor.
//!   Dependency: `SecretFormDescriptor::material_kind` and `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(self)`.
//!
//! Branches (`IpcPresenceNonceFormDescriptor::name`, `wire_code`, `validate`, `encoded_byte_length`, and `single_use_form_descriptor`):
//! - `BRANCH-PRESENCE-NONCE-FORM-METADATA`: Condition: `name(self)` or `wire_code(self)` is called on `DaemonIssuedPendingNonce`.
//!   Decision: exhaustive `match` returns `"daemon_issued_pending_nonce"` and `1_u8`.
//!   Dependency: none.
//!   Outcome: returns canonical form name or wire code.
//! - `BRANCH-PRESENCE-NONCE-FORM-LENGTH-OUT-OF-RANGE`: Condition: `nonce_byte_length < MIN_PRESENCE_NONCE_BYTES` (`32`) or `nonce_byte_length > MAX_PRESENCE_NONCE_BYTES` (`64`).
//!   Decision: refuses weak or oversized `XA-02` presence nonce lengths.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::PresenceNonceLengthOutOfRange { declared_bytes: nonce_byte_length, min_bytes: MIN_PRESENCE_NONCE_BYTES, max_bytes: MAX_PRESENCE_NONCE_BYTES })`.
//! - `BRANCH-PRESENCE-NONCE-FORM-TTL-OUT-OF-RANGE`: Condition: `nonce_byte_length` is valid and `max_ttl_millis` lies outside `MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS` (`5_000..=300_000`).
//!   Decision: refuses too-short or unbounded pending confirmation TTLs.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::PresenceTtlOutOfRange { ttl_millis: max_ttl_millis, min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS })`.
//! - `BRANCH-PRESENCE-NONCE-FORM-VALID-AND-SIZING`: Condition: `nonce_byte_length` lies in `32..=64` and `max_ttl_millis` lies in `5_000..=300_000`.
//!   Decision: `validate` returns `Ok(self)`; `encoded_byte_length` computes exact `V1` canonical width using `usize::checked_add` (`1` version + `1` surface + `1` operation + `32` correlation_id + `1` principal_form + `20` or `64` principal bytes + `8` issued_at + `8` expires_at + `1` nonce_len + `nonce_byte_length`, returning `ArithmeticOverflow` on overflow); `single_use_form_descriptor` constructs `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }`.
//!   Dependency: `usize::checked_add`.
//!   Outcome: returns `Ok(self)`, `Ok(encoded_len)`, or `Ok(SingleUseFormDescriptor::PublicUnscoped { .. })`.
//!
//! Branches (`IpcPresenceReceiptFormDescriptor::name`, `wire_code`, `principal_form`, `confirmation_surface`, and `encoded_byte_length`):
//! - `BRANCH-PRESENCE-RECEIPT-FORM-METADATA-AND-SIZING`: Condition: invoked on `DaemonConfirmedPresenceReceipt { principal_form, confirmation_surface }`.
//!   Decision: exhaustive `match` returns `"daemon_confirmed_presence_receipt"`, `1_u8`, `principal_form`, `confirmation_surface`, and exact `V1` canonical byte length via `usize::checked_add` (`1` version + `1` surface + `1` operation + `32` correlation_id + `1` principal_form + `20` or `64` principal bytes + `64` nonce_digest + `8` confirmed_at + `1` consent_trace_recorded = `129` for `EvmBytes20` or `173` for `ProtocolBytes64`, returning `ArithmeticOverflow` on overflow).
//!   Dependency: `usize::checked_add`.
//!   Outcome: returns exact metadata or `Ok(encoded_len)`.
//!
//! Branches (`IpcFrameEnvelopeFormDescriptor::name`, `wire_code`, accessors, and `validate`):
//! - `BRANCH-FRAME-ENVELOPE-FORM-ACCESSORS-AND-VALIDATE`: Condition: invoked on `FramedOperationEnvelope { direction, frame_bound, authority_tier, requires_idempotency_key }`.
//!   Decision: exhaustive `match` returns `"framed_operation_envelope"`, `1_u8`, and each carried field; `validate` validates `frame_bound.validate()` and refuses `authority_tier == IpcCallerAuthorityTier::AnyLocalCaller && requires_idempotency_key` (`IdempotencyKeyNotPermittedForAnyLocalCaller`) because all `AnyLocalCaller` operations are read-only.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns exact metadata or `Ok(self)` / `Err(IpcDeclarationError)`.
//!
//! Branches (`IpcEndpointLabel::try_new` and `IpcEndpointLabel::as_str`):
//! - `BRANCH-ENDPOINT-LABEL-EMPTY`: Condition: `params.label.is_empty()`.
//!   Decision: refuses empty logical endpoint labels.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::EmptyEndpointLabel)`.
//! - `BRANCH-ENDPOINT-LABEL-EXCEEDS-MAX`: Condition: `params.label.len() > MAX_IPC_ENDPOINT_LABEL_BYTES` (`128`).
//!   Decision: refuses oversized endpoint labels before byte inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::EndpointLabelExceedsMaximum { actual_bytes: params.label.len(), max_bytes: MAX_IPC_ENDPOINT_LABEL_BYTES })`.
//! - `BRANCH-ENDPOINT-LABEL-INVALID-BYTE`: Condition: `params.label` length lies in `1..=128` and contains a byte outside ASCII `[a-zA-Z0-9._-]`.
//!   Decision: refuses path separators, whitespace, NUL, control characters, or non-ASCII bytes at the lowest offending `byte_index`.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::InvalidEndpointLabelByte { byte_index })`.
//! - `BRANCH-ENDPOINT-LABEL-TRAVERSAL`: Condition: all bytes are in `[a-zA-Z0-9._-]` and `params.label` starts with `'.'`, ends with `'.'`, or contains `".."`.
//!   Decision: refuses relative-path traversal or hidden-segment endpoint labels fail-closed (`XA-09`).
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::EndpointLabelTraversalRefused)`.
//! - `BRANCH-ENDPOINT-LABEL-VALID`: Condition: `params.label` length lies in `1..=128`, every byte lies in `[a-zA-Z0-9._-]`, and it neither begins/ends with `'.'` nor contains `".."`.
//!   Decision: admits the validated logical endpoint label into private ownership and exposes `&str` via `as_str(&self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(IpcEndpointLabel)` and `&str` on `as_str`.
//!
//! Branches (`SingleUsePresenceNonce::try_new`, `form_descriptor`, `single_use_form_descriptor`, `decode_receipt`, `decode_raw_bytes`, `keyed_digest`, `commit`, `Debug`/`Display`, and `SingleUsePresenceNonceCommitError::reason` / `into_unconsumed` / `source`):
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-FORM`: Condition: `params.form_descriptor.validate()` returns `Err(err)`.
//!   Decision: refuses invalid nonce length or TTL bounds before reading view fields.
//!   Dependency: `IpcPresenceNonceFormDescriptor::validate`.
//!   Outcome: returns `Err(err)`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-OPERATION-NOT-PRESENCE-REQUIRED`: Condition: form is valid and `!params.view.operation.requires_local_presence()`.
//!   Decision: refuses minting an `XA-02` presence nonce for an operation that does not require local presence.
//!   Dependency: `IpcOperationIdentifier::requires_local_presence`.
//!   Outcome: returns `Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence { operation: params.view.operation })`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-SURFACE-MISMATCH`: Condition: operation requires local presence and `params.view.allowed_surface != params.form_descriptor.allowed_surface`.
//!   Decision: refuses confirmation-surface mismatch against the declared form descriptor.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::PresenceSurfaceMismatch { expected, actual })`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-ZERO-CORRELATION`: Condition: `params.view.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH]`.
//!   Decision: refuses all-zero uninitialized correlation IDs.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::ZeroCorrelationId)`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-PRINCIPAL-FORM-MISMATCH`: Condition: `params.view.principal.form_descriptor() != params.form_descriptor.principal_form`.
//!   Decision: refuses mismatched caller principal form descriptors before encoding principal bytes.
//!   Dependency: `PrincipalId::form_descriptor`.
//!   Outcome: returns `Err(IpcDeclarationError::PrincipalFormMismatch { expected, actual })`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-TIMESTAMPS`: Condition: `issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `expires_at_unix_millis <= issued_at_unix_millis`, or `expires_at_unix_millis.checked_sub(issued_at_unix_millis) > Some(max_ttl_millis)`.
//!   Decision: refuses zero timestamps (`ZeroTimestamp`), non-increasing expiry (`PresenceExpiryNotAfterIssue`), or lifetime exceeding declared `max_ttl_millis` (`PresenceLifetimeExceedsFormTtl`).
//!   Dependency: `u64::checked_sub`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-NONCE-BYTES`: Condition: `params.view.nonce_bytes.len() != form_descriptor.nonce_byte_length` or all bytes of `nonce_bytes` are `0_u8`.
//!   Decision: refuses mismatched length (`PresenceNonceLengthOutOfRange`) or all-zero nonce bytes (`ZeroPresenceNonce`).
//!   Dependency: none.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-VALID`: Condition: form descriptor and every view invariant hold, `PrincipalId::decode_receipt` returns canonical principal bytes, `u8::try_from(nonce_bytes.len())` succeeds, and `SingleUseWrapper::try_new` admits `SingleUseMaterial::Public(encoding)`.
//!   Decision: serializes exact `V1` canonical bytes `[1_u8, surface.wire_code(), operation.wire_code(), correlation_id, principal_form.wire_code(), principal_bytes, issued_at_le, expires_at_le, nonce_len_u8, nonce_bytes]` and seals them inside move-only `SingleUseWrapper` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce`), propagating any `DeploymentIdentityError` or `SingleUseWrapperError` unchanged.
//!   Dependency: `PrincipalId::decode_receipt`, `IpcPresenceNonceFormDescriptor::single_use_form_descriptor`, `u8::try_from`, and `SingleUseWrapper::try_new`.
//!   Outcome: returns `Ok(SingleUsePresenceNonce)`.
//! - `BRANCH-PRESENCE-NONCE-DECODE-FORM-MISMATCH`: Condition: `decode_receipt(&self, params)` observes `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted form descriptor strictly before inspecting or decoding wrapped bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::ReceiptFormMismatch { domain: IpcDeclarationDomain::PresenceNonceForm })`.
//! - `BRANCH-PRESENCE-NONCE-DECODE-RAW-REFUSALS`: Condition: `decode_raw_bytes(params)` (or `decode_receipt` after form acceptance) observes an invalid `accepted_form`, empty slice (`EmptyEncodedBytes`), unknown version tag (`UnsupportedEncodingVersion`), shorter slice (`TruncatedEncoding`), longer slice (`TrailingBytes`), unknown surface or operation wire code (`UnknownWireCode`), unknown principal-form wire code or invalid principal bytes (`DeploymentIdentity`), mismatched principal form (`PrincipalFormMismatch`), non-presence operation (`OperationDoesNotRequireLocalPresence`), surface mismatch (`PresenceSurfaceMismatch`), zero correlation ID (`ZeroCorrelationId`), zero/non-increasing/excessive timestamps, mismatched nonce length (`PresenceNonceLengthOutOfRange`), or all-zero nonce (`ZeroPresenceNonce`).
//!   Decision: validates `accepted_form` and exact `encoded_byte_length`, parses every fixed-width slice without unchecked indexing or panics, reconstructs `PrincipalId` via `PrincipalId::try_new`, and refuses the first violation fail-closed.
//!   Dependency: `IpcPresenceNonceFormDescriptor::encoded_byte_length`, `IpcEncodingVersion::try_from_wire_code`, `IpcPresenceConfirmationSurface::try_from_wire_code`, `IpcOperationIdentifier::try_from_wire_code`, `PrincipalIdFormDescriptor::try_from_wire_code`, `PrincipalId::try_new`, and `u64::checked_sub`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant without consuming `self`.
//! - `BRANCH-PRESENCE-NONCE-DECODE-VALID`: Condition: accepted form matches and every `V1` canonical field and semantic invariant holds.
//!   Decision: borrows bytes through `SingleUseWrapper::inspect_for_receipt` (on `decode_receipt`) or reads raw slice (on `decode_raw_bytes`) and constructs validated `PresenceNonceView`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` and `PrincipalId::try_new`.
//!   Outcome: returns `Ok(PresenceNonceView)` without consuming `SingleUsePresenceNonce`.
//! - `BRANCH-PRESENCE-NONCE-KEYED-DIGEST-CONTEXT-TOO-LARGE`: Condition: `params.context.len() > MAX_IPC_DIGEST_CONTEXT_BYTES` (`32_768`).
//!   Decision: refuses oversized transcript context before building the framed context buffer.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRESENCE-NONCE-KEYED-DIGEST-DELEGATED`: Condition: `params.context.len() <= MAX_IPC_DIGEST_CONTEXT_BYTES`.
//!   Decision: builds injective framed context `[1_u8, self.form_descriptor.wire_code(), u32::try_from(params.context.len())_le, params.context]` and delegates to `self.wrapper.keyed_digest` under `IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` without consuming `self` or copying nonce bytes out of `SingleUseWrapper`.
//!   Dependency: `u32::try_from` and `SingleUseWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(IpcDeclarationError::SingleUseWrapper(err))`.
//! - `BRANCH-PRESENCE-NONCE-COMMIT-MODE-REFUSED`: Condition: `commit(self, params)` receives `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission`.
//!   Decision: refuses credential-KEM grant-emission commit mode on a public `XA-02` presence nonce and returns `self` unconsumed by move inside `SingleUsePresenceNonceCommitError`.
//!   Dependency: none.
//!   Outcome: returns `Err(SingleUsePresenceNonceCommitError)` carrying `PresenceNonceCommitModeRefused { mode }` and recoverable `self` via `into_unconsumed`.
//! - `BRANCH-PRESENCE-NONCE-COMMIT-SUCCESS`: Condition: `commit(self, params)` receives `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: decodes `PresenceNonceView` via `self.decode_receipt(PresenceNonceReceiptParams { accepted_form: self.form_descriptor })` before consuming `self.wrapper`, then consumes `self.wrapper` once via `SingleUseWrapper::commit(params)` so a consumed nonce can never be replayed (`XA-02`, `XA-09`); if either step fails, reconstructs `self` intact by move inside `SingleUsePresenceNonceCommitError`.
//!   Dependency: `SingleUsePresenceNonce::decode_receipt` and `SingleUseWrapper::commit`.
//!   Outcome: returns `Ok(SingleUsePresenceNonceCommitOutcome { commit_receipt, view })` or `Err(SingleUsePresenceNonceCommitError)` carrying recoverable `self` via `into_unconsumed`.
//! - `BRANCH-PRESENCE-NONCE-DEBUG-DISPLAY-FORM-ONLY`: Condition: `SingleUsePresenceNonce` or `SingleUsePresenceNonceCommitError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders `form_descriptor` (and secret-free `reason` on commit error) alone, never formatting `nonce_bytes` or raw encoding bytes.
//!   Dependency: `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-PRESENCE-NONCE-COMMIT-ERROR-SOURCE`: Condition: `std::error::Error::source(&self)` is called on `SingleUsePresenceNonceCommitError`.
//!   Decision: exposes the underlying `&self.reason` (`IpcDeclarationError`) without exposing or cloning the unconsumed `SingleUsePresenceNonce`.
//!   Dependency: none.
//!   Outcome: returns `Some(&self.reason)`.
//!
//! Branches (`IpcPresenceReceiptProduct::try_new`, `form_descriptor`, `decode_receipt`, `decode_raw_bytes`, and `keyed_digest`):
//! - `BRANCH-PRESENCE-RECEIPT-TRY-NEW-REFUSALS`: Condition: `!view.operation.requires_local_presence()`, `view.confirmation_surface != form_descriptor.confirmation_surface`, `view.correlation_id == [0_u8; 32]`, `view.principal.form_descriptor() != form_descriptor.principal_form`, `view.nonce_digest.bytes == [0_u8; 64]`, `view.confirmed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `!view.consent_trace_recorded`.
//!   Decision: refuses each invariant violation fail-closed (`OperationDoesNotRequireLocalPresence`, `PresenceSurfaceMismatch`, `ZeroCorrelationId`, `PrincipalFormMismatch`, `ZeroNonceDigest`, `ZeroTimestamp`, or `ConsentTraceNotRecorded`) before encoding.
//!   Dependency: `IpcOperationIdentifier::requires_local_presence` and `PrincipalId::form_descriptor`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-PRESENCE-RECEIPT-TRY-NEW-VALID`: Condition: every view invariant holds and `PrincipalId::decode_receipt` returns canonical principal bytes.
//!   Decision: serializes exact `V1` canonical bytes `[1_u8, surface.wire_code(), operation.wire_code(), correlation_id, principal_form.wire_code(), principal_bytes, nonce_digest.bytes, confirmed_at_le, 1_u8]` into private storage.
//!   Dependency: `PrincipalId::decode_receipt`.
//!   Outcome: returns `Ok(IpcPresenceReceiptProduct)`.
//! - `BRANCH-PRESENCE-RECEIPT-DECODE-FORM-MISMATCH`: Condition: `decode_receipt(&self, params)` observes `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted form descriptor strictly before decoding bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::ReceiptFormMismatch { domain: IpcDeclarationDomain::PresenceReceiptForm })`.
//! - `BRANCH-PRESENCE-RECEIPT-DECODE-RAW-REFUSALS`: Condition: `decode_raw_bytes(params)` (or `decode_receipt`) observes empty bytes, unknown version tag, truncated or trailing bytes relative to `accepted_form.encoded_byte_length()`, unknown surface or operation wire codes (`UnknownWireCode`), unknown principal-form wire code or invalid principal bytes (`DeploymentIdentity`), mismatched principal form (`PrincipalFormMismatch`), non-presence operation, surface mismatch, zero correlation ID, zero nonce digest, zero timestamp, invalid boolean byte outside `0_u8 | 1_u8`, or `consent_trace_recorded == false`.
//!   Decision: enforces exact framing and semantic invariants fail-closed without panics.
//!   Dependency: `IpcPresenceReceiptFormDescriptor::encoded_byte_length`, `IpcEncodingVersion::try_from_wire_code`, `IpcPresenceConfirmationSurface::try_from_wire_code`, `IpcOperationIdentifier::try_from_wire_code`, `PrincipalIdFormDescriptor::try_from_wire_code`, and `PrincipalId::try_new`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-PRESENCE-RECEIPT-DECODE-VALID`: Condition: accepted form matches and every `V1` canonical field and semantic invariant holds.
//!   Decision: reconstructs `PrincipalId` via `PrincipalId::try_new` and builds validated `IpcPresenceReceiptView`.
//!   Dependency: `PrincipalId::try_new`.
//!   Outcome: returns `Ok(IpcPresenceReceiptView)`.
//! - `BRANCH-PRESENCE-RECEIPT-KEYED-DIGEST`: Condition: `keyed_digest(&self, params)` receives `params.context.len() > MAX_IPC_DIGEST_CONTEXT_BYTES` or `<= MAX_IPC_DIGEST_CONTEXT_BYTES`.
//!   Decision: refuses oversized context with `DigestContextExceedsMaximum`; otherwise frames `[2_u8, self.form_descriptor.wire_code(), u32le(ctx.len()), ctx, u32le(encoding.len()), encoding]` using checked length arithmetic and delegates to `params.secret.keyed_digest` under `IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION`.
//!   Dependency: `usize::checked_add`, `u32::try_from`, and `SecretWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(IpcDeclarationError)`.
//!
//! Branches (`IpcControlPrincipalProduct::try_new`, `form_descriptor`, `decode_receipt`, `decode_metadata_bytes`, `keyed_digest`, and `Debug`/`Display`):
//! - `BRANCH-CONTROL-PRINCIPAL-TRY-NEW-REFUSALS`: Condition: `form_descriptor.validate()` fails, `auth_mechanism != form_descriptor.auth_mechanism()`, `!auth_mechanism.admits_authority_tier(authority_tier)`, `!form_descriptor.max_authority_tier().satisfies_required_tier(authority_tier)`, `PackageCallerOnly` carries `Some(principal)` (`UnexpectedPrincipalForPackageCaller`), `ControlPrincipal*` carries `None` principal (`MissingPrincipalForControlCaller`) or mismatched `principal.form_descriptor()` (`PrincipalFormMismatch`), non-token-file carries `Some(auth_token)` (`UnexpectedAuthTokenForMechanism`), or `ControlPrincipalTokenFile` carries `None` token (`MissingAuthTokenForTokenFile`) or mismatched `auth_token.form_descriptor()` (`AuthTokenFormMismatch`).
//!   Decision: refuses every authority, mechanism, principal-binding, or secret-token-form violation fail-closed before encoding.
//!   Dependency: `IpcControlPrincipalFormDescriptor::validate`, `IpcPrincipalAuthMechanism::admits_authority_tier`, `IpcCallerAuthorityTier::satisfies_required_tier`, `PrincipalId::form_descriptor`, and `SecretWrapper::form_descriptor`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant while dropping any supplied `SecretWrapper` via `ZeroizeOnDrop`.
//! - `BRANCH-CONTROL-PRINCIPAL-TRY-NEW-VALID`: Condition: every form, authority, principal, and optional `SecretWrapper` token invariant holds.
//!   Decision: encodes exact `V1` canonical metadata bytes `[1_u8, form.wire_code(), mechanism.wire_code(), tier.wire_code(), has_principal_flag, optional (principal_form.wire_code(), principal_bytes), has_secret_token_flag]` and stores `auth_token: Option<SecretWrapper>` privately.
//!   Dependency: `PrincipalId::decode_receipt`.
//!   Outcome: returns `Ok(IpcControlPrincipalProduct)`.
//! - `BRANCH-CONTROL-PRINCIPAL-DECODE-FORM-MISMATCH`: Condition: `decode_receipt(&self, params)` observes `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted form descriptor strictly before decoding metadata bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::ReceiptFormMismatch { domain: IpcDeclarationDomain::ControlPrincipalForm })`.
//! - `BRANCH-CONTROL-PRINCIPAL-DECODE-METADATA-REFUSALS`: Condition: `decode_metadata_bytes(params)` (or `decode_receipt`) observes invalid `accepted_form`, empty bytes, unknown version tag, truncated or trailing bytes, form wire-code mismatch against `accepted_form`, unknown mechanism/tier/principal-form wire codes, invalid boolean flags, disallowed mechanism/tier combinations, missing/unexpected principal or mismatched principal form, invalid `PrincipalId` bytes, or `has_secret_token_flag` disagreeing with `accepted_form.auth_mechanism().requires_secret_token()`.
//!   Decision: validates `accepted_form` and parses canonical metadata fail-closed without panics.
//!   Dependency: `IpcControlPrincipalFormDescriptor::validate`, `IpcEncodingVersion::try_from_wire_code`, `IpcPrincipalAuthMechanism::try_from_wire_code`, `IpcCallerAuthorityTier::try_from_wire_code`, `PrincipalIdFormDescriptor::try_from_wire_code`, and `PrincipalId::try_new`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-CONTROL-PRINCIPAL-DECODE-VALID`: Condition: accepted form matches and every canonical metadata field and auth-token presence/form check succeeds.
//!   Decision: `decode_receipt` verifies `self.auth_token` matches `accepted_form.token_secret_form()` and returns `IpcControlPrincipalView` exposing `authority_tier`, `auth_mechanism`, `principal`, and `auth_token: self.auth_token.clone()` (under independent `ZeroizeOnDrop` custody); `decode_metadata_bytes` returns secret-free `IpcControlPrincipalMetadataView` exposing `authority_tier`, `auth_mechanism`, `principal`, and `has_secret_auth_token`.
//!   Dependency: `PrincipalId::try_new` and `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Ok(IpcControlPrincipalView)` on `decode_receipt` or `Ok(IpcControlPrincipalMetadataView)` on `decode_metadata_bytes`.
//! - `BRANCH-CONTROL-PRINCIPAL-KEYED-DIGEST`: Condition: `keyed_digest(&self, params)` receives oversized `params.context` (`> MAX_IPC_DIGEST_CONTEXT_BYTES`) or bounded context (`<= MAX_IPC_DIGEST_CONTEXT_BYTES`) with `auth_token` either `None` or `Some(token)`.
//!   Decision: refuses oversized context with `DigestContextExceedsMaximum`; when `auth_token` is `Some(token)`, derives the token's `64`-byte `KeyedDigest` via `token.keyed_digest` without copying raw secret bytes and appends `[1_u8, token_digest.bytes]` (or `[0_u8]` when `None`) to the framed transcript `[3_u8, form.wire_code(), u32le(ctx.len()), ctx, u32le(encoding.len()), encoding]`, delegating finalization to `params.secret.keyed_digest`.
//!   Dependency: `usize::checked_add`, `u32::try_from`, and `SecretWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(IpcDeclarationError)`.
//! - `BRANCH-CONTROL-PRINCIPAL-DEBUG-DISPLAY-FORM-ONLY`: Condition: `IpcControlPrincipalProduct` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders `form_descriptor` alone and never reads, prints, or summarizes `auth_token` secret bytes or raw metadata encoding bytes.
//!   Dependency: `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`IpcFrameEnvelopeProduct::try_new`, `form_descriptor`, `encoded_byte_length`, `decode_receipt`, `decode_raw_bytes`, and `input_fingerprint`):
//! - `BRANCH-FRAME-ENVELOPE-TRY-NEW-REFUSALS`: Condition: `form_descriptor.validate()` fails, `view.direction != form_descriptor.direction`, `!form_descriptor.authority_tier.satisfies_required_tier(view.operation.required_authority_tier())`, `view.correlation_id == [0_u8; 32]`, `view.operation.is_mutating() != form_descriptor.requires_idempotency_key` (`IdempotencyKeyPolicyMismatch`), `form_descriptor.requires_idempotency_key && view.idempotency_key.is_none()` (`MissingIdempotencyKeyForMutatingOperation`), `!form_descriptor.requires_idempotency_key && view.idempotency_key.is_some()` (`UnexpectedIdempotencyKeyForReadOnlyOperation`), `Some(key)` carries `key.correlation_id() != &view.correlation_id` (`IdempotencyKeyCorrelationMismatch`), `view.payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES`, or checked total encoded frame length exceeds the pre-parse frame bound (`FrameSizeExceedsPreParseBound`) or overflows (`ArithmeticOverflow`).
//!   Decision: refuses every authority-tier, idempotency-key policy/correlation, and pre-parse size-bound violation fail-closed before allocating the canonical encoding.
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::validate`, `IpcCallerAuthorityTier::satisfies_required_tier`, `IpcOperationIdentifier::required_authority_tier`, `IpcOperationIdentifier::is_mutating`, `StageIdempotencyKey::correlation_id`, `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`, `usize::checked_add`, and `u32::try_from`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-FRAME-ENVELOPE-TRY-NEW-VALID`: Condition: every form, authority-tier, correlation-ID, idempotency-key, and pre-parse frame-size invariant holds.
//!   Decision: serializes exact `V1` canonical bytes `[1_u8, direction.wire_code(), authority_tier.wire_code(), operation.wire_code(), correlation_id, has_key_flag, optional (scope.tag(), key_correlation_id, stage_identity_digest, issued_at_le), payload_len_le, payload_body]` into private storage.
//!   Dependency: `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::correlation_id`, `StageIdempotencyKey::stage_identity_digest`, `StageIdempotencyKey::issued_at_unix_millis`, `IdempotencyScopeKind::tag`, and `u32::try_from`.
//!   Outcome: returns `Ok(IpcFrameEnvelopeProduct)` with `encoded_byte_length() == encoding.len()`.
//! - `BRANCH-FRAME-ENVELOPE-DECODE-FORM-MISMATCH`: Condition: `decode_receipt(&self, params)` observes `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted form descriptor strictly before decoding bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::ReceiptFormMismatch { domain: IpcDeclarationDomain::FrameEnvelopeForm })`.
//! - `BRANCH-FRAME-ENVELOPE-DECODE-RAW-PRE-PARSE-BOUND`: Condition: `decode_raw_bytes(params)` observes invalid `accepted_form`, empty slice (`EmptyEncodedBytes`), slice length exceeding `u32::MAX` (`ArithmeticOverflow`), or slice length exceeding `accepted_form.frame_bound` via `check_pre_parse_frame_size` (`FrameSizeExceedsPreParseBound`).
//!   Decision: enforces the declared pre-parse frame size ceiling strictly BEFORE inspecting any version tag, wire code, or payload byte (`XA-01`).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::validate`, `u32::try_from`, and `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant without parsing frame bytes.
//! - `BRANCH-FRAME-ENVELOPE-DECODE-RAW-MALFORMED`: Condition: pre-parse size bound passes and raw bytes carry an unknown version tag, truncated header/key/body, trailing bytes, unknown direction/tier/operation/scope wire code, direction mismatch (`FrameDirectionMismatch`), authority-tier mismatch against `accepted_form` (`ReceiptFormMismatch { domain: FrameEnvelopeForm }`), operation exceeding `accepted_form.authority_tier`, zero correlation ID, invalid boolean flag, `operation.is_mutating() != accepted_form.requires_idempotency_key` (`IdempotencyKeyPolicyMismatch`), missing or unexpected idempotency key relative to `accepted_form.requires_idempotency_key`, mismatched `idempotency_key.correlation_id()` (`IdempotencyKeyCorrelationMismatch`), invalid `StageIdempotencyKey` fields (`IdempotencyPrimitive`), or `payload_len > MAX_IPC_PAYLOAD_BODY_BYTES`.
//!   Decision: decodes every fixed-width slice with checked bounds, reconstructs `StageIdempotencyKey` via `StageIdempotencyKey::try_new`, and refuses the first violation fail-closed without panics.
//!   Dependency: `IpcEncodingVersion::try_from_wire_code`, `IpcFrameDirection::try_from_wire_code`, `IpcCallerAuthorityTier::try_from_wire_code`, `IpcOperationIdentifier::try_from_wire_code`, `IdempotencyScopeKind::from_tag`, `StageIdempotencyKey::try_new`, `StageIdempotencyKey::correlation_id`, `usize::checked_add`, and `usize::try_from`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-FRAME-ENVELOPE-DECODE-VALID`: Condition: accepted form matches, pre-parse size bound holds, and every `V1` canonical field and semantic invariant holds.
//!   Decision: builds validated `IpcFrameEnvelopeView` with exact `direction`, `operation`, `correlation_id`, optional `StageIdempotencyKey`, and `payload_body`.
//!   Dependency: `StageIdempotencyKey::try_new`.
//!   Outcome: returns `Ok(IpcFrameEnvelopeView)`.
//! - `BRANCH-FRAME-ENVELOPE-INPUT-FINGERPRINT`: Condition: `input_fingerprint(&self, params)` is invoked with `params.digest_key` and `params.secret_digests`.
//!   Decision: delegates directly to `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`] passing `public_input_bytes: &self.encoding` (guaranteed `<= MAX_PRE_PARSE_FRAME_BYTES == MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`) under `IPC_FRAME_FINGERPRINT_CUSTOMIZATION`, propagating any `IdempotencyPrimitiveError` unchanged inside `IpcDeclarationError::IdempotencyPrimitive`.
//!   Dependency: `InputFingerprint::from_components`.
//!   Outcome: returns `Ok(InputFingerprint)` or `Err(IpcDeclarationError::IdempotencyPrimitive(err))`.
//!
//! Branches (`IpcPlanParameters::try_new` and read-only accessors):
//! - `BRANCH-PLAN-PARAMS-INVALID-FRAME-BOUND`: Condition: `params.frame_bound.validate()` returns `Err(err)`.
//!   Decision: refuses invalid pre-parse frame bounds or queue depth.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Err(err)`.
//! - `BRANCH-PLAN-PARAMS-EMPTY-OPERATIONS`: Condition: `params.allowed_operations.is_empty()`.
//!   Decision: refuses a vacuous handle scope admitting zero operations.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::EmptyOperationSet)`.
//! - `BRANCH-PLAN-PARAMS-OPERATION-EXCEEDS-TIER`: Condition: any `operation` in `params.allowed_operations` fails `params.max_caller_authority_tier.satisfies_required_tier(operation.required_authority_tier())`.
//!   Decision: refuses handle plan parameters that grant an operation exceeding the handle's declared `max_caller_authority_tier` (`XA-02`, least authority).
//!   Dependency: `IpcOperationIdentifier::required_authority_tier` and `IpcCallerAuthorityTier::satisfies_required_tier`.
//!   Outcome: returns `Err(IpcDeclarationError::OperationExceedsAuthorityTier { operation, required_tier, actual_tier: params.max_caller_authority_tier })` at the lowest-ordered offending `IpcOperationIdentifier`.
//! - `BRANCH-PLAN-PARAMS-PRESENCE-CONFIG-MISMATCH`: Condition: `max_caller_authority_tier == ControlPrincipalWithLocalPresence` while `required_presence_surfaces` is empty (`MissingPresenceSurfaceForEscalation`) or `presence_ttl_millis` is `None` (`MissingPresenceTtlForEscalation`) or out of `5_000..=300_000` (`PresenceTtlOutOfRange`), OR `max_caller_authority_tier != ControlPrincipalWithLocalPresence` while `required_presence_surfaces` is non-empty (`UnexpectedPresenceSurfaceWithoutEscalation`) or `presence_ttl_millis` is `Some(_)` (`UnexpectedPresenceTtlWithoutEscalation`).
//!   Decision: enforces exact presence-surface and TTL presence iff local-presence escalation is enabled on the handle.
//!   Dependency: none.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-PLAN-PARAMS-DEADLINE-OUT-OF-RANGE`: Condition: `params.request_deadline_millis` lies outside `MIN_IPC_DEADLINE_MILLIS..=MAX_IPC_DEADLINE_MILLIS` (`100..=60_000`).
//!   Decision: refuses unbounded or sub-minimum process-boundary IPC deadlines.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcDeclarationError::RequestDeadlineOutOfRange { deadline_millis, min_millis: MIN_IPC_DEADLINE_MILLIS, max_millis: MAX_IPC_DEADLINE_MILLIS })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: frame bound, operation set, authority-tier bounds, presence settings, and deadline all conform.
//!   Decision: seals `IpcPlanParameters` into private validated storage with read-only accessors.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`.
//!   Outcome: returns `Ok(IpcPlanParameters)`.
//!
//! Branches (`IpcMemberDeclaration::try_new` and read-only accessors):
//! - `BRANCH-MEMBER-DECL-SIDE-EFFECT-FLAGS-INVALID`: Condition: `params.performs_irreversible_effect` is `true` (`IrreversibleEffectForbiddenOnIpc`), `!params.can_raise_runtime_refusal` (`RuntimeRefusalRequiredOnIpc`), or `params.refusal_can_follow_own_effect` is `true` (`RefusalCannotFollowNonExistentEffect`).
//!   Decision: enforces that `ipc-port` members are non-irreversible (`zero reconcile`) and always capable of raising runtime `ValueRefusal` on untrusted frames or unprivileged callers.
//!   Dependency: none.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-MEMBER-DECL-EMPTY-OR-INVALID-FORM-SETS`: Condition: `accepted_frame_bounds`, `accepted_principal_forms`, `emitted_outbound_frame_forms`, `supported_operations`, `required_cross_slot_relations`, or `output_inheritance_rules` is empty (`EmptyDeclarationSet { domain }`), or any member form descriptor fails `.validate()`, or any emitted frame form has `direction != IpcFrameDirection::Outbound` (`OutboundFrameFormMustBeOutbound`), or any accepted principal form allows local-presence escalation while `accepted_presence_nonce_forms` or `accepted_presence_receipt_forms` is empty (`EmptyDeclarationSet`).
//!   Decision: validates every declared form set in deterministic `BTreeSet` iteration order and refuses empty or invalid declarations fail-closed.
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`, `IpcControlPrincipalFormDescriptor::validate`, `IpcPresenceNonceFormDescriptor::validate`, and `IpcFrameEnvelopeFormDescriptor::validate`.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-MEMBER-DECL-MISSING-RELATIONS-INHERITANCE-OR-THREATS`: Condition: any `IpcCrossSlotRelation::ALL` entry is absent from `required_cross_slot_relations` (`MissingRequiredCrossSlotRelation`), any `IpcSlotInheritanceRule` has `output_slot` outside `{OutboundFrame, PresenceReceipt}`, `source_slot == IpcSlotIdentifier::OutboundFrame`, or `output_slot == source_slot` (`InvalidInheritanceRule`), or any `IpcSupplyChainThreatKind::ALL` entry is absent from `countered_threats` (`MissingCounteredThreat`).
//!   Decision: verifies full cross-slot relation coverage, acyclic slot inheritance targeting output slots, and complete `XA-09` supply-chain threat coverage in ascending `ALL` order.
//!   Dependency: none.
//!   Outcome: returns the exact `Err(IpcDeclarationError)` variant.
//! - `BRANCH-MEMBER-DECL-VALID`: Condition: side-effect flags, non-empty validated form sets, cross-slot relations, slot inheritance rules, and all `XA-09` countered threats conform.
//!   Decision: seals `IpcMemberDeclaration` into private validated storage with read-only accessors.
//!   Dependency: form descriptor `.validate()` methods.
//!   Outcome: returns `Ok(IpcMemberDeclaration)`.
//!
//! Branches (`IpcDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `IpcDeclarationError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying canonical spellings, wire codes, or numeric bounds alone (never raw secret bytes or untrusted payload text), while `source` returns `Some(inner)` for `SecretWrapper`, `SingleUseWrapper`, `IdempotencyPrimitive`, and `DeploymentIdentity` and `None` for direct variants.
//!   Dependency: each closed-set identifier's `name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns the underlying `Option<&(dyn std::error::Error + 'static)>`.

mod control_principal;
mod descriptors;
mod endpoint_and_plan;
mod error_fmt;
mod frame_envelope;
mod identifiers;
mod interface;
mod interface_descriptors;
mod interface_error;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_principal_and_frame;
#[cfg(any(test, feature = "test-support"))]
mod mock_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_principal_and_frame;
mod operations;
mod presence_nonce;
mod presence_receipt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_descriptors;
#[cfg(test)]
mod test_frame_and_plan;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_plan_and_declaration;
#[cfg(test)]
mod test_presence_nonce;
#[cfg(test)]
mod test_receipt_and_principal;
mod wire_helpers;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;
