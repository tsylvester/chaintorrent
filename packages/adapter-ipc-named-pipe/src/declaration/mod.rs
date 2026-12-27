//! Static `IpcMemberDeclaration` and inner `entropy-port` selection for Windows named pipes (`IpcIdentifier::NamedPipe`, `performs_irreversible_effect == false`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`entropy_port::declaration`], and [`ipc_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] with zero Win32 pipe handles or runtime I/O dependencies and projects admitted `NamedPipeIpcSettings` into a validated `NamedPipeIpcDeclaration` consumed by the pre-run DAG fold, `adapter-ipc-named-pipe`'s sibling `error` and `adapter` folders, and composition roots.
//! Every projected declaration binds strictly to `IpcIdentifier::NamedPipe`, carries non-configurable local-only Windows named-pipe security constants (`\\.\pipe\` local namespace, owner-only protected DACL `D:P(A;;GA;;;OW)`, `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_FIRST_PIPE_INSTANCE`) from [`crate::settings`], and enforces non-irreversibility (`performs_irreversible_effect == false`, `can_raise_runtime_refusal == true`, `refusal_can_follow_own_effect == false`).
//! It covers all four `XA-09@v2` supply-chain threat surfaces and all four `ipc-port` cross-slot relations, derives exact `SingleUseFormDescriptor` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce`) sets from [`boundary_wrappers::single_use_wrapper`] and `ExecutionIdempotencyScopeKind` mutation scopes from [`boundary_wrappers::idempotency_primitives`], and attaches a least-authority `EntropyIdentifier::Os` inner `entropy-port` handle scope (`EntropyHandleScope` narrowed strictly to `[presence_nonce_bytes, presence_nonce_bytes]`) iff `IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` is enabled (`XA-02@v2`).
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-09@v2`
//!
//! Architectural surface and owned types:
//! - Non-configurable member, inner-entropy, side-effect, inheritance-rule, and Windows named-pipe security constants:
//!   - `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER: IpcIdentifier = NAMED_PIPE_IPC_MEMBER_IDENTIFIER` (`IpcIdentifier::NamedPipe`) — fixed family member identifier bound by every projected declaration.
//!   - `NAMED_PIPE_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os` — fixed inner `entropy-port` member identifier selected when daemon-owned `XA-02@v2` local-presence nonces are enabled.
//!   - `NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT: bool = false`, `NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL: bool = true`, and `NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false` — non-configurable `ipc-port` side-effect and refusal posture (`zero reconcile`).
//!   - `NAMED_PIPE_DECLARATION_PATH_PREFIX: &str = NAMED_PIPE_PATH_PREFIX` (`r"\\.\pipe\"`), `NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL: &str = NAMED_PIPE_OWNER_ONLY_SDDL` (`"D:P(A;;GA;;;OW)"`), `NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS: bool = NAMED_PIPE_REJECT_REMOTE_CLIENTS` (`true`), and `NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE: bool = NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE` (`true`) — non-widening Windows named-pipe namespace, protected owner-only DACL, remote-client rejection, and first-instance anti-squatting invariants (`XA-02@v2`, `XA-09@v2`).
//!   - `NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 3]` — static `OutboundFrame` inheritance rules binding `FrameSizeBound` from `InboundFrame`, `CallerAuthorityTier` from `CallerPrincipal`, and `CorrelationIdentity` from `InboundFrame`.
//!   - `NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 3]` — static `PresenceReceipt` inheritance rules binding `PrincipalIdentityForm` from `CallerPrincipal`, `PresenceConfirmationSurface` from `PresenceNonce`, and `CorrelationIdentity` from `PresenceNonce`, included iff `IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` is enabled.
//! - Inner `entropy-port` selection and requirement types (zero `Default` impls, derived total order):
//!   - `NamedPipeInnerEntropySelectionConstructorParams { pub nonce_byte_length: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `NamedPipeInnerEntropySelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `entropy_member_id: EntropyIdentifier` (`EntropyIdentifier::Os`), `nonce_byte_length: usize` (bounded to `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES`, `32..=64`), `draw_bounds: EntropyDrawBounds` (`[nonce_byte_length, nonce_byte_length]`), `handle_scope: EntropyHandleScope` (least-authority scope validated against `[32, 64]`), `request_form: EntropyRequestFormDescriptor` (`FreshDraw { draw_byte_length: nonce_byte_length }`), and `draw_form: EntropyDrawFormDescriptor` (`SecretRandomBytes { draw_byte_length: nonce_byte_length }`).
//!     Constructed exclusively via `NamedPipeInnerEntropySelection::try_new(params: NamedPipeInnerEntropySelectionConstructorParams) -> NamedPipeInnerEntropySelectionReturn`, exposing read-only accessors `entropy_member_id`, `nonce_byte_length`, `draw_bounds`, `handle_scope`, `request_form`, and `draw_form`, plus `scope_entropy_declaration(&self, entropy_declaration: &EntropyDeclaration) -> NamedPipeScopedEntropyDeclarationReturn` narrowing an upstream `EntropyDeclaration` to `self.handle_scope` without widening.
//!   - `NamedPipeInnerEntropyRequirement` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, closed enum): `NotRequired` (`"not_required"`) and `Required(NamedPipeInnerEntropySelection)` (`"required"`), exposing total `const fn name(&self) -> &'static str`, `const fn is_required(&self) -> bool`, and `const fn selection(&self) -> Option<NamedPipeInnerEntropySelection>`.
//! - Validated adapter declaration product and four-slot standalone constructor (zero `Default` impls, deterministic `BTreeSet` collections):
//!   - `NamedPipeIpcDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `member_declaration: IpcMemberDeclaration` and `inner_entropy: NamedPipeInnerEntropyRequirement`.
//!     Also holds `accepted_presence_single_use_forms: BTreeSet<SingleUseFormDescriptor>` (each derived from `IpcPresenceNonceFormDescriptor::single_use_form_descriptor` under `PublicSingleUseMaterialKind::PresenceConfirmationNonce`) and `accepted_mutation_idempotency_scopes: BTreeSet<IdempotencyScopeKind>` (`ExecutionIdempotencyScopeKind::ALL` widened via `into_scope_kind` when any supported operation is mutating, empty when all supported operations are read-only, excluding `IdempotencyScopeKind::SagaRun`).
//!     Constructed exclusively via `build_named_pipe_ipc_declaration`, and exposing read-only accessors `member_id`, `member_declaration`, `inner_entropy`, `accepted_presence_single_use_forms`, `accepted_mutation_idempotency_scopes`, `performs_irreversible_effect`, `pipe_path_prefix`, `owner_only_sddl`, `reject_remote_clients`, and `first_instance_exclusive`.
//!   - Four-slot standalone signature with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default` impls) and admitted settings `payload`:
//!     - `BuildNamedPipeIpcDeclarationDeps {}`, `BuildNamedPipeIpcDeclarationParams {}`, `BuildNamedPipeIpcDeclarationFn = fn(&BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationParams, &NamedPipeIpcSettings) -> NamedPipeIpcDeclarationReturn`, and `build_named_pipe_ipc_declaration(deps: &BuildNamedPipeIpcDeclarationDeps, params: BuildNamedPipeIpcDeclarationParams, payload: &NamedPipeIpcSettings) -> NamedPipeIpcDeclarationReturn`.
//!   - Explicit return aliases: `NamedPipeInnerEntropySelectionReturn = Result<NamedPipeInnerEntropySelection, NamedPipeIpcDeclarationError>`, `NamedPipeScopedEntropyDeclarationReturn = Result<EntropyDeclaration, NamedPipeIpcDeclarationError>`, and `NamedPipeIpcDeclarationReturn = Result<NamedPipeIpcDeclaration, NamedPipeIpcDeclarationError>`.
//! - Uniquely owned, secret-free, thread-safe typed error `NamedPipeIpcDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, separate from `IpcError` and `NamedPipeIpcSettingsError`):
//!   - `PresenceNonceLengthOutOfRange { declared_bytes: usize, min_bytes: usize, max_bytes: usize }` — refused when an inner entropy selection requests a nonce draw width outside `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES` (`32..=64`).
//!   - `IpcDeclaration(IpcDeclarationError)` — propagates [`ipc_port::declaration`] errors unchanged via `std::error::Error::source`.
//!   - `EntropyDeclaration(EntropyDeclarationError)` — propagates [`entropy_port::declaration`] errors unchanged via `std::error::Error::source`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders:
//!   - Owned-object `Overrides` and builder functions for `NamedPipeInnerEntropySelectionConstructorParams` (`NamedPipeInnerEntropySelectionConstructorParamsOverrides`, `build_named_pipe_inner_entropy_selection_constructor_params`, `build_named_pipe_inner_entropy_selection`) and `NamedPipeIpcDeclaration` (`build_named_pipe_ipc_declaration_for_settings` taking handed `&NamedPipeIpcSettings`, plus `build_named_pipe_ipc_declaration_fixture` over default admitted settings from [`crate::settings`]; zero enum builders on closed sets and zero `Default` bounds).
//!
//! Branches (`NamedPipeInnerEntropyRequirement` canonical `Ord`, `name`, `is_required`, and `selection`):
//! - `BRANCH-INNER-ENTROPY-REQUIREMENT-ORDER`: Condition: `NamedPipeInnerEntropyRequirement::NotRequired` and `Required(_)` values across distinct `nonce_byte_length` parameters are compared via `Ord::cmp` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` orders `NotRequired` ahead of `Required(_)` and orders `Required` values strictly by their carried `NamedPipeInnerEntropySelection` (`nonce_byte_length`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `BTreeSet` iteration order matches deterministic derived `Ord` order.
//! - `BRANCH-INNER-ENTROPY-REQUIREMENT-NOT-REQUIRED`: Condition: `self` is `NamedPipeInnerEntropyRequirement::NotRequired`.
//!   Decision: exhaustive `match` classifies handles without local-presence escalation as requiring zero inner `entropy-port` draws.
//!   Dependency: none.
//!   Outcome: `name` returns `"not_required"`, `is_required` returns `false`, and `selection` returns `None`.
//! - `BRANCH-INNER-ENTROPY-REQUIREMENT-REQUIRED`: Condition: `self` is `NamedPipeInnerEntropyRequirement::Required(selection)`.
//!   Decision: exhaustive `match` classifies handles with local-presence escalation as requiring a least-authority `EntropyIdentifier::Os` inner selection.
//!   Dependency: none.
//!   Outcome: `name` returns `"required"`, `is_required` returns `true`, and `selection` returns `Some(selection)`.
//!
//! Branches (`NamedPipeInnerEntropySelection::try_new`, read-only accessors, and `scope_entropy_declaration`):
//! - `BRANCH-ENTROPY-SELECTION-NONCE-LENGTH-OUT-OF-RANGE`: Condition: `params.nonce_byte_length < MIN_PRESENCE_NONCE_BYTES` (`32`) or `params.nonce_byte_length > MAX_PRESENCE_NONCE_BYTES` (`64`).
//!   Decision: refuses under-entropy or oversized presence-nonce draw widths fail-closed before constructing `EntropyDrawBounds` or `EntropyHandleScope` (`XA-02@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange { declared_bytes: params.nonce_byte_length, min_bytes: MIN_PRESENCE_NONCE_BYTES, max_bytes: MAX_PRESENCE_NONCE_BYTES })`.
//! - `BRANCH-ENTROPY-SELECTION-VALID`: Condition: `MIN_PRESENCE_NONCE_BYTES <= params.nonce_byte_length <= MAX_PRESENCE_NONCE_BYTES` (`32..=64`).
//!   Decision: builds member ceiling `EntropyDrawBounds` `[32, 64]` and exact single-width holder `EntropyDrawBounds` `[nonce_byte_length, nonce_byte_length]` via `EntropyDrawBounds::try_new`, constructs least-authority `EntropyHandleScope::try_new` (propagating any `EntropyDeclarationError` unchanged inside `NamedPipeIpcDeclarationError::EntropyDeclaration`), pairs `EntropyRequestFormDescriptor::FreshDraw` and `EntropyDrawFormDescriptor::SecretRandomBytes` with `EntropyIdentifier::Os`, and exposes validated read-only accessors.
//!   Dependency: `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new`.
//!   Outcome: returns `Ok(NamedPipeInnerEntropySelection)`.
//! - `BRANCH-ENTROPY-SELECTION-SCOPE-DECLARATION-EXCEEDS-BOUNDS`: Condition: `scope_entropy_declaration(&self, entropy_declaration)` invokes `entropy_declaration.try_with_handle_scope(self.handle_scope)` and the upstream `EntropyDeclaration`'s `draw_bounds` do not enclose `[self.nonce_byte_length, self.nonce_byte_length]`.
//!   Decision: refuses widening an upstream `EntropyDeclaration` beyond its declared draw bounds fail-closed (`XA-02@v2`).
//!   Dependency: `EntropyDeclaration::try_with_handle_scope`.
//!   Outcome: returns `Err(NamedPipeIpcDeclarationError::EntropyDeclaration(err))` carrying `EntropyDeclarationError::HandleScopeExceedsBounds`.
//! - `BRANCH-ENTROPY-SELECTION-SCOPE-DECLARATION-VALID`: Condition: `entropy_declaration.try_with_handle_scope(self.handle_scope)` succeeds because `entropy_declaration.draw_bounds()` encloses `[self.nonce_byte_length, self.nonce_byte_length]`.
//!   Decision: narrows the upstream `EntropyDeclaration` strictly to `self.handle_scope` without widening.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope`.
//!   Outcome: returns `Ok(EntropyDeclaration)` scoped to `self.draw_bounds()`.
//!
//! Branches (`build_named_pipe_ipc_declaration(deps: &BuildNamedPipeIpcDeclarationDeps, params: BuildNamedPipeIpcDeclarationParams, payload: &NamedPipeIpcSettings) -> NamedPipeIpcDeclarationReturn` and `NamedPipeIpcDeclaration` read-only accessors):
//! - `BRANCH-BUILD-DECL-ANY-LOCAL-CALLER`: Condition: `payload.max_caller_authority_tier() == IpcCallerAuthorityTier::AnyLocalCaller` (paired with `UnauthenticatedLocal`, `OsPeerCredentials`, or `UserOnlyTokenFile`).
//!   Decision: builds `accepted_frame_bounds` containing `payload.frame_bound()`, populates `accepted_principal_forms` with `PackageCallerOnly` for `UnauthenticatedLocal`, `ControlPrincipalPeerCreds { principal_form, allows_local_presence_escalation: false }` across `PrincipalIdFormDescriptor::ALL` for `OsPeerCredentials`, or `ControlPrincipalTokenFile { principal_form, token_secret_form: SecretFormDescriptor::VerificationSecret { declared_byte_length }, allows_local_presence_escalation: false }` across `PrincipalIdFormDescriptor::ALL` for `UserOnlyTokenFile`, and leaves presence and mutation-idempotency sets empty with `inner_entropy == NamedPipeInnerEntropyRequirement::NotRequired`.
//!   Populates `emitted_outbound_frame_forms` for `AnyLocalCaller` read-only envelopes, attaches `NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES`, all `IpcCrossSlotRelation::ALL`, and all `IpcSupplyChainThreatKind::ALL`, and delegates to `IpcMemberDeclaration::try_new` with `performs_irreversible_effect: false`, `can_raise_runtime_refusal: true`, `refusal_can_follow_own_effect: false` (propagating any `IpcDeclarationError` unchanged inside `NamedPipeIpcDeclarationError::IpcDeclaration`).
//!   Dependency: `IpcMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(NamedPipeIpcDeclaration)` with `member_id == IpcIdentifier::NamedPipe`, `inner_entropy == NotRequired`, `performs_irreversible_effect == false`, and fixed Windows named-pipe security accessors.
//! - `BRANCH-BUILD-DECL-CONTROL-PRINCIPAL`: Condition: `payload.max_caller_authority_tier() == IpcCallerAuthorityTier::ControlPrincipal` (paired with `OsPeerCredentials` or `UserOnlyTokenFile`).
//!   Decision: builds `accepted_frame_bounds` containing `payload.frame_bound()`, populates `accepted_principal_forms` across `PrincipalIdFormDescriptor::ALL` with `allows_local_presence_escalation: false` (attaching `SecretFormDescriptor::VerificationSecret` for `UserOnlyTokenFile`), leaves presence sets empty, and sets `inner_entropy` to `NamedPipeInnerEntropyRequirement::NotRequired`.
//!   Populates `emitted_outbound_frame_forms` for every admissible `(tier, operation.is_mutating())` pair where `ControlPrincipal.satisfies_required_tier(tier)` and `tier.satisfies_required_tier(operation.required_authority_tier())`, populates `accepted_mutation_idempotency_scopes` with `ExecutionIdempotencyScopeKind::ALL` widened via `into_scope_kind` iff any operation in `payload.allowed_operations()` is mutating (empty otherwise), attaches `NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES`, all `IpcCrossSlotRelation::ALL`, and all `IpcSupplyChainThreatKind::ALL`, and delegates to `IpcMemberDeclaration::try_new`.
//!   Dependency: `ExecutionIdempotencyScopeKind::into_scope_kind`, `IpcCallerAuthorityTier::satisfies_required_tier`, `IpcOperationIdentifier::required_authority_tier`, `IpcOperationIdentifier::is_mutating`, and `IpcMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(NamedPipeIpcDeclaration)` with `inner_entropy == NotRequired` and exact mutation idempotency scopes.
//! - `BRANCH-BUILD-DECL-CONTROL-WITH-LOCAL-PRESENCE`: Condition: `payload.max_caller_authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` (paired with `OsPeerCredentials` or `UserOnlyTokenFile`).
//!   Decision: builds `accepted_frame_bounds` containing `payload.frame_bound()`, populates `accepted_principal_forms` across `PrincipalIdFormDescriptor::ALL` with `allows_local_presence_escalation: true`, builds `accepted_presence_nonce_forms`, `accepted_presence_receipt_forms`, and `accepted_presence_single_use_forms` (via `IpcPresenceNonceFormDescriptor::single_use_form_descriptor`) across `PrincipalIdFormDescriptor::ALL` and `payload.required_presence_surfaces()`, and constructs `NamedPipeInnerEntropyRequirement::Required(NamedPipeInnerEntropySelection::try_new(...))` narrowed strictly to `payload.presence_nonce_bytes()` (`XA-02@v2`).
//!   Populates `emitted_outbound_frame_forms` across every admissible `(tier, operation.is_mutating())` pair, populates `accepted_mutation_idempotency_scopes` with `ExecutionIdempotencyScopeKind::ALL` widened via `into_scope_kind` iff any operation in `payload.allowed_operations()` is mutating (empty otherwise), attaches both `NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES` and `NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES`, all `IpcCrossSlotRelation::ALL`, and all `IpcSupplyChainThreatKind::ALL`, and delegates to `IpcMemberDeclaration::try_new`.
//!   Dependency: `NamedPipeInnerEntropySelection::try_new`, `IpcPresenceNonceFormDescriptor::single_use_form_descriptor`, `ExecutionIdempotencyScopeKind::into_scope_kind`, `IpcCallerAuthorityTier::satisfies_required_tier`, `IpcOperationIdentifier::required_authority_tier`, `IpcOperationIdentifier::is_mutating`, and `IpcMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(NamedPipeIpcDeclaration)` with `inner_entropy == Required(_)` and complete `XA-02@v2` presence nonce, receipt, and single-use form declarations.
//!
//! Branches (`NamedPipeIpcDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECL-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `NamedPipeIpcDeclarationError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying numeric bounds or delegated inner error display without raw secret bytes, while `source` returns `Some(inner)` for `IpcDeclaration(inner)` and `EntropyDeclaration(inner)` and `None` for `PresenceNonceLengthOutOfRange`.
//!   Dependency: `IpcDeclarationError::fmt`, `EntropyDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns the underlying `Option<&(dyn std::error::Error + 'static)>`.

mod build;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_build;

pub use build::build_named_pipe_ipc_declaration;
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
