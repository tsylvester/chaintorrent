//! Static `IpcMemberDeclaration` and holder-scoped inner `entropy-port` selection for Unix domain sockets (`IpcIdentifier::UnixSocket`, `performs_irreversible_effect == false`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`entropy_port::declaration`], and [`ipc_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] with zero OS socket handles, filesystem I/O, runtime tasks, or sibling adapter dependencies and produces the pre-fold static declaration bundle for `adapter-ipc-unix-socket`.
//! Separating static declaration assembly from `adapter-ipc-unix-socket/adapter` lets composition roots collect declarations and run the pre-run DAG fold before binding any private Unix domain socket, while guaranteeing that the declared frame bounds, control-principal authentication forms, `XA-02@v2` local-presence nonce and receipt forms, `XA-09@v2` countered threat coverage, and inner `entropy-port` draw-width handle scope match the admitted `UnixSocketIpcSettings` verbatim.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-09@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, deterministic `BTreeSet` collections, and zero OS socket, runtime, or vendor types on the public surface):
//! - Static Unix domain socket member-declaration constants over [`ipc_port::declaration`], [`entropy_port::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`]:
//!   - `UNIX_SOCKET_IPC_IDENTIFIER: IpcIdentifier = IpcIdentifier::UnixSocket` — fixed `ipc-port` family member identifier matching `UNIX_SOCKET_IPC_MEMBER_IDENTIFIER` in [`crate::settings`].
//!   - `UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT: bool = false`, `UNIX_SOCKET_CAN_RAISE_RUNTIME_REFUSAL: bool = true`, and `UNIX_SOCKET_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false` — non-irreversible posture with zero `reconcile` surface and mandatory runtime `ValueRefusal` capability on untrusted frames or unprivileged callers (`XA-01@v2`, `XA-02@v2`).
//!   - `UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os` — inner `entropy-port` member identifier selected whenever `ControlPrincipalWithLocalPresence` escalation requires daemon-issued `XA-02@v2` `SingleUsePresenceNonce` generation.
//!   - `UNIX_SOCKET_REQUIRED_CORRELATION_ID_BYTES: usize = CORRELATION_ID_BYTE_LENGTH` (`32`) and `UNIX_SOCKET_SUPPORTED_IDEMPOTENCY_SCOPES: [IdempotencyScopeKind; 5] = IdempotencyScopeKind::ALL` from [`boundary_wrappers::idempotency_primitives`] — correlation width and mutating-envelope idempotency scope set declared to the fold (`XA-01@v2`).
//!   - `UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS: [PrincipalIdFormDescriptor; 2] = PrincipalIdFormDescriptor::ALL` (`EvmBytes20` for `Base` EVM execution addresses and `ProtocolBytes64` for first-party `Chain_PQ` post-quantum principals from [`protocol_products::deployment_identity`]).
//!   - `UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS: [IpcCrossSlotRelation; 4] = IpcCrossSlotRelation::ALL` — complete cross-slot invariant set enforced by `ipc-port/acceptance` and the pre-run DAG fold (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   - `UNIX_SOCKET_COUNTERED_THREATS: [IpcSupplyChainThreatKind; 4] = IpcSupplyChainThreatKind::ALL` — all four `XA-09@v2` developer-machine supply-chain threat surfaces (`SameUserProcessEscalation`, `LocalPrivilegeEscalation`, `UntrustedFrameAbuse`, `PresenceReplayOrForgery`).
//!   - `UNIX_SOCKET_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 9]` in strictly ascending `Ord` order covering every acyclic output-slot property inheritance rule admitted by `ipc-port/acceptance` across both non-presence and local-presence calls:
//!     - `PresenceReceipt` rules: `(PresenceReceipt, InboundFrame, CorrelationIdentity)`, `(PresenceReceipt, CallerPrincipal, PrincipalIdentityForm)`, `(PresenceReceipt, PresenceNonce, PrincipalIdentityForm)`, `(PresenceReceipt, PresenceNonce, PresenceConfirmationSurface)`, and `(PresenceReceipt, PresenceNonce, CorrelationIdentity)`.
//!     - `OutboundFrame` rules: `(OutboundFrame, InboundFrame, FrameSizeBound)`, `(OutboundFrame, InboundFrame, CallerAuthorityTier)`, `(OutboundFrame, InboundFrame, CorrelationIdentity)`, and `(OutboundFrame, CallerPrincipal, CallerAuthorityTier)`.
//!     - Rationale: `OutboundFrame <- PresenceNonce` and `OutboundFrame <- PresenceReceipt` correlation rules are intentionally excluded because `ipc-port/acceptance` admits them only when presence slots are populated, whereas these `9` rules remain valid across all three `IpcCallerAuthorityTier` tiers.
//! - Closed inner `entropy-port` selection sum `UnixSocketInnerEntropySelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, zero `Default`):
//!   - `NotRequired` — selected when `settings.max_caller_authority_tier()` is `AnyLocalCaller` or `ControlPrincipal` so non-escalating handles wire zero inner `entropy-port` authority (`XA-02@v2`, `XA-09@v2`).
//!   - `PresenceNonceDraw { scoped_declaration: EntropyDeclaration, handle_scope: EntropyHandleScope, request_form: EntropyRequestFormDescriptor, draw_form: EntropyDrawFormDescriptor, draw_secret_form: SecretFormDescriptor }` — selected when `settings.max_caller_authority_tier()` is `ControlPrincipalWithLocalPresence`, narrowing the inner `EntropyDeclaration` strictly to `[presence_nonce_bytes, presence_nonce_bytes]` (`32..=64` bytes) with `EntropyRequestFormDescriptor::FreshDraw`, `EntropyDrawFormDescriptor::SecretRandomBytes`, and memory-only `SecretFormDescriptor::EntropyDraw` from [`entropy_port::declaration`] and [`boundary_wrappers::secret_wrapper`].
//! - Sealed pre-fold declaration bundle `UnixSocketIpcDeclarationBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields, zero `Default`):
//!   - Constructed exclusively via `build_unix_socket_ipc_declaration` and exposing read-only accessors:
//!     - `member_declaration(&self) -> &IpcMemberDeclaration` — validated static `IpcMemberDeclaration` for `IpcIdentifier::UnixSocket`.
//!     - `plan_parameters(&self) -> &IpcPlanParameters` — validated handle-scoped `IpcPlanParameters` copied verbatim from `settings.plan_parameters()`.
//!     - `inner_entropy_selection(&self) -> &UnixSocketInnerEntropySelection` — least-authority inner `entropy-port` selection (`NotRequired` or narrowed `PresenceNonceDraw`).
//!     - `single_use_presence_nonce_forms(&self) -> &BTreeSet<SingleUseFormDescriptor>` — projected `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }` descriptors from [`boundary_wrappers::single_use_wrapper`] (empty when `NotRequired`, matching `member_declaration().accepted_presence_nonce_forms()` when escalation is enabled).
//!     - `control_auth_mechanism(&self) -> IpcPrincipalAuthMechanism` and `control_auth_token_secret_form(&self) -> Option<SecretFormDescriptor>` (`Some(SecretFormDescriptor::VerificationSecret { declared_byte_length })` strictly when `UserOnlyTokenFile` is selected, `None` otherwise).
//!     - `socket_file_mode(&self) -> u32` (`0o600`) and `socket_dir_mode(&self) -> u32` (`0o700`) — non-widening owner-only POSIX permission posture carried from [`crate::settings`].
//! - Standalone four-slot declaration-builder function surface (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`):
//!   - `UnixSocketIpcDeclarationDeps {}` (`Copy`) — fieldless collaborator handle; pre-fold static declaration assembly invokes zero runtime or OS ports.
//!   - `UnixSocketIpcDeclarationParams {}` (`Copy`) — fieldless parameter struct; all static member identity, posture, cross-slot relation, inheritance rule, and threat-coverage declarations are fixed constants.
//!   - `UnixSocketIpcDeclarationPayload { pub settings: UnixSocketIpcSettings, pub inner_entropy_declaration: Option<EntropyDeclaration> }` — pairs admitted [`crate::settings`] with the optional inner `EntropyDeclaration` from [`entropy_port::declaration`] (`Some` iff `max_caller_authority_tier == ControlPrincipalWithLocalPresence`).
//!   - `UnixSocketIpcDeclarationReturn = Result<UnixSocketIpcDeclarationBundle, UnixSocketIpcDeclarationError>`.
//!   - `UnixSocketIpcDeclarationFn = fn(&UnixSocketIpcDeclarationDeps, UnixSocketIpcDeclarationParams, UnixSocketIpcDeclarationPayload) -> UnixSocketIpcDeclarationReturn`.
//!   - `pub fn build_unix_socket_ipc_declaration(deps: &UnixSocketIpcDeclarationDeps, params: UnixSocketIpcDeclarationParams, payload: UnixSocketIpcDeclarationPayload) -> UnixSocketIpcDeclarationReturn`.
//! - Distinct pre-fold declaration refusal error `UnixSocketIpcDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw secret bytes, zero `Default`):
//!   - `MissingInnerEntropyDeclarationForEscalation` — `ControlPrincipalWithLocalPresence` settings supplied without an inner `EntropyDeclaration`.
//!   - `UnexpectedInnerEntropyDeclarationWithoutEscalation { authority_tier: IpcCallerAuthorityTier }` — `AnyLocalCaller` or `ControlPrincipal` settings supplied with an unnecessary inner `EntropyDeclaration`.
//!   - `EntropyDeclaration(EntropyDeclarationError)` — upstream [`entropy_port::declaration`] draw-bound or handle-scope narrowing refusal preserved unchanged via `std::error::Error::source`.
//!   - `IpcDeclaration(IpcDeclarationError)` — upstream [`ipc_port::declaration`] member-declaration or descriptor refusal preserved unchanged via `std::error::Error::source`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders for `UnixSocketIpcDeclarationDeps`, `UnixSocketIpcDeclarationParams`, and `UnixSocketIpcDeclarationPayload` (zero enum builders on `UnixSocketInnerEntropySelection` or `UnixSocketIpcDeclarationError`, zero `Default` bounds on generic parameters).
//!   - `build_unix_socket_ipc_declaration_bundle` constructing a validated default `UnixSocketIpcDeclarationBundle` over admitted default `UnixSocketIpcSettings` and `EntropyDeclaration`, and `mock_build_unix_socket_ipc_declaration` conforming to `UnixSocketIpcDeclarationFn` without configuration wrappers or call recording.
//!
//! Branches (`build_unix_socket_ipc_declaration(deps: &UnixSocketIpcDeclarationDeps, params: UnixSocketIpcDeclarationParams, payload: UnixSocketIpcDeclarationPayload) -> UnixSocketIpcDeclarationReturn`):
//! - `BRANCH-DECL-MISSING-INNER-ENTROPY-FOR-ESCALATION`: Condition: `payload.settings.max_caller_authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` and `payload.inner_entropy_declaration.is_none()`.
//!   Decision: refuses local-presence escalation without an inner `EntropyDeclaration` because daemon-owned `XA-02@v2` `SingleUsePresenceNonce` generation requires a holder-scoped `entropy-port` member (`XA-02@v2`, `XA-09@v2`).
//!   Dependency: `UnixSocketIpcSettings::max_caller_authority_tier`.
//!   Outcome: returns `Err(UnixSocketIpcDeclarationError::MissingInnerEntropyDeclarationForEscalation)`.
//! - `BRANCH-DECL-UNEXPECTED-INNER-ENTROPY-WITHOUT-ESCALATION`: Condition: `payload.settings.max_caller_authority_tier()` is `IpcCallerAuthorityTier::AnyLocalCaller` or `IpcCallerAuthorityTier::ControlPrincipal` and `payload.inner_entropy_declaration.is_some()`.
//!   Decision: refuses wiring an inner `EntropyDeclaration` onto a non-escalating handle to enforce least authority (`XA-02@v2`, `XA-09@v2`).
//!   Dependency: `UnixSocketIpcSettings::max_caller_authority_tier`.
//!   Outcome: returns `Err(UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation { authority_tier: payload.settings.max_caller_authority_tier() })`.
//! - `BRANCH-DECL-INNER-ENTROPY-SCOPE-REFUSED`: Condition: `payload.settings.max_caller_authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, `payload.inner_entropy_declaration` is `Some(entropy_decl)`, and `entropy_decl.draw_bounds()` does not enclose the exact `[nonce_bytes, nonce_bytes]` interval required by `payload.settings.presence_nonce_bytes()`.
//!   Decision: constructs `EntropyDrawBounds` for `[nonce_bytes, nonce_bytes]` via `EntropyDrawBounds::try_new` and narrows `EntropyHandleScope::try_new` against `entropy_decl.draw_bounds()`, refusing non-enclosing bounds without widening and propagating `EntropyDeclarationError` unchanged (`XA-02@v2`).
//!   Dependency: `UnixSocketIpcSettings::presence_nonce_bytes`, `EntropyDrawBounds::try_new`, `EntropyDeclaration::draw_bounds`, and `EntropyHandleScope::try_new`.
//!   Outcome: returns `Err(UnixSocketIpcDeclarationError::EntropyDeclaration(err))`.
//! - `BRANCH-DECL-CONSTRUCT-NON-ESCALATING`: Condition: `payload.settings.max_caller_authority_tier()` is `IpcCallerAuthorityTier::AnyLocalCaller` or `IpcCallerAuthorityTier::ControlPrincipal` and `payload.inner_entropy_declaration.is_none()`.
//!   Decision: builds `accepted_principal_forms` matching `settings.control_auth_mechanism()` (`PackageCallerOnly` for `UnauthenticatedLocal`; `ControlPrincipalPeerCreds` across `PrincipalIdFormDescriptor::ALL` with `allows_local_presence_escalation: false` for `OsPeerCredentials`; `ControlPrincipalTokenFile` across `PrincipalIdFormDescriptor::ALL` carrying `SecretFormDescriptor::VerificationSecret { declared_byte_length }` with `allows_local_presence_escalation: false` for `UserOnlyTokenFile`) and tier-scoped unique `emitted_outbound_frame_forms` over `settings.frame_bound()` (`[(AnyLocalCaller, false)]` for `AnyLocalCaller`, or `[(AnyLocalCaller, false), (ControlPrincipal, false), (ControlPrincipal, true)]` for `ControlPrincipal`).
//!   Calls `IpcMemberDeclaration::try_new` with `IpcIdentifier::UnixSocket`, empty presence-nonce/receipt form sets, `supported_operations` from `settings.allowed_operations()`, `UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS`, `UNIX_SOCKET_OUTPUT_INHERITANCE_RULES`, `UNIX_SOCKET_COUNTERED_THREATS`, and non-irreversible posture (`performs_irreversible_effect: false`, `can_raise_runtime_refusal: true`, `refusal_can_follow_own_effect: false`), pairing it with `UnixSocketInnerEntropySelection::NotRequired`, empty `single_use_presence_nonce_forms`, and owner-only POSIX modes (`0o600` / `0o700`) (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   Dependency: `UnixSocketIpcSettings` accessors from [`crate::settings`] and `IpcMemberDeclaration::try_new` from [`ipc_port::declaration`].
//!   Outcome: returns `Ok(UnixSocketIpcDeclarationBundle)` with `member_declaration().member_id() == IpcIdentifier::UnixSocket`, `member_declaration().performs_irreversible_effect() == false`, `inner_entropy_selection() == &UnixSocketInnerEntropySelection::NotRequired`, and empty `single_use_presence_nonce_forms()`.
//! - `BRANCH-DECL-CONSTRUCT-WITH-LOCAL-PRESENCE`: Condition: `payload.settings.max_caller_authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, `payload.inner_entropy_declaration` is `Some(entropy_decl)`, and `entropy_decl.draw_bounds()` encloses `[nonce_bytes, nonce_bytes]`.
//!   Decision: narrows `entropy_decl` to `[nonce_bytes, nonce_bytes]` via `EntropyDrawBounds::try_new`, `EntropyHandleScope::try_new`, and `EntropyDeclaration::try_with_handle_scope`, and builds `UnixSocketInnerEntropySelection::PresenceNonceDraw` carrying `scoped_declaration`, `handle_scope`, `EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: nonce_bytes }`, `EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: nonce_bytes }`, and `SecretFormDescriptor::EntropyDraw { declared_byte_length: nonce_bytes }`.
//!   Builds escalating `accepted_principal_forms` (`allows_local_presence_escalation: true`) across `PrincipalIdFormDescriptor::ALL`, populates `accepted_presence_nonce_forms` (`DaemonIssuedPendingNonce`) and `accepted_presence_receipt_forms` (`DaemonConfirmedPresenceReceipt`) across `PrincipalIdFormDescriptor::ALL` and `settings.required_presence_surfaces()`, projects every `IpcPresenceNonceFormDescriptor::single_use_form_descriptor` into `single_use_presence_nonce_forms` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }`), builds all `4` unique `emitted_outbound_frame_forms` (`(AnyLocalCaller, false)`, `(ControlPrincipal, false)`, `(ControlPrincipal, true)`, `(ControlPrincipalWithLocalPresence, true)`), and calls `IpcMemberDeclaration::try_new` (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   Dependency: `UnixSocketIpcSettings` accessors from [`crate::settings`], `EntropyDrawBounds::try_new`, `EntropyHandleScope::try_new`, `EntropyDeclaration::try_with_handle_scope`, and `EntropyDrawFormDescriptor::secret_form_descriptor` from [`entropy_port::declaration`], and `IpcPresenceNonceFormDescriptor::single_use_form_descriptor` and `IpcMemberDeclaration::try_new` from [`ipc_port::declaration`].
//!   Outcome: returns `Ok(UnixSocketIpcDeclarationBundle)` with `member_declaration().member_id() == IpcIdentifier::UnixSocket`, `member_declaration().performs_irreversible_effect() == false`, `inner_entropy_selection()` holding `PresenceNonceDraw` narrowed to `[nonce_bytes, nonce_bytes]`, and non-empty `single_use_presence_nonce_forms()`.
//!
//! Branches (`UnixSocketIpcDeclarationBundle` read-only accessors and `UnixSocketInnerEntropySelection` canonical `Ord`):
//! - `BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER`: Condition: a constructed `UnixSocketIpcDeclarationBundle` is queried via `member_declaration`, `plan_parameters`, `inner_entropy_selection`, `single_use_presence_nonce_forms`, `control_auth_mechanism`, `control_auth_token_secret_form`, `socket_file_mode`, or `socket_dir_mode`, or `UnixSocketInnerEntropySelection` values are compared via `Ord`.
//!   Decision: each read-only accessor returns its sealed validated field by shared reference or copy without exposing mutable internals, and derived `Ord` ranks `NotRequired` ahead of `PresenceNonceDraw` and orders `PresenceNonceDraw` deterministically by fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns exact sealed declaration metadata and deterministic `Ord` ordering.
//!
//! Branches (`UnixSocketIpcDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECL-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `UnixSocketIpcDeclarationError` variant (`MissingInnerEntropyDeclarationForEscalation`, `UnexpectedInnerEntropyDeclarationWithoutEscalation`, `EntropyDeclaration`, or `IpcDeclaration`) is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying canonical `.name()` spellings or upstream error summaries alone (never raw secret or nonce bytes), while `source` returns `Some(inner)` for `EntropyDeclaration(inner)` and `IpcDeclaration(inner)` and `None` for direct variants.
//!   Dependency: `IpcCallerAuthorityTier::name`, `EntropyDeclarationError::fmt`, `IpcDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns `Option<&(dyn std::error::Error + 'static)>`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_escalation;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyHandleScopeConstructorParams, EntropyRequestFormDescriptor,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcMemberDeclaration,
    IpcMemberDeclarationConstructorParams, IpcPlanParameters, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, MAX_PRESENCE_NONCE_BYTES,
    MIN_PRESENCE_NONCE_BYTES,
};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

fn build_principal_forms(
    mechanism: IpcPrincipalAuthMechanism,
    control_auth_token_secret_form: Option<SecretFormDescriptor>,
    allows_local_presence_escalation: bool,
) -> Result<BTreeSet<IpcControlPrincipalFormDescriptor>, UnixSocketIpcDeclarationError> {
    match mechanism {
        IpcPrincipalAuthMechanism::UnauthenticatedLocal => Ok(BTreeSet::from([
            IpcControlPrincipalFormDescriptor::PackageCallerOnly,
        ])),
        IpcPrincipalAuthMechanism::OsPeerCredentials => {
            Ok(UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS
                .into_iter()
                .map(|principal_form| {
                    IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                        principal_form,
                        allows_local_presence_escalation,
                    }
                })
                .collect())
        }
        IpcPrincipalAuthMechanism::UserOnlyTokenFile => {
            let Some(token_secret_form) = control_auth_token_secret_form else {
                return Err(UnixSocketIpcDeclarationError::IpcDeclaration(
                    IpcDeclarationError::MissingAuthTokenForTokenFile,
                ));
            };
            Ok(UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS
                .into_iter()
                .map(|principal_form| {
                    IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                        principal_form,
                        token_secret_form,
                        allows_local_presence_escalation,
                    }
                })
                .collect())
        }
    }
}

fn build_outbound_frame_forms(
    tier: IpcCallerAuthorityTier,
    frame_bound: ipc_port::declaration::IpcFrameBoundFormDescriptor,
) -> BTreeSet<IpcFrameEnvelopeFormDescriptor> {
    let pairs: &[(IpcCallerAuthorityTier, bool)] = match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => {
            &[(IpcCallerAuthorityTier::AnyLocalCaller, false)]
        }
        IpcCallerAuthorityTier::ControlPrincipal => &[
            (IpcCallerAuthorityTier::AnyLocalCaller, false),
            (IpcCallerAuthorityTier::ControlPrincipal, false),
            (IpcCallerAuthorityTier::ControlPrincipal, true),
        ],
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => &[
            (IpcCallerAuthorityTier::AnyLocalCaller, false),
            (IpcCallerAuthorityTier::ControlPrincipal, false),
            (IpcCallerAuthorityTier::ControlPrincipal, true),
            (
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
        ],
    };

    pairs
        .iter()
        .copied()
        .map(|(authority_tier, requires_idempotency_key)| {
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound,
                authority_tier,
                requires_idempotency_key,
            }
        })
        .collect()
}

/// Assembles the sealed pre-fold [`UnixSocketIpcDeclarationBundle`] from admitted [`crate::settings::UnixSocketIpcSettings`] and an optional inner [`entropy_port::declaration::EntropyDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-CONSTRUCT-NON-ESCALATING, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// // Contract: build_unix_socket_ipc_declaration produces a least-authority UnixSocketIpcDeclarationBundle with NotRequired inner entropy for AnyLocalCaller settings.
/// // Arrange: admit an AnyLocalCaller UnixSocketIpcSettings document from JSON with inner_entropy_declaration set to None.
/// // Act: call build_unix_socket_ipc_declaration.
/// // Assert: returns Ok(bundle) with IpcIdentifier::UnixSocket, performs_irreversible_effect == false, NotRequired inner entropy, and owner-only 0o600/0o700 POSIX modes.
/// use adapter_ipc_unix_socket::declaration::{
///     UnixSocketInnerEntropySelection, UnixSocketIpcDeclarationDeps,
///     UnixSocketIpcDeclarationParams, UnixSocketIpcDeclarationPayload,
///     build_unix_socket_ipc_declaration,
/// };
/// use adapter_ipc_unix_socket::settings::{
///     AdmitUnixSocketIpcSettingsDeps, AdmitUnixSocketIpcSettingsParams,
///     admit_unix_socket_ipc_settings,
/// };
/// use ipc_port::declaration::IpcIdentifier;
///
/// // Arrange
/// let doc = serde_json::json!({
///     "schema_version": "v1",
///     "max_caller_authority_tier": "any_local_caller"
/// });
/// let settings = admit_unix_socket_ipc_settings(
///     &AdmitUnixSocketIpcSettingsDeps {},
///     AdmitUnixSocketIpcSettingsParams {},
///     &doc,
/// )?;
///
/// // Act
/// let bundle = build_unix_socket_ipc_declaration(
///     &UnixSocketIpcDeclarationDeps {},
///     UnixSocketIpcDeclarationParams {},
///     UnixSocketIpcDeclarationPayload {
///         settings,
///         inner_entropy_declaration: None,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(bundle.member_declaration().member_id(), IpcIdentifier::UnixSocket);
/// assert!(!bundle.member_declaration().performs_irreversible_effect());
/// assert_eq!(
///     bundle.inner_entropy_selection(),
///     &UnixSocketInnerEntropySelection::NotRequired
/// );
/// assert_eq!(bundle.socket_file_mode(), 0o600);
/// assert_eq!(bundle.socket_dir_mode(), 0o700);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn build_unix_socket_ipc_declaration(
    _deps: &UnixSocketIpcDeclarationDeps,
    _params: UnixSocketIpcDeclarationParams,
    payload: UnixSocketIpcDeclarationPayload,
) -> UnixSocketIpcDeclarationReturn {
    let tier = payload.settings.max_caller_authority_tier();
    let mechanism = payload.settings.control_auth_mechanism();
    let frame_bound = payload.settings.frame_bound();
    let control_auth_token_secret_form =
        payload
            .settings
            .control_auth_token_bytes()
            .map(
                |declared_byte_length| SecretFormDescriptor::VerificationSecret {
                    declared_byte_length,
                },
            );

    let (
        allows_local_presence_escalation,
        inner_entropy_selection,
        accepted_presence_nonce_forms,
        accepted_presence_receipt_forms,
        single_use_presence_nonce_forms,
    ) = match (tier, payload.inner_entropy_declaration) {
        (IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence, None) => {
            return Err(UnixSocketIpcDeclarationError::MissingInnerEntropyDeclarationForEscalation);
        }
        (
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal,
            Some(_),
        ) => {
            return Err(
                UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation {
                    authority_tier: tier,
                },
            );
        }
        (
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal,
            None,
        ) => (
            false,
            UnixSocketInnerEntropySelection::NotRequired,
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        ),
        (IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence, Some(entropy_decl)) => {
            let Some(nonce_bytes) = payload.settings.presence_nonce_bytes() else {
                return Err(UnixSocketIpcDeclarationError::IpcDeclaration(
                    IpcDeclarationError::PresenceNonceLengthOutOfRange {
                        declared_bytes: 0,
                        min_bytes: MIN_PRESENCE_NONCE_BYTES,
                        max_bytes: MAX_PRESENCE_NONCE_BYTES,
                    },
                ));
            };
            let Some(max_ttl_millis) = payload.settings.presence_ttl_millis() else {
                return Err(UnixSocketIpcDeclarationError::IpcDeclaration(
                    IpcDeclarationError::MissingPresenceTtlForEscalation,
                ));
            };

            let holder_draw_bounds =
                EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                    min_draw_byte_length: nonce_bytes,
                    max_draw_byte_length: nonce_bytes,
                })
                .map_err(UnixSocketIpcDeclarationError::EntropyDeclaration)?;
            let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
                member_draw_bounds: entropy_decl.draw_bounds(),
                holder_draw_bounds,
            })
            .map_err(UnixSocketIpcDeclarationError::EntropyDeclaration)?;
            let scoped_declaration = entropy_decl
                .try_with_handle_scope(handle_scope)
                .map_err(UnixSocketIpcDeclarationError::EntropyDeclaration)?;

            let request_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: nonce_bytes,
            };
            let draw_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: nonce_bytes,
            };
            let draw_secret_form = draw_form.secret_form_descriptor();

            let mut nonce_forms = BTreeSet::new();
            let mut receipt_forms = BTreeSet::new();
            let mut single_use_forms = BTreeSet::new();

            for principal_form in UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS {
                for &surface in payload.settings.required_presence_surfaces() {
                    let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                        nonce_byte_length: nonce_bytes,
                        max_ttl_millis,
                        principal_form,
                        allowed_surface: surface,
                    };
                    let single_use_form = nonce_form
                        .single_use_form_descriptor()
                        .map_err(UnixSocketIpcDeclarationError::IpcDeclaration)?;
                    nonce_forms.insert(nonce_form);
                    single_use_forms.insert(single_use_form);
                    receipt_forms.insert(
                        IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                            principal_form,
                            confirmation_surface: surface,
                        },
                    );
                }
            }

            (
                true,
                UnixSocketInnerEntropySelection::PresenceNonceDraw {
                    scoped_declaration,
                    handle_scope,
                    request_form,
                    draw_form,
                    draw_secret_form,
                },
                nonce_forms,
                receipt_forms,
                single_use_forms,
            )
        }
    };

    let accepted_principal_forms = build_principal_forms(
        mechanism,
        control_auth_token_secret_form,
        allows_local_presence_escalation,
    )?;
    let emitted_outbound_frame_forms = build_outbound_frame_forms(tier, frame_bound);

    let member_declaration = IpcMemberDeclaration::try_new(IpcMemberDeclarationConstructorParams {
        member_id: UNIX_SOCKET_IPC_IDENTIFIER,
        accepted_frame_bounds: BTreeSet::from([frame_bound]),
        accepted_principal_forms,
        accepted_presence_nonce_forms,
        accepted_presence_receipt_forms,
        emitted_outbound_frame_forms,
        supported_operations: payload.settings.allowed_operations().clone(),
        required_cross_slot_relations: BTreeSet::from(UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS),
        output_inheritance_rules: BTreeSet::from(UNIX_SOCKET_OUTPUT_INHERITANCE_RULES),
        countered_threats: BTreeSet::from(UNIX_SOCKET_COUNTERED_THREATS),
        performs_irreversible_effect: UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT,
        can_raise_runtime_refusal: UNIX_SOCKET_CAN_RAISE_RUNTIME_REFUSAL,
        refusal_can_follow_own_effect: UNIX_SOCKET_REFUSAL_CAN_FOLLOW_OWN_EFFECT,
    })
    .map_err(UnixSocketIpcDeclarationError::IpcDeclaration)?;

    Ok(UnixSocketIpcDeclarationBundle {
        member_declaration,
        plan_parameters: payload.settings.plan_parameters().clone(),
        inner_entropy_selection,
        single_use_presence_nonce_forms,
        control_auth_mechanism: mechanism,
        control_auth_token_secret_form,
        socket_file_mode: payload.settings.socket_file_mode(),
        socket_dir_mode: payload.settings.socket_dir_mode(),
    })
}

impl UnixSocketIpcDeclarationBundle {
    /// Borrows the validated static [`IpcMemberDeclaration`] for [`ipc_port::declaration::IpcIdentifier::UnixSocket`].
    #[must_use]
    pub const fn member_declaration(&self) -> &IpcMemberDeclaration {
        &self.member_declaration
    }

    /// Borrows the validated handle-scoped [`IpcPlanParameters`] copied verbatim from settings.
    #[must_use]
    pub const fn plan_parameters(&self) -> &IpcPlanParameters {
        &self.plan_parameters
    }

    /// Borrows the least-authority inner `entropy-port` selection (`NotRequired` or narrowed `PresenceNonceDraw`).
    #[must_use]
    pub const fn inner_entropy_selection(&self) -> &UnixSocketInnerEntropySelection {
        &self.inner_entropy_selection
    }

    /// Borrows the projected `SingleUseFormDescriptor::PublicUnscoped` presence-nonce descriptors.
    #[must_use]
    pub const fn single_use_presence_nonce_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.single_use_presence_nonce_forms
    }

    /// Returns the admitted control-principal authentication mechanism.
    #[must_use]
    pub const fn control_auth_mechanism(&self) -> IpcPrincipalAuthMechanism {
        self.control_auth_mechanism
    }

    /// Returns `Some(SecretFormDescriptor::VerificationSecret)` strictly when `UserOnlyTokenFile` is selected, `None` otherwise.
    #[must_use]
    pub const fn control_auth_token_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.control_auth_token_secret_form
    }

    /// Returns the non-widening owner-only POSIX socket file mode (`0o600`).
    #[must_use]
    pub const fn socket_file_mode(&self) -> u32 {
        self.socket_file_mode
    }

    /// Returns the non-widening owner-only POSIX runtime directory mode (`0o700`).
    #[must_use]
    pub const fn socket_dir_mode(&self) -> u32 {
        self.socket_dir_mode
    }
}

impl fmt::Display for UnixSocketIpcDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInnerEntropyDeclarationForEscalation => formatter.write_str(
                "unix socket IPC local-presence escalation requires an inner entropy-port declaration",
            ),
            Self::UnexpectedInnerEntropyDeclarationWithoutEscalation { authority_tier } => write!(
                formatter,
                "unix socket IPC authority tier `{}` forbids wiring an inner entropy-port declaration",
                authority_tier.name()
            ),
            Self::EntropyDeclaration(error) => write!(
                formatter,
                "unix socket IPC inner entropy-port declaration narrowing failed: {error}"
            ),
            Self::IpcDeclaration(error) => write!(
                formatter,
                "unix socket IPC member declaration validation failed: {error}"
            ),
        }
    }
}

impl Error for UnixSocketIpcDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MissingInnerEntropyDeclarationForEscalation
            | Self::UnexpectedInnerEntropyDeclarationWithoutEscalation { .. } => None,
            Self::EntropyDeclaration(error) => Some(error),
            Self::IpcDeclaration(error) => Some(error),
        }
    }
}
