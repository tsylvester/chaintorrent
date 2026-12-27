//! Public constants, inner `entropy-port` selection and requirement types, validated declaration product, four-slot constructor signatures, return aliases, and typed error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawBounds, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyIdentifier, EntropyRequestFormDescriptor,
};
use ipc_port::declaration::{
    IpcDeclarationError, IpcIdentifier, IpcInheritedPropertyKind, IpcMemberDeclaration,
    IpcSlotIdentifier, IpcSlotInheritanceRule,
};

use crate::settings::{
    NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE, NAMED_PIPE_IPC_MEMBER_IDENTIFIER,
    NAMED_PIPE_OWNER_ONLY_SDDL, NAMED_PIPE_PATH_PREFIX, NAMED_PIPE_REJECT_REMOTE_CLIENTS,
    NamedPipeIpcSettings,
};

/// Fixed `ipc-port` family member identifier bound by every projected declaration (`IpcIdentifier::NamedPipe`).
pub const NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER: IpcIdentifier =
    NAMED_PIPE_IPC_MEMBER_IDENTIFIER;

/// Fixed inner `entropy-port` member identifier selected when daemon-owned `XA-02@v2` local-presence nonces are enabled.
pub const NAMED_PIPE_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os;

/// Non-configurable `ipc-port` irreversibility flag (`false`, zero reconcile).
pub const NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT: bool = false;

/// Non-configurable `ipc-port` runtime refusal capability flag (`true`).
pub const NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL: bool = true;

/// Non-configurable `ipc-port` refusal-after-own-effect flag (`false`).
pub const NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false;

/// Non-widening local Windows named-pipe namespace prefix (`\\.\pipe\`).
pub const NAMED_PIPE_DECLARATION_PATH_PREFIX: &str = NAMED_PIPE_PATH_PREFIX;

/// Non-widening protected owner-only Windows SDDL security descriptor (`D:P(A;;GA;;;OW)`).
pub const NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL: &str = NAMED_PIPE_OWNER_ONLY_SDDL;

/// Non-widening remote-client rejection flag (`PIPE_REJECT_REMOTE_CLIENTS == true`).
pub const NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS: bool = NAMED_PIPE_REJECT_REMOTE_CLIENTS;

/// Non-widening first-instance anti-squatting flag (`FILE_FLAG_FIRST_PIPE_INSTANCE == true`).
pub const NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE: bool =
    NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE;

/// Static `OutboundFrame` slot-to-slot form property inheritance rules attached to every projected declaration.
pub const NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 3] = [
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::FrameSizeBound,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::CallerPrincipal,
        inherited_property: IpcInheritedPropertyKind::CallerAuthorityTier,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
    },
];

/// Static `PresenceReceipt` slot-to-slot form property inheritance rules included iff `ControlPrincipalWithLocalPresence` is enabled.
pub const NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 3] = [
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::CallerPrincipal,
        inherited_property: IpcInheritedPropertyKind::PrincipalIdentityForm,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::PresenceNonce,
        inherited_property: IpcInheritedPropertyKind::PresenceConfirmationSurface,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::PresenceNonce,
        inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
    },
];

/// Constructor parameters for [`NamedPipeInnerEntropySelection::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedPipeInnerEntropySelectionConstructorParams {
    /// Requested single-use `XA-02@v2` presence nonce draw width bounded to `32..=64` bytes.
    pub nonce_byte_length: usize,
}

/// Validated least-authority `EntropyIdentifier::Os` inner `entropy-port` selection narrowed strictly to `[nonce_byte_length, nonce_byte_length]` (`XA-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-02@v2, BRANCH-ENTROPY-SELECTION-VALID, BRANCH-ENTROPY-SELECTION-SCOPE-DECLARATION-VALID
/// // Contract: NamedPipeInnerEntropySelection::try_new validates a 32-byte nonce draw width and scope_entropy_declaration narrows an enclosing EntropyDeclaration strictly to [32, 32].
/// // Arrange: constructor params with nonce_byte_length = 32 and a static OS EntropyDeclaration spanning 1..=4096.
/// // Act: construct NamedPipeInnerEntropySelection and scope the upstream EntropyDeclaration.
/// // Assert: selection targets EntropyIdentifier::Os with [32, 32] bounds and the scoped declaration carries [32, 32] draw_bounds.
/// use adapter_ipc_named_pipe::declaration::{
///     NamedPipeInnerEntropySelection, NamedPipeInnerEntropySelectionConstructorParams,
///     NamedPipeIpcDeclarationError,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationOrigin,
///     EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
///     EntropyPostAdmissionFailureCapability, EntropySlotRelation,
/// };
///
/// // Arrange
/// let params = NamedPipeInnerEntropySelectionConstructorParams {
///     nonce_byte_length: 32,
/// };
/// let upstream = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })
/// .map_err(NamedPipeIpcDeclarationError::EntropyDeclaration)?;
///
/// // Act
/// let selection = NamedPipeInnerEntropySelection::try_new(params)?;
/// let scoped = selection.scope_entropy_declaration(&upstream)?;
///
/// // Assert
/// assert_eq!(selection.entropy_member_id(), EntropyIdentifier::Os);
/// assert_eq!(selection.nonce_byte_length(), 32);
/// assert_eq!(scoped.draw_bounds(), selection.draw_bounds());
/// Ok::<(), NamedPipeIpcDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamedPipeInnerEntropySelection {
    pub(super) entropy_member_id: EntropyIdentifier,
    pub(super) nonce_byte_length: usize,
    pub(super) draw_bounds: EntropyDrawBounds,
    pub(super) handle_scope: EntropyHandleScope,
    pub(super) request_form: EntropyRequestFormDescriptor,
    pub(super) draw_form: EntropyDrawFormDescriptor,
}

/// Closed classification of whether a projected [`NamedPipeIpcDeclaration`] requires an inner `entropy-port` selection.
///
/// # Examples
///
/// ```
/// // Covers: XA-02@v2, BRANCH-INNER-ENTROPY-REQUIREMENT-NOT-REQUIRED, BRANCH-INNER-ENTROPY-REQUIREMENT-REQUIRED
/// // Contract: NamedPipeInnerEntropyRequirement classifies NotRequired vs Required(selection) with total name, is_required, and selection accessors.
/// // Arrange: NotRequired and Required(selection) for a 32-byte presence nonce.
/// // Act: inspect name(), is_required(), and selection() on both variants.
/// // Assert: NotRequired reports ("not_required", false, None) and Required reports ("required", true, Some(selection)).
/// use adapter_ipc_named_pipe::declaration::{
///     NamedPipeInnerEntropyRequirement, NamedPipeInnerEntropySelection,
///     NamedPipeInnerEntropySelectionConstructorParams, NamedPipeIpcDeclarationError,
/// };
///
/// // Arrange
/// let selection = NamedPipeInnerEntropySelection::try_new(
///     NamedPipeInnerEntropySelectionConstructorParams {
///         nonce_byte_length: 32,
///     },
/// )?;
/// let not_required = NamedPipeInnerEntropyRequirement::NotRequired;
/// let required = NamedPipeInnerEntropyRequirement::Required(selection);
///
/// // Act
/// let not_req_tuple = (
///     not_required.name(),
///     not_required.is_required(),
///     not_required.selection(),
/// );
/// let req_tuple = (required.name(), required.is_required(), required.selection());
///
/// // Assert
/// assert_eq!(not_req_tuple, ("not_required", false, None));
/// assert_eq!(req_tuple, ("required", true, Some(selection)));
/// Ok::<(), NamedPipeIpcDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeInnerEntropyRequirement {
    /// Handle does not enable local-presence escalation and requires zero inner `entropy-port` draws (`"not_required"`).
    NotRequired,
    /// Handle enables `ControlPrincipalWithLocalPresence` and requires a least-authority `EntropyIdentifier::Os` selection (`"required"`).
    Required(NamedPipeInnerEntropySelection),
}

/// Validated `adapter-ipc-named-pipe` static declaration product pairing [`IpcMemberDeclaration`] with inner `entropy-port`, single-use presence, and mutation idempotency declarations (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-BUILD-DECL-CONTROL-WITH-LOCAL-PRESENCE
/// // Contract: build_named_pipe_ipc_declaration projects default admitted NamedPipeIpcSettings into a validated NamedPipeIpcDeclaration with NamedPipe identity, fixed Windows security posture, and Required inner entropy selection.
/// // Arrange: default v1 admitted NamedPipeIpcSettings and fieldless deps/params.
/// // Act: invoke build_named_pipe_ipc_declaration.
/// // Assert: returns Ok with IpcIdentifier::NamedPipe, performs_irreversible_effect == false, Required inner entropy, and fixed local-only Windows named-pipe security accessors.
/// use adapter_ipc_named_pipe::declaration::{
///     BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationParams,
///     NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL, NAMED_PIPE_DECLARATION_PATH_PREFIX,
///     build_named_pipe_ipc_declaration,
/// };
/// use adapter_ipc_named_pipe::settings::{
///     AdmitNamedPipeIpcSettingsBytesDeps, AdmitNamedPipeIpcSettingsBytesParams,
///     admit_named_pipe_ipc_settings_bytes,
/// };
/// use ipc_port::declaration::IpcIdentifier;
///
/// // Arrange
/// let settings = admit_named_pipe_ipc_settings_bytes(
///     &AdmitNamedPipeIpcSettingsBytesDeps {},
///     AdmitNamedPipeIpcSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
/// let deps = BuildNamedPipeIpcDeclarationDeps {};
/// let params = BuildNamedPipeIpcDeclarationParams {};
///
/// // Act
/// let declaration = build_named_pipe_ipc_declaration(&deps, params, &settings)?;
///
/// // Assert
/// assert_eq!(declaration.member_id(), IpcIdentifier::NamedPipe);
/// assert!(!declaration.performs_irreversible_effect());
/// assert!(declaration.inner_entropy().is_required());
/// assert_eq!(declaration.pipe_path_prefix(), NAMED_PIPE_DECLARATION_PATH_PREFIX);
/// assert_eq!(declaration.owner_only_sddl(), NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL);
/// assert!(declaration.reject_remote_clients());
/// assert!(declaration.first_instance_exclusive());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamedPipeIpcDeclaration {
    pub(super) member_declaration: IpcMemberDeclaration,
    pub(super) inner_entropy: NamedPipeInnerEntropyRequirement,
    pub(super) accepted_presence_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) accepted_mutation_idempotency_scopes: BTreeSet<IdempotencyScopeKind>,
}

/// Fieldless collaborators struct for [`super::build_named_pipe_ipc_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildNamedPipeIpcDeclarationDeps {}

/// Fieldless parameters struct for [`super::build_named_pipe_ipc_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildNamedPipeIpcDeclarationParams {}

/// Function-pointer type for [`super::build_named_pipe_ipc_declaration`].
pub type BuildNamedPipeIpcDeclarationFn = fn(
    &BuildNamedPipeIpcDeclarationDeps,
    BuildNamedPipeIpcDeclarationParams,
    &NamedPipeIpcSettings,
) -> NamedPipeIpcDeclarationReturn;

/// Two-arm return type for [`NamedPipeInnerEntropySelection::try_new`].
pub type NamedPipeInnerEntropySelectionReturn =
    Result<NamedPipeInnerEntropySelection, NamedPipeIpcDeclarationError>;

/// Two-arm return type for [`NamedPipeInnerEntropySelection::scope_entropy_declaration`].
pub type NamedPipeScopedEntropyDeclarationReturn =
    Result<EntropyDeclaration, NamedPipeIpcDeclarationError>;

/// Two-arm return type for [`super::build_named_pipe_ipc_declaration`].
pub type NamedPipeIpcDeclarationReturn =
    Result<NamedPipeIpcDeclaration, NamedPipeIpcDeclarationError>;

/// Uniquely owned, secret-free, thread-safe typed error returned by `adapter-ipc-named-pipe/declaration` (separate from `IpcError` and `NamedPipeIpcSettingsError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamedPipeIpcDeclarationError {
    /// Inner entropy selection requested a presence nonce draw width outside `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES` (`32..=64`).
    PresenceNonceLengthOutOfRange {
        /// Declared presence nonce byte length.
        declared_bytes: usize,
        /// Inclusive minimum presence nonce byte length (`32`).
        min_bytes: usize,
        /// Inclusive maximum presence nonce byte length (`64`).
        max_bytes: usize,
    },
    /// Upstream [`ipc_port::declaration`] error propagated unchanged via `std::error::Error::source`.
    IpcDeclaration(IpcDeclarationError),
    /// Upstream [`entropy_port::declaration`] error propagated unchanged via `std::error::Error::source`.
    EntropyDeclaration(EntropyDeclarationError),
}
