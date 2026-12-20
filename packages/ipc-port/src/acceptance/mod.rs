//! IPC frame-bound, principal-capability, and presence-confirmation form acceptance function for pre-run fold and receipt checking over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This folder owns `ipc-port`'s pure, synchronous, deterministic form-acceptance entrypoint (`accept_ipc_forms`) invoked both during pre-run DAG fold admission (`IC-05`) and on runtime adapter or substitute receipt strictly before decoding untrusted boundary bytes or consuming single-use wrappers (`XA-01`, `XA-02`, `XA-09`).
//! Rationale: keeping pre-run and pre-decode form acceptance in a side-effect-free function returning `IpcCompositionRefusal` directly (with no per-function return wrapper and no dependency on `ipc-port`'s runtime family error) keeps pre-run composition refusals structurally distinct from runtime `ValueRefusal` outcomes while letting adapters and contract runners evaluate the identical slot-form, authority-tier, `XA-02` interactive presence-confirmation, and outbound ceiling rules prior to `decode_receipt`.
//! Given the selected `IpcIdentifier`, the member's static `IpcMemberDeclaration`, and the stage's `IpcPlanParameters` from [`crate::declaration`], together with the received or declared input slot descriptors (`InboundFrame`, `CallerPrincipal`, optional `PresenceNonce`, and optional `PresenceReceipt`), `accept_ipc_forms` verifies member-selection identity, plan-to-declaration operation and frame-bound admission, and memory-only `SecretFormDescriptor` control-token classification from [`boundary_wrappers::secret_wrapper`].
//! It then enforces `PrincipalIdFormDescriptor` alignment across `Base` (`EvmBytes20`) and `Chain_PQ` (`ProtocolBytes64`) principals from [`protocol_products::deployment_identity`], single-use `PublicSingleUseMaterialKind::PresenceConfirmationNonce` form derivation from [`boundary_wrappers::single_use_wrapper`], `CORRELATION_ID_BYTE_LENGTH` and `IdempotencyScopeKind` mutation-key policy from [`boundary_wrappers::idempotency_primitives`], all `IpcCrossSlotRelation` invariants, all active `IpcSlotInheritanceRule` entries, and unique ceiling-bounded `OutboundFrame` form resolution.
//!
//! Requirements:
//! - `IC-05`
//! - `XA-01`
//! - `XA-02`
//! - `XA-09`
//!
//! Architectural surface and owned types:
//! - Collaborator, parameter, payload, and computed-form records (zero `Default` implementations in production code):
//!   - `IpcAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; unit struct `pub struct IpcAcceptanceDeps;`) — fieldless collaborator handle satisfying the standalone signature without carrying unused port handles, because form acceptance is pure over declarations, plan parameters, and form descriptors alone.
//!   - `IpcAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub selected_member: IpcIdentifier`, `pub declaration: IpcMemberDeclaration`, and `pub plan_params: IpcPlanParameters`.
//!   - `IpcAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding per-slot input form descriptors: `pub inbound_frame_form: IpcFrameEnvelopeFormDescriptor` (`IpcSlotIdentifier::InboundFrame`), `pub caller_principal_form: IpcControlPrincipalFormDescriptor` (`IpcSlotIdentifier::CallerPrincipal`), `pub presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>` (`IpcSlotIdentifier::PresenceNonce`), and `pub presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>` (`IpcSlotIdentifier::PresenceReceipt`).
//!   - `IpcAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding:
//!     - `pub selected_member: IpcIdentifier` and `pub accepted_frame_bound: IpcFrameBoundFormDescriptor`;
//!     - `pub accepted_inbound_frame_form: IpcFrameEnvelopeFormDescriptor` and `pub accepted_caller_principal_form: IpcControlPrincipalFormDescriptor` ready for `decode_receipt`;
//!     - `pub accepted_principal_id_form: Option<PrincipalIdFormDescriptor>` from [`protocol_products::deployment_identity`] (`None` for `PackageCallerOnly`, `Some(principal_form)` for `ControlPrincipalPeerCreds` and `ControlPrincipalTokenFile`) and `pub accepted_token_secret_form: Option<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`] (`Some` with `SecretCustodyClass::MemoryOnly` and `SecretMaterialKind::VerificationSecret` solely for `ControlPrincipalTokenFile`);
//!     - `pub accepted_presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>`, `pub accepted_presence_nonce_single_use_form: Option<SingleUseFormDescriptor>` from [`boundary_wrappers::single_use_wrapper`] (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }` for single-consumer DAG fold tracking and pre-effect move recovery), `pub accepted_presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>`, and `pub accepted_presence_surface: Option<IpcPresenceConfirmationSurface>`;
//!     - `pub emitted_outbound_frame_form: IpcFrameEnvelopeFormDescriptor` — the uniquely resolved `IpcSlotIdentifier::OutboundFrame` descriptor for downstream DAG fold propagation and outbound response framing;
//!     - `pub admitted_operations: BTreeSet<IpcOperationIdentifier>` — the non-empty subset of `plan_params.allowed_operations()` compatible with the inbound frame's authority tier and mutation-key policy and supported by `declaration.supported_operations()`;
//!     - `pub required_correlation_id_byte_length: usize` (`CORRELATION_ID_BYTE_LENGTH`) and `pub admitted_idempotency_scopes: BTreeSet<IdempotencyScopeKind>` from [`boundary_wrappers::idempotency_primitives`] (all `IdempotencyScopeKind::ALL` variants when `inbound_frame_form.requires_idempotency_key()` is `true`, empty `BTreeSet` when `false`);
//!     - `pub verified_cross_slot_relations: BTreeSet<IpcCrossSlotRelation>`, `pub verified_inheritance_rules: BTreeSet<IpcSlotInheritanceRule>`, and `pub countered_threats: BTreeSet<IpcSupplyChainThreatKind>`.
//! - Distinct pre-run and pre-decode composition-refusal error `IpcCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, separate from `ipc-port`'s runtime family error):
//!   - Member and plan-parameter admission against declaration: `MemberIdentifierMismatch { selected_member: IpcIdentifier, declared_member: IpcIdentifier }`, `UnsupportedPlanOperation { member_id: IpcIdentifier, operation: IpcOperationIdentifier }`, and `UnacceptedPlanFrameBound { frame_bound: IpcFrameBoundFormDescriptor }`.
//!   - Upstream descriptor conformance and `InboundFrame` / `CallerPrincipal` slot checks: `Declaration(IpcDeclarationError)` (carrying `IpcDeclarationError` intact via `std::error::Error::source`), `InboundSlotDirectionMismatch { actual_direction: IpcFrameDirection }`, `InboundFrameBoundMismatch { expected_frame_bound: IpcFrameBoundFormDescriptor, actual_frame_bound: IpcFrameBoundFormDescriptor }`, `UnacceptedCallerPrincipalForm { principal_form: IpcControlPrincipalFormDescriptor }`, `InboundTierExceedsCallerPrincipal { inbound_tier: IpcCallerAuthorityTier, caller_max_tier: IpcCallerAuthorityTier, auth_mechanism: IpcPrincipalAuthMechanism }`, `InboundTierExceedsPlanCeiling { inbound_tier: IpcCallerAuthorityTier, plan_max_tier: IpcCallerAuthorityTier }`, and `NoPlanOperationMatchesInboundForm { authority_tier: IpcCallerAuthorityTier, requires_idempotency_key: bool }`.
//!   - Interactive `XA-02` local-presence slot, surface, TTL, and principal-form checks: `UnexpectedPresenceSlotForTier { slot: IpcSlotIdentifier, authority_tier: IpcCallerAuthorityTier }`, `MissingPresenceSlotForEscalation { missing_slot: IpcSlotIdentifier }`, `UnacceptedPresenceNonceForm { nonce_form: IpcPresenceNonceFormDescriptor }`, `UnacceptedPresenceReceiptForm { receipt_form: IpcPresenceReceiptFormDescriptor }`, `PresenceSurfaceDisagreement { nonce_surface: IpcPresenceConfirmationSurface, receipt_surface: IpcPresenceConfirmationSurface }`, `UnadmittedPresenceSurface { surface: IpcPresenceConfirmationSurface }`, `PresenceNonceTtlExceedsPlanLimit { nonce_max_ttl_millis: u64, plan_ttl_millis: u64 }`, and `PrincipalFormMismatch { slot: IpcSlotIdentifier, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`.
//!   - Slot-inheritance and `OutboundFrame` resolution checks: `IncompatibleSlotInheritanceRule { rule: IpcSlotInheritanceRule }`, `NoMatchingOutboundFrameForm { authority_tier: IpcCallerAuthorityTier, requires_idempotency_key: bool }`, `OutboundFrameExceedsDeclaredCeiling { candidate_frame_bound: IpcFrameBoundFormDescriptor, ceiling_frame_bound: IpcFrameBoundFormDescriptor }`, `UnsatisfiedSlotInheritanceRule { rule: IpcSlotInheritanceRule }`, and `AmbiguousOutboundFrameForm { candidate_count: usize }`.
//! - Named acceptance signature aliases and entrypoint (returning `IpcAcceptedForms` or `IpcCompositionRefusal` directly with zero per-function return wrapper structs):
//!   - `pub type IpcAcceptanceReturn = Result<IpcAcceptedForms, IpcCompositionRefusal>;`
//!   - `pub type AcceptIpcFormsFn = fn(&IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload) -> IpcAcceptanceReturn;`
//!   - `pub fn accept_ipc_forms(deps: &IpcAcceptanceDeps, params: IpcAcceptanceParams, payload: IpcAcceptancePayload) -> IpcAcceptanceReturn`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and standalone function mock in `mock.rs` (zero enum builders on `IpcCompositionRefusal`, zero `Default` bounds on generic parameters, and zero configuration wrappers or call recording on `mock_accept_ipc_forms`): `IpcAcceptanceDepsOverrides`, `build_ipc_acceptance_deps`, `IpcAcceptanceParamsOverrides`, `build_ipc_acceptance_params`, `IpcAcceptancePayloadOverrides`, `build_ipc_acceptance_payload`, `IpcAcceptedFormsOverrides`, `build_ipc_accepted_forms`, and `mock_accept_ipc_forms` (implementing `AcceptIpcFormsFn` and returning `Ok(build_ipc_accepted_forms(IpcAcceptedFormsOverrides::default()))`).
//!
//! Branches (`accept_ipc_forms`):
//! - `BRANCH-MEMBER-IDENTIFIER-MISMATCH`: Condition: `params.selected_member != params.declaration.member_id()`.
//!   Decision: compares the plan-selected `IpcIdentifier` against `params.declaration.member_id()` ahead of plan-bound or slot-form evaluation so a declaration belonging to another `ipc-port` adapter cannot be composed under the selected identifier (`IC-05`).
//!   Dependency: `IpcMemberDeclaration::member_id`.
//!   Outcome: returns `Err(IpcCompositionRefusal::MemberIdentifierMismatch { selected_member: params.selected_member, declared_member: params.declaration.member_id() })`.
//! - `BRANCH-UNSUPPORTED-PLAN-OPERATION`: Condition: `params.selected_member == params.declaration.member_id()` and `params.plan_params.allowed_operations()` contains at least one `IpcOperationIdentifier` absent from `params.declaration.supported_operations()`.
//!   Decision: iterates `params.plan_params.allowed_operations()` in deterministic ascending `BTreeSet` order and refuses at the lowest-ordered operation not declared in `params.declaration.supported_operations()` (`IC-05`, `XA-02`).
//!   Dependency: `IpcPlanParameters::allowed_operations` and `IpcMemberDeclaration::supported_operations`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnsupportedPlanOperation { member_id: params.selected_member, operation })`.
//! - `BRANCH-UNACCEPTED-PLAN-FRAME-BOUND`: Condition: member identity and all plan operations are supported, and `!params.declaration.accepted_frame_bounds().contains(&params.plan_params.frame_bound())`.
//!   Decision: verifies that the stage's configured pre-parse frame size and inbound queue-depth descriptor is an accepted member of `params.declaration.accepted_frame_bounds()` (`IC-05`, `XA-01`).
//!   Dependency: `IpcPlanParameters::frame_bound` and `IpcMemberDeclaration::accepted_frame_bounds`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnacceptedPlanFrameBound { frame_bound: params.plan_params.frame_bound() })`.
//! - `BRANCH-INVALID-INPUT-FORM-DESCRIPTOR`: Condition: member identity, plan operations, and plan frame bound are admitted, and validating the input slot descriptors in slot order (`payload.inbound_frame_form.validate()`, `payload.caller_principal_form.validate()`, and `nonce_form.validate()` when `payload.presence_nonce_form` is `Some(nonce_form)`) yields `Err(declaration_error)` (including out-of-range pre-parse frame bounds, `AnyLocalCaller` envelopes requesting idempotency keys, `ControlPrincipalTokenFile` forms carrying non-`VerificationSecret` or out-of-range `SecretFormDescriptor` tokens, or out-of-range `XA-02` nonce byte lengths or TTLs).
//!   Decision: runs each input form descriptor's `.validate()` check prior to cross-slot comparison and surfaces any `IpcDeclarationError` unchanged (`XA-01`, `XA-02`).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::validate`, `IpcControlPrincipalFormDescriptor::validate`, and `IpcPresenceNonceFormDescriptor::validate`.
//!   Outcome: returns `Err(IpcCompositionRefusal::Declaration(declaration_error))`.
//! - `BRANCH-INBOUND-SLOT-DIRECTION-MISMATCH`: Condition: input descriptors pass `.validate()` and `payload.inbound_frame_form.direction() != IpcFrameDirection::Inbound`.
//!   Decision: refuses an `IpcFrameDirection::Outbound` descriptor presented in the `IpcSlotIdentifier::InboundFrame` slot (`XA-01`).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::direction`.
//!   Outcome: returns `Err(IpcCompositionRefusal::InboundSlotDirectionMismatch { actual_direction: payload.inbound_frame_form.direction() })`.
//! - `BRANCH-INBOUND-FRAME-BOUND-MISMATCH`: Condition: `payload.inbound_frame_form` is valid and `Inbound`, and `payload.inbound_frame_form.frame_bound() != params.plan_params.frame_bound()`.
//!   Decision: requires exact equality between `payload.inbound_frame_form.frame_bound()` and `params.plan_params.frame_bound()` (rationale: `IpcFrameEnvelopeProduct::decode_receipt` requires exact `IpcFrameEnvelopeFormDescriptor` equality, preventing untrusted frames carrying looser or mismatched pre-parse bounds from reaching receipt decoding; `XA-01`, `IC-05`).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::frame_bound` and `IpcPlanParameters::frame_bound`.
//!   Outcome: returns `Err(IpcCompositionRefusal::InboundFrameBoundMismatch { expected_frame_bound: params.plan_params.frame_bound(), actual_frame_bound: payload.inbound_frame_form.frame_bound() })`.
//! - `BRANCH-UNACCEPTED-CALLER-PRINCIPAL-FORM`: Condition: `InboundFrame` direction and frame bound conform, and `!params.declaration.accepted_principal_forms().contains(&payload.caller_principal_form)`.
//!   Decision: verifies membership of `payload.caller_principal_form` in `params.declaration.accepted_principal_forms()` (`IC-05`, `XA-02`).
//!   Dependency: `IpcMemberDeclaration::accepted_principal_forms`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnacceptedCallerPrincipalForm { principal_form: payload.caller_principal_form })`.
//! - `BRANCH-INBOUND-TIER-EXCEEDS-CALLER-PRINCIPAL`: Condition: `payload.caller_principal_form` is accepted by `declaration`, and either `!payload.caller_principal_form.max_authority_tier().satisfies_required_tier(payload.inbound_frame_form.authority_tier())` or `!payload.caller_principal_form.auth_mechanism().admits_authority_tier(payload.inbound_frame_form.authority_tier())`.
//!   Decision: enforces `IpcCrossSlotRelation::InboundFrameTierBoundedByCallerPrincipal` so `PackageCallerOnly` callers cannot invoke control-principal frames and non-escalating control-principal descriptors cannot invoke local-presence frames (`XA-02`, `XA-09`).
//!   Dependency: `IpcControlPrincipalFormDescriptor::max_authority_tier`, `IpcControlPrincipalFormDescriptor::auth_mechanism`, `IpcCallerAuthorityTier::satisfies_required_tier`, and `IpcPrincipalAuthMechanism::admits_authority_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::InboundTierExceedsCallerPrincipal { inbound_tier: payload.inbound_frame_form.authority_tier(), caller_max_tier: payload.caller_principal_form.max_authority_tier(), auth_mechanism: payload.caller_principal_form.auth_mechanism() })`.
//! - `BRANCH-INBOUND-TIER-EXCEEDS-PLAN-AUTHORITY`: Condition: `payload.caller_principal_form` satisfies `payload.inbound_frame_form.authority_tier()`, and `!params.plan_params.max_caller_authority_tier().satisfies_required_tier(payload.inbound_frame_form.authority_tier())`.
//!   Decision: enforces handle-level least authority (`XA-02`, `XA-09`; rationale: even when a same-user process such as a project lifecycle script connects with valid OS peer credentials, a package-scoped handle configured with `max_caller_authority_tier == AnyLocalCaller` refuses control and presence-escalated frames prior to decoding).
//!   Dependency: `IpcPlanParameters::max_caller_authority_tier` and `IpcCallerAuthorityTier::satisfies_required_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::InboundTierExceedsPlanCeiling { inbound_tier: payload.inbound_frame_form.authority_tier(), plan_max_tier: params.plan_params.max_caller_authority_tier() })`.
//! - `BRANCH-NO-ADMITTED-OPERATION-FOR-INBOUND-FORM`: Condition: `payload.inbound_frame_form.authority_tier()` satisfies both caller-principal and plan ceilings, and filtering `params.plan_params.allowed_operations()` to operations `op` where `inbound_tier.satisfies_required_tier(op.required_authority_tier()) && op.is_mutating() == payload.inbound_frame_form.requires_idempotency_key() && (inbound_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence) == op.requires_local_presence()` produces an empty `BTreeSet`.
//!   Decision: refuses inbound frame descriptors whose authority tier or `requires_idempotency_key` mutation flag matches zero operations granted to the handle (`XA-02`).
//!   Dependency: `IpcPlanParameters::allowed_operations`, `IpcOperationIdentifier::required_authority_tier`, `IpcOperationIdentifier::is_mutating`, `IpcOperationIdentifier::requires_local_presence`, and `IpcCallerAuthorityTier::satisfies_required_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::NoPlanOperationMatchesInboundForm { authority_tier: payload.inbound_frame_form.authority_tier(), requires_idempotency_key: payload.inbound_frame_form.requires_idempotency_key() })`.
//! - `BRANCH-UNEXPECTED-PRESENCE-SLOTS-WITHOUT-ESCALATION`: Condition: `admitted_operations` is non-empty, `payload.inbound_frame_form.authority_tier() != IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, and `payload.presence_nonce_form.is_some() || payload.presence_receipt_form.is_some()`.
//!   Decision: refuses unexpected `PresenceNonce` or `PresenceReceipt` slot forms on non-presence operations (rationale: `XA-02` confirmation artifacts bind exclusively to `requires_local_presence()` operations, and accepting a `SingleUsePresenceNonce` on an unescalated call would leave single-use confirmation material unverified or discarded; inspects `PresenceNonce` ahead of `PresenceReceipt` for deterministic refusal attribution).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::authority_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnexpectedPresenceSlotForTier { slot, authority_tier: payload.inbound_frame_form.authority_tier() })` naming `IpcSlotIdentifier::PresenceNonce` when `payload.presence_nonce_form.is_some()` and `IpcSlotIdentifier::PresenceReceipt` otherwise.
//! - `BRANCH-MISSING-PRESENCE-SLOTS-FOR-ESCALATION`: Condition: `admitted_operations` is non-empty, `payload.inbound_frame_form.authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, and either `payload.presence_nonce_form.is_none()` or `payload.presence_receipt_form.is_none()`.
//!   Decision: enforces `IpcCrossSlotRelation::PresenceRequiredFrameRequiresNonceAndReceipt` requiring both a daemon-issued single-use `PresenceNonce` and a daemon-confirmed `PresenceReceipt` on every `ControlPrincipalWithLocalPresence` call (`XA-02`, `XA-09`), reporting `IpcSlotIdentifier::PresenceNonce` ahead of `IpcSlotIdentifier::PresenceReceipt` when missing.
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::authority_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::MissingPresenceSlotForEscalation { missing_slot })`.
//! - `BRANCH-UNACCEPTED-PRESENCE-NONCE-FORM`: Condition: `payload.inbound_frame_form.authority_tier() == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, both `presence_nonce_form` (`Some(nonce_form)`) and `presence_receipt_form` (`Some(receipt_form)`) are present, and `!params.declaration.accepted_presence_nonce_forms().contains(&nonce_form)`.
//!   Decision: checks membership of `nonce_form` in `params.declaration.accepted_presence_nonce_forms()` (`IC-05`, `XA-02`).
//!   Dependency: `IpcMemberDeclaration::accepted_presence_nonce_forms`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnacceptedPresenceNonceForm { nonce_form })`.
//! - `BRANCH-UNACCEPTED-PRESENCE-RECEIPT-FORM`: Condition: `nonce_form` is accepted by `params.declaration.accepted_presence_nonce_forms()`, and `!params.declaration.accepted_presence_receipt_forms().contains(&receipt_form)`.
//!   Decision: checks membership of `receipt_form` in `params.declaration.accepted_presence_receipt_forms()` (`IC-05`, `XA-02`).
//!   Dependency: `IpcMemberDeclaration::accepted_presence_receipt_forms`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnacceptedPresenceReceiptForm { receipt_form })`.
//! - `BRANCH-PRESENCE-SURFACE-DISAGREEMENT`: Condition: `nonce_form` (`IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce { allowed_surface, .. }`) and `receipt_form` are both accepted by `declaration`, and `allowed_surface != receipt_form.confirmation_surface()`.
//!   Decision: requires identical daemon-owned interactive confirmation surfaces (`DaemonDesktopDialog` or `PlatformNativePrompt`) across the pending `PresenceNonce` and confirmed `PresenceReceipt` (`XA-02`, `XA-09`).
//!   Dependency: `IpcPresenceReceiptFormDescriptor::confirmation_surface`.
//!   Outcome: returns `Err(IpcCompositionRefusal::PresenceSurfaceDisagreement { nonce_surface: allowed_surface, receipt_surface: receipt_form.confirmation_surface() })`.
//! - `BRANCH-UNADMITTED-PRESENCE-SURFACE`: Condition: `nonce_form` and `receipt_form` agree on `surface`, and `!params.plan_params.required_presence_surfaces().contains(&surface)`.
//!   Decision: verifies that the shared daemon-owned confirmation surface is admitted by `params.plan_params.required_presence_surfaces()` (`IC-05`, `XA-02`).
//!   Dependency: `IpcPlanParameters::required_presence_surfaces`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnadmittedPresenceSurface { surface })`.
//! - `BRANCH-PRESENCE-TTL-EXCEEDS-PLAN`: Condition: confirmation surfaces agree and are admitted by `plan_params`, and `params.plan_params.presence_ttl_millis()` holds `Some(plan_ttl_millis)` with `nonce_form`'s `max_ttl_millis > plan_ttl_millis`.
//!   Decision: refuses pending `XA-02` confirmation nonce descriptors whose `max_ttl_millis` exceeds the stage plan's configured `presence_ttl_millis` ceiling (`XA-02`, `XA-09`).
//!   Dependency: `IpcPlanParameters::presence_ttl_millis`.
//!   Outcome: returns `Err(IpcCompositionRefusal::PresenceNonceTtlExceedsPlanLimit { nonce_max_ttl_millis: max_ttl_millis, plan_ttl_millis })`.
//! - `BRANCH-PRESENCE-PRINCIPAL-FORM-MISMATCH`: Condition: presence forms, surfaces, and TTL conform, `payload.caller_principal_form.principal_form()` yields `Some(caller_principal_id_form)` (`PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]), and either `nonce_form`'s `principal_form != caller_principal_id_form` or `receipt_form.principal_form() != caller_principal_id_form`.
//!   Decision: enforces `IpcCrossSlotRelation::PresenceReceiptMatchesCallerPrincipalForm` across `CallerPrincipal`, `PresenceNonce`, and `PresenceReceipt` (inspecting `PresenceNonce` ahead of `PresenceReceipt`) so `Base` (`EvmBytes20`) and `Chain_PQ` (`ProtocolBytes64`) principal forms cannot cross-bind (`IC-05`, `XA-02`, `XA-09`).
//!   Dependency: `IpcControlPrincipalFormDescriptor::principal_form` and `IpcPresenceReceiptFormDescriptor::principal_form`.
//!   Outcome: returns `Err(IpcCompositionRefusal::PrincipalFormMismatch { slot, expected_principal_form: caller_principal_id_form, actual_principal_form })`.
//! - `BRANCH-INCOMPATIBLE-INHERITANCE-RULE`: Condition: slot and cross-slot presence checks pass, and `params.declaration.output_inheritance_rules()` contains an `IpcSlotInheritanceRule` outside the closed valid slot-property pairings (`FrameSizeBound` solely on `OutboundFrame <- InboundFrame`; `CallerAuthorityTier` solely on `OutboundFrame <- InboundFrame | CallerPrincipal`; `PrincipalIdentityForm` solely on `PresenceReceipt <- CallerPrincipal | PresenceNonce`; `PresenceConfirmationSurface` solely on `PresenceReceipt <- PresenceNonce`; `CorrelationIdentity` solely on `OutboundFrame <- InboundFrame`, `OutboundFrame <- PresenceNonce` when `presence_nonce_form.is_some()`, `OutboundFrame <- PresenceReceipt` when `presence_receipt_form.is_some()`, or `PresenceReceipt <- InboundFrame | PresenceNonce`).
//!   Decision: inspects `params.declaration.output_inheritance_rules()` in deterministic ascending `BTreeSet` order via exhaustive `match` over `IpcInheritedPropertyKind` and `IpcSlotIdentifier` and refuses at the lowest-ordered incompatible rule (`IC-05`).
//!   Dependency: `IpcMemberDeclaration::output_inheritance_rules`.
//!   Outcome: returns `Err(IpcCompositionRefusal::IncompatibleSlotInheritanceRule { rule })`.
//! - `BRANCH-NO-MATCHING-OUTBOUND-FRAME-FORM`: Condition: inheritance rules are structurally compatible, and zero descriptors in `params.declaration.emitted_outbound_frame_forms()` satisfy `direction() == IpcFrameDirection::Outbound`, `authority_tier() == payload.inbound_frame_form.authority_tier()`, and `requires_idempotency_key() == payload.inbound_frame_form.requires_idempotency_key()`.
//!   Decision: filters `params.declaration.emitted_outbound_frame_forms()` to outbound envelope descriptors matching the inbound frame's authority tier and idempotency-key policy (`IC-05`).
//!   Dependency: `IpcMemberDeclaration::emitted_outbound_frame_forms`, `IpcFrameEnvelopeFormDescriptor::direction`, `IpcFrameEnvelopeFormDescriptor::authority_tier`, and `IpcFrameEnvelopeFormDescriptor::requires_idempotency_key`.
//!   Outcome: returns `Err(IpcCompositionRefusal::NoMatchingOutboundFrameForm { authority_tier: payload.inbound_frame_form.authority_tier(), requires_idempotency_key: payload.inbound_frame_form.requires_idempotency_key() })`.
//! - `BRANCH-OUTBOUND-FRAME-EXCEEDS-DECLARED-CEILING`: Condition: at least one tier- and idempotency-matching outbound candidate exists in `params.declaration.emitted_outbound_frame_forms()`, and every such candidate violates `IpcCrossSlotRelation::OutboundFrameBoundedByDeclaredCeiling` against `plan_bound = params.plan_params.frame_bound()` (`candidate_bound.max_inbound_frame_bytes > plan_bound.max_inbound_frame_bytes || candidate_bound.max_outbound_frame_bytes > plan_bound.max_outbound_frame_bytes || candidate_bound.max_inbound_queue_depth > plan_bound.max_inbound_queue_depth`).
//!   Decision: enforces `IpcCrossSlotRelation::OutboundFrameBoundedByDeclaredCeiling` across all tier- and idempotency-matching outbound candidates and reports the lowest-ordered offending candidate's `frame_bound` (`IC-05`, `XA-01`).
//!   Dependency: `IpcFrameEnvelopeFormDescriptor::frame_bound` and `IpcPlanParameters::frame_bound`.
//!   Outcome: returns `Err(IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling { candidate_frame_bound, ceiling_frame_bound: params.plan_params.frame_bound() })`.
//! - `BRANCH-UNSATISFIED-OUTBOUND-INHERITANCE-RULE`: Condition: at least one ceiling-bounded outbound candidate exists, and applying active `IpcSlotIdentifier::OutboundFrame` inheritance rules from `params.declaration.output_inheritance_rules()` in ascending `BTreeSet` order (`FrameSizeBound` requiring `candidate.frame_bound() == payload.inbound_frame_form.frame_bound()`, `CallerAuthorityTier` from `InboundFrame` requiring `candidate.authority_tier() == payload.inbound_frame_form.authority_tier()`, and `CallerAuthorityTier` from `CallerPrincipal` requiring `payload.caller_principal_form.max_authority_tier().satisfies_required_tier(candidate.authority_tier())`) leaves zero remaining candidates.
//!   Decision: refuses at the lowest-ordered active `IpcSlotInheritanceRule` that eliminates all remaining ceiling-bounded outbound candidates (`IC-05`).
//!   Dependency: `IpcMemberDeclaration::output_inheritance_rules`, `IpcFrameEnvelopeFormDescriptor::frame_bound`, `IpcFrameEnvelopeFormDescriptor::authority_tier`, and `IpcCallerAuthorityTier::satisfies_required_tier`.
//!   Outcome: returns `Err(IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule { rule })`.
//! - `BRANCH-AMBIGUOUS-OUTBOUND-FRAME-FORM`: Condition: more than one distinct `IpcFrameEnvelopeFormDescriptor` in `params.declaration.emitted_outbound_frame_forms()` remains after tier, idempotency-key, ceiling, and inheritance filtering.
//!   Decision: refuses non-unique output-form emission fail-closed (rationale: stage output forms must be uniquely determined by declarations, plan parameters, and input forms without choosing an unconfigured fallback; `IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IpcCompositionRefusal::AmbiguousOutboundFrameForm { candidate_count })`.
//! - `BRANCH-ACCEPT-NON-PRESENCE-SUCCESS`: Condition: `payload.inbound_frame_form.authority_tier()` is `AnyLocalCaller` or `ControlPrincipal`, `payload.presence_nonce_form` and `payload.presence_receipt_form` are both `None`, member selection, plan operations, frame bounds, `caller_principal_form`, authority ceilings, and inheritance rules conform, and a single `emitted_outbound_frame_form` is resolved.
//!   Decision: extracts `accepted_principal_id_form` (`Option<PrincipalIdFormDescriptor>` from [`protocol_products::deployment_identity`]) and `accepted_token_secret_form` (`Option<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`], confirming `SecretCustodyClass::MemoryOnly` and `SecretMaterialKind::VerificationSecret` when `Some`), populates `required_correlation_id_byte_length` with `CORRELATION_ID_BYTE_LENGTH` and `admitted_idempotency_scopes` from [`boundary_wrappers::idempotency_primitives`] (`IdempotencyScopeKind::ALL` when `requires_idempotency_key` is `true`, empty `BTreeSet` when `false`), collects active `OutboundFrame` `verified_inheritance_rules`, and records `verified_cross_slot_relations` and `countered_threats` (`IC-05`, `XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `IpcControlPrincipalFormDescriptor::principal_form`, `IpcControlPrincipalFormDescriptor::token_secret_form`, `SecretFormDescriptor::custody_class`, `SecretFormDescriptor::material_kind`, and `IpcFrameEnvelopeFormDescriptor::requires_idempotency_key`.
//!   Outcome: returns `Ok(IpcAcceptedForms)` with `accepted_presence_nonce_form == None`, `accepted_presence_nonce_single_use_form == None`, `accepted_presence_receipt_form == None`, `accepted_presence_surface == None`, and the unique `emitted_outbound_frame_form`.
//! - `BRANCH-ACCEPT-WITH-LOCAL-PRESENCE-SUCCESS`: Condition: `payload.inbound_frame_form.authority_tier()` is `ControlPrincipalWithLocalPresence` (`requires_idempotency_key() == true`), `payload.presence_nonce_form` (`Some(nonce_form)`) and `payload.presence_receipt_form` (`Some(receipt_form)`) are both accepted by `declaration`, share an interactive surface admitted by `plan_params.required_presence_surfaces()`, satisfy `nonce_form`'s `max_ttl_millis <= plan_ttl_millis`, match `caller_principal_form`'s `PrincipalIdFormDescriptor`, and resolve a single `emitted_outbound_frame_form`.
//!   Decision: derives `SingleUseFormDescriptor` via `nonce_form.single_use_form_descriptor()` (confirming `SingleUseScope::Unscoped`, `SingleUsePayloadKind::Public`, and `Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)` from [`boundary_wrappers::single_use_wrapper`], surfacing any `IpcDeclarationError` via `IpcCompositionRefusal::Declaration`), populates `admitted_idempotency_scopes` with all `IdempotencyScopeKind::ALL` variants alongside `CORRELATION_ID_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`], collects all active `OutboundFrame` and `PresenceReceipt` `verified_inheritance_rules`, and records `verified_cross_slot_relations` and `countered_threats` (`IC-05`, `XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `IpcPresenceNonceFormDescriptor::single_use_form_descriptor`, `SingleUseFormDescriptor::scope`, `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::public_material_kind`, `IpcControlPrincipalFormDescriptor::principal_form`, `IpcControlPrincipalFormDescriptor::token_secret_form`, and `IpcPresenceReceiptFormDescriptor::confirmation_surface`.
//!   Outcome: returns `Ok(IpcAcceptedForms)` carrying `Some(nonce_form)`, `Some(SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. })`, `Some(receipt_form)`, `Some(surface)`, `Some(principal_id_form)`, and the unique `emitted_outbound_frame_form`.
//!
//! Branches (`IpcCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any closed `IpcCompositionRefusal` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary using canonical `.name()` spellings and numeric bounds alone (never raw secret bytes or untrusted payload text), while `source` returns `Some(inner)` for `IpcCompositionRefusal::Declaration(inner)` and `None` for all direct composition-refusal variants.
//!   Dependency: closed-set `.name()` methods from [`crate::declaration`], `IpcDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns `Option<&(dyn std::error::Error + 'static)>`.

mod checks;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_outbound_and_success;
#[cfg(test)]
mod test_presence_and_outbound;
#[cfg(test)]
mod test_refusal_fmt;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUsePayloadKind, SingleUseScope,
};

use crate::declaration::{IpcDeclarationError, IpcSlotIdentifier};

use self::checks::{
    check_inbound_and_caller, check_inheritance_rules, check_member_and_plan, check_presence_slots,
    resolve_outbound_frame_form, validate_input_descriptors,
};

/// Pure, synchronous, deterministic `ipc-port` form-acceptance function evaluated during pre-run DAG fold admission (`IC-05`) and on runtime receipt strictly prior to decoding untrusted boundary bytes or consuming single-use wrappers (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-ACCEPT-NON-PRESENCE-SUCCESS, BRANCH-ACCEPT-WITH-LOCAL-PRESENCE-SUCCESS
/// // Contract: accept_ipc_forms admits conforming non-presence and local-presence slot descriptors and resolves the unique outbound frame form.
/// // Arrange: a validated UnixSocket member declaration and plan parameters paired with one AnyLocalCaller read-only payload and one ControlPrincipalWithLocalPresence payload.
/// // Act: call accept_ipc_forms for both payloads.
/// // Assert: non-presence returns None presence fields and empty idempotency scopes; local-presence returns PublicUnscoped PresenceConfirmationNonce SingleUseFormDescriptor and all IdempotencyScopeKind variants.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use ipc_port::acceptance::{
///     IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcCompositionRefusal,
///     accept_ipc_forms,
/// };
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
///     IpcEndpointLabel, IpcEndpointLabelConstructorParams, IpcFrameBoundFormDescriptor,
///     IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcInheritedPropertyKind,
///     IpcMemberDeclaration, IpcMemberDeclarationConstructorParams, IpcOperationIdentifier,
///     IpcPlanParameters, IpcPlanParametersConstructorParams, IpcPresenceConfirmationSurface,
///     IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier,
///     IpcSlotInheritanceRule, IpcSupplyChainThreatKind,
/// };
///
/// // Arrange
/// let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: 65_536,
///     max_outbound_frame_bytes: 65_536,
///     max_inbound_queue_depth: 64,
/// };
/// let peer_principal = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     allows_local_presence_escalation: true,
/// };
/// let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
///     nonce_byte_length: 32,
///     max_ttl_millis: 30_000,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// };
/// let receipt_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// };
/// let pkg_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Outbound,
///     frame_bound: bound,
///     authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///     requires_idempotency_key: false,
/// };
/// let presence_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Outbound,
///     frame_bound: bound,
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///     requires_idempotency_key: true,
/// };
/// let declaration = IpcMemberDeclaration::try_new(IpcMemberDeclarationConstructorParams {
///     member_id: IpcIdentifier::UnixSocket,
///     accepted_frame_bounds: BTreeSet::from([bound]),
///     accepted_principal_forms: BTreeSet::from([
///         IpcControlPrincipalFormDescriptor::PackageCallerOnly,
///         peer_principal,
///         IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
///             principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             token_secret_form: SecretFormDescriptor::VerificationSecret {
///                 declared_byte_length: 32,
///             },
///             allows_local_presence_escalation: true,
///         },
///     ]),
///     accepted_presence_nonce_forms: BTreeSet::from([nonce_form]),
///     accepted_presence_receipt_forms: BTreeSet::from([receipt_form]),
///     emitted_outbound_frame_forms: BTreeSet::from([pkg_outbound, presence_outbound]),
///     supported_operations: BTreeSet::from(IpcOperationIdentifier::ALL),
///     required_cross_slot_relations: BTreeSet::from(IpcCrossSlotRelation::ALL),
///     output_inheritance_rules: BTreeSet::from([
///         IpcSlotInheritanceRule {
///             output_slot: IpcSlotIdentifier::OutboundFrame,
///             source_slot: IpcSlotIdentifier::InboundFrame,
///             inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
///         },
///         IpcSlotInheritanceRule {
///             output_slot: IpcSlotIdentifier::PresenceReceipt,
///             source_slot: IpcSlotIdentifier::CallerPrincipal,
///             inherited_property: IpcInheritedPropertyKind::PrincipalIdentityForm,
///         },
///     ]),
///     countered_threats: BTreeSet::from(IpcSupplyChainThreatKind::ALL),
///     performs_irreversible_effect: false,
///     can_raise_runtime_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })
/// .map_err(IpcCompositionRefusal::Declaration)?;
/// let endpoint_label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
///     label: "chaintorrent.daemon-v1".to_owned(),
/// })
/// .map_err(IpcCompositionRefusal::Declaration)?;
/// let plan_params = IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
///     endpoint_label,
///     frame_bound: bound,
///     allowed_operations: BTreeSet::from([
///         IpcOperationIdentifier::PackageResolve,
///         IpcOperationIdentifier::IdentityCreate,
///     ]),
///     max_caller_authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///     required_presence_surfaces: BTreeSet::from([
///         IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///     ]),
///     presence_ttl_millis: Some(30_000),
///     request_deadline_millis: 5_000,
/// })
/// .map_err(IpcCompositionRefusal::Declaration)?;
/// let params = IpcAcceptanceParams {
///     selected_member: IpcIdentifier::UnixSocket,
///     declaration,
///     plan_params,
/// };
///
/// // Act
/// let pkg_accepted = accept_ipc_forms(
///     &IpcAcceptanceDeps,
///     params.clone(),
///     IpcAcceptancePayload {
///         inbound_frame_form: IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///             direction: IpcFrameDirection::Inbound,
///             frame_bound: bound,
///             authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///             requires_idempotency_key: false,
///         },
///         caller_principal_form: IpcControlPrincipalFormDescriptor::PackageCallerOnly,
///         presence_nonce_form: None,
///         presence_receipt_form: None,
///     },
/// )?;
/// let presence_accepted = accept_ipc_forms(
///     &IpcAcceptanceDeps,
///     params,
///     IpcAcceptancePayload {
///         inbound_frame_form: IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///             direction: IpcFrameDirection::Inbound,
///             frame_bound: bound,
///             authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///             requires_idempotency_key: true,
///         },
///         caller_principal_form: peer_principal,
///         presence_nonce_form: Some(nonce_form),
///         presence_receipt_form: Some(receipt_form),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(pkg_accepted.emitted_outbound_frame_form, pkg_outbound);
/// assert!(pkg_accepted.accepted_presence_nonce_form.is_none());
/// assert!(pkg_accepted.admitted_idempotency_scopes.is_empty());
/// assert_eq!(pkg_accepted.required_correlation_id_byte_length, CORRELATION_ID_BYTE_LENGTH);
/// assert_eq!(presence_accepted.emitted_outbound_frame_form, presence_outbound);
/// assert_eq!(
///     presence_accepted.accepted_presence_nonce_single_use_form,
///     Some(SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 105,
///     })
/// );
/// assert_eq!(
///     presence_accepted.admitted_idempotency_scopes,
///     BTreeSet::from(IdempotencyScopeKind::ALL)
/// );
/// Ok::<(), IpcCompositionRefusal>(())
/// ```
pub fn accept_ipc_forms(
    _deps: &IpcAcceptanceDeps,
    params: IpcAcceptanceParams,
    payload: IpcAcceptancePayload,
) -> IpcAcceptanceReturn {
    check_member_and_plan(&params)?;
    validate_input_descriptors(&payload)?;
    let admitted_operations = check_inbound_and_caller(&params, &payload)?;
    let accepted_presence = check_presence_slots(&params, &payload)?;
    check_inheritance_rules(&params, &payload)?;
    let emitted_outbound_frame_form = resolve_outbound_frame_form(&params, &payload)?;

    let accepted_principal_id_form = payload.caller_principal_form.principal_form();
    let accepted_token_secret_form = payload.caller_principal_form.token_secret_form();
    if let Some(token_form) = accepted_token_secret_form
        && (token_form.custody_class() != SecretCustodyClass::MemoryOnly
            || token_form.material_kind() != SecretMaterialKind::VerificationSecret)
    {
        return Err(IpcCompositionRefusal::Declaration(
            IpcDeclarationError::ControlTokenMaterialKindInvalid {
                actual_kind: token_form.material_kind(),
            },
        ));
    }

    let admitted_idempotency_scopes = if payload.inbound_frame_form.requires_idempotency_key() {
        BTreeSet::from(IdempotencyScopeKind::ALL)
    } else {
        BTreeSet::new()
    };

    let (
        accepted_presence_nonce_form,
        accepted_presence_nonce_single_use_form,
        accepted_presence_receipt_form,
        accepted_presence_surface,
        verified_inheritance_rules,
    ) = match accepted_presence {
        None => {
            let active_rules = params
                .declaration
                .output_inheritance_rules()
                .iter()
                .copied()
                .filter(|rule| rule.output_slot == IpcSlotIdentifier::OutboundFrame)
                .collect();
            (None, None, None, None, active_rules)
        }
        Some(presence) => {
            let single_use_form = presence
                .nonce_form
                .single_use_form_descriptor()
                .map_err(IpcCompositionRefusal::Declaration)?;
            if single_use_form.scope() != SingleUseScope::Unscoped
                || single_use_form.payload_kind() != SingleUsePayloadKind::Public
                || single_use_form.public_material_kind()
                    != Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
            {
                return Err(IpcCompositionRefusal::UnacceptedPresenceNonceForm {
                    nonce_form: presence.nonce_form,
                });
            }
            let active_rules = params
                .declaration
                .output_inheritance_rules()
                .iter()
                .copied()
                .filter(|rule| match rule.output_slot {
                    IpcSlotIdentifier::OutboundFrame | IpcSlotIdentifier::PresenceReceipt => true,
                    IpcSlotIdentifier::InboundFrame
                    | IpcSlotIdentifier::CallerPrincipal
                    | IpcSlotIdentifier::PresenceNonce => false,
                })
                .collect();
            (
                Some(presence.nonce_form),
                Some(single_use_form),
                Some(presence.receipt_form),
                Some(presence.surface),
                active_rules,
            )
        }
    };

    Ok(IpcAcceptedForms {
        selected_member: params.selected_member,
        accepted_frame_bound: params.plan_params.frame_bound(),
        accepted_inbound_frame_form: payload.inbound_frame_form,
        accepted_caller_principal_form: payload.caller_principal_form,
        accepted_principal_id_form,
        accepted_token_secret_form,
        accepted_presence_nonce_form,
        accepted_presence_nonce_single_use_form,
        accepted_presence_receipt_form,
        accepted_presence_surface,
        emitted_outbound_frame_form,
        admitted_operations,
        required_correlation_id_byte_length: CORRELATION_ID_BYTE_LENGTH,
        admitted_idempotency_scopes,
        verified_cross_slot_relations: params.declaration.required_cross_slot_relations().clone(),
        verified_inheritance_rules,
        countered_threats: params.declaration.countered_threats().clone(),
    })
}
