//! Thread-safe `WindowsFirewallError` confining Windows Defender Firewall COM/API handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use `FirewallPresenceNonce` values by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`firewall_port::declaration`], and [`firewall_port::error`].
//!
//! This adapter error folder owns the uniquely owned, thread-safe member error surface for `adapter-firewall-windows` (`WINDOWS_FIREWALL_IDENTIFIER`, i.e., `FirewallIdentifier::Windows` from [`crate::declaration`] and [`firewall_port::declaration`]), keeping all Windows Defender Firewall COM (`INetFwPolicy2` / `INetFwRules`) handles and raw OS error objects strictly private, carrying upstream `FirewallDeclarationError` and inner `IdempotencyStoreError` unchanged for `std::error::Error::source` downcasting, enforcing consent-preserving `SI-19` / `ST-06` / `XA-04@v2` recovery actions, and hoisting move-only unconsumed `FirewallPresenceNonce` values onto pointer-sized `FirewallError` via `into_firewall_error`.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across closed error enums and zero production `Default` implementations):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `wire_code` and `Ord` order, total nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admissions `try_from_wire_code(code: u8) -> <Identifier>AdmissionReturn` and `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, WindowsFirewallErrorConstructionError>`, delegated by `TryFrom<u8>` and `TryFrom<&str>`):
//!   - `WindowsFirewallErrorDomain` (`WindowsFirewallErrorDomainAdmissionReturn`; `Domain` `1_u8` `"domain"`, `FailureKind` `2_u8` `"failure_kind"`, `ComOperation` `3_u8` `"com_operation"`, `CauseKind` `4_u8` `"cause_kind"`) typing unknown-name and unknown-wire-code refusals without storing closed-set domain names as raw text.
//!   - `WindowsFirewallComOperation` (`WindowsFirewallComOperationAdmissionReturn`; `InitializePolicy2` `1_u8` `"initialize_policy2"`, `EnumerateRules` `2_u8` `"enumerate_rules"`, `AddRule` `3_u8` `"add_rule"`, `RemoveRule` `4_u8` `"remove_rule"`, `QueryRule` `5_u8` `"query_rule"`, `VerifyProfileState` `6_u8` `"verify_profile_state"`) classifying the Windows Defender Firewall COM/API call site without leaking vendor or OS handle types.
//!   - `WindowsFirewallFailureKind` (`WindowsFirewallFailureKindAdmissionReturn`; `ConsentDeniedByOperator` `1_u8` `"consent_denied_by_operator"`, `ElevationRequired` `2_u8` `"elevation_required"`, `ProfilePolicyDisabled` `3_u8` `"profile_policy_disabled"`, `RuleEnvelopeViolation` `4_u8` `"rule_envelope_violation"`, `ComServiceUnavailable` `5_u8` `"com_service_unavailable"`, `CallDeadlineElapsed` `6_u8` `"call_deadline_elapsed"`, `RuleStateDriftObserved` `7_u8` `"rule_state_drift_observed"`, `ComApiFault` `8_u8` `"com_api_fault"`):
//!     - Exposes `const fn default_recovery_action(self) -> FirewallRecoveryAction` mapping consent, elevation, profile-policy, and envelope refusals to `ReverifyConsentedRuleInput`, service-unavailability and pre-effect COM faults to `RetryPreEffectWithRecoveredInputs`, deadline lapses to `AwaitActiveLeaseOrReconcile`, and observed rule-state drift to `InspectSettledOutcomeOrCompensate` (`SI-19`, `ST-06`, `XA-04@v2`, never suggesting disabling host firewall protection or bypassing consent).
//!   - `WindowsFirewallErrorCauseKind` (`WindowsFirewallErrorCauseKindAdmissionReturn`; `LocalFailure` `1_u8` `"local_failure"`, `FirewallDeclaration` `2_u8` `"firewall_declaration"`, `IdempotencyStore` `3_u8` `"idempotency_store"`).
//! - Sanitized local Windows Defender Firewall failure detail (confining Win32/COM handles locally with zero raw OS pointers or secret bytes):
//!   - `WindowsFirewallComHresult` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private `raw_code: i32`), constructed via `WindowsFirewallComHresult::try_new(params: WindowsFirewallComHresultConstructorParams) -> WindowsFirewallComHresultReturn` (`WindowsFirewallComHresultConstructorParams { pub raw_code: i32 }`, `Result<WindowsFirewallComHresult, WindowsFirewallErrorConstructionError>`) enforcing `raw_code < 0` (the Win32 `FAILED(hr)` invariant so `S_OK` and non-negative status codes cannot masquerade as COM errors) and exposing `const fn raw_code(self) -> i32`.
//!   - `WindowsFirewallLocalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`; private `failure_kind: WindowsFirewallFailureKind`, `operation: FirewallOperationKind` from [`firewall_port::declaration`], `com_operation: Option<WindowsFirewallComOperation>`, `hresult: Option<WindowsFirewallComHresult>`, `rule_label: Option<FirewallRuleLabel>` from [`firewall_port::declaration`]):
//!     - Constructed via `WindowsFirewallLocalDetail::try_new(params: WindowsFirewallLocalDetailConstructorParams) -> WindowsFirewallLocalDetailReturn` (`Result<WindowsFirewallLocalDetail, WindowsFirewallErrorConstructionError>`) requiring `com_operation.is_some() && hresult.is_some()` whenever `failure_kind == WindowsFirewallFailureKind::ComApiFault` so COM API faults always record both call site and sanitized HRESULT.
//!     - Exposes `const fn failure_kind(&self) -> WindowsFirewallFailureKind`, `const fn operation(&self) -> FirewallOperationKind`, `const fn com_operation(&self) -> Option<WindowsFirewallComOperation>`, `const fn hresult(&self) -> Option<WindowsFirewallComHresult>`, and `rule_label(&self) -> Option<&FirewallRuleLabel>`.
//! - Closed member-error cause union `WindowsFirewallErrorCause` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`):
//!   - `LocalFailure(WindowsFirewallLocalDetail)` — sanitized local Windows Defender Firewall failure detail.
//!   - `FirewallDeclaration(FirewallDeclarationError)` — upstream [`firewall_port::declaration`] validation refusal preserved unchanged.
//!   - `IdempotencyStore(Box<IdempotencyStoreError>)` — inner [`idempotency_store_port::error`] family error (referencing [`idempotency_store_port::declaration`] operations and [`boundary_wrappers::idempotency_primitives`] settlement outcomes) boxed uniquely and preserved unchanged.
//!   - Exposes `const fn kind(&self) -> WindowsFirewallErrorCauseKind`, `local_detail(&self) -> Option<&WindowsFirewallLocalDetail>`, `firewall_declaration_error(&self) -> Option<&FirewallDeclarationError>`, and `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`.
//! - Move-only, uniquely owned, thread-safe member error `WindowsFirewallError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret or nonce bytes):
//!   - Private closed-sum `WindowsFirewallErrorState` boxed inside uniquely owned `Box<WindowsFirewallErrorState>` (`std::mem::size_of::<WindowsFirewallError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes so direct two-arm `Result<_, WindowsFirewallError>` returns satisfy `clippy::result_large_err` without per-function wrappers or lint allowances), partitioning valid states into a pre-effect arm (`FirewallPreEffectDisposition`, `WindowsFirewallErrorCause`, `Option<FirewallPresenceNonce>`) and a post-custody arm (`FirewallPostCustodyDisposition`, `WindowsFirewallErrorCause`, zero single-use presence slot).
//!   - Boundary and infallible single-struct constructors:
//!     - Fallible boundary constructor `WindowsFirewallError::try_new(params: WindowsFirewallErrorConstructorParams) -> WindowsFirewallErrorTryNewReturn` (`WindowsFirewallErrorConstructorParams { pub disposition: FirewallDisposition, pub cause: WindowsFirewallErrorCause, pub unconsumed_presence_nonce: Option<FirewallPresenceNonce> }`, `Result<WindowsFirewallError, WindowsFirewallErrorConstructionError>`).
//!     - Fallible store-lifting constructor `WindowsFirewallError::try_from_idempotency_store_error(params: WindowsFirewallIdempotencyStoreFailureParams) -> WindowsFirewallErrorTryNewReturn` (`WindowsFirewallIdempotencyStoreFailureParams { pub error: IdempotencyStoreError, pub unconsumed_presence_nonce: Option<FirewallPresenceNonce> }`) mapping inner `IdempotencyStoreDisposition` onto `FirewallDisposition` while refusing unconsumed presence on post-custody or `ReplayedFailure` store errors.
//!     - Infallible single-struct constructors with zero runtime checks:
//!       - `WindowsFirewallError::from_pre_effect_local(params: WindowsFirewallPreEffectLocalParams) -> Self` (`{ pub disposition: FirewallPreEffectDisposition, pub detail: WindowsFirewallLocalDetail, pub unconsumed_presence_nonce: Option<FirewallPresenceNonce> }`).
//!       - `WindowsFirewallError::from_post_custody_local(params: WindowsFirewallPostCustodyLocalParams) -> Self` (`{ pub disposition: FirewallPostCustodyDisposition, pub detail: WindowsFirewallLocalDetail }`).
//!       - `WindowsFirewallError::from_declaration_error(params: WindowsFirewallDeclarationFailureParams) -> Self` (`{ pub disposition: FirewallPreEffectDisposition, pub error: FirewallDeclarationError, pub unconsumed_presence_nonce: Option<FirewallPresenceNonce> }`).
//!       - `WindowsFirewallError::from_idempotency_store_without_presence(params: WindowsFirewallStoreOnlyFailureParams) -> Self` (`{ pub error: IdempotencyStoreError }`).
//!   - Platform, disposition, cause, recovery-action, and error-chain inspection:
//!     - Exposes `const fn target_platform(&self) -> FirewallIdentifier` (`WINDOWS_FIREWALL_IDENTIFIER`), `const fn disposition(&self) -> FirewallDisposition`, `const fn cause_kind(&self) -> WindowsFirewallErrorCauseKind`, `cause(&self) -> &WindowsFirewallErrorCause`, `local_detail(&self) -> Option<&WindowsFirewallLocalDetail>`, `firewall_declaration_error(&self) -> Option<&FirewallDeclarationError>`, `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `recovery_action(&self) -> FirewallRecoveryAction` (non-`const` because the `IdempotencyStore` arm inspects `IdempotencyStoreError::refusal_kind` and `IdempotencyStoreError::disposition`), and `std::error::Error::source(&self) -> FirewallStdErrorSourceBorrow<'_>`.
//!   - Non-consuming single-use `FirewallPresenceNonce` inspection, `KeyedDigest` fingerprinting, consuming by-value recovery, and family-error lifting:
//!     - Exposes `const fn has_unconsumed_presence_nonce(&self) -> bool`, `unconsumed_presence_nonce(&self) -> Option<&FirewallPresenceNonce>`, `unconsumed_presence_active_form(&self) -> Option<FirewallActivePresenceForm>`, `unconsumed_presence_slot_form(&self) -> Option<FirewallPresenceSlotFormDescriptor>`, `unconsumed_single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor>` (over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]), and `unconsumed_presence_keyed_digest(&self, params: FirewallUnconsumedDigestParams<'_>) -> FirewallUnconsumedDigestReturn` (producing `Option<KeyedDigest>` over [`boundary_wrappers::secret_wrapper`]).
//!     - Exposes consuming `into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce>`, consuming `split_unconsumed_presence_nonce(self) -> WindowsFirewallErrorSplit` (`WindowsFirewallErrorSplit { pub error_without_presence: WindowsFirewallError, pub unconsumed_presence_nonce: Option<FirewallPresenceNonce> }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, descriptor-only `Debug`, `PartialEq`, `Eq`), and consuming `into_firewall_error(self) -> FirewallError` lifting `WindowsFirewallError` into [`firewall_port::error`] with its unconsumed `FirewallPresenceNonce` hoisted onto `FirewallError` and the presence-free `WindowsFirewallError` preserved unchanged as the opaque `BoxedFirewallMemberError`.
//!   - Outer equality (`PartialEq`, `Eq`) on `WindowsFirewallError` and `WindowsFirewallErrorSplit`: compares `disposition`, `WindowsFirewallErrorCause`, and `unconsumed_presence_nonce` (constant-time `FirewallPresenceNonce::eq` under `#[cfg(any(test, feature = "test-support"))]` and `Option<FirewallActivePresenceForm>` descriptor parity under `#[cfg(not(any(test, feature = "test-support")))]`).
//! - Secret-free uniquely owned boundary construction error `WindowsFirewallErrorConstructionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `std::error::Error::source` returning `None`), enumerating `UnknownName { domain: WindowsFirewallErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: WindowsFirewallErrorDomain, unrecognized_code: u8 }`, `NonFailureHresult { raw_code: i32 }`, `ComApiFaultRequiresOperationAndHresult`, `UnconsumedPresenceOnPostCustodyDisposition { disposition: FirewallPostCustodyDisposition }`, and `UnconsumedPresenceOnReplayedStoreFailure`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `WindowsFirewallComHresultConstructorParams`, `WindowsFirewallComHresult`, `WindowsFirewallLocalDetailConstructorParams`, `WindowsFirewallLocalDetail`, `WindowsFirewallPreEffectLocalParams`, `WindowsFirewallPostCustodyLocalParams`, `WindowsFirewallDeclarationFailureParams`, `WindowsFirewallIdempotencyStoreFailureParams`, `WindowsFirewallStoreOnlyFailureParams`, `WindowsFirewallErrorConstructorParams`, `WindowsFirewallErrorSplit`, `WindowsFirewallErrorCause` (`build_windows_firewall_error_cause`), and validated `WindowsFirewallError` (`build_windows_firewall_error`).
//!
//! Branches (closed-set canonical `Ord`, `wire_code`, `ALL`, `name`, `try_from_wire_code`, and `try_from_name` across `WindowsFirewallErrorDomain`, `WindowsFirewallComOperation`, `WindowsFirewallFailureKind`, and `WindowsFirewallErrorCauseKind`):
//! - `BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE`: Condition: `ALL` on `WindowsFirewallErrorDomain`, `WindowsFirewallComOperation`, `WindowsFirewallFailureKind`, and `WindowsFirewallErrorCauseKind` is iterated and compared under `Ord`, `BTreeSet` insertion, `wire_code(self)`, and `name(self)`.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending nonzero `wire_code` and `ALL` order, and exhaustive `match` maps each variant to its distinct `u8` `wire_code` and canonical lowercase snake-case `&'static str` spelling. Dependency: `Ord::cmp`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree strictly ascending with distinct static names.
//! - `BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE`: Condition: `try_from_wire_code` (or `TryFrom<u8>`) receives a `code` matching one variant in the target identifier's `ALL` slice.
//!   Decision: total scan across `ALL` selects the unique variant owning `code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `try_from_wire_code` (or `TryFrom<u8>`) receives a `code` matching no variant in the target identifier's `ALL` slice (including `0_u8`).
//!   Decision: scan exhausts `ALL` without a match and fails closed with the target's typed `WindowsFirewallErrorDomain`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(WindowsFirewallErrorConstructionError::UnknownWireCode { domain, unrecognized_code: code })`.
//! - `BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME`: Condition: `try_from_name` (or `TryFrom<&str>`) receives a `name` matching one canonical spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME`: Condition: `try_from_name` (or `TryFrom<&str>`) receives a `name` matching no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with the target's typed `WindowsFirewallErrorDomain`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(WindowsFirewallErrorConstructionError::UnknownName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-FAILURE-KIND-DEFAULT-RECOVERY-ACTION`: Condition: `WindowsFirewallFailureKind::default_recovery_action(self)` evaluates any closed `WindowsFirewallFailureKind` variant.
//!   Decision: exhaustive `match` maps `ConsentDeniedByOperator`, `ElevationRequired`, `ProfilePolicyDisabled`, and `RuleEnvelopeViolation` to `FirewallRecoveryAction::ReverifyConsentedRuleInput`; `ComServiceUnavailable` and `ComApiFault` to `FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs`; `CallDeadlineElapsed` to `FirewallRecoveryAction::AwaitActiveLeaseOrReconcile`; and `RuleStateDriftObserved` to `FirewallRecoveryAction::InspectSettledOutcomeOrCompensate`. Dependency: none.
//!   Outcome: returns the deterministic consent-preserving `FirewallRecoveryAction` from [`firewall_port::error`].
//!
//! Branches (`WindowsFirewallComHresult::try_new` and `WindowsFirewallLocalDetail::try_new`):
//! - `BRANCH-HRESULT-NON-FAILURE-REFUSED`: Condition: `params.raw_code >= 0` (including `0` / `S_OK` and positive informational codes).
//!   Decision: rejects non-failure Win32/COM status codes at the boundary so only `FAILED(hr)` codes inhabit `WindowsFirewallComHresult`. Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallErrorConstructionError::NonFailureHresult { raw_code: params.raw_code })`.
//! - `BRANCH-HRESULT-VALID`: Condition: `params.raw_code < 0`.
//!   Decision: admits the negative Win32/COM failure HRESULT into `WindowsFirewallComHresult` and exposes it via `raw_code(self)`. Dependency: none.
//!   Outcome: returns `Ok(WindowsFirewallComHresult)`.
//! - `BRANCH-LOCAL-DETAIL-COM-FAULT-MISSING-FIELDS`: Condition: `params.failure_kind == WindowsFirewallFailureKind::ComApiFault` and either `params.com_operation.is_none()` or `params.hresult.is_none()`.
//!   Decision: refuses incomplete COM API fault records lacking the failing call site or sanitized HRESULT. Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallErrorConstructionError::ComApiFaultRequiresOperationAndHresult)`.
//! - `BRANCH-LOCAL-DETAIL-VALID`: Condition: either `params.failure_kind != WindowsFirewallFailureKind::ComApiFault` or both `params.com_operation` and `params.hresult` are `Some`.
//!   Decision: seals `failure_kind`, `operation`, `com_operation`, `hresult`, and optional validated `rule_label` into `WindowsFirewallLocalDetail` with zero raw COM handles. Dependency: none.
//!   Outcome: returns `Ok(WindowsFirewallLocalDetail)`.
//!
//! Branches (`WindowsFirewallErrorCause` projections):
//! - `BRANCH-CAUSE-PROJECTIONS`: Condition: `WindowsFirewallErrorCause` is `LocalFailure(detail)`, `FirewallDeclaration(error)`, or `IdempotencyStore(store_error)` queried via `kind`, `local_detail`, `firewall_declaration_error`, or `idempotency_store_error`.
//!   Decision: exhaustive `match` returns the matching `WindowsFirewallErrorCauseKind`, borrows `Some` on the matching arm, and returns `None` on the other two arms without cloning or altering the carried error. Dependency: none.
//!   Outcome: returns the exact `WindowsFirewallErrorCauseKind` and arm-specific shared reference.
//!
//! Branches (`WindowsFirewallError::try_new`, `try_from_idempotency_store_error`, and infallible constructors):
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-PRESENCE-REFUSED`: Condition: `params.disposition.into_narrowing()` yields `FirewallDispositionNarrowing::PostCustody(post_disposition)` and `params.unconsumed_presence_nonce.is_some()`.
//!   Decision: refuses unconsumed single-use presence material on a post-custody disposition and drops `params.unconsumed_presence_nonce` immediately so `FirewallPresenceNonce` scrubs its wrapped `SingleUseWrapper` bytes in place prior to returning the refusal. Dependency: `FirewallDisposition::into_narrowing` from [`firewall_port::error`] and `FirewallPresenceNonce` drop scrubbing via [`firewall_port::declaration`] and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: drops and scrubs `params.unconsumed_presence_nonce` and returns `Err(WindowsFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition { disposition: post_disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-STORE-WITH-PRESENCE-REFUSED`: Condition: `params.disposition.into_narrowing()` yields `FirewallDispositionNarrowing::PreEffect(_)`, `params.cause` is `WindowsFirewallErrorCause::IdempotencyStore(store_error)` with `store_error.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReplayedFailure)`, and `params.unconsumed_presence_nonce.is_some()`.
//!   Decision: refuses unconsumed single-use presence material on a replayed settled store failure (any unconsumed wrapper having been returned on the initial live refusal) and drops `params.unconsumed_presence_nonce` immediately so wrapped bytes scrub in place. Dependency: `FirewallDisposition::into_narrowing` from [`firewall_port::error`], `IdempotencyStoreError::refusal_kind` from [`idempotency_store_port::error`], and `FirewallPresenceNonce` drop scrubbing via [`firewall_port::declaration`].
//!   Outcome: drops and scrubs `params.unconsumed_presence_nonce` and returns `Err(WindowsFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure)`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: either `params.disposition` narrows to `PreEffect` (with `Some(nonce)` or `None` when not an inner `ReplayedFailure`, or `None` on inner `ReplayedFailure`), or `params.disposition` narrows to `PostCustody` with `params.unconsumed_presence_nonce.is_none()`.
//!   Decision: boxes the narrowed disposition, `params.cause`, and optional pre-effect `FirewallPresenceNonce` inside uniquely owned `Box<WindowsFirewallErrorState>` (`std::mem::size_of::<WindowsFirewallError>() == std::mem::size_of::<usize>()`, `< 128` bytes). Dependency: `FirewallDisposition::into_narrowing` from [`firewall_port::error`] and `IdempotencyStoreError::refusal_kind` from [`idempotency_store_port::error`].
//!   Outcome: returns `Ok(WindowsFirewallError)` with pointer-sized stack footprint.
//! - `BRANCH-ERROR-TRY-FROM-STORE-ERROR`: Condition: `WindowsFirewallError::try_from_idempotency_store_error(params)` receives `IdempotencyStoreError` and `Option<FirewallPresenceNonce>`.
//!   Decision: maps `params.error.disposition()` (`ValueRefusal` -> `FirewallDisposition::ValueRefusal`, `PreEffectFailure` -> `FirewallDisposition::PreEffectFailure`, `SettledPostEffectFailure` -> `FirewallDisposition::SettledPostEffectFailure`, `AmbiguousInFlightFailure` -> `FirewallDisposition::AmbiguousInFlightFailure`), wraps `params.error` unchanged in `WindowsFirewallErrorCause::IdempotencyStore(Box::new(params.error))`, and delegates to `WindowsFirewallError::try_new`. Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`] and `WindowsFirewallError::try_new`.
//!   Outcome: returns `Ok(WindowsFirewallError)` preserving `IdempotencyStoreError` unchanged, or `Err(WindowsFirewallErrorConstructionError)` (`UnconsumedPresenceOnPostCustodyDisposition` or `UnconsumedPresenceOnReplayedStoreFailure`) after scrubbing any refused nonce.
//! - `BRANCH-ERROR-INFALLIBLE-CONSTRUCTORS`: Condition: `from_pre_effect_local`, `from_post_custody_local`, `from_declaration_error`, or `from_idempotency_store_without_presence` is called with its typed single-struct parameter bundle.
//!   Decision: boxes the validated arm directly inside `Box<WindowsFirewallErrorState>` with zero runtime fallibility, mapping `IdempotencyStoreDisposition` onto `FirewallPreEffectDisposition` or `FirewallPostCustodyDisposition` on `from_idempotency_store_without_presence` and keeping `std::mem::size_of::<WindowsFirewallError>() == std::mem::size_of::<usize>()`. Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`].
//!   Outcome: returns pointer-sized `WindowsFirewallError` preserving its cause and any pre-effect `FirewallPresenceNonce` unchanged.
//!
//! Branches (`WindowsFirewallError` inspection, `recovery_action`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-AND-SOURCE`: Condition: `WindowsFirewallError` is queried via `target_platform`, `disposition`, `cause_kind`, `cause`, `local_detail`, `firewall_declaration_error`, `idempotency_store_error`, or `std::error::Error::source`.
//!   Decision: returns `WINDOWS_FIREWALL_IDENTIFIER` (`FirewallIdentifier::Windows`), projects `FirewallDisposition` and `WindowsFirewallErrorCauseKind` directly from `&*self.state`, borrows the active cause arm, and implements `std::error::Error::source` returning `None` on `LocalFailure`, `Some(decl_err)` on `FirewallDeclaration`, and `Some(store_err.as_ref())` on `IdempotencyStore` so callers recover inner `FirewallDeclarationError` or `IdempotencyStoreError` by reference unchanged. Dependency: `FirewallPreEffectDisposition::into_disposition` and `FirewallPostCustodyDisposition::into_disposition` from [`firewall_port::error`].
//!   Outcome: returns exact platform, disposition, cause projections, and lower error-source reference.
//! - `BRANCH-ERROR-RECOVERY-ACTION`: Condition: `WindowsFirewallError::recovery_action(&self)` evaluates any `WindowsFirewallError` state.
//!   Decision: exhaustive `match` over `self.cause()` and `self.disposition()` maps `LocalFailure(detail)` to `InspectSettledOutcomeOrCompensate` on `SettledPostEffectFailure`, `AwaitActiveLeaseOrReconcile` on `AmbiguousInFlightFailure`, and `detail.failure_kind().default_recovery_action()` on pre-effect dispositions, and maps `FirewallDeclaration(_)` to `FirewallRecoveryAction::ReverifyConsentedRuleInput`.
//!   On `IdempotencyStore(store_err)`, inspects `store_err.refusal_kind()` and `store_err.disposition()`: `ReceiptFormRefusal | KeyPayloadMismatch` -> `ReverifyConsentedRuleInput`; `UnselectedIdentifier` -> `CheckConfiguredAdapterSelection`; `LiveLeaseConflict | SupersededFencingToken | LeaseLapsed` -> `AwaitActiveLeaseOrReconcile`; `ReplayedFailure | RecordAlreadySettled | AlreadyClaimedSingleUseOutput` -> `InspectSettledOutcomeOrCompensate`; `RecordNotFound | RecordNotSettled` -> `RetryPreEffectWithRecoveredInputs`; and member-source store errors by disposition (`ValueRefusal` -> `ReverifyConsentedRuleInput`, `PreEffectFailure` -> `RetryPreEffectWithRecoveredInputs`, `AmbiguousInFlightFailure` -> `AwaitActiveLeaseOrReconcile`, `SettledPostEffectFailure` -> `InspectSettledOutcomeOrCompensate`).
//!   Dependency: `WindowsFirewallFailureKind::default_recovery_action`, `IdempotencyStoreError::refusal_kind` and `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`].
//!   Outcome: returns the deterministic consent-preserving `FirewallRecoveryAction` (`SI-19`, `ST-06`, `XA-04@v2`).
//!
//! Branches (`WindowsFirewallError` single-use `FirewallPresenceNonce` inspection, `KeyedDigest` fingerprinting, consuming recovery, and `into_firewall_error` lifting):
//! - `BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME`: Condition: `WindowsFirewallError` holds a boxed pre-effect arm carrying `Some(presence_nonce)` and is inspected via `has_unconsumed_presence_nonce`, `unconsumed_presence_nonce`, `unconsumed_presence_active_form`, `unconsumed_presence_slot_form`, or `unconsumed_single_use_form_descriptor`, or consumed via `into_unconsumed_presence_nonce` or `split_unconsumed_presence_nonce`.
//!   Decision: borrows `Some(&presence_nonce)` through `&*self.state` and projects `FirewallActivePresenceForm`, `FirewallPresenceSlotFormDescriptor`, and `SingleUseFormDescriptor` without consuming `self`, or unboxes `*self.state` once by value to move `Some(presence_nonce)` out while optionally preserving `error_without_presence` in `WindowsFirewallErrorSplit`. Dependency: `FirewallPresenceNonce::active_form`, `FirewallPresenceNonce::slot_form`, and `FirewallPresenceNonce::single_use_form_descriptor` from [`firewall_port::declaration`].
//!   Outcome: returns `true`, `Some(&FirewallPresenceNonce)`, `Some` descriptor projections, and `Some(FirewallPresenceNonce)` by move.
//! - `BRANCH-ERROR-UNCONSUMED-PRESENCE-NONE`: Condition: `WindowsFirewallError` holds a boxed pre-effect arm with `None` or a boxed post-custody arm, and is inspected or consumed for single-use recovery.
//!   Decision: reports absent unconsumed presence material across all inspection accessors and moves `None` out of `into_unconsumed_presence_nonce` and `WindowsFirewallErrorSplit::unconsumed_presence_nonce`. Dependency: none.
//!   Outcome: `has_unconsumed_presence_nonce` returns `false`, every non-consuming projection returns `None`, and consuming extraction yields `None`.
//! - `BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST`: Condition: `unconsumed_presence_keyed_digest(&self, params)` is invoked across `None` presence, `Some(nonce)` with out-of-bounds `params.digest_key` or `params.context`, or `Some(nonce)` with valid bounds.
//!   Decision: returns `Ok(None)` immediately when `self.unconsumed_presence_nonce()` is `None`; otherwise delegates non-consuming `KMAC256` fingerprinting to `FirewallPresenceNonce::keyed_digest(params.digest_key, params.context)` without exposing raw nonce bytes or consuming `self`. Dependency: `FirewallPresenceNonce::keyed_digest` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(None)`, `Err(FirewallDeclarationError)`, or `Ok(Some(KeyedDigest))` (from [`boundary_wrappers::secret_wrapper`]).
//! - `BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT`: Condition: `into_firewall_error(self)` is called on a pre-effect `WindowsFirewallError` (with `Some(nonce)` or `None`).
//!   Decision: splits `self` via `split_unconsumed_presence_nonce`, boxes `error_without_presence` as `BoxedFirewallMemberError`, and constructs `FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams { disposition, member_source, unconsumed_presence_nonce })`. Dependency: `WindowsFirewallError::split_unconsumed_presence_nonce` and `FirewallError::from_pre_effect_member` from [`firewall_port::error`].
//!   Outcome: returns pointer-sized `FirewallError` carrying exact pre-effect disposition, hoisted `unconsumed_presence_nonce`, and downcastable `&WindowsFirewallError` preserving any inner `IdempotencyStoreError` unchanged.
//! - `BRANCH-ERROR-INTO-FIREWALL-ERROR-POST-CUSTODY`: Condition: `into_firewall_error(self)` is called on a post-custody `WindowsFirewallError`.
//!   Decision: boxes `self` as `BoxedFirewallMemberError` and constructs `FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams { disposition, member_source })`. Dependency: `FirewallError::from_post_custody_member` from [`firewall_port::error`].
//!   Outcome: returns pointer-sized `FirewallError` carrying exact post-custody disposition, zero unconsumed single-use input, and downcastable `&WindowsFirewallError` preserving any inner `IdempotencyStoreError` unchanged.
//!
//! Branches (`WindowsFirewallError::eq`, `WindowsFirewallErrorSplit::eq`, and secret-free `Debug`/`Display` formatting across `WindowsFirewallComHresult`, `WindowsFirewallLocalDetail`, `WindowsFirewallErrorCause`, `WindowsFirewallError`, and `WindowsFirewallErrorConstructionError`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `WindowsFirewallError` or `WindowsFirewallErrorSplit` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `WindowsFirewallErrorCause::eq`, and `unconsumed_presence_nonce` (constant-time `FirewallPresenceNonce::eq` under `#[cfg(any(test, feature = "test-support"))]` and `Option<FirewallActivePresenceForm>` descriptor parity under `#[cfg(not(any(test, feature = "test-support")))]`). Dependency: `FirewallDisposition::eq` from [`firewall_port::error`], `IdempotencyStoreError::eq` from [`idempotency_store_port::error`], and `FirewallPresenceNonce::eq` or `FirewallPresenceNonce::active_form` from [`firewall_port::declaration`].
//!   Outcome: returns `true` when disposition, cause, and configuration-appropriate presence parity match, and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `WindowsFirewallComHresult`, `WindowsFirewallLocalDetail`, `WindowsFirewallErrorCause`, `WindowsFirewallError`, or `WindowsFirewallErrorConstructionError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (and `WindowsFirewallErrorConstructionError::source` is queried).
//!   Decision: formats canonical identifier `name()` spellings, hex-formatted sanitized `raw_code` (`0x{:08X}`), validated `FirewallRuleLabel`, upstream secret-free `FirewallDeclarationError` / `IdempotencyStoreError` diagnostics, `self.recovery_action().name()`, and `FirewallPresenceNonce`'s descriptor-only `Debug`/`Display` (or `"none"`), never reading or emitting raw secret or nonce bytes and never suggesting insecure firewall bypasses (`SI-19`, `ST-06`, `XA-04@v2`); `WindowsFirewallErrorConstructionError::source` returns `None`.
//!   Dependency: `<Identifier>::name`, `FirewallOperationKind::name`, `FirewallDeclarationError::fmt`, and `FirewallPresenceNonce::fmt` from [`firewall_port::declaration`]; `FirewallDisposition::name` and `FirewallRecoveryAction::name` from [`firewall_port::error`]; and `IdempotencyStoreError::fmt` from [`idempotency_store_port::error`].
//!   Outcome: writes deterministic, descriptor-only, secret-free diagnostic output (`std::fmt::Result`) and returns `None` for `WindowsFirewallErrorConstructionError::source`.

mod detail;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_constructors_and_recovery;
#[cfg(test)]
mod test_recovery_and_fmt;
mod windows_error;

pub use self::interface::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComHresultReturn, WindowsFirewallComOperation,
    WindowsFirewallComOperationAdmissionReturn, WindowsFirewallDeclarationFailureParams,
    WindowsFirewallError, WindowsFirewallErrorCause, WindowsFirewallErrorCauseKind,
    WindowsFirewallErrorCauseKindAdmissionReturn, WindowsFirewallErrorConstructionError,
    WindowsFirewallErrorConstructorParams, WindowsFirewallErrorDomain,
    WindowsFirewallErrorDomainAdmissionReturn, WindowsFirewallErrorSplit,
    WindowsFirewallErrorTryNewReturn, WindowsFirewallFailureKind,
    WindowsFirewallFailureKindAdmissionReturn, WindowsFirewallIdempotencyStoreFailureParams,
    WindowsFirewallLocalDetail, WindowsFirewallLocalDetailConstructorParams,
    WindowsFirewallLocalDetailReturn, WindowsFirewallPostCustodyLocalParams,
    WindowsFirewallPreEffectLocalParams, WindowsFirewallStoreOnlyFailureParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    WindowsFirewallComHresultConstructorParamsOverrides,
    WindowsFirewallDeclarationFailureParamsOverrides, WindowsFirewallErrorCauseOverrides,
    WindowsFirewallErrorConstructorParamsOverrides, WindowsFirewallErrorSplitOverrides,
    WindowsFirewallIdempotencyStoreFailureParamsOverrides,
    WindowsFirewallLocalDetailConstructorParamsOverrides,
    WindowsFirewallPostCustodyLocalParamsOverrides, WindowsFirewallPreEffectLocalParamsOverrides,
    WindowsFirewallStoreOnlyFailureParamsOverrides, build_windows_firewall_com_hresult,
    build_windows_firewall_com_hresult_constructor_params,
    build_windows_firewall_declaration_failure_params, build_windows_firewall_error,
    build_windows_firewall_error_cause, build_windows_firewall_error_constructor_params,
    build_windows_firewall_error_split, build_windows_firewall_idempotency_store_failure_params,
    build_windows_firewall_local_detail, build_windows_firewall_local_detail_constructor_params,
    build_windows_firewall_post_custody_local_params,
    build_windows_firewall_pre_effect_local_params,
    build_windows_firewall_store_only_failure_params,
};
