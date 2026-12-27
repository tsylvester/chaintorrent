//! macOS Application Firewall and `pf` `IFirewallPort` process-boundary adapter over private macOS firewall APIs and `idempotency-store-port/call` with consented reversible apply, query, compensate, and finalize operations, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations) over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::swarm_locators`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`firewall_port::declaration`], [`firewall_port::error`], [`firewall_port::port`], [`firewall_port::acceptance`], [`firewall_port::call`], and [`firewall_port::reconcile`].
//!
//! This terminal adapter folder sits above [`crate::settings`], [`crate::declaration`], and [`crate::error`] with zero sibling concrete or adapter production edges and is imported in production code solely by composition-root packages.
//! It exposes `MacosFirewallAdapter` implementing the dynamically dispatchable `Send`-future `IFirewallPort` trait from [`firewall_port::port`] over strictly private macOS Application Firewall (`socketfilterfw`) and `pf` (`pfctl` anchor) OS handles and `call_idempotency_store` from [`idempotency_store_port::call`], enforcing pre-decode payload admission and `ReceiptCheck` composition acceptance, interactive consent and least-privilege bounds (`SI-19`, `ST-06`), monotonic lease-fenced execution and `reconcile_firewall` handoff (`XA-03@v2`), intact `MacosFirewallError` lifting and by-move `FirewallPresenceNonce` recovery (`XA-04@v2`), diagnostic health snapshots (`RO-05@v2`), and direct secret-free `tracing` spans and outcome events with zero measured durations (`RO-04`, `RO-05@v2`), verified in `#[cfg(test)]` against `firewall_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//! - `XA-03@v2`
//! - `XA-04@v2`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Non-configurable operational, custody-slot, and direct `tracing` instrumentation constants (never user-configurable settings; rationale: `RO-04`, `RO-05@v2`, and `XA-03@v2` fix the telemetry target, span/event names, and durable custody slot indices across every macOS host firewall deployment):
//!   - Instrumentation constants: `MACOS_FIREWALL_TELEMETRY_TARGET` (`"adapter_firewall_macos::adapter"`), `MACOS_FIREWALL_SPAN_INVOKE` (`"macos_firewall.invoke"`), `MACOS_FIREWALL_EVENT_OUTCOME` (`"macos_firewall.invoke.outcome"`), `MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED` (`"macos_firewall.deadline_elapsed"`), `MACOS_FIREWALL_EVENT_RETRY` (`"macos_firewall.retry"`), `MACOS_FIREWALL_EVENT_BOUND_REACHED` (`"macos_firewall.bound_reached"`), and `MACOS_FIREWALL_EVENT_LEASE_STATE` (`"macos_firewall.lease_state"`).
//!   - Fingerprint and custody-slot indices: `MACOS_FIREWALL_RULE_DIGEST_SLOT_INDEX` (`0_u16`) and `MACOS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX` (`1_u16`) for `InputFingerprintSlot` entries inside `InputFingerprintRecord` from [`idempotency_store_port::declaration`], paired with `FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX` (`0_u16`) from [`firewall_port::reconcile`], `FIREWALL_RULE_OUTCOME_SLOT_INDEX` (`0_u16`) and `FIREWALL_RULE_OUTCOME_CUSTODY_MODE` (`OutputSlotCustodyMode::PublicMultiUse`) from [`firewall_port::port`], and `FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION` / `FIREWALL_RULE_DIGEST_CUSTOMIZATION` / `FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION` from [`firewall_port::declaration`].
//! - Closed-set adapter domain and health identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default` impls), each declaring `ALL` in strictly ascending `Ord` and nonzero `wire_code` order (`0_u8` reserved and refused so scrubbed buffers never alias a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, total `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, MacosFirewallAdapterSetupError>`, delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `MacosFirewallAdapterDomain` (`MacosFirewallAdapterDomainAdmissionReturn`; `Domain` `1_u8` `"domain"`, `HealthState` `2_u8` `"health_state"`) typing `UnknownIdentifierName` and `UnknownWireCode` refusals without holding domain names as raw text.
//!   - `MacosFirewallAdapterHealthState` (`MacosFirewallAdapterHealthStateAdmissionReturn`; `Ready` `1_u8` `"ready"`, `DegradedPortMapping` `2_u8` `"degraded_port_mapping"`, `Unavailable` `3_u8` `"unavailable"`) classifying live macOS Application Firewall, `pf` anchor, and NAT port-mapping health for `RO-05@v2` diagnostics without leaking OS handles or raw command output.
//! - Diagnostic health snapshot and setup error types (`Send + Sync + 'static`, zero `Default` impls, zero `Arc`/`Rc`, zero raw secret, nonce, or OS handle exposure):
//!   - `MacosFirewallAdapterHealthSnapshot` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `pub platform: FirewallIdentifier` (`MACOS_FIREWALL_DECLARATION_IDENTIFIER` from [`crate::declaration`]), `pub backend_mode: MacosFirewallBackendMode` (from [`crate::settings`]), `pub health_state: MacosFirewallAdapterHealthState`, `pub admitted_port_envelope: FirewallPortRange`, `pub call_deadline_millis: u64`, and `pub max_retry_attempts: u8` (`RO-05@v2`).
//!   - `MacosFirewallAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `< 128` bytes, secret-free `Display`, zero shared variant prefix or suffix):
//!     - Upstream callee variant delegating `std::error::Error::source` to `Some(inner)`: `FirewallDeclaration(FirewallDeclarationError)` (from [`firewall_port::declaration`]).
//!     - Local setup refusal variants returning `None` from `std::error::Error::source`: `UnknownIdentifierName { domain: MacosFirewallAdapterDomain, unrecognized_name: String }`, `UnknownWireCode { domain: MacosFirewallAdapterDomain, wire_code: u8 }`, `EmptyIdempotencyStoreMembers`, `UnregisteredIdempotencyStoreMember { identifier: IdempotencyStoreIdentifier }`, `MissingRequiredStoreTable { required_table: IdempotencyRecordTableKind }`, `MissingRequiredStoreOperation { required_operation: IdempotencyStoreOperationKind }`, and `ZeroCallStartTimestamp`.
//! - Validated `IFirewallPort` adapter `MacosFirewallAdapter` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`, zero leaked OS handles or process descriptors):
//!   - Constructor params `MacosFirewallAdapterConstructorParams { pub settings: MacosFirewallSettings, pub idempotency_store: IdempotencyStoreCallDeps, pub store_identifier: IdempotencyStoreIdentifier, pub store_plan_params: IdempotencyStorePlanParams, pub fingerprint_context: FirewallReconcileFingerprintContext, pub initial_call_started_at_unix_millis: u64 }` (over [`crate::settings`], [`idempotency_store_port::call`], [`idempotency_store_port::declaration`], and [`firewall_port::reconcile`]) and return alias `MacosFirewallAdapterTryNewReturn = Result<MacosFirewallAdapter, MacosFirewallAdapterSetupError>`.
//!   - Constructed via `MacosFirewallAdapter::try_new(params: MacosFirewallAdapterConstructorParams) -> MacosFirewallAdapterTryNewReturn`, deriving its `FirewallMemberDeclaration` via `declare_macos_firewall_member` from [`crate::declaration`], verifying `params.initial_call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` (from [`boundary_wrappers::idempotency_primitives`]), verifying `params.idempotency_store.members` contains `params.store_identifier` with matching `declaration.identifier()`, verifying `IdempotencyRecordTableKind::StageLeasesAndOutcomes` is admitted by both `store_plan_params.admitted_tables()` and `store_declaration.supported_tables()`, and verifying all four required operations `{AcquireStageLease, ResumeStageByKey, RenewStageLease, SettleStageOutcome}` are admitted by both `store_plan_params.admitted_operations()` and `store_declaration.supported_operations()`.
//!   - Exposes non-consuming accessors `settings(&self) -> &MacosFirewallSettings`, `declaration(&self) -> &FirewallMemberDeclaration`, `idempotency_store(&self) -> &IdempotencyStoreCallDeps`, `store_identifier(&self) -> IdempotencyStoreIdentifier`, `store_plan_params(&self) -> &IdempotencyStorePlanParams`, `fingerprint_context(&self) -> &FirewallReconcileFingerprintContext`, and `health_snapshot(&self) -> MacosFirewallAdapterHealthSnapshot`, plus composition-root wiring helpers `into_registered_member(self) -> FirewallRegisteredMember` (from [`firewall_port::call`]) and `into_reconcile_member(self) -> FirewallReconcileMember` (from [`firewall_port::reconcile`]).
//!   - Implements `IFirewallPort` from [`firewall_port::port`]: `fn invoke<'a>(&'a self, params: FirewallPortParams, payload: FirewallPortPayload) -> FirewallPortFuture<'a>`.
//!   - Private macOS backend isolation and bounded concurrency:
//!     - Encapsulates all macOS Application Firewall (`/usr/libexec/ApplicationFirewall/socketfilterfw`) and `pf` (`/sbin/pfctl` anchor under `settings.pf_anchor_name()`) OS command execution, deterministic bounded `pf` tag derivation from `FirewallRuleLabel` (keeping OS anchor tags inside `MACOS_PF_ANCHOR_MAX_BYTES` while preserving full `1..=128`-byte `FirewallRuleLabel` identity on `FirewallOutput`), and NAT port-mapping probes behind a strictly private internal backend driver with zero exported OS handles.
//!     - Synchronizes staged in-flight `BTreeMap<NamespacedStageKey, FirewallRuleSpec>`, current `MacosFirewallAdapterHealthState`, and monotonic logical call-start timestamp inside one private `std::sync::Mutex` (recovering poisoned guards via `std::sync::PoisonError::into_inner` with zero `unwrap`/`expect`/`panic!`), acquiring and dropping every mutex guard strictly inside synchronous blocks ahead of every `.await` point so zero lock guard spans `.await`.
//!     - Runs every process-boundary macOS backend call under `tokio::time::timeout` bounded by `settings.call_deadline_millis()`, retries transient `AnchorUnavailable` or `BackendCommandRejected` failures solely on read-only `QueryRule` calls up to `settings.max_retry_attempts()` spaced by `settings.retry_backoff_millis()`, and never retries irreversible mutations outside `idempotency-store-port/call` and `firewall-port/reconcile`.
//!   - Direct `tracing` instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!     - Every `IFirewallPort::invoke` call runs inside a direct `tracing` span (`MACOS_FIREWALL_SPAN_INVOKE`, target `MACOS_FIREWALL_TELEMETRY_TARGET`) carrying secret-free closed identifiers and form descriptors alone (`member_id`, `operation`, `effect_mode`, `lease_mode`, `envelope_kind`, `stage_key_scope`, `backend_mode`, `privilege_scope`, `consent_policy`, and `presence_slot_form`), never logging raw `FirewallPresenceNonce`, `SecretWrapper`, or `PrincipalId` bytes.
//!     - Every outcome emits `MACOS_FIREWALL_EVENT_OUTCOME` inside that span (`outcome = "ok"` with `applied_status`, `port_mapping_status`, and `consent_trace`, or `outcome = "err"` with `disposition`, `cause_kind`, `refusal_kind`, and `recovery_action` rendered as closed `name()` spellings).
//!     - Every elapsed call deadline (`setting = "call_deadline_millis"`), read-only retry (`setting = "max_retry_attempts"`, `backoff_setting = "retry_backoff_millis"`), bound refusal (`setting = "admitted_port_range_start"` / `"max_explicit_port_span"`), and live-lease conflict or lapsed-lease reclamation (`setting = "lease_duration_millis"`) emits its structured event inside the active span.
//!     - Measures, stores, and reports zero durations or timers (zero `std::time::Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or telemetry-only `MonotonicSample`; the collector timestamps span starts and events).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `mock.rs` exports `<Type>Overrides` and `build_<type>` builders for `MacosFirewallAdapterConstructorParams`, `MacosFirewallAdapterHealthSnapshot`, and `MacosFirewallAdapter` (using a private deterministic in-memory macOS backend harness with zero mock variants added to `FirewallIdentifier` or `MacosFirewallBackendMode`), plus `MacosFirewallContractSubjectFactory` implementing `IFirewallPortContractSubjectFactory`.
//!   Contract-test targets drive `run_firewall_producer_contract` and `run_firewall_consumer_contract` (from [`firewall_port::call`]) and `run_firewall_port_contract` (from `firewall_port::port_substitute` over `idempotency_store_port::port_substitute` and `reconcile_firewall` from [`firewall_port::reconcile`]), while `#[cfg(test)]` unit tests assert all required `tracing` spans, outcome events, setting-named events, zero duration fields, and secret redaction exclusively through `telemetry_capture::capture::arm` (with zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`).
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, `try_from_name`, and `try_from_wire_code` on `MacosFirewallAdapterDomain` and `MacosFirewallAdapterHealthState`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `MacosFirewallAdapterDomain` and `MacosFirewallAdapterHealthState` plus sample `MacosFirewallAdapterHealthSnapshot` values are compared under `Ord`, `wire_code`, and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set identifier in strictly ascending `ALL` and nonzero `wire_code` order and orders `MacosFirewallAdapterHealthSnapshot` deterministically by declared field order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree strictly.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any variant of `MacosFirewallAdapterDomain` or `MacosFirewallAdapterHealthState` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved). Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one canonical spelling in the target identifier's `ALL` slice via `try_from_name` or `TryFrom<&str>`.
//!   Decision: total scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice via `try_from_name` or `TryFrom<&str>`.
//!   Decision: total scan exhausts `ALL` and fails closed with the target's typed `MacosFirewallAdapterDomain`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(MacosFirewallAdapterSetupError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `code` matches one nonzero wire code in the target identifier's `ALL` slice via `try_from_wire_code` or `TryFrom<u8>`.
//!   Decision: total scan across `ALL` selects the unique variant owning `code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `code` matches no wire code in the target identifier's `ALL` slice (including `0_u8`) via `try_from_wire_code` or `TryFrom<u8>`.
//!   Decision: total scan exhausts `ALL` and fails closed with the target's typed `MacosFirewallAdapterDomain`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(MacosFirewallAdapterSetupError::UnknownWireCode { domain, wire_code: code })`.
//!
//! Branches (`MacosFirewallAdapter::try_new`, accessors, `health_snapshot`, `into_registered_member`, and `into_reconcile_member`):
//! - `BRANCH-SETUP-ZERO-CALL-START-TIMESTAMP`: Condition: `params.initial_call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses uninitialized zero initial timestamp ahead of declaration or store-registry inspection. Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(MacosFirewallAdapterSetupError::ZeroCallStartTimestamp)`.
//! - `BRANCH-SETUP-INVALID-STORE-REGISTRY-OR-PERMISSIONS`: Condition: initial timestamp is `>= MIN_ISSUED_AT_UNIX_MILLIS`, and either `params.idempotency_store.members.is_empty()` (`EmptyIdempotencyStoreMembers`), `params.idempotency_store.members.get(&params.store_identifier)` is `None` or has `declaration.identifier() != params.store_identifier` (`UnregisteredIdempotencyStoreMember`), `IdempotencyRecordTableKind::StageLeasesAndOutcomes` is absent from `params.store_plan_params.admitted_tables()` or `store_declaration.supported_tables()` (`MissingRequiredStoreTable`), or any of `{AcquireStageLease, ResumeStageByKey, RenewStageLease, SettleStageOutcome}` is absent from `params.store_plan_params.admitted_operations()` or `store_declaration.supported_operations()` (`MissingRequiredStoreOperation`).
//!   Decision: refuses miswired or under-privileged `idempotency-store-port` collaborators ahead of adapter construction. Dependency: `IdempotencyStoreDeclaration::{identifier, supported_tables, supported_operations}` and `IdempotencyStorePlanParams::{admitted_tables, admitted_operations}` from [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(MacosFirewallAdapterSetupError)` (`EmptyIdempotencyStoreMembers`, `UnregisteredIdempotencyStoreMember`, `MissingRequiredStoreTable`, or `MissingRequiredStoreOperation`).
//! - `BRANCH-SETUP-DECLARATION-ERROR`: Condition: initial timestamp and store registry/permissions hold and `declare_macos_firewall_member` returns `Err(declaration_error)`.
//!   Decision: propagates upstream `FirewallDeclarationError` unchanged inside `MacosFirewallAdapterSetupError::FirewallDeclaration`. Dependency: `declare_macos_firewall_member` from [`crate::declaration`].
//!   Outcome: returns `Err(MacosFirewallAdapterSetupError::FirewallDeclaration(declaration_error))`.
//! - `BRANCH-SETUP-VALID-AND-INSPECT`: Condition: initial timestamp, store registry/permissions, and `declare_macos_firewall_member` all succeed, and the constructed `MacosFirewallAdapter` is inspected via accessors, `health_snapshot`, `into_registered_member`, `into_reconcile_member`, or metadata-only `std::fmt::Debug`.
//!   Decision: seals `settings`, `declaration`, `idempotency_store`, `store_identifier`, `store_plan_params`, `fingerprint_context`, private macOS backend driver, and single `std::sync::Mutex` state inside `MacosFirewallAdapter`, projects `MacosFirewallAdapterHealthSnapshot` (`RO-05@v2`), and wires `FirewallRegisteredMember::new` or `FirewallReconcileMember::new` without exposing private OS handles. Dependency: `declare_macos_firewall_member` from [`crate::declaration`], `FirewallRegisteredMember::new` from [`firewall_port::call`], and `FirewallReconcileMember::new` from [`firewall_port::reconcile`].
//!   Outcome: returns `Ok(MacosFirewallAdapter)`, exact borrows and `MacosFirewallAdapterHealthSnapshot`, `FirewallRegisteredMember`, or `FirewallReconcileMember`.
//!
//! Branches (`IFirewallPort::invoke` on `MacosFirewallAdapter`):
//! - `BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED`: Condition: inside `MACOS_FIREWALL_SPAN_INVOKE`, `payload.admit_for_params(params)` returns `Err(admission_error)`, or `ReceiptCheck` `admit_firewall_composition` (over `self.declaration().clone()`, `params.plan_params()`, `required_reachability` projected from `SpecificIpv4`/`SpecificIpv6` via `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`], and `Fresh` input forms or `ResumeByKey` candidate scan across `PrincipalIdFormDescriptor::ALL` and `FirewallActivePresenceForm::ALL`) returns `Err(composition_refusal)`.
//!   Decision: refuses malformed or unaccepted parameters, envelopes, slot forms, cross-slot relations, or port-envelope/explicit-span bounds ahead of receipt decode, store access, or macOS firewall calls, maps `composition_refusal` exhaustively onto `FirewallReceiptSlot`, emits `MACOS_FIREWALL_EVENT_BOUND_REACHED` (naming the governing setting on port-range or explicit-span refusal) and `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`), and preserves any unconsumed `FirewallPresenceNonce` by move. Dependency: `FirewallPortPayload::admit_for_params` from [`firewall_port::port`], `admit_firewall_composition` from [`firewall_port::acceptance`], `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`], `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`], `FirewallActivePresenceForm::ALL` from [`firewall_port::declaration`], and `FirewallError::from_pre_effect_refusal` from [`firewall_port::error`].
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal`, `ReceiptFormRefusal`, carrying any unconsumed `FirewallPresenceNonce`).
//! - `BRANCH-INVOKE-RECEIPT-DECODE-REFUSED`: Condition: payload admission and `ReceiptCheck` composition acceptance pass for `FirewallInvocationEnvelope::Fresh(input)`, and either `input.rule_spec().authorizing_principal().decode_receipt(PrincipalIdReceiptParams { accepted_form: input.rule_spec().rule_form().base().principal_form })` fails or `Some(ref nonce)` fails `nonce.inspect_for_receipt(nonce.slot_form())`.
//!   Decision: rejects corrupt `PrincipalId` wire bytes or invalid single-use presence receipts ahead of durable lease acquisition or macOS firewall execution, constructs `MacosFirewallError::from_declaration_error` (`FirewallPreEffectDisposition::ValueRefusal`, moving `input.into_unconsumed_presence_nonce()`), lifts via `into_firewall_error()`, and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`). Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `FirewallPresenceNonce::inspect_for_receipt` from [`firewall_port::declaration`], `FirewallInput::into_unconsumed_presence_nonce` from [`firewall_port::port`], and `MacosFirewallError::from_declaration_error` / `into_firewall_error` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal`, `MemberSource` downcastable to `MacosFirewallError`, carrying any unconsumed `FirewallPresenceNonce`).
//! - `BRANCH-INVOKE-READ-ONLY-QUERY-SUCCESS`: Condition: receipt validation passes, `params.operation_kind() == FirewallOperationKind::QueryRule` (`ReadOnlyInspection`, `Fresh` with `presence_authorization: None`), and the private macOS backend query completes within `settings.call_deadline_millis()` (immediately or after `<= settings.max_retry_attempts()` transient retries spaced by `settings.retry_backoff_millis()`, emitting `MACOS_FIREWALL_EVENT_RETRY` on each retry).
//!   Decision: executes zero `idempotency-store-port` call, updates `MacosFirewallAdapterHealthState` inside a synchronous mutex block dropped before returning, constructs `FirewallOutput::try_new` (`ObservedRuleStatus`, `settled_fencing_token: None`, `FirewallConsentTraceDisposition::ReadOnlyNoPrompt`, and `FirewallPortMappingStatus` honoring `FirewallPortMappingPolicy` and host mapping availability), verifies `FirewallOutput::verify_against_input_spec`, and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "ok"`). Dependency: `FirewallOutput::try_new` and `FirewallOutput::verify_against_input_spec` from [`firewall_port::port`], and `MacosFirewallSettings::{call_deadline_millis, max_retry_attempts, retry_backoff_millis}` from [`crate::settings`].
//!   Outcome: returns `Ok(FirewallOutput)` (`ObservedRuleStatus`, `settled_fencing_token() == None`).
//! - `BRANCH-INVOKE-READ-ONLY-QUERY-FAILURE`: Condition: `params.operation_kind() == FirewallOperationKind::QueryRule` and the private macOS backend query exhausts `settings.max_retry_attempts()` on transient `AnchorUnavailable`/`BackendCommandRejected` faults or exceeds `settings.call_deadline_millis()`.
//!   Decision: emits `MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED` (naming `call_deadline_millis`) on timeout or `MACOS_FIREWALL_EVENT_RETRY` on retries, transitions `MacosFirewallAdapterHealthState` to `Unavailable` inside a synchronous mutex block, builds `MacosFirewallError::from_pre_effect_macos_fault` (`FirewallPreEffectDisposition::PreEffectFailure`, `unconsumed_presence_nonce: None`), lifts via `into_firewall_error()`, and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`). Dependency: `MacosFirewallError::from_pre_effect_macos_fault` / `into_firewall_error` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`PreEffectFailure`, `MemberSource` downcastable to `MacosFirewallError`, zero unconsumed presence nonce).
//! - `BRANCH-INVOKE-STANDARD-STORE-REPLAY-OR-CONFLICT`: Condition: `params.lease_context()` is `FirewallPortLeaseContext::StandardExecution` on `ApplyRule`, `CompensateRule`, or `FinalizeRule`, and `call_idempotency_store` (`AcquireStageLease` on `Fresh(input)` — following up with `ResumeStageByKey` carrying `expected_fingerprint` when `AcquireStageLease` reports `RecordAlreadySettled` — or `ResumeStageByKey` on `ResumeByKey`) returns `SettledReplay`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `LeaseLapsed`, or a pre-custody store error.
//!   Decision: on `SettledReplay`, decodes `FirewallSettledOutcomeSlot::decode_outcome_record` and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "ok"`); on `ReplayedFailure`, maps `ObservedSettlementOutcomeRecord` into `FirewallError::from_replayed_failure` (zero unconsumed nonce); on `LiveLeaseConflict` or `KeyPayloadMismatch`, hoists any recovered `SingleUseWrapper` back into `FirewallPresenceNonce` via `IdempotencyStoreError::split_unconsumed_single_use_inputs`, emits `MACOS_FIREWALL_EVENT_LEASE_STATE` on lease conflict, and returns `FirewallError::from_pre_effect_refusal`; on remaining store faults, hoists any unconsumed `FirewallPresenceNonce` and lifts `MacosFirewallError::try_from_idempotency_store_error` into `FirewallError` while emitting `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreError::split_unconsumed_single_use_inputs` from [`idempotency_store_port::error`], `FirewallSettledOutcomeSlot::decode_outcome_record` from [`firewall_port::reconcile`], `FirewallError::{from_pre_effect_refusal, from_replayed_failure}` from [`firewall_port::error`], and `MacosFirewallError::{try_from_idempotency_store_error, from_idempotency_store_error_without_presence, into_firewall_error}` from [`crate::error`].
//!   Outcome: returns `Ok(FirewallOutput)` on settled replay, or `Err(FirewallError)` preserving intact `IdempotencyStoreError` downcasting or family refusal detail and recovering any unconsumed `FirewallPresenceNonce` by move on pre-effect non-replay refusals.
//! - `BRANCH-INVOKE-STANDARD-PRE-EFFECT-MACOS-REFUSAL`: Condition: `StandardExecution` acquired an active `FencingToken` lease (taking durable custody of `FirewallPresenceNonce` at `FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX` and staging `FirewallRuleSpec` under `NamespacedStageKey::from_execution_key`), and the private macOS Application Firewall / `pf` backend definitively refuses ahead of mutating host firewall state (`ConsentDenied`, `PrivilegeRequired`, `AnchorUnavailable`, `RuleConflict`, or pre-effect `CallDeadlineElapsed`).
//!   Decision: encodes data-only `ObservedSettlementFactKind::NoEffectObserved` via `FirewallSettledOutcomeSlot::encode_observed_fact`, commits `SettleStageOutcome` via `call_idempotency_store` under `active_fencing_token` to erase durable custody and recover `FirewallPresenceNonce` once by move from `StageOutcomeSettledResponse::released_unconsumed_inputs`, lifts `MacosFirewallError::from_pre_effect_macos_fault` (`ValueRefusal` on `ConsentDenied`/`PrivilegeRequired`/`RuleConflict`, `PreEffectFailure` on `AnchorUnavailable`/`CallDeadlineElapsed`, carrying the recovered `FirewallPresenceNonce`) into `FirewallError`, and emits `MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED` (when timed out) and `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `FirewallSettledOutcomeSlot::encode_observed_fact` from [`firewall_port::reconcile`], and `MacosFirewallError::from_pre_effect_macos_fault` / `into_firewall_error` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal` or `PreEffectFailure`, `MemberSource` downcastable to `MacosFirewallError`, recovering the exact `FirewallPresenceNonce` by move).
//! - `BRANCH-INVOKE-STANDARD-POST-CUSTODY-FAILURE`: Condition: `StandardExecution` acquired an active `FencingToken` lease, and either the macOS backend fails or times out ambiguously while host firewall mutation is in flight (`AmbiguousInFlightFailure`), or post-effect verification/rollback or `SettleStageOutcome` fails after host firewall mutation settled (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: leaves unsettled ambiguous leases in durable store custody for `reconcile_firewall` (`MACOS_FIREWALL_EVENT_LEASE_STATE` and `MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED` when timed out), constructs `MacosFirewallError::from_post_custody_macos_fault` or `MacosFirewallError::from_idempotency_store_error_without_presence` with zero unconsumed `FirewallPresenceNonce`, lifts via `into_firewall_error()`, and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "err"`). Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `MacosFirewallError::{from_post_custody_macos_fault, from_idempotency_store_error_without_presence, into_firewall_error}` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`AmbiguousInFlightFailure` or `SettledPostEffectFailure`, `MemberSource` downcastable to `MacosFirewallError`, `has_unconsumed_presence_nonce() == false`).
//! - `BRANCH-INVOKE-STANDARD-MUTATION-SETTLE-SUCCESS`: Condition: `StandardExecution` acquired an active `FencingToken` lease (`Fresh` or `ResumeByKey`), the private macOS Application Firewall / `pf` anchor mutation succeeds within `settings.call_deadline_millis()` (deriving `FirewallPortMappingStatus::MappedActive` or `UnavailableFallback` under `FirewallPortMappingPolicy::On` and `NotRequested` under `Off`, and `FirewallConsentTraceDisposition` admitted by the derived `FirewallOutputFormDescriptor`), `FirewallOutput::try_new` and `FirewallOutput::verify_against_input_spec` succeed, and `call_idempotency_store` (`SettleStageOutcome` carrying `FirewallSettledOutcomeSlot::try_new`) succeeds under `active_fencing_token`.
//!   Decision: updates `MacosFirewallAdapterHealthState` (`Ready` or `DegradedPortMapping` when NAT port-mapping fell back) inside a synchronous mutex block, commits the data-only `FirewallSettledOutcomeSlot` under `active_fencing_token`, and emits `MACOS_FIREWALL_EVENT_OUTCOME` (`outcome = "ok"`). Dependency: `FirewallOutput::{try_new, verify_against_input_spec}` from [`firewall_port::port`], `FirewallSettledOutcomeSlot::try_new` from [`firewall_port::reconcile`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: returns `Ok(FirewallOutput)` (`ProvisionalRuleApplied`, `CommittedRuleActive`, or `CompensatedRuleRemoved`, `settled_fencing_token() == Some(active_fencing_token)`).
//! - `BRANCH-INVOKE-RECLAIMED-LEASE-EXECUTION`: Condition: `params.lease_context()` is `FirewallPortLeaseContext::ReclaimedLease { fencing_token }` with `FirewallInvocationEnvelope::ResumeByKey` dispatched by `reconcile_firewall` from [`firewall_port::reconcile`].
//!   Decision: emits `MACOS_FIREWALL_EVENT_LEASE_STATE` (`setting = "lease_duration_millis"`, `lease_mode = "reclaimed_lease"`), looks up the staged `FirewallRuleSpec` under `NamespacedStageKey::from_execution_key` inside a synchronous mutex block dropped strictly ahead of `.await` (returning `PreEffectFailure` if absent), executes the idempotent macOS Application Firewall / `pf` anchor mutation under `settings.call_deadline_millis()` without re-acquiring or settling the durable store lease (preserving `reconcile_firewall`'s exclusive ownership of `SettleStageOutcome`), validates `FirewallOutput::try_new` and `verify_against_input_spec` with `settled_fencing_token: Some(fencing_token)`, and emits `MACOS_FIREWALL_EVENT_OUTCOME`.
//!   Dependency: `NamespacedStageKey::from_execution_key` from [`idempotency_store_port::declaration`], `FirewallOutput::{try_new, verify_against_input_spec}` from [`firewall_port::port`], and `MacosFirewallError::{from_pre_effect_macos_fault, from_post_custody_macos_fault, into_firewall_error}` from [`crate::error`].
//!   Outcome: returns `Ok(FirewallOutput)` with `settled_fencing_token() == Some(fencing_token)` or `Err(FirewallError)` downcastable to `MacosFirewallError`.
//! - `BRANCH-INVOKE-CANCEL-SAFE-LOCK-FREE`: Condition: the `FirewallPortFuture` returned by `IFirewallPort::invoke` is dropped (cancelled) before `AcquireStageLease` completes or after `AcquireStageLease` commits while macOS backend execution is pending.
//!   Decision: holds zero `std::sync::MutexGuard` or borrowed cell across any `.await` point; dropping ahead of `AcquireStageLease` leaves zero host firewall mutation and zero durable store custody, while dropping after `AcquireStageLease` leaves the unsettled in-flight lease to lapse cleanly for `reconcile_firewall` (`XA-03@v2`). Dependency: `tokio::time::timeout` and synchronous `std::sync::Mutex` lock scopes.
//!   Outcome: preserves cancel safety and lock-free `.await` across every suspension point.
//!
//! Branches (`MacosFirewallAdapterSetupError::fmt` and `MacosFirewallAdapterSetupError::source`):
//! - `BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE`: Condition: any `MacosFirewallAdapterSetupError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics from closed-set `name()` spellings and upstream `FirewallDeclarationError::fmt`, returning `Some(inner)` on `FirewallDeclaration(inner)` and `None` on every local setup refusal variant. Dependency: `MacosFirewallAdapterDomain::name`, `IdempotencyStoreIdentifier::name`, `IdempotencyRecordTableKind::name`, `IdempotencyStoreOperationKind::name` from [`idempotency_store_port::declaration`], and `FirewallDeclarationError::fmt` from [`firewall_port::declaration`].
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) and returns `Some(inner)` or `None` for the lower error source.

#![cfg_attr(
    test,
    doc = "Test-only verification targets cross-reference [`firewall_port::port_substitute`], [`idempotency_store_port::port_substitute`], and [`telemetry_capture::capture`]."
)]

mod backend;
#[cfg(any(test, feature = "test-support"))]
mod backend_harness;
mod identifiers;
mod interface;
pub use interface::*;
mod invoke;
mod invoke_mutation;
mod store_coord;
mod store_settle;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_invoke;

#[cfg(test)]
mod test_invoke_mutations;

#[cfg(test)]
mod test_contracts_and_telemetry;

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use firewall_port::call::{FirewallRegisteredMember, FirewallRegisteredMemberParams};
use firewall_port::declaration::FirewallMemberDeclaration;
use firewall_port::reconcile::{
    FirewallReconcileFingerprintContext, FirewallReconcileMember, FirewallReconcileMemberParams,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams,
};

use crate::declaration::{
    DeclareMacosFirewallMemberDeps, DeclareMacosFirewallMemberParams,
    DeclareMacosFirewallMemberPayload, MACOS_FIREWALL_DECLARATION_IDENTIFIER,
    declare_macos_firewall_member,
};
use crate::settings::MacosFirewallSettings;

use identifiers::lock_state;

const REQUIRED_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 4] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::RenewStageLease,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

impl MacosFirewallAdapter {
    /// Validates `initial_call_started_at_unix_millis`, store collaborator registry and permissions, and derives the macOS [`FirewallMemberDeclaration`] to construct a [`MacosFirewallAdapter`].
    pub fn try_new(
        params: MacosFirewallAdapterConstructorParams,
    ) -> MacosFirewallAdapterTryNewReturn {
        if params.initial_call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(MacosFirewallAdapterSetupError::ZeroCallStartTimestamp);
        }
        if params.idempotency_store.members.is_empty() {
            return Err(MacosFirewallAdapterSetupError::EmptyIdempotencyStoreMembers);
        }
        let Some(registered_store) = params
            .idempotency_store
            .members
            .get(&params.store_identifier)
        else {
            return Err(
                MacosFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                    identifier: params.store_identifier,
                },
            );
        };
        if registered_store.declaration.identifier() != params.store_identifier {
            return Err(
                MacosFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                    identifier: params.store_identifier,
                },
            );
        }
        let required_table = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
        if !params
            .store_plan_params
            .admitted_tables()
            .contains(&required_table)
            || !registered_store
                .declaration
                .supported_tables()
                .contains(&required_table)
        {
            return Err(MacosFirewallAdapterSetupError::MissingRequiredStoreTable {
                required_table,
            });
        }
        for required_operation in REQUIRED_STORE_OPERATIONS {
            if !params
                .store_plan_params
                .admitted_operations()
                .contains(&required_operation)
                || !registered_store
                    .declaration
                    .supported_operations()
                    .contains(&required_operation)
            {
                return Err(
                    MacosFirewallAdapterSetupError::MissingRequiredStoreOperation {
                        required_operation,
                    },
                );
            }
        }
        let declaration = declare_macos_firewall_member(
            &DeclareMacosFirewallMemberDeps {},
            DeclareMacosFirewallMemberParams {},
            DeclareMacosFirewallMemberPayload {
                settings: params.settings.clone(),
            },
        )
        .map_err(MacosFirewallAdapterSetupError::FirewallDeclaration)?;
        let state = MacosFirewallAdapterState {
            staged_specs: BTreeMap::new(),
            staged_presence_forms: BTreeMap::new(),
            health_state: MacosFirewallAdapterHealthState::Ready,
            current_call_started_at_unix_millis: params.initial_call_started_at_unix_millis,
            #[cfg(any(test, feature = "test-support"))]
            in_memory_backend: None,
        };
        Ok(Self {
            settings: params.settings,
            declaration,
            idempotency_store: params.idempotency_store,
            store_identifier: params.store_identifier,
            store_plan_params: params.store_plan_params,
            fingerprint_context: params.fingerprint_context,
            shared_state: Arc::new(Mutex::new(state)),
            #[cfg(any(test, feature = "test-support"))]
            handle_behavior_override: None,
        })
    }

    /// Borrows the validated [`MacosFirewallSettings`].
    #[must_use]
    pub const fn settings(&self) -> &MacosFirewallSettings {
        &self.settings
    }

    /// Borrows the derived static [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &FirewallMemberDeclaration {
        &self.declaration
    }

    /// Borrows the durable [`IdempotencyStoreCallDeps`] collaborator map.
    #[must_use]
    pub const fn idempotency_store(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store
    }

    /// Returns the selected durable [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        self.store_identifier
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }

    /// Borrows the validated [`FirewallReconcileFingerprintContext`].
    #[must_use]
    pub const fn fingerprint_context(&self) -> &FirewallReconcileFingerprintContext {
        &self.fingerprint_context
    }

    /// Projects a secret-free diagnostic [`MacosFirewallAdapterHealthSnapshot`] (`RO-05@v2`).
    #[must_use]
    pub fn health_snapshot(&self) -> MacosFirewallAdapterHealthSnapshot {
        let health_state = {
            let guard = lock_state(&self.shared_state);
            guard.health_state
        };
        MacosFirewallAdapterHealthSnapshot {
            platform: MACOS_FIREWALL_DECLARATION_IDENTIFIER,
            backend_mode: self.settings.backend_mode(),
            health_state,
            admitted_port_envelope: self.settings.admitted_port_envelope(),
            call_deadline_millis: self.settings.call_deadline_millis(),
            max_retry_attempts: self.settings.max_retry_attempts(),
        }
    }

    /// Consumes `self` into a composition-root [`FirewallRegisteredMember`].
    #[must_use]
    pub fn into_registered_member(self) -> FirewallRegisteredMember {
        let declaration = self.declaration.clone();
        FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration,
            port: Arc::new(self),
        })
    }

    /// Consumes `self` into a reconciliation [`FirewallReconcileMember`].
    #[must_use]
    pub fn into_reconcile_member(self) -> FirewallReconcileMember {
        let declaration = self.declaration.clone();
        FirewallReconcileMember::new(FirewallReconcileMemberParams {
            declaration,
            port: Arc::new(self),
        })
    }
}

impl Debug for MacosFirewallAdapter {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let snapshot = self.health_snapshot();
        formatter
            .debug_struct("MacosFirewallAdapter")
            .field("platform", &snapshot.platform.name())
            .field("backend_mode", &snapshot.backend_mode.name())
            .field("health_state", &snapshot.health_state.name())
            .field("store_identifier", &self.store_identifier.name())
            .field("call_deadline_millis", &snapshot.call_deadline_millis)
            .field("max_retry_attempts", &snapshot.max_retry_attempts)
            .finish()
    }
}
