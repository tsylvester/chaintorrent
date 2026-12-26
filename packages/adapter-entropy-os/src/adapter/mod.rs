//! Operating-system cryptographic randomness `IEntropyPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], and `entropy_port::port_substitute`.
//!
//! This entry folder of `adapter-entropy-os` depends exclusively on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`] in production builds and exercises `entropy_port::port_substitute` in test targets (referenced in plain backticks rather than a rustdoc link because `entropy_port::port_substitute` compiles only when `entropy-port`'s `test-support` feature is enabled, keeping default-feature and `--all-features` documentation checks link-clean with zero production dependency on test substitutes):
//! - Typed composition-root constructor-parameter struct `OsEntropyAdapterConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) pairing `pub settings: OsEntropySettings` from [`crate::settings`] with `pub declaration: OsEntropyDeclaration` from [`crate::declaration`], paired with named fallible constructor return alias `OsEntropyAdapterReturn = Result<OsEntropyAdapter, OsEntropyError>` in `interface.rs`;
//!   rationale: supplying pre-fold admitted `OsEntropySettings` alongside pre-fold `OsEntropyDeclaration` once at construction carries zero unused collaborator handles (`EntropyInnerSelections::None`), requires zero per-call configuration or hidden production defaults, and lets `OsEntropyAdapter::try_new` verify fail-closed that `params.declaration` encloses `params.settings`'s holder draw-width authority.
//! - Holder-scoped process-boundary adapter struct `OsEntropyAdapter` (`Send + Sync`, custom secret-free `std::fmt::Debug`, omitting `Copy` and `Clone` so handle authority is shared only as composition-root `Arc<dyn IEntropyPort>` handles and never silently duplicated, exposing zero standalone exported functions beside the adapter struct and zero `getrandom` or `rand_core` vendor types):
//!   - Constructed publicly exclusively via `OsEntropyAdapter::try_new(params: OsEntropyAdapterConstructorParams) -> OsEntropyAdapterReturn`, binding private monotonically narrowed `declaration: OsEntropyDeclaration` and private `draw_source: OsCsprngSource::OperatingSystemKernel`.
//!   - Exposes inspection accessors `identifier(&self) -> EntropyIdentifier` (`EntropyIdentifier::Os`), `declaration(&self) -> OsEntropyDeclaration`, `member_declaration(&self) -> EntropyDeclaration` (`1..=4096`), `scoped_declaration(&self) -> EntropyDeclaration` (narrowed to `allowed_draw_bounds()`), `member_draw_bounds(&self) -> EntropyDrawBounds`, `handle_scope(&self) -> EntropyHandleScope`, `allowed_draw_bounds(&self) -> EntropyDrawBounds`, and `admits_draw_byte_length(&self, draw_byte_length: usize) -> bool`, plus monotonic least-authority handle narrowing `try_narrow_handle_scope(&self, narrower_draw_bounds: EntropyDrawBounds) -> OsEntropyAdapterReturn` refusing any widening attempt as `OsEntropyError::DeclarationScope`.
//! - Private operating-system CSPRNG source seam `OsCsprngSource` (closed variants with zero shared prefix or suffix: zero-sized `OperatingSystemKernel` in production builds, extended strictly under `#[cfg(test)]` with deterministic `KMAC256`-backed `SeededStream` and `getrandom::Error::new_custom`-backed `InjectedFailure`), paired in `interface.rs` with package-private named return aliases `OsKernelCsprngDrawReturn = Result<Vec<u8>, EntropyError>` and `OsAdapterResolvedFormsReturn = Result<OsEntropyResolvedForms, EntropyError>` (keeping every parameter and return type named in `interface.rs` with zero local `type` aliases in `mod.rs` or test modules, zero bare integer arithmetic operators, and zero `as` casts):
//!   - `OsCsprngSource::OperatingSystemKernel` statically binds `getrandom::SysRng` against `rand_core::TryCryptoRng` (`Error = getrandom::Error`) and fills each pre-sized `1..=4096`-byte buffer across the operating-system kernel CSPRNG process boundary via `getrandom::fill`, scrubbing the temporary buffer in place via `zeroize::Zeroize::zeroize` before deallocation and packaging `OsCsprngFailureParams { requested_byte_length, vendor_error }` via `OsEntropyError::package_getrandom_failure` from [`crate::error`] whenever `getrandom::fill` fails;
//!     rationale: verifying `getrandom::SysRng` against `rand_core::TryCryptoRng` proves at compile time that the enabled `getrandom` `sys_rng` backend satisfies `rand_core`'s fallible cryptographic RNG contract while `getrandom::fill` performs the zero-state kernel CSPRNG syscall and `OsEntropyError` confines `getrandom::Error` inside `adapter-entropy-os`.
//! - Dynamically dispatchable `IEntropyPort` implementation (`fn invoke<'a>(&'a self, params: EntropyPortParams, payload: EntropyPortPayload) -> EntropyCallFuture<'a>` returning `EntropyPortReturn = Result<EntropyOutput, EntropyError>` from [`entropy_port::port`] with zero per-function return wrappers):
//!   - Executes inside a direct `tracing` span (`OS_ENTROPY_INVOKE_SPAN_NAME = "entropy_port.os.invoke"`) recording secret-free `(run_key, stage_id, member_id)` correlation fields derived from `payload.idempotency_key` (`StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::correlation_id`, `StageIdempotencyKey::stage_identity_digest` from [`boundary_wrappers::idempotency_primitives`]) and `EntropyIdentifier::Os.name()` (`"os"`), and emits secret-free structured `tracing` `Ok`/`Err` outcome, refusal, and setting-named `"handle_scope.allowed_draw_bounds"` bound-violation events carrying failure disposition, refusal detail, member error kind, and canonical form descriptors with zero duration fields, zero `Instant`/`.elapsed()` telemetry timers, zero operational clock reads, zero raw secret bytes, and zero span or lock guards held across an `.await` point.
//!   - Verifies `"entropy_port.os.invoke"` spans, secret-free `Ok`/`Err` outcome events, and setting-named `"handle_scope.allowed_draw_bounds"` bound-violation events under `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_entropy_os::adapter"` with bounded `max_records`, zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or serialization locks (`CR-05@v2`).
//!   - Checks on-receipt slot-form acceptance first via `accept_entropy` from [`entropy_port::acceptance`] over `self.declaration.scoped_declaration()`, `params.plan_params`, and `EntropyInput::input_forms` before decoding `EntropyRequestProduct` or touching the OS CSPRNG (refusing out-of-scope or mismatched descriptors as `EntropyError` pairing `EntropyDisposition::ValueRefusal` with `EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request }`), decodes `EntropyRequestProduct::decode_receipt` second (packaging malformed request frames via `OsEntropyError::package_request_receipt_error` under `EntropyDisposition::ValueRefusal`), draws `request_view.draw_byte_length` bytes, and wraps them into memory-only zeroize-on-drop `SecretWrapper` (`SecretMaterialKind::EntropyDraw`, `SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]) encoded as `EntropyDrawProduct` inside `EntropyOutput`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders `OsEntropyAdapterConstructorParamsOverrides`, `build_os_entropy_adapter_constructor_params` (defaulting `settings` to `build_os_entropy_settings(Default::default())` at `32..=64` and deriving matching `OsEntropyDeclarationScope::AdmittedSettings` whenever `overrides.declaration` is `None`), and `build_os_entropy_adapter` constructing a real `OsEntropyAdapter` via `OsEntropyAdapter::try_new` (with zero invalidators on trusted in-process constructor parameters and zero class mocks).
//! - Deterministic and out-of-band live port-contract verification:
//!   - Package-check tests (`#[cfg(test)]`) execute `run_entropy_producer_contract` and `run_entropy_consumer_contract` from [`entropy_port::call`] and `run_entropy_port_contract` from `entropy_port::port_substitute` over `OsEntropyAdapter` against deterministic local `SeededStream` (`EntropyPortDeterminismMode::VerifySeededReplayParity`), narrowed `EntropyHandleScope` (`32..=64` within `1..=4096`), and `InjectedFailure` (`EntropyPortFaultContractMode::VerifyPreEffectMemberFault`) fixtures so package checks require zero live OS kernel fault or randomness coupling.
//!   - Out-of-band live verification (`#[cfg(test)]` `#[ignore]` target executed outside package checks by `orchestrate` at its live-verification cadence) runs `run_entropy_port_contract` from `entropy_port::port_substitute` over real `OsEntropyAdapter::try_new` handles (`1..=4096` active handle and `32..=64` narrowed handle) under `EntropyPortDeterminismMode::LiveNonRepeatingEntropy` and `EntropyPortFaultContractMode::OmitLiveFaultInjection`;
//!     rationale: keeping live OS verification `#[ignore]` separates deterministic package checks from host-kernel scheduling while allowing `orchestrate` to detect drift between live OS CSPRNG behavior and `entropy-port` contract expectations and route any live failure to the owner queue without failing a folder.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `CR-05@v2`
//!
//! Branches (`OsEntropyAdapter::try_new`):
//! - `BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION`:
//!   Condition: `!params.declaration.allowed_draw_bounds().encloses(params.settings.allowed_draw_bounds())` so `params.declaration.try_narrow_to_settings(params.settings)` returns `Err(declaration_error)`.
//!   Decision: refuses adapter construction when `params.settings` requests draw-width authority wider than `params.declaration`'s active `EntropyHandleScope`, wrapping `declaration_error` intact inside `OsEntropyError::DeclarationScope`; rationale: enforcing monotonic enclosure between pre-fold `OsEntropyDeclaration` and `OsEntropySettings` prevents a composition-root wiring mismatch from widening a holder's declared least-authority scope.
//!   Dependency: `OsEntropyDeclaration::try_narrow_to_settings`.
//!   Outcome: returns `Err(OsEntropyError::DeclarationScope(declaration_error))` carrying `OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { .. })` intact.
//! - `BRANCH-ADAPTER-TRY-NEW-VALID`:
//!   Condition: `params.declaration.allowed_draw_bounds().encloses(params.settings.allowed_draw_bounds())` so `params.declaration.try_narrow_to_settings(params.settings)` returns `Ok(effective_declaration)`.
//!   Decision: binds `declaration: effective_declaration` (preserving `member_declaration()` at `1..=4096` while narrowing `scoped_declaration()` and `handle_scope()` to `params.settings.allowed_draw_bounds()`) and `draw_source: OsCsprngSource::OperatingSystemKernel`.
//!   Dependency: `OsEntropyDeclaration::try_narrow_to_settings`.
//!   Outcome: returns `Ok(OsEntropyAdapter)` scoped strictly to `params.settings.allowed_draw_bounds()`.
//!
//! Branches (`OsEntropyAdapter` inspection accessors):
//! - `BRANCH-ADAPTER-INSPECT-IDENTIFIER`:
//!   Condition: validated `OsEntropyAdapter` borrowed by shared reference via `OsEntropyAdapter::identifier`.
//!   Decision: delegates member identity inspection to `self.declaration.identifier()`.
//!   Dependency: `OsEntropyDeclaration::identifier`.
//!   Outcome: returns `EntropyIdentifier::Os`.
//! - `BRANCH-ADAPTER-INSPECT-DECLARATIONS`:
//!   Condition: validated `OsEntropyAdapter` borrowed by shared reference via `declaration`, `member_declaration`, or `scoped_declaration`.
//!   Decision: `declaration` reads `self.declaration` by copy, `member_declaration` delegates to `self.declaration.member_declaration()`, and `scoped_declaration` delegates to `self.declaration.scoped_declaration()`.
//!   Dependency: `OsEntropyDeclaration::member_declaration` and `OsEntropyDeclaration::scoped_declaration`.
//!   Outcome: returns the bound `OsEntropyDeclaration`, full-domain `1..=4096` `EntropyDeclaration`, or holder-scoped `EntropyDeclaration` by value.
//! - `BRANCH-ADAPTER-INSPECT-BOUNDS-AND-SCOPE`:
//!   Condition: validated `OsEntropyAdapter` borrowed by shared reference via `member_draw_bounds`, `handle_scope`, or `allowed_draw_bounds`.
//!   Decision: `member_draw_bounds` delegates to `self.declaration.member_draw_bounds()`, `handle_scope` delegates to `self.declaration.handle_scope()`, and `allowed_draw_bounds` delegates to `self.declaration.allowed_draw_bounds()`.
//!   Dependency: `OsEntropyDeclaration::member_draw_bounds`, `OsEntropyDeclaration::handle_scope`, and `OsEntropyDeclaration::allowed_draw_bounds`.
//!   Outcome: returns the full `1..=4096` `EntropyDrawBounds`, bound `EntropyHandleScope`, or holder-narrowed `EntropyDrawBounds` by value.
//!
//! Branches (`OsEntropyAdapter::admits_draw_byte_length`):
//! - `BRANCH-ADAPTER-ADMITS-DRAW-WIDTH`:
//!   Condition: `self.declaration.admits_draw_byte_length(draw_byte_length)` is `true`.
//!   Decision: delegates draw-width membership checking to `OsEntropyDeclaration::admits_draw_byte_length`.
//!   Dependency: `OsEntropyDeclaration::admits_draw_byte_length`.
//!   Outcome: returns `true`.
//! - `BRANCH-ADAPTER-REJECTS-DRAW-WIDTH`:
//!   Condition: `self.declaration.admits_draw_byte_length(draw_byte_length)` is `false`.
//!   Decision: rejects `draw_byte_length` outside `self.allowed_draw_bounds()` even when `draw_byte_length` lies inside the wider `1..=4096` operating-system adapter domain.
//!   Dependency: `OsEntropyDeclaration::admits_draw_byte_length`.
//!   Outcome: returns `false`.
//!
//! Branches (`OsEntropyAdapter::try_narrow_handle_scope`):
//! - `BRANCH-ADAPTER-NARROW-WIDENING-REFUSED`:
//!   Condition: `!self.allowed_draw_bounds().encloses(narrower_draw_bounds)` so `self.declaration.try_narrow_draw_bounds(narrower_draw_bounds)` returns `Err(declaration_error)`.
//!   Decision: refuses any attempt to widen draw-width authority beyond `self.allowed_draw_bounds()` and wraps `declaration_error` intact inside `OsEntropyError::DeclarationScope`; rationale: adapter handles are monotonic least-authority capabilities that composition roots may narrow for stricter consumers and never widen.
//!   Dependency: `OsEntropyDeclaration::try_narrow_draw_bounds`.
//!   Outcome: returns `Err(OsEntropyError::DeclarationScope(declaration_error))` carrying `OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { .. })` intact.
//! - `BRANCH-ADAPTER-NARROW-VALID`:
//!   Condition: `self.allowed_draw_bounds().encloses(narrower_draw_bounds)`.
//!   Decision: narrows `self.declaration` via `self.declaration.try_narrow_draw_bounds(narrower_draw_bounds)` without panicking or unwrapping, preserving the active `OsCsprngSource` configuration on the narrowed handle.
//!   Dependency: `OsEntropyDeclaration::try_narrow_draw_bounds`.
//!   Outcome: returns `Ok(OsEntropyAdapter)` preserving `member_draw_bounds` (`1..=4096`) with `declaration`, `scoped_declaration`, and `handle_scope` narrowed strictly to `narrower_draw_bounds`.
//!
//! Branches (`OsEntropyAdapter::fmt` for `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-DEBUG-SECRET-FREE`:
//!   Condition: `OsEntropyAdapter` formatted via `std::fmt::Debug`.
//!   Decision: emits struct `"OsEntropyAdapter"` with non-secret fields `identifier` (`self.identifier()`), `member_draw_bounds` (`self.member_draw_bounds()`), `allowed_draw_bounds` (`self.allowed_draw_bounds()`), and `handle_scope` (`self.handle_scope()`) via `std::fmt::Formatter::debug_struct`, omitting internal `OsCsprngSource` state and zero secret material.
//!   Dependency: `OsEntropyAdapter::identifier`, `OsEntropyAdapter::member_draw_bounds`, `OsEntropyAdapter::allowed_draw_bounds`, `OsEntropyAdapter::handle_scope`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free adapter diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`resolve_adapter_draw_forms`, `fill_os_csprng_bytes`, and `encode_drawn_entropy_output`):
//! - `BRANCH-RESOLVE-ADAPTER-FORMS-REFUSED`:
//!   Condition: `declaration.resolve_draw_forms(draw_byte_length)` returns `Err(declaration_error)` (zero width, width above `OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`, or width outside `declaration.allowed_draw_bounds()`).
//!   Decision: packages `declaration_error` unchanged via `OsEntropyError::package_declaration_scope_error(declaration_error)`.
//!   Dependency: `OsEntropyDeclaration::resolve_draw_forms` and `OsEntropyError::package_declaration_scope_error`.
//!   Outcome: returns `Err(EntropyError)` (`OsAdapterResolvedFormsReturn`) pairing `EntropyDisposition::ValueRefusal` with opaque member source `OsEntropyError::DeclarationScope(declaration_error)`.
//! - `BRANCH-RESOLVE-ADAPTER-FORMS-ADMITTED`:
//!   Condition: `declaration.resolve_draw_forms(draw_byte_length)` returns `Ok(resolved_forms)`.
//!   Decision: forwards pre-validated `resolved_forms` binding `plan_params`, `request_form`, `draw_form`, `payload_secret_form` (`SecretMaterialKind::EntropyDraw`, `SecretCustodyClass::MemoryOnly`), and `framed_encoding_secret_form`.
//!   Dependency: `OsEntropyDeclaration::resolve_draw_forms`.
//!   Outcome: returns `Ok(resolved_forms)` (`OsAdapterResolvedFormsReturn`).
//! - `BRANCH-CSPRNG-FILL-KERNEL-FAILURE`:
//!   Condition: allocating `raw_draw_bytes = vec![0_u8; requested_byte_length]` and invoking `draw_source` (`getrandom::fill(&mut raw_draw_bytes)` under `OsCsprngSource::OperatingSystemKernel` with `getrandom::SysRng` statically bound to `rand_core::TryCryptoRng`, or `#[cfg(test)]` `OsCsprngSource::InjectedFailure`) returns `Err(vendor_error)`.
//!   Decision: overwrites `raw_draw_bytes` in place via `zeroize::Zeroize::zeroize` prior to releasing heap memory and packages `OsCsprngFailureParams { requested_byte_length, vendor_error }` via `OsEntropyError::package_getrandom_failure`; rationale: zeroizing the destination buffer before error return guarantees no partially written kernel bytes remain in deallocated memory on an interrupted or failed OS CSPRNG read.
//!   Dependency: `getrandom::fill`, `zeroize::Zeroize::zeroize`, and `OsEntropyError::package_getrandom_failure`.
//!   Outcome: returns `Err(EntropyError)` (`OsKernelCsprngDrawReturn`) pairing `EntropyDisposition::PreEffectFailure` with opaque member source `OsEntropyError::KernelCsprng(failure)` (`failure.requested_byte_length() == requested_byte_length`).
//! - `BRANCH-CSPRNG-FILL-SUCCESS`:
//!   Condition: invoking `draw_source` (`getrandom::fill(&mut raw_draw_bytes)` under `OsCsprngSource::OperatingSystemKernel`, or `#[cfg(test)]` deterministic `KMAC256` block derivation under `OsCsprngSource::SeededStream` dropping its `std::sync::MutexGuard` synchronously) returns `Ok(())`.
//!   Decision: transfers ownership of the filled `requested_byte_length`-byte `Vec<u8>` directly to post-draw `SecretWrapper` encapsulation without intermediate copying.
//!   Dependency: `getrandom::fill` (and `SecretWrapper::keyed_digest` with `u64::checked_add` and `u32::try_from` under `#[cfg(test)]` `OsCsprngSource::SeededStream`).
//!   Outcome: returns `Ok(raw_draw_bytes)` (`OsKernelCsprngDrawReturn`) of exact byte length `requested_byte_length`.
//! - `BRANCH-ENCODE-ADAPTER-OUTPUT-REFUSED`:
//!   Condition: `SecretWrapper::try_new(SecretWrapperConstructorParams { form_descriptor: resolved_forms.payload_secret_form, secret_bytes: raw_draw_bytes })` returns `Err(secret_error)` (scrubbing `raw_draw_bytes` in place before returning `EntropyDeclarationError::SecretWrapper(secret_error)`) or `EntropyDrawProduct::encode(EncodeEntropyDrawParams { form_descriptor: resolved_forms.draw_form, view: EntropyDrawView { random_bytes } })` returns `Err(encode_error)` (dropping `EntropyDrawView` so its `SecretWrapper` zeroizes on drop).
//!   Decision: packages the resulting `EntropyDeclarationError` unchanged via `OsEntropyError::package_output_product_error`.
//!   Dependency: `SecretWrapper::try_new`, `EntropyDrawProduct::encode`, and `OsEntropyError::package_output_product_error`.
//!   Outcome: returns `Err(EntropyError)` (`EntropyPortReturn`) pairing `EntropyDisposition::PreEffectFailure` with opaque member source `OsEntropyError::OutputProduct(error)`.
//! - `BRANCH-ENCODE-ADAPTER-OUTPUT-SUCCESS`:
//!   Condition: `SecretWrapper::try_new` admits `raw_draw_bytes` under `resolved_forms.payload_secret_form` (`SecretFormDescriptor::EntropyDraw`, `SecretCustodyClass::MemoryOnly`) and `EntropyDrawProduct::encode` frames `EntropyDrawProduct` under `resolved_forms.draw_form`.
//!   Decision: moves `raw_draw_bytes` into `SecretWrapper` without extra heap allocation, encodes the `6`-byte versioned canonical `EntropyDrawProduct` (`ENTROPY_DRAW_ENCODING_TAG = 0xE1`, `ENTROPY_ENCODING_VERSION_V1 = 1`, little-endian `u32` width, secret payload bytes), and drops the intermediate `EntropyDrawView` so its payload buffer zeroizes immediately while `EntropyOutput` retains sole secret-wrapped custody.
//!   Dependency: `SecretWrapper::try_new` and `EntropyDrawProduct::encode`.
//!   Outcome: returns `Ok(EntropyOutput { random_bytes })` (`EntropyPortReturn`).
//!
//! Branches (`<OsEntropyAdapter as IEntropyPort>::invoke`):
//! - `BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2`:
//!   Condition: inside the `OS_ENTROPY_INVOKE_SPAN_NAME` `tracing` span carrying `(run_key, stage_id, member_id)` from `payload.idempotency_key` and `EntropyIdentifier::Os.name()`, `accept_entropy(&EntropyAcceptanceDeps {}, EntropyAcceptanceParams { declaration: self.declaration.scoped_declaration(), plan_params: params.plan_params }, EntropyAcceptancePayload { input_forms: input.input_forms() })` over `EntropyInvocationEnvelope::Fresh(input)` returns `Err(_composition_refusal)` (zero width, width above `4096`, width outside `self.declaration.allowed_draw_bounds()`, or `RequestWidthMatchesPlanDrawWidth` cross-slot mismatch).
//!   Decision: refuses on receipt prior to `EntropyRequestProduct::decode_receipt` and prior to any OS CSPRNG read via `EntropyError::from_refusal_detail(EntropyRefusalParams { disposition: EntropyDisposition::ValueRefusal, detail: EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request } })`, emitting a secret-free structured `tracing::warn!` refusal event (plus a structured bound-reached event naming `"handle_scope.allowed_draw_bounds"` whenever `params.plan_params.draw_byte_length` or `input_forms.request.draw_byte_length()` lies outside `self.declaration.allowed_draw_bounds()`), dropping the span guard before returning the ready future.
//!   Dependency: `EntropyInput::input_forms`, `accept_entropy`, `EntropyError::from_refusal_detail`, `tracing::info_span!`, `tracing::warn!`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` pairing `EntropyDisposition::ValueRefusal` with `EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request }`.
//! - `BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT@v2`:
//!   Condition: `accept_entropy` returns `Ok(computed_output_forms)` and `input.request.decode_receipt(input_forms.request)` returns `Err(declaration_error)`.
//!   Decision: refuses the malformed canonical request frame prior to any OS CSPRNG read by packaging `declaration_error` unchanged via `OsEntropyError::package_request_receipt_error`, emitting a secret-free structured `tracing::warn!` event carrying `disposition` (`"value_refusal"`), `cause_kind` (`"member_source"`), `member_error_kind` (`"request_receipt"`), and `%input_forms.request`, and dropping the span guard before returning the ready future.
//!   Dependency: `accept_entropy`, `EntropyRequestProduct::decode_receipt`, `OsEntropyError::package_request_receipt_error`, `tracing::info_span!`, `tracing::warn!`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` pairing `EntropyDisposition::ValueRefusal` with opaque member source `OsEntropyError::RequestReceipt(declaration_error)` recoverable via `OsEntropyError::recover_from_entropy_error`.
//! - `BRANCH-INVOKE-CSPRNG-FAILURE@v2`:
//!   Condition: `accept_entropy` returns `Ok(computed_output_forms)`, `input.request.decode_receipt(input_forms.request)` returns `Ok(request_view)`, `resolve_adapter_draw_forms(&self.declaration, request_view.draw_byte_length)` returns `Ok(resolved_forms)`, and `fill_os_csprng_bytes(&self.draw_source, request_view.draw_byte_length)` returns `Err(error)` (`OsEntropyError::KernelCsprng` under `EntropyDisposition::PreEffectFailure`).
//!   Decision: emits a secret-free structured `tracing::warn!` event inside the `(run_key, stage_id, member_id)` span carrying `disposition` (`"pre_effect_failure"`), `cause_kind` (`"member_source"`), `member_error_kind` (`"kernel_csprng"`), and `%input_forms.request` with zero raw secret bytes, drops the span guard synchronously, and surfaces `error` unchanged.
//!   Dependency: `accept_entropy`, `EntropyRequestProduct::decode_receipt`, `resolve_adapter_draw_forms`, `fill_os_csprng_bytes`, `tracing::info_span!`, `tracing::warn!`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` pairing `EntropyDisposition::PreEffectFailure` with opaque member source `OsEntropyError::KernelCsprng(failure)` recoverable via `OsEntropyError::recover_from_entropy_error`.
//! - `BRANCH-INVOKE-DRAW-SUCCESS@v2`:
//!   Condition: `accept_entropy` returns `Ok(computed_output_forms)`, `input.request.decode_receipt(input_forms.request)` returns `Ok(request_view)`, `resolve_adapter_draw_forms(&self.declaration, request_view.draw_byte_length)` returns `Ok(resolved_forms)` matching `computed_output_forms.random_bytes`, `fill_os_csprng_bytes(&self.draw_source, request_view.draw_byte_length)` returns `Ok(raw_draw_bytes)`, and `encode_drawn_entropy_output(resolved_forms, raw_draw_bytes)` returns `Ok(output)`.
//!   Decision: emits a secret-free structured `tracing::info!` outcome event inside the `(run_key, stage_id, member_id)` span carrying `member_id` (`"os"`), `request_form` (`%input_forms.request`), and `output_form` (`%computed_output_forms.random_bytes`) without reading or formatting secret draw bytes, drops the span guard synchronously so zero guard spans an `.await` point, and returns `output`.
//!   Dependency: `accept_entropy`, `EntropyRequestProduct::decode_receipt`, `resolve_adapter_draw_forms`, `fill_os_csprng_bytes`, `encode_drawn_entropy_output`, `tracing::info_span!`, `tracing::info!`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving directly to `Ok(EntropyOutput { random_bytes })` whose `EntropyDrawProduct` wraps `request_view.draw_byte_length` OS CSPRNG random bytes inside memory-only zeroize-on-drop `SecretWrapper` custody (`SecretMaterialKind::EntropyDraw`, `SecretCustodyClass::MemoryOnly`).

mod interface;
mod invoke;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_draw;

pub use self::interface::{
    OS_ENTROPY_INVOKE_SPAN_NAME, OsEntropyAdapter, OsEntropyAdapterConstructorParams,
    OsEntropyAdapterReturn,
};
#[cfg(test)]
use self::invoke::{encode_drawn_entropy_output, fill_os_csprng_bytes, resolve_adapter_draw_forms};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OsEntropyAdapterConstructorParamsOverrides, build_os_entropy_adapter,
    build_os_entropy_adapter_constructor_params,
};

#[cfg(test)]
use std::sync::Mutex;

use entropy_port::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyHandleScope, EntropyIdentifier,
};

use crate::declaration::OsEntropyDeclaration;
use crate::error::OsEntropyError;

use self::interface::OsCsprngSource;

impl OsCsprngSource {
    fn preserve_for_narrowed_handle(&self) -> Self {
        match self {
            Self::OperatingSystemKernel => Self::OperatingSystemKernel,
            #[cfg(test)]
            Self::SeededStream {
                seed,
                next_draw_sequence,
            } => {
                let current_sequence = match next_draw_sequence.lock() {
                    Ok(guard) => *guard,
                    Err(poisoned) => *poisoned.into_inner(),
                };
                Self::SeededStream {
                    seed: *seed,
                    next_draw_sequence: Mutex::new(current_sequence),
                }
            }
            #[cfg(test)]
            Self::InjectedFailure { vendor_error } => Self::InjectedFailure {
                vendor_error: *vendor_error,
            },
        }
    }
}

impl OsEntropyAdapter {
    /// Verifies fail-closed that `params.declaration` encloses `params.settings`'s holder draw-width interval and constructs a holder-scoped operating-system CSPRNG adapter.
    pub fn try_new(params: OsEntropyAdapterConstructorParams) -> OsEntropyAdapterReturn {
        let effective_declaration = params
            .declaration
            .try_narrow_to_settings(params.settings)
            .map_err(OsEntropyError::DeclarationScope)?;
        Ok(Self {
            declaration: effective_declaration,
            draw_source: OsCsprngSource::OperatingSystemKernel,
        })
    }

    #[cfg(test)]
    pub(super) const fn new_seeded_for_test(declaration: OsEntropyDeclaration, seed: u64) -> Self {
        Self {
            declaration,
            draw_source: OsCsprngSource::SeededStream {
                seed,
                next_draw_sequence: Mutex::new(0),
            },
        }
    }

    #[cfg(test)]
    pub(super) fn new_injected_failure_for_test(
        declaration: OsEntropyDeclaration,
        custom_error_code: u16,
    ) -> Self {
        Self {
            declaration,
            draw_source: OsCsprngSource::InjectedFailure {
                vendor_error: getrandom::Error::new_custom(custom_error_code),
            },
        }
    }

    /// Returns [`EntropyIdentifier::Os`] identifying the operating-system entropy adapter member.
    #[must_use]
    pub const fn identifier(&self) -> EntropyIdentifier {
        self.declaration.identifier()
    }

    /// Returns the bound holder-scoped [`OsEntropyDeclaration`] by copy.
    #[must_use]
    pub const fn declaration(&self) -> OsEntropyDeclaration {
        self.declaration
    }

    /// Returns the full-domain `1..=4096` operating-system [`EntropyDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> EntropyDeclaration {
        self.declaration.member_declaration()
    }

    /// Returns the holder-scoped [`EntropyDeclaration`] narrowed to [`Self::allowed_draw_bounds`].
    #[must_use]
    pub const fn scoped_declaration(&self) -> EntropyDeclaration {
        self.declaration.scoped_declaration()
    }

    /// Returns the full-domain `1..=4096` operating-system [`EntropyDrawBounds`].
    #[must_use]
    pub const fn member_draw_bounds(&self) -> EntropyDrawBounds {
        self.declaration.member_draw_bounds()
    }

    /// Returns the bound holder-scoped [`EntropyHandleScope`].
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.declaration.handle_scope()
    }

    /// Returns the active holder-narrowed [`EntropyDrawBounds`].
    #[must_use]
    pub const fn allowed_draw_bounds(&self) -> EntropyDrawBounds {
        self.declaration.allowed_draw_bounds()
    }

    /// Returns `true` when `draw_byte_length` lies inside [`Self::allowed_draw_bounds`].
    #[must_use]
    pub const fn admits_draw_byte_length(&self, draw_byte_length: usize) -> bool {
        self.declaration.admits_draw_byte_length(draw_byte_length)
    }

    /// Monotonically narrows this handle's least-authority draw scope to `narrower_draw_bounds`, refusing any widening attempt with [`OsEntropyError::DeclarationScope`].
    pub fn try_narrow_handle_scope(
        &self,
        narrower_draw_bounds: EntropyDrawBounds,
    ) -> OsEntropyAdapterReturn {
        let narrowed_declaration = self
            .declaration
            .try_narrow_draw_bounds(narrower_draw_bounds)
            .map_err(OsEntropyError::DeclarationScope)?;
        Ok(Self {
            declaration: narrowed_declaration,
            draw_source: self.draw_source.preserve_for_narrowed_handle(),
        })
    }
}

impl std::fmt::Debug for OsEntropyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsEntropyAdapter")
            .field("identifier", &self.identifier())
            .field("member_draw_bounds", &self.member_draw_bounds())
            .field("allowed_draw_bounds", &self.allowed_draw_bounds())
            .field("handle_scope", &self.handle_scope())
            .finish()
    }
}
