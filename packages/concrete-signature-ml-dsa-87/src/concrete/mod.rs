//! Cohesive pure-Rust Category 5 `FIPS 204` `ML-DSA-87` `ISignaturePort` concrete implementation drawing hedged randomness strictly through injected entropy in narrow `deps` and zeroizing transient secret material over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//! Executes on-receipt acceptance, `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment verification, hedged randomness draws, signing, verification, NIST ACVP and Wycheproof vector checks, reusable producer and consumer contract test runners, and `criterion` microbenchmarks over [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], and [`signature_port::call`], capturing all `#[cfg(test)]` `tracing` assertions strictly through `telemetry_capture::capture` (`telemetry-capture` `[dev-dependencies]` with `features = ["test-support"]`).
//!
//! This concrete-implementation folder sits at the top of `concrete-signature-ml-dsa-87` and owns `MlDsa87SignatureConcrete`, implementing the cohesive `dyn`-compatible `ISignaturePort` trait from [`signature_port::port`] whole for `SignatureIdentifier::MlDsa87` (`ML_DSA_87_MEMBER_IDENTIFIER` from [`crate::settings`], `SignatureSchemeId::MlDsa87` `0x0001_u16` from [`protocol_products::key_commitment`]) with pure-Rust `fips204` and `tiny-keccak` (`features = ["cshake"]`) kept strictly private and zero vendor types exposed on any public or `test-support` surface (`CR-03@v2`).
//! Address derivation over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`] stays inside `chain-forms-port` and subset-only public-key recovery is absent (`exposes_address_derivation == false`, `exposes_public_key_recovery == false`), while `SignatureVerificationProduct` omits raw signature bytes so replay protection keys strictly on explicit nonces (`IntentNonce`, `VoucherNonce`, and `ReplayKeyingModeIdentifier` from [`protocol_products::intent_and_voucher_forms`] and [`protocol_products::key_commitment`], `CR-03@v2`).
//! Both `sign` and `verify` validate received slot form descriptors through `accept_signature_forms` from [`signature_port::acceptance`] ahead of `decode_receipt`, and enforce post-decode `accept_signature_forms` `SignatureKeyProvenance` (`S40` `disallowed_component_commitments` exclusion and cross-slot signer key-commitment equality), `declared_context_bounds` (`ctx <= 255 B`), and cross-layer alignment.
//! Both operations also enforce normative `CT-KEY-COMMIT-V1` `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)`) key-commitment binding over `X = MlDsa87Declaration::frame_verifying_key_commitment_preimage(public_key_bytes)` (`SigningKeyView::public_key_commitment` against the derived `2,592`-byte public key ahead of `entropy-port`, and `VerifyingKeyView::key_commitment` against `VerifyingKeyView::public_key_bytes` ahead of `FIPS 204` Algorithm 3 verification) as `ValueRefusal` (`MemberSource(MlDsa87Error)`), leaving `SingleUseSigningMaterial` from [`signature_port::declaration`] unconsumed for move recovery inside `SignatureError` from [`signature_port::error`] on every `Sign` refusal (`CR-03@v2`).
//! Hedged `FIPS 204` Algorithm 2 signing draws its `32`-byte `rnd` strictly through the injected `entropy-port` family call in narrow `deps` under a deterministic `IdempotencyScopeKind::InnerFamilyCall` child key derived via `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`] (holding zero ambient clock dependency and zero lock guards across `.await`), preserves any inner `EntropyError` from [`entropy_port::error`] unchanged inside `MlDsa87Error` from [`crate::error`], commits `SingleUseSigningMaterial` once via `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`] solely after cryptographic signing and `DigitalSignatureProduct::try_new` succeed, and scrubs every transient seed, expanded-key, private-key, and `rnd` secret buffer via `zeroize::Zeroizing` on every exit path (`CR-03`).
//! Every `sign` and `verify` invocation executes inside a direct `tracing::info_span!` attached across its `Send` future via `tracing::Instrument::instrument` (holding zero non-`Send` span guards across `.await`) carrying secret-free `(run_key, stage_id, member_id, operation, layer_role)` correlation fields and emits one secret-free structured outcome event (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) carrying monotonic elapsed microseconds (`std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` under `#[cfg(target_arch = "wasm32")]`, recorded strictly as write-only telemetry without entering any branch decision, output product, or error so `concrete` stays deterministic, WASM-compatible, and independent of `clock-port`) alongside canonical identifier `.name()` spellings and form-descriptor summaries alone.
//!
//! Requirements:
//! - `CR-03@v2`
//! - `E93`
//!
//! Architectural surface and owned types (with zero `Default` derives on production types, zero `HashMap`/`HashSet`, zero `unsafe_code`, zero `as` casts, and zero leaked `fips204` or `tiny-keccak` vendor types):
//! - Child idempotency-key label and direct `tracing` span constants:
//!   - `pub const ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL: &[u8] = b"concrete-signature-ml-dsa-87.hedged-sign.entropy.v1"` (`51` bytes within `1..=MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` `256` from [`boundary_wrappers::idempotency_primitives`], isolating hedged `ML-DSA-87` inner entropy calls from sibling stages and inner calls).
//!   - `pub const ML_DSA_87_SIGN_SPAN_NAME: &str = "concrete_signature_ml_dsa_87.sign"` and `pub const ML_DSA_87_VERIFY_SPAN_NAME: &str = "concrete_signature_ml_dsa_87.verify"`.
//! - Narrow collaborator bundle, constructor parameter object, and direct two-arm construction return:
//!   - `MlDsa87SignatureConcreteDeps` (`Clone`, custom secret-free `std::fmt::Debug` rendering sorted registered `EntropyIdentifier` keys via `EntropyCallDeps` without requiring `Debug` on `dyn IEntropyPort`, `Send + Sync + 'static`):
//!     Carries `pub entropy_deps: EntropyCallDeps` and `pub call_entropy: EntropyCallFn` from [`entropy_port::call`] alone (narrow `deps` holding only the hedged `entropy-port` inner-call dependency, with zero `clock-port`, zero `hashing-port`, zero `kdf-port`, and zero sibling concrete or adapter handles).
//!   - `MlDsa87SignatureConcreteConstructorParams` (`Clone`, `Debug`, `Send + Sync + 'static`):
//!     Pairs `pub deps: MlDsa87SignatureConcreteDeps`, `pub settings: MlDsa87Settings` from [`crate::settings`], and `pub inner_entropy_declaration: EntropyDeclaration` from [`entropy_port::declaration`] (admitted against `ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS` and `ML_DSA_87_INNER_ENTROPY_INPUT_FORMS` via `accept_entropy` from [`entropy_port::acceptance`] and narrowed strictly to the holder's `32..=32` `EntropyHandleScope` via `MlDsa87Declaration::scope_inner_entropy_declaration` from [`crate::declaration`]).
//!   - Direct two-arm construction return alias `MlDsa87SignatureConcreteReturn = Result<MlDsa87SignatureConcrete, MlDsa87Error>` over [`crate::error`] (zero per-function return wrapper structs).
//! - Cohesive `ISignaturePort` concrete `MlDsa87SignatureConcrete` (`Send + Sync + 'static`, custom secret-free `std::fmt::Debug`, zero internal locks, holding private `deps: MlDsa87SignatureConcreteDeps`, `declaration: MlDsa87Declaration`, and `scoped_entropy_declaration: EntropyDeclaration`):
//!   - Constructed exclusively via `pub fn try_new(params: MlDsa87SignatureConcreteConstructorParams) -> MlDsa87SignatureConcreteReturn`, validating `params.inner_entropy_declaration` through `accept_entropy` and narrowing it via `MlDsa87Declaration::scope_inner_entropy_declaration` so the concrete retains least-authority `32..=32` inner-entropy metadata.
//!   - Exposes metadata accessors `pub const fn declaration(&self) -> &MlDsa87Declaration`, `pub const fn family_declaration(&self) -> &SignatureMemberDeclaration`, `pub const fn settings(&self) -> MlDsa87Settings`, `pub const fn scoped_entropy_declaration(&self) -> EntropyDeclaration`, and `pub const fn member_identifier(&self) -> SignatureIdentifier` (`ML_DSA_87_MEMBER_IDENTIFIER`).
//!   - Implements `ISignaturePort` from [`signature_port::port`] (`fn sign<'a>(&'a self, params: SignatureSignParams, payload: SignatureSignPayload) -> SignatureSignFuture<'a>` and `fn verify<'a>(&'a self, params: SignatureVerifyParams, payload: SignatureVerifyPayload) -> SignatureVerifyFuture<'a>`):
//!     - `sign` validates pre-decode receipt forms via `accept_signature_forms`, narrows `SigningKeyFormDescriptor` via `MlDsa87SigningKeyEncoding::narrow_descriptor`, borrow-decodes `SigningMaterialSlot` and `SignatureMessageProduct` without consuming `SingleUseSigningMaterial`, runs post-decode `accept_signature_forms` with `SignatureKeyProvenance` (`S40` `disallowed_component_commitments`), and enforces `declared_context_bounds` and key byte widths.
//!       It reconstructs and zeroizes the transient `fips204` Category 5 `ML-DSA-87` signing key and derives its `2,592`-byte public key (`FIPS 204` Algorithm 1 seed expansion for `32`-byte `Seed` forms or `fips204` private-key deserialization plus `PrivateKey::get_public_key` for `4,896`-byte `Expanded` forms), and verifies `signing_key_view.public_key_commitment` against `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` over `X = self.declaration.frame_verifying_key_commitment_preimage(&derived_pk_bytes)` via private `tiny-keccak` ahead of `call_entropy`.
//!       It then derives the deterministic `InnerFamilyCall` child key via `StageIdempotencyKey::derive_child`, draws `32`-byte `MemoryOnly` hedged `rnd` via `(self.deps.call_entropy)` over `EntropyPortPayload` (`EntropyInvocationEnvelope::Fresh(EntropyInput)` from [`entropy_port::port`]), executes `FIPS 204` Algorithm 2 hedged signing while zeroizing `rnd` and transient private-key state on every exit path, encodes `DigitalSignatureProduct` (`4,627` bytes consistent with `ML_DSA_87_SIGNATURE_BYTES` and `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`]), and commits `SingleUseSigningMaterial` via `SingleUseCommitMode::OutputEmission` solely after signing and output encoding succeed.
//!     - `verify` runs deterministically with zero inner `entropy-port` calls (`MlDsa87OperationEntropyRequirement::DeterministicVerification`), validates pre-decode receipt forms via `accept_signature_forms` requiring explicit `VerifyingKeyFormDescriptor::MlDsa87`, decodes `VerifyingKeyProduct`, `SignatureMessageProduct`, and `DigitalSignatureProduct`, and runs post-decode `accept_signature_forms` with `SignatureKeyProvenance` (`S40` `disallowed_component_commitments` and cross-slot `signer_key_commitment == key_commitment` check).
//!       It enforces cross-slot `layer_role`, `context_policy`, `declared_context_bounds`, `2,592`-byte verifying-key width, `4,627`-byte signature width, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `verifying_key_view.key_commitment` binding over `self.declaration.frame_verifying_key_commitment_preimage(&pk_array)` via private `tiny-keccak`, executes `FIPS 204` Algorithm 3 verification via private `fips204`, and emits signature-byte-free `SignatureVerificationProduct` inheriting `SchemeId`, `VerifiedKeyCommitment`, `LayerRole`, `ContextPolicy`, and explicit-nonce `ReplayBinding`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - `pub const DEFAULT_ML_DSA_87_ENTROPY_SUBSTITUTE_SEED: u64 = 0x5EED_0870_F195_2041_u64` (used exclusively by `mock.rs` builders so production code carries zero hidden defaults).
//!   - Owned-object builders `MlDsa87SignatureConcreteDepsOverrides` (`#[derive(Default)]`) + `build_ml_dsa_87_signature_concrete_deps` (defaulting `entropy_deps` to a deterministic `32..=32`-scoped `EntropyPortSubstitute` wired under `EntropyIdentifier::Os` and `call_entropy` to `entropy_port::call::call_entropy`), `MlDsa87SignatureConcreteConstructorParamsOverrides` (`#[derive(Default)]`) + `build_ml_dsa_87_signature_concrete_constructor_params` (defaulting `settings` via `build_ml_dsa_87_settings` from [`crate::settings`] and `inner_entropy_declaration` to a `32..=32`-scoped `EntropyDeclaration` for `EntropyIdentifier::Os`), and real-instance builder `build_ml_dsa_87_signature_concrete` calling `MlDsa87SignatureConcrete::try_new` (with zero concrete mock class and zero invalidators on trusted constructor params).
//!   - Deterministic keypair fixture helper `build_ml_dsa_87_contract_keypair_fixtures() -> std::collections::BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>` deriving real `FIPS 204` `ML-DSA-87` keypairs and canonical `NIST SP 800-185` `cSHAKE256-512` `CT-KEY-COMMIT-V1` key commitments over `MlDsa87Declaration::frame_verifying_key_commitment_preimage` across all four `MlDsa87SigningKeyForm::ALL` variants aligned with `SignatureContractKeypairFixture` from [`signature_port::call`], reused by contract tests and external `bench.rs` without leaking `fips204` or `tiny-keccak` types (custom-seeded `EntropyCallDeps` values are constructed directly via `entropy_port::port_substitute` and `entropy_port::call` builders rather than wrapped in `mock.rs`).
//! - Verification suites (`#[cfg(test)]`) and external `criterion` microbenchmark (`src/concrete/bench.rs`):
//!   - Unit, vector, and contract tests prove every branch tag, `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment binding and mismatch refusal on both `Sign` and `Verify`, NIST ACVP `FIPS 204` `ML-DSA-87` KAT vectors (`keyGen`, `sigGen`, `sigVer` across empty and non-empty `ctx` up to `255 B` including `CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT` `b"chaintorrent.claim-voucher.v1"`), and Wycheproof `ML-DSA-87` positive and negative edge-case vectors (corrupted hints, out-of-range `z`, modified `c_tilde`, tampered keys/messages/contexts, and cross-layer substitutions).
//!     They also exercise reusable `run_signature_producer_contract` and `run_signature_consumer_contract` runners from [`signature_port::call`], inner `entropy-port` fault injection and unselected-identifier preservation with single-use move recovery, post-decode `S40` component-key exclusion and cross-slot key-commitment mismatch refusals, and secret-free `Debug`/`Display`/`tracing` rendering captured exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, local capture harness, warmup retry loop, `yield_now`, or `sleep`; `CR-03@v2`).
//!   - External `[[bench]]` target `src/concrete/bench.rs` (`name = "concrete"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`) exercises strictly the public and `test-support` surface over `criterion` to measure Category 5 `ML-DSA-87` signing (seed and expanded key forms, persistent and single-use custody) and verification microbenchmarks (`E93`).
//!
//! Branches (`MlDsa87SignatureConcrete::try_new`):
//! - `BRANCH-CONCRETE-TRY-NEW-ENTROPY-ACCEPTANCE-REFUSED`: Condition: `params.inner_entropy_declaration` fails `accept_entropy` for `(params.inner_entropy_declaration, ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS, ML_DSA_87_INNER_ENTROPY_INPUT_FORMS)` (such as `draw_bounds()` excluding `32` bytes).
//!   Decision: constructs `declaration = MlDsa87Declaration::from_settings(MlDsa87DeclarationFromSettingsParams { settings: params.settings })`, evaluates `accept_entropy` over `params.inner_entropy_declaration`, fails closed before constructing `MlDsa87SignatureConcrete`, and preserves `EntropyCompositionRefusal` unchanged inside `MlDsa87ErrorReason::EntropyAcceptance` (`CR-03`).
//!   Dependency: `MlDsa87Declaration::from_settings` from [`crate::declaration`], `accept_entropy` from [`entropy_port::acceptance`], and `MlDsa87Error::new` from [`crate::error`].
//!   Outcome: returns `Err(MlDsa87Error)` whose `reason()` is `MlDsa87ErrorReason::EntropyAcceptance(refusal)` and whose `entropy_composition_refusal()` recovers `Some(&refusal)`.
//! - `BRANCH-CONCRETE-TRY-NEW-VALID`: Condition: `params.inner_entropy_declaration` passes `accept_entropy` with computed `EntropyOutputForms == ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS` (`draw_bounds()` enclosing `32..=32`) and narrows cleanly via `declaration.scope_inner_entropy_declaration(&params.inner_entropy_declaration)`.
//!   Decision: builds `declaration` from `params.settings`, confirms inner `32`-byte hedged draw admission via `accept_entropy` (propagating any defensive output-form mismatch as `UnexpectedEntropyDrawForm` and any narrowing error as `EntropyDeclaration` without `unwrap`, `expect`, or `panic!`), narrows `scoped_entropy_declaration` strictly to `32..=32`, and seals `(params.deps, declaration, scoped_entropy_declaration)` inside `MlDsa87SignatureConcrete` (`CR-03`).
//!   Dependency: `MlDsa87Declaration::{from_settings, inner_entropy_plan_params, inner_entropy_input_forms, inner_entropy_output_forms, scope_inner_entropy_declaration}` from [`crate::declaration`], `accept_entropy` from [`entropy_port::acceptance`], and `MlDsa87Error::new` from [`crate::error`].
//!   Outcome: returns `Ok(MlDsa87SignatureConcrete)` with `scoped_entropy_declaration().draw_bounds()` equal to `32..=32` and `member_identifier() == SignatureIdentifier::MlDsa87`.
//!
//! Branches (`MlDsa87SignatureConcrete::{declaration, family_declaration, settings, scoped_entropy_declaration, member_identifier}` and `std::fmt::Debug` for `MlDsa87SignatureConcreteDeps` and `MlDsa87SignatureConcrete`):
//! - `BRANCH-CONCRETE-ACCESSORS-AND-SECRET-FREE-DEBUG`: Condition: any metadata accessor (`declaration`, `family_declaration`, `settings`, `scoped_entropy_declaration`, or `member_identifier`) is evaluated on `MlDsa87SignatureConcrete`, or `MlDsa87SignatureConcreteDeps` or `MlDsa87SignatureConcrete` is formatted via `std::fmt::Debug`.
//!   Decision: accessors project the sealed `MlDsa87Declaration`, `&SignatureMemberDeclaration`, `MlDsa87Settings`, `32..=32`-scoped `EntropyDeclaration`, and `ML_DSA_87_MEMBER_IDENTIFIER` without runtime checks; `Debug` formats sorted registered `EntropyIdentifier` keys from `entropy_deps`, `member_identifier`, and `scoped_entropy_declaration` via `std::fmt::Formatter::debug_struct` without requiring `Debug` on `dyn IEntropyPort` or exposing secret bytes or `fips204` internals (`CR-03`).
//!   Dependency: `MlDsa87Declaration::{family_declaration, settings}` from [`crate::declaration`], `EntropyCallDeps::fmt` from [`entropy_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: accessors return the sealed metadata values, and `Debug::fmt` writes secret-free diagnostic text returning `std::fmt::Result`.
//!
//! Branches (`ISignaturePort::sign` for `MlDsa87SignatureConcrete`):
//! - `BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED@v2`: Condition: pre-decode `accept_signature_forms` (called with `provenance: None` over `self.declaration.family_declaration()`, `params.plan_params`, `self.declaration.collaborator_set()`, `signing_key_form`, `signing_custody_form`, and `message_form`) returns `Err(refusal)` (including wrong operation `Verify`, disallowed layer role such as `UpstreamIngestAttestation`, disallowed context policy, foreign-scheme signing key, mismatched `SecretMaterialKind` for `PqAnchorRotationAndMigration`, wrong custody class/scope, or mismatched message form; `tracing` span/event assertions captured solely via `telemetry_capture::capture::arm`).
//!   Decision: refuses ahead of any `decode_receipt` call or inner `entropy-port` call without consuming `SingleUseSigningMaterial`, maps `refusal` via exhaustive `match` on `SignatureCompositionRefusal` to `SignatureSignInputSlot::MessageTranscript` (`MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, `ContextPolicyDisallowedForLayerAndScheme`) or `SignatureSignInputSlot::SigningKey` (all key, custody, layer-authority, operation, and collaborator refusals), recovers `payload.input.signing_material.into_single_use()` by move, constructs `SignatureError::new` (`SignaturePreEffectDisposition::ValueRefusal`, `SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot }`, `stage_idempotency_key: Some(payload.idempotency_key)`), and emits a secret-free `tracing::warn!` outcome event inside `ML_DSA_87_SIGN_SPAN_NAME` (`CR-03`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SigningMaterialSlot::{form_descriptor, into_single_use}` and `SignatureMessageProduct::form_descriptor` from [`signature_port::declaration`], `SignatureError::new` from [`signature_port::error`], and `tracing` (`info_span!`, `warn!`, `Instrument::instrument`).
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `refusal_detail() == Some(&SignatureRefusalDetail::ReceiptFormRefusal { expected_slot })`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-RECEIPT-DECODE-FAILED`: Condition: pre-decode `accept_signature_forms` succeeds, and `MlDsa87SigningKeyEncoding::narrow_descriptor(signing_key_form)` yields `Disallowed` or borrow-decoding `payload.input.signing_material.decode_receipt` or `payload.input.message.decode_receipt` returns `Err(err)` (such as a malformed canonical product encoding, unsupported encoding version, or corrupted frame under an accepted `ML-DSA-87` form descriptor).
//!   Decision: refuses without consuming `SingleUseSigningMaterial` or calling `entropy-port`, wraps `err` intact in `MlDsa87ErrorReason::SignatureDeclaration(err)` (or `DisallowedSigningKeyForm`), converts via `MlDsa87Error::into_sign_signature_error` preserving `Some(payload.idempotency_key)` and `payload.input.signing_material.into_single_use()`, and emits a secret-free `tracing::warn!` outcome event inside `ML_DSA_87_SIGN_SPAN_NAME` (`CR-03`).
//!   Dependency: `MlDsa87SigningKeyEncoding::narrow_descriptor`, `MlDsa87Error::new`, and `MlDsa87Error::into_sign_signature_error` from [`crate::error`], `SigningMaterialSlot::{decode_receipt, into_single_use}` and `SignatureMessageProduct::decode_receipt` from [`signature_port::declaration`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` recovering the intact `SignatureDeclarationError`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-POST-DECODE-PROVENANCE-REFUSED`: Condition: receipt decoding succeeds, and post-decode `accept_signature_forms` evaluated with `provenance: Some(SignatureKeyProvenance { active_key_commitment: signing_key_view.public_key_commitment, signature_signer_commitment: None, composite_components: signing_key_view.composite_component_commitments, peer_standalone_key_commitments: BTreeSet::new(), peer_composite_component_commitments: BTreeSet::new() })` returns `Err(refusal)` (including `CompositeComponentKeyReuseForbidden` when `public_key_commitment` appears in `params.plan_params.disallowed_component_commitments()` under `S40`).
//!   Decision: refuses ahead of inner `entropy-port` invocation, preserves `refusal` unchanged inside `MlDsa87ErrorReason::SignatureAcceptance(refusal)`, converts via `MlDsa87Error::into_sign_signature_error` recovering `payload.input.signing_material.into_single_use()` by move, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` exposing `signature_composition_refusal() == Some(&refusal)`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-DOMAIN-CONTEXT-BOUNDS-REFUSED`: Condition: receipt decoding and post-decode provenance checks succeed, and `!params.plan_params.declared_context_bounds().contains(message_view.domain_context.len())` or `!self.declaration.context_byte_bounds(message_view.context_policy).contains(message_view.domain_context.len())` (or `message_view.layer_role != params.plan_params.layer_role()` or decoded key length disagrees with `key_encoding.expected_key_bytes()`).
//!   Decision: enforces stage-declared context bounds (`declared_context_bounds`) and `FIPS 204` `ctx <= 255 B` limits ahead of `entropy-port` invocation, constructs `MlDsa87ErrorReason::DomainContextLengthOutOfBounds { context_policy: message_view.context_policy, actual_bytes: message_view.domain_context.len() }` (or `DisallowedLayerRole` / `SigningKeyByteWidth`), converts via `into_sign_signature_error` recovering `SingleUseSigningMaterial` by move, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::declared_context_bounds` from [`signature_port::declaration`], `MlDsa87Declaration::context_byte_bounds` from [`crate::declaration`], `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` exposing `DomainContextLengthOutOfBounds`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-MALFORMED-EXPANDED-KEY-REFUSED`: Condition: `key_encoding` is `MlDsa87SigningKeyEncoding::Expanded(expanded_form)` (`4,896` bytes), post-decode provenance and context-bound checks pass, and private `fips204` `ML-DSA-87` expanded private-key deserialization rejects the `4,896`-byte key encoding (such as out-of-range `s1` or `s2` coefficients exceeding `2 * eta`).
//!   Decision: copies secret key bytes strictly into a `zeroize::Zeroizing<[u8; ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES]>` buffer scrubbed to `0_u8` on exit, confines the vendor refusal into `MlDsa87ErrorReason::MalformedExpandedSigningKey { key_form: expanded_form }` with zero vendor error leakage and zero inner `entropy-port` call, converts via `into_sign_signature_error` recovering `SingleUseSigningMaterial` by move, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `zeroize::Zeroizing`, private `fips204` `ML-DSA-87` private-key decoder, `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: scrubs transient secret buffers and resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` exposing `MalformedExpandedSigningKey { key_form: expanded_form }`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-KEY-COMMITMENT-MISMATCH-REFUSED`: Condition: signing-key reconstruction (`Seed` via `KG::keygen_from_seed` or `Expanded` via `PrivateKey::try_from_bytes` + `PrivateKey::get_public_key`) succeeds, and `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)`) over `X = self.declaration.frame_verifying_key_commitment_preimage(&derived_pk_bytes)` disagrees with `signing_key_view.public_key_commitment`.
//!   Decision: drops and zeroizes transient private-key state immediately ahead of any inner `entropy-port` call, confines the mismatch into `MlDsa87ErrorReason::KeyCommitmentMismatch { operation: SignatureOperationKind::Sign }` with zero raw commitment bytes and zero `tiny-keccak` vendor leakage, converts via `into_sign_signature_error` (`SignaturePreEffectDisposition::ValueRefusal`, `Some(payload.idempotency_key)`, `payload.input.signing_material.into_single_use()` recovered by move), and emits a secret-free `tracing::warn!` outcome event inside `ML_DSA_87_SIGN_SPAN_NAME` (`CR-03@v2`).
//!   Dependency: `MlDsa87Declaration::frame_verifying_key_commitment_preimage` from [`crate::declaration`], `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `tiny_keccak::CShake`, `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `tracing`.
//!   Outcome: zeroes transient key material with zero inner `entropy-port` calls and resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` exposing `KeyCommitmentMismatch { operation: SignatureOperationKind::Sign }`, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-INNER-ENTROPY-CALL-FAILED@v2`: Condition: signing key reconstruction and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `public_key_commitment` verification succeed, deterministic child key derivation (`IdempotencyScopeKind::InnerFamilyCall`) and `32`-byte `EntropyRequestProduct::encode` succeed, and `(self.deps.call_entropy)(&self.deps.entropy_deps, EntropyCallParams { identifier: EntropyIdentifier::Os, plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS }, EntropyPortPayload { idempotency_key: child_key, envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }) }).await` resolves to `Err(entropy_error)`.
//!   Decision: drops and zeroizes transient private-key state immediately, preserves `entropy_error` unchanged inside `MlDsa87ErrorReason::Entropy(entropy_error)`, maps `EntropyDisposition::ValueRefusal` to `SignaturePreEffectDisposition::ValueRefusal` and all other `EntropyDisposition` variants to `SignaturePreEffectDisposition::PreEffectFailure` via `into_sign_signature_error` preserving `Some(payload.idempotency_key)` and `payload.input.signing_material.into_single_use()` by move, and emits a secret-free `tracing::warn!` outcome event (`CR-03@v2`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` from [`entropy_port::declaration`], `MlDsa87SignatureConcreteDeps::call_entropy` from [`entropy_port::call`], `EntropyPortPayload` and `EntropyInvocationEnvelope` from [`entropy_port::port`], `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: zeroes transient key material and resolves to `Err(SignatureError)` whose `downcast_member_source::<MlDsa87Error>()` recovers `entropy_error()` intact (preserving nested `EntropyError::downcast_member_source`), carrying `stage_idempotency_key() == Some(&payload.idempotency_key)` and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-ENTROPY-DRAW-FORM-OR-RECEIPT-REFUSED@v2`: Condition: signing key reconstruction and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `public_key_commitment` verification succeed, inner `call_entropy` resolves to `Ok(entropy_output)`, and either `entropy_output.random_bytes.form_descriptor() != ML_DSA_87_INNER_ENTROPY_DRAW_FORM` (`SecretRandomBytes { draw_byte_length: 32 }`), `entropy_output.random_bytes.decode_receipt(ML_DSA_87_INNER_ENTROPY_DRAW_FORM)` returns `Err(err)`, or the decoded `SecretWrapper` byte slice differs from `ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES` (`32`).
//!   Decision: drops `entropy_output` (scrubbing its `MemoryOnly` `SecretWrapper` on drop) and transient private-key state immediately, constructs `MlDsa87ErrorReason::UnexpectedEntropyDrawForm { actual_form }`, `MlDsa87ErrorReason::EntropyDeclaration(err)`, or `MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes }`, converts via `into_sign_signature_error` (`SignaturePreEffectDisposition::PreEffectFailure`, `Some(payload.idempotency_key)`, `SingleUseSigningMaterial` recovered by move), and emits a secret-free `tracing::warn!` outcome event (`CR-03@v2`).
//!   Dependency: `EntropyDrawProduct::{form_descriptor, decode_receipt}` from [`entropy_port::declaration`], `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `MlDsa87Error::{new, into_sign_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: zeroes transient secret material and resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::PreEffectFailure`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `downcast_member_source::<MlDsa87Error>()` exposing the exact draw-form or receipt error, and any `SingleUseSigningMaterial` recovered unconsumed by move.
//! - `BRANCH-SIGN-SEED-KEY-SUCCESS@v2`: Condition: `key_encoding` is `MlDsa87SigningKeyEncoding::Seed(_)` (`MlDsa87IdentitySeed` or `MlDsa87PqAnchorSeed`, `32`-byte `ξ`) in `SigningMaterialSlot::Persistent` or `SigningMaterialSlot::SingleUse`, all pre-decode, receipt-decode, post-decode provenance (`S40`), `declared_context_bounds`, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `public_key_commitment` verification checks pass, and inner `call_entropy` returns a valid `32`-byte `MemoryOnly` `EntropyDrawProduct`.
//!   Decision: copies `ξ` into `zeroize::Zeroizing<[u8; 32]>`, expands the transient Category 5 `ML-DSA-87` keypair deterministically via private `fips204` `FIPS 204` Algorithm 1 (`ML-DSA.KeyGen_internal`), verifies `signing_key_view.public_key_commitment` against `cSHAKE256(frame_verifying_key_commitment_preimage(&pk.into_bytes()), L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` via private `tiny-keccak`, copies the `32`-byte `rnd` draw into `zeroize::Zeroizing<[u8; 32]>` while dropping `EntropyOutput`, computes the `4,627`-byte signature via private `fips204` `FIPS 204` Algorithm 2 hedged signing over `(&*rnd, &message_view.message_bytes, &message_view.domain_context)`, and scrubs `ξ`, `rnd`, and the transient signing key on exit.
//!   Encodes `DigitalSignatureProduct` inheriting `ML_DSA_87_SCHEME_ID`, `ML_DSA_87_KEY_USAGE_ISOLATION`, `message_view.layer_role`, `message_view.context_policy`, and `signing_key_view.public_key_commitment`, commits `SingleUseSigningMaterial` once via `SingleUseCommitParams { mode: ML_DSA_87_SINGLE_USE_COMMIT_MODE }` (`SingleUseCommitMode::OutputEmission`) when `SingleUse` (propagating any defensive preimage, `derive_child`, request-encode, hedged-signing, output-encode, or commit error without `unwrap`/`expect`/`panic!` into `MlDsa87Error` with `SingleUseSigningMaterial` recovered by move), and emits a secret-free `tracing::info!` outcome event (captured solely via `telemetry_capture::capture::arm` in tests; `CR-03@v2`, `E93`).
//!   Dependency: `MlDsa87Declaration::{operation_entropy_requirement, emitted_signature_form, frame_verifying_key_commitment_preimage}` from [`crate::declaration`], `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `tiny_keccak::CShake`, `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` and `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `MlDsa87SignatureConcreteDeps::call_entropy` from [`entropy_port::call`], `zeroize::Zeroizing`, private `fips204` `ML-DSA-87` keygen and hedged signer, `DigitalSignatureProduct::try_new` and `SingleUseSigningMaterial::commit` from [`signature_port::declaration`], `SingleUseCommitParams` from [`boundary_wrappers::single_use_wrapper`], and `tracing`.
//!   Outcome: zeroes transient secrets, commits any `SingleUseSigningMaterial` once on emission, emits the secret-free `tracing::info!` event, and resolves to `Ok(DigitalSignatureProduct)` (`DigitalSignatureFormDescriptor::MlDsa87`, exact `4,627`-byte `ML-DSA-87` signature).
//! - `BRANCH-SIGN-EXPANDED-KEY-SUCCESS@v2`: Condition: `key_encoding` is `MlDsa87SigningKeyEncoding::Expanded(_)` (`MlDsa87IdentityExpanded` or `MlDsa87PqAnchorExpanded`, `4,896`-byte `sk`) in `SigningMaterialSlot::Persistent` or `SigningMaterialSlot::SingleUse`, all pre-decode, receipt-decode, post-decode provenance (`S40`), `declared_context_bounds`, `fips204` expanded private-key deserialization, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `public_key_commitment` verification checks pass, and inner `call_entropy` returns a valid `32`-byte `MemoryOnly` `EntropyDrawProduct`.
//!   Decision: deserializes the `4,896`-byte expanded key through `zeroize::Zeroizing<[u8; 4_896]>`, derives the `2,592`-byte public key via `PrivateKey::get_public_key`, verifies `signing_key_view.public_key_commitment` against `cSHAKE256(frame_verifying_key_commitment_preimage(&pk.into_bytes()), L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` via private `tiny-keccak`, draws `32`-byte `rnd` via injected `call_entropy` under the deterministic `InnerFamilyCall` child key, computes the `4,627`-byte signature via private `fips204` `FIPS 204` Algorithm 2 hedged signing over `(&*rnd, &message_view.message_bytes, &message_view.domain_context)`, and scrubs the expanded-key copy, `rnd`, and transient signing key on exit.
//!   Encodes `DigitalSignatureProduct` inheriting `signing_key_view.public_key_commitment`, commits `SingleUseSigningMaterial` once via `SingleUseCommitMode::OutputEmission` when `SingleUse` (propagating any defensive error without `unwrap`/`expect`/`panic!` into `MlDsa87Error` with `SingleUseSigningMaterial` recovered by move), and emits a secret-free `tracing::info!` outcome event (captured solely via `telemetry_capture::capture::arm` in tests; `CR-03@v2`, `E93`).
//!   Dependency: `MlDsa87Declaration::{operation_entropy_requirement, emitted_signature_form, frame_verifying_key_commitment_preimage}` from [`crate::declaration`], `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `tiny_keccak::CShake`, `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` and `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `MlDsa87SignatureConcreteDeps::call_entropy` from [`entropy_port::call`], `zeroize::Zeroizing`, private `fips204` `ML-DSA-87` private-key decoder and hedged signer, `DigitalSignatureProduct::try_new` and `SingleUseSigningMaterial::commit` from [`signature_port::declaration`], `SingleUseCommitParams` from [`boundary_wrappers::single_use_wrapper`], and `tracing`.
//!   Outcome: zeroes transient secrets, commits any `SingleUseSigningMaterial` once on emission, emits the secret-free `tracing::info!` event, and resolves to `Ok(DigitalSignatureProduct)` (`DigitalSignatureFormDescriptor::MlDsa87`, exact `4,627`-byte `ML-DSA-87` signature).
//!
//! Branches (`ISignaturePort::verify` for `MlDsa87SignatureConcrete`):
//! - `BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2`: Condition: pre-decode `accept_signature_forms` (called with `provenance: None` over `self.declaration.family_declaration()`, `params.plan_params`, `self.declaration.collaborator_set()`, `verifying_key_form`, `message_form`, and `signature_form`) returns `Err(refusal)` (including wrong operation `Sign`, foreign `VerifyingKeyFormDescriptor`, foreign `DigitalSignatureFormDescriptor`, disallowed layer role, disallowed context policy, or mismatched `SignatureMessageFormDescriptor`; `tracing` span/event assertions captured solely via `telemetry_capture::capture::arm`).
//!   Decision: refuses ahead of any `decode_receipt` call with zero inner `entropy-port` calls, maps `refusal` via exhaustive `match` on `SignatureCompositionRefusal` to `SignatureVerifyInputSlot::DigitalSignature` (`UnacceptedDigitalSignatureForm`), `SignatureVerifyInputSlot::MessageTranscript` (`MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, `ContextPolicyDisallowedForLayerAndScheme`), or `SignatureVerifyInputSlot::VerifyingKey` (all verifying-key, layer-authority, operation, and collaborator refusals), constructs `SignatureError::new` (`SignatureDisposition::ValueRefusal`, `SignatureVerifyCause::ReceiptFormRefusal { expected_slot }`, `stage_idempotency_key: Some(payload.idempotency_key)`), and emits a secret-free `tracing::warn!` outcome event inside `ML_DSA_87_VERIFY_SPAN_NAME` (`CR-03`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `VerifyingKeyProduct::form_descriptor`, `SignatureMessageProduct::form_descriptor`, and `DigitalSignatureProduct::form_descriptor` from [`signature_port::declaration`], `SignatureError::new` from [`signature_port::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `operation() == SignatureOperationKind::Verify`, `refusal_detail() == Some(&SignatureRefusalDetail::ReceiptFormRefusal { expected_slot })`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `has_unconsumed_signing_material() == false`.
//! - `BRANCH-VERIFY-RECEIPT-DECODE-FAILED`: Condition: pre-decode `accept_signature_forms` succeeds, and decoding `payload.input.verifying_key.decode_receipt`, `payload.input.message.decode_receipt`, or `payload.input.signature.decode_receipt` returns `Err(err)` (or a defensive form mismatch surfaces `DisallowedVerifyingKeyForm` / `DisallowedDigitalSignatureForm`).
//!   Decision: wraps `err` intact inside `MlDsa87ErrorReason::SignatureDeclaration(err)`, converts via `MlDsa87Error::into_verify_signature_error` (`SignatureDisposition::ValueRefusal`, `Some(payload.idempotency_key)`), and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `VerifyingKeyProduct::decode_receipt`, `SignatureMessageProduct::decode_receipt`, and `DigitalSignatureProduct::decode_receipt` from [`signature_port::declaration`], `MlDsa87Error::{new, into_verify_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `downcast_member_source::<MlDsa87Error>()` recovering the intact `SignatureDeclarationError`.
//! - `BRANCH-VERIFY-POST-DECODE-PROVENANCE-REFUSED`: Condition: receipt decoding succeeds, and post-decode `accept_signature_forms` evaluated with `provenance: Some(SignatureKeyProvenance { active_key_commitment: verifying_key_view.key_commitment, signature_signer_commitment: Some(signature_view.signer_key_commitment), composite_components: verifying_key_view.composite_component_commitments, peer_standalone_key_commitments: BTreeSet::new(), peer_composite_component_commitments: BTreeSet::new() })` returns `Err(refusal)` (including `CompositeComponentKeyReuseForbidden` when `key_commitment` is in `params.plan_params.disallowed_component_commitments()` under `S40` or `ProvenanceSignerCommitmentMismatch` when `signature_view.signer_key_commitment != verifying_key_view.key_commitment`).
//!   Decision: refuses cross-slot signer-commitment substitution and `S40` excluded component commitments ahead of cryptographic verification, preserves `refusal` unchanged inside `MlDsa87ErrorReason::SignatureAcceptance(refusal)`, converts via `into_verify_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `MlDsa87Error::{new, into_verify_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `downcast_member_source::<MlDsa87Error>()` exposing `signature_composition_refusal() == Some(&refusal)`.
//! - `BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED`: Condition: receipt decoding and post-decode provenance checks succeed, and `signature_view.layer_role != message_view.layer_role` (cross-layer signature substitution), `signature_view.context_policy != message_view.context_policy` (cross-policy substitution), `!params.plan_params.declared_context_bounds().contains(message_view.domain_context.len())`, `!self.declaration.context_byte_bounds(message_view.context_policy).contains(message_view.domain_context.len())` (truncated or out-of-bounds context), or decoded key/signature byte lengths disagree with `2,592` / `4,627` bytes.
//!   Decision: enforces cross-slot layer-role equality (`DisallowedLayerRole { layer_role: signature_view.layer_role }`), context-policy and `declared_context_bounds` conformance (`DomainContextLengthOutOfBounds`), and exact verifying-key and signature byte widths (`VerifyingKeyByteWidth` / `SignatureByteWidth`, aligned with `signature_byte_bounds_for_scheme(ML_DSA_87_SCHEME_ID)` from [`protocol_products::intent_and_voucher_forms`]) ahead of cryptographic verification, converts via `into_verify_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::declared_context_bounds` from [`signature_port::declaration`], `MlDsa87Declaration::context_byte_bounds` from [`crate::declaration`], `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`], `MlDsa87Error::{new, into_verify_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `downcast_member_source::<MlDsa87Error>()` exposing the exact cross-layer, context-bound, or byte-width refusal.
//! - `BRANCH-VERIFY-KEY-COMMITMENT-MISMATCH-REFUSED`: Condition: all pre-decode, receipt-decode, post-decode provenance (`S40` exclusion and `signer_key_commitment == key_commitment`), cross-layer, `declared_context_bounds`, and `2,592`-byte verifying-key / `4,627`-byte signature byte-width checks pass, and `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)`) over `X = self.declaration.frame_verifying_key_commitment_preimage(&pk_array)` disagrees with `verifying_key_view.key_commitment`.
//!   Decision: fails closed ahead of private `fips204` verifying-key deserialization and Algorithm 3 verification with zero inner `entropy-port` calls and zero `tiny-keccak` vendor leakage, confines the mismatch into `MlDsa87ErrorReason::KeyCommitmentMismatch { operation: SignatureOperationKind::Verify }`, converts via `into_verify_signature_error` (`SignatureDisposition::ValueRefusal`, `Some(payload.idempotency_key)`), and emits a secret-free `tracing::warn!` outcome event inside `ML_DSA_87_VERIFY_SPAN_NAME` (`CR-03@v2`).
//!   Dependency: `MlDsa87Declaration::frame_verifying_key_commitment_preimage` from [`crate::declaration`], `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `tiny_keccak::CShake`, `MlDsa87Error::{new, into_verify_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `operation() == SignatureOperationKind::Verify`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<MlDsa87Error>()` exposing `KeyCommitmentMismatch { operation: SignatureOperationKind::Verify }`.
//! - `BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2`: Condition: all pre-decode, receipt-decode, post-decode provenance, cross-layer, context-bound, byte-width, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `key_commitment` verification checks pass, and either private `fips204` `ML-DSA-87` verifying-key deserialization rejects the `2,592`-byte public key (`MalformedVerifyingKey`) or deterministic `FIPS 204` Algorithm 3 verification returns `false` (covering tampered messages, wrong keys carrying their own valid `CT-KEY-COMMIT-V1` commitment, truncated/altered domain contexts, corrupted hints, out-of-range `z` coefficients, modified `c_tilde`, and NIST ACVP / Wycheproof negative vectors).
//!   Decision: confines vendor verification failure into `MlDsa87ErrorReason::MalformedVerifyingKey` or `MlDsa87ErrorReason::CryptographicVerificationFailed { layer_role: message_view.layer_role, context_policy: message_view.context_policy }` with zero inner `entropy-port` calls and zero vendor error types, converts via `into_verify_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03@v2`).
//!   Dependency: private `fips204` `ML-DSA-87` verifying-key decoder and Algorithm 3 verifier, `MlDsa87Error::{new, into_verify_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `operation() == SignatureOperationKind::Verify`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `downcast_member_source::<MlDsa87Error>()` exposing `MalformedVerifyingKey` or `CryptographicVerificationFailed`.
//! - `BRANCH-VERIFY-SUCCESS@v2`: Condition: all pre-decode, receipt-decode, post-decode provenance (`S40` exclusion and `signer_key_commitment == key_commitment`), cross-layer, `declared_context_bounds`, byte-width, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` `key_commitment` verification checks pass, and private `fips204` deterministic `FIPS 204` Algorithm 3 verification returns `true` over `(&message_view.message_bytes, &sig_bytes, &message_view.domain_context)`.
//!   Decision: performs zero inner `entropy-port` calls (`MlDsa87OperationEntropyRequirement::DeterministicVerification`), encodes signature-byte-free `SignatureVerificationProduct` via `SignatureVerificationProduct::try_new` inheriting `ML_DSA_87_SCHEME_ID`, `message_view.layer_role`, `message_view.context_policy`, `verifying_key_view.key_commitment`, and explicit-nonce `message_view.replay_binding` (propagating any defensive preimage or encoding error without `unwrap`/`expect`/`panic!` into `MlDsa87Error`), and emits a secret-free `tracing::info!` outcome event (captured solely via `telemetry_capture::capture::arm` in tests; `CR-03@v2`, `E93`).
//!   Dependency: `MlDsa87Declaration::{operation_entropy_requirement, emitted_verification_form, frame_verifying_key_commitment_preimage}` from [`crate::declaration`], `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `tiny_keccak::CShake`, private `fips204` `ML-DSA-87` verifying-key decoder and Algorithm 3 verifier, `SignatureVerificationProduct::try_new` from [`signature_port::declaration`], and `tracing`.
//!   Outcome: emits the secret-free `tracing::info!` event and resolves to `Ok(SignatureVerificationProduct)` (`SignatureVerificationFormDescriptor::MlDsa87`, carrying `verified_key_commitment` and `replay_binding` with zero raw signature bytes).
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "\n\nContract tests, `mock.rs` builders (`build_ml_dsa_87_signature_concrete_deps`, `build_ml_dsa_87_signature_concrete`, `build_ml_dsa_87_contract_keypair_fixtures`), and external `criterion` microbenchmarks (`src/concrete/bench.rs`) wire deterministic `32..=32`-scoped seeded and fault-injectable randomness substitutes from [`entropy_port::port_substitute`]."
)]

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod sign;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_key_commitment;
#[cfg(test)]
mod test_sign;
#[cfg(test)]
mod test_sign_entropy;
#[cfg(test)]
mod test_vector_fixtures;
#[cfg(test)]
mod test_vectors_and_contracts;
#[cfg(test)]
mod test_verify;
#[cfg(test)]
mod test_verify_crypto;
mod verify;

use std::fmt;

use entropy_port::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use entropy_port::declaration::EntropyDeclaration;
use protocol_products::key_commitment::KEY_COMMITMENT_DOMAIN_TAG;
use signature_port::declaration::{SignatureIdentifier, SignatureMemberDeclaration};
use signature_port::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};
use tiny_keccak::{CShake, Hasher};

use crate::declaration::{
    ML_DSA_87_KEY_COMMITMENT_BYTES, MlDsa87Declaration, MlDsa87DeclarationFromSettingsParams,
};
use crate::error::{MlDsa87Error, MlDsa87ErrorParams, MlDsa87ErrorReason};
use crate::settings::{ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87Settings};

use self::interface::InternalMlDsa87KeyCommitmentReturn;
pub use self::interface::{
    ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL, ML_DSA_87_SIGN_SPAN_NAME, ML_DSA_87_VERIFY_SPAN_NAME,
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps, MlDsa87SignatureConcreteReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DEFAULT_ML_DSA_87_ENTROPY_SUBSTITUTE_SEED, MlDsa87SignatureConcreteConstructorParamsOverrides,
    MlDsa87SignatureConcreteDepsOverrides, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete, build_ml_dsa_87_signature_concrete_constructor_params,
    build_ml_dsa_87_signature_concrete_deps,
};

pub(super) fn compute_verifying_key_commitment(
    declaration: &MlDsa87Declaration,
    public_key_bytes: &[u8],
) -> InternalMlDsa87KeyCommitmentReturn {
    let preimage = declaration
        .frame_verifying_key_commitment_preimage(public_key_bytes)
        .map_err(|_| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::VerifyingKeyByteWidth {
                    actual_bytes: public_key_bytes.len(),
                },
            })
        })?;
    let mut cshake = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    cshake.update(&preimage);
    let mut commitment = [0_u8; ML_DSA_87_KEY_COMMITMENT_BYTES];
    cshake.finalize(&mut commitment);
    Ok(commitment)
}

impl fmt::Debug for MlDsa87SignatureConcreteDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87SignatureConcreteDeps")
            .field("entropy_deps", &self.entropy_deps)
            .finish()
    }
}

impl fmt::Debug for MlDsa87SignatureConcrete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87SignatureConcrete")
            .field("member_identifier", &self.member_identifier())
            .field("deps", &self.deps)
            .field(
                "scoped_entropy_declaration",
                &self.scoped_entropy_declaration,
            )
            .finish()
    }
}

impl MlDsa87SignatureConcrete {
    /// Validates `params.inner_entropy_declaration` against `32`-byte hedged draw admission and narrows it strictly to `32..=32` bytes before sealing [`MlDsa87SignatureConcrete`] (`CR-03`).
    pub fn try_new(
        params: MlDsa87SignatureConcreteConstructorParams,
    ) -> MlDsa87SignatureConcreteReturn {
        let declaration = MlDsa87Declaration::from_settings(MlDsa87DeclarationFromSettingsParams {
            settings: params.settings,
        });
        let computed_output_forms = accept_entropy(
            &EntropyAcceptanceDeps {},
            EntropyAcceptanceParams {
                declaration: params.inner_entropy_declaration,
                plan_params: declaration.inner_entropy_plan_params(),
            },
            EntropyAcceptancePayload {
                input_forms: declaration.inner_entropy_input_forms(),
            },
        )
        .map_err(|refusal| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::EntropyAcceptance(refusal),
            })
        })?;
        if computed_output_forms != declaration.inner_entropy_output_forms() {
            return Err(MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                    actual_form: computed_output_forms.random_bytes,
                },
            }));
        }
        let scoped_entropy_declaration = declaration
            .scope_inner_entropy_declaration(&params.inner_entropy_declaration)
            .map_err(|err| {
                MlDsa87Error::new(MlDsa87ErrorParams {
                    reason: MlDsa87ErrorReason::EntropyDeclaration(err),
                })
            })?;
        Ok(Self {
            deps: params.deps,
            declaration,
            scoped_entropy_declaration,
        })
    }

    /// Borrows the sealed static [`MlDsa87Declaration`].
    #[must_use]
    pub const fn declaration(&self) -> &MlDsa87Declaration {
        &self.declaration
    }

    /// Borrows the underlying `signature-port` [`SignatureMemberDeclaration`].
    #[must_use]
    pub const fn family_declaration(&self) -> &SignatureMemberDeclaration {
        self.declaration.family_declaration()
    }

    /// Projects the sealed zero-setting [`MlDsa87Settings`].
    #[must_use]
    pub const fn settings(&self) -> MlDsa87Settings {
        self.declaration.settings()
    }

    /// Projects the `32..=32`-narrowed inner `entropy-port` [`EntropyDeclaration`].
    #[must_use]
    pub const fn scoped_entropy_declaration(&self) -> EntropyDeclaration {
        self.scoped_entropy_declaration
    }

    /// Projects [`ML_DSA_87_MEMBER_IDENTIFIER`] (`SignatureIdentifier::MlDsa87`).
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        ML_DSA_87_MEMBER_IDENTIFIER
    }
}

impl ISignaturePort for MlDsa87SignatureConcrete {
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        self::sign::execute_sign(self, params, payload)
    }

    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        self::verify::execute_verify(self, params, payload)
    }
}
