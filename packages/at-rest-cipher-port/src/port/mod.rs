//! Cohesive dynamically dispatchable `IAtRestCipherPort` trait encrypting custody-protected secret and single-use encodings at rest, authenticating decryptions under holder and lease associated data, and deterministically erasing material on claim or expiry.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], upstream custody wrappers and idempotency context primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and secret or single-use custody product forms in [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port interface folder owns the vendor-free, concrete-independent boundary request and response data objects, `clock-port`-issued call and completion timestamps, total infallible pre-effect `into_recoverable_input` conversions, invocation envelope, direct return and sendable future aliases, and cohesive `dyn`-compatible `IAtRestCipherPort` trait implemented by `adapter-at-rest-cipher-aes-gcm` and stateful `test-support` substitutes and invoked through `at-rest-cipher-port`, with zero concrete, algebraic, or vendor cryptographic types.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Per-operation input structs, closed `AtRestCipherInput` sum type, invocation envelope, port call parameters, and family call payload:
//!   - `AtRestSealInput { pub subject: AtRestCustodySubject, pub context: AtRestAssociatedDataContext, pub pairwise_session_key: Option<SecretWrapper> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     - Carries `AtRestCustodySubject` and `AtRestAssociatedDataContext` from [`crate::declaration`] plus optional `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], covering custody-protected and public single-use products across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!     - Keeps always-refused memory-only forms across [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`] representable for fail-closed policy refusal verification while binding principals, key commitments, and lease tokens from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`boundary_wrappers::idempotency_primitives`].
//!     - Omits `Clone`, `Copy`, and non-test `PartialEq`/`Eq` so move-only single-use custody inputs cannot be duplicated and raw secret bytes are never compared outside constant-time test assertions (`CR-07@v2`); `pairwise_session_key` is `None` under `AtRestKeyBindingMode::HolderManagedSlot` and `Some(SecretWrapper)` solely under `AtRestKeyBindingMode::PairwiseSessionDerived` for `Q17g` reader `envelope_secrets` synchronization excluding `holder_seed` and memory-only `dk_pair` (`IW-05@v2`), and `into_recoverable_input(self) -> AtRestRecoverableInput` maps `self` infallibly to `CustodySubject(subject)` or `SubjectWithPairwise { subject, pairwise_session_key }`.
//!   - `AtRestOpenInput { pub ciphertext: AtRestCiphertextProduct, pub context: AtRestAssociatedDataContext, pub pairwise_session_key: Option<SecretWrapper> }` (`Clone`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     Pairs `AtRestCiphertextProduct` and `AtRestAssociatedDataContext` from [`crate::declaration`] with optional `Q17g` `pairwise_session_key` (`Clone` allocating an independent zeroize-on-drop `SecretWrapper` buffer from [`boundary_wrappers::secret_wrapper`] without reference-counted sharing, omitting non-test `PartialEq`/`Eq` so session-key bytes are compared only via constant-time equality under test configuration, `CR-07@v2`), and exposes total infallible `into_recoverable_input(self) -> Option<AtRestRecoverableInput>` returning `Some(AtRestRecoverableInput::PairwiseSessionKey(key))` when `Some(key)` and `None` otherwise.
//!   - `AtRestEraseInput { pub ciphertext: AtRestCiphertextProduct, pub context: AtRestAssociatedDataContext, pub erasure_reason: AtRestErasureReason }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, zero `Arc`/`Rc`):
//!     Binds the target `AtRestCiphertextProduct`, its authenticating `AtRestAssociatedDataContext`, and the closed `AtRestErasureReason` lifecycle transition from [`crate::declaration`] (`Claimed`, `LeaseExpired`, `DeviceRevoked`, `UpgradeRetired`, or `CompensationPurged`), holding zero secret wrappers so full structural equality and hashing hold across all build configurations.
//!   - `AtRestCipherInput` (`Seal(AtRestSealInput)`, `Open(AtRestOpenInput)`, `Erase(AtRestEraseInput)`):
//!     Closed operation-aligned request sum type (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), exposing total infallible `into_recoverable_input(self) -> Option<AtRestRecoverableInput>` (`Some(input.into_recoverable_input())` on `Seal`, `input.into_recoverable_input()` on `Open`, and `None` on `Erase`).
//!   - `AtRestCipherInvocationEnvelope` (`Fresh(AtRestCipherInput)`, `ResumeByKey`):
//!     Closed stage invocation envelope (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) matching the family-call payload shape so the family call hands moved single-use inputs directly to `IAtRestCipherPort::invoke` on `Fresh` without repackaging while representing key-only resumption on `ResumeByKey`, and exposing total infallible `into_recoverable_input(self) -> Option<AtRestRecoverableInput>` (`input.into_recoverable_input()` on `Fresh` and `None` on `ResumeByKey`).
//!   - `AtRestCipherPortParams { pub plan_params: AtRestCipherPlanParams, pub expected_input_slots: AtRestInputSlotForms }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     Pairs the admitted stage's `AtRestCipherPlanParams` (`operation`, `purpose`, `suite`, `key_binding_mode`, `device_role`) with `expected_input_slots` from [`crate::declaration`] so every `IAtRestCipherPort` implementer verifies received slot descriptors against the stage's admitted forms and its own `AtRestCipherDeclaration` ahead of payload decoding, reporting mismatched slot forms via `AtRestCipherRefusalDetail::ReceiptFormRefusal` over `AtRestReceiptSlot` from [`crate::error`].
//!   - `AtRestCipherPayload { pub idempotency_key: StageIdempotencyKey, pub call_started_at_unix_millis: u64, pub envelope: AtRestCipherInvocationEnvelope }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     Pairs per-run `StageIdempotencyKey` and caller-supplied `clock-port`-issued start timestamp `call_started_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`]) with `AtRestCipherInvocationEnvelope` as the single payload type shared by `IAtRestCipherPort::invoke` and the `at-rest-cipher-port` family call, and exposes total infallible `into_recoverable_input(self) -> Option<AtRestRecoverableInput>` delegating to `self.envelope.into_recoverable_input()`.
//! - Per-operation output structs, closed `AtRestCipherOutput` sum type, and direct return and sendable future aliases (with zero per-function return wrapper structs):
//!   - `AtRestSealOutput { pub ciphertext: AtRestCiphertextProduct, pub single_use_commit_receipt: Option<SingleUseCommitReceipt>, pub completed_at_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, zero `Arc`/`Rc`):
//!     Pairs the emitted `AtRestCiphertextProduct` from [`crate::declaration`] (whose `AtRestCiphertextFormDescriptor` inherits `suite`, `context_form`, and `plaintext_form` without inspecting ciphertext bytes) and `Option<SingleUseCommitReceipt>` from [`boundary_wrappers::single_use_wrapper`] (`None` for multi-use `HolderKeyring`, `SettledOutcomeMultiUse*`, and `PairwiseReaderSync` subjects scrubbed on drop, and `Some(SingleUseCommitReceipt)` under `SingleUseCommitMode::DurableStoreCustody` once a single-use `Root` `HolderKeyring` (`IssuanceSecret`), `InFlightLease`, or `SettledOutcomeSingleUse*` subject is encrypted and committed via `AtRestCustodySubject::commit_after_seal`, `CR-07@v2`) with adapter-supplied `clock-port`-issued `completed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!   - `AtRestOpenOutput { pub subject: AtRestCustodySubject, pub completed_at_unix_millis: u64 }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     Pairs the authenticated, reconstructed `AtRestCustodySubject` from [`crate::declaration`] inside its owning upstream custody wrapper after zeroizing temporary decrypted plaintext bytes (`CR-07@v2`) with adapter-supplied `clock-port`-issued `completed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!   - `AtRestEraseOutput { pub erasure_receipt: AtRestErasureReceiptProduct, pub completed_at_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, zero `Arc`/`Rc`):
//!     Pairs `AtRestErasureReceiptProduct` from [`crate::declaration`] confirming `key_material_zeroized == true` and purpose-admitted `AtRestErasureReason` (`CR-07@v2`, `IW-05@v2`) with adapter-supplied `clock-port`-issued `completed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!   - `AtRestCipherOutput` (`SealedCiphertext(AtRestSealOutput)`, `OpenedPlaintext(AtRestOpenOutput)`, `ErasureConfirmed(AtRestEraseOutput)`):
//!     Closed output sum type aligned variant-for-variant with `AtRestComputedOutputForms` in [`crate::declaration`] (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), exposing `const fn completed_at_unix_millis(&self) -> u64` so the family call computes deterministic elapsed duration without OS clock reads.
//!   - `AtRestCipherCallReturn` (`Result<AtRestCipherOutput, AtRestCipherError>`) and `AtRestCipherCallFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = AtRestCipherCallReturn> + Send + 'a>>`):
//!     Returns `AtRestCipherOutput` or `AtRestCipherError` from [`crate::error`] directly inside a named heap-allocated `Send` future so process-boundary adapters invoking async inner ports (such as `entropy-port` and `clock-port`) remain `dyn`-compatible across concurrent tasks without holding lock guards across `.await` points.
//! - Cohesive dynamically dispatchable `IAtRestCipherPort` trait (`pub trait IAtRestCipherPort: Send + Sync`):
//!   - Declares `fn invoke<'a>(&'a self, params: AtRestCipherPortParams, payload: AtRestCipherPayload) -> AtRestCipherCallFuture<'a>;` with fixed `(&'a self, params, payload)` arity, requiring zero `Sized` bound on implementers or supertraits, declaring zero associated constants, zero associated types, zero generic methods, zero `async fn`, and zero `impl Trait` opaque return types, and naming the implementing type nowhere except the `&'a self` receiver so `&dyn IAtRestCipherPort`, `Box<dyn IAtRestCipherPort>`, and `Arc<dyn IAtRestCipherPort>` dispatch dynamically.
//!   - Every implementer provides `Seal`, `Open`, and `Erase` whole as one cohesive capability (never leaving any `AtRestCipherOperation` unimplemented or refusing by construction):
//!     - Pre-decode receipt, timestamp, custody-class, and role-isolation checks validate `payload.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` (refusing `0` on `AtRestReceiptSlot::ClockTimestamp`), validate `params.plan_params` and received slot descriptors against `params.expected_input_slots` and `AtRestCipherDeclaration` ahead of payload decoding, refuse all `SecretCustodyClass::MemoryOnly` material across every purpose (`CR-07@v2`), confine `HolderSeed`, `PostQuantumAnchorKey`, `IssuanceSecret`, and `PublisherDerivationSeed` away from `DeviceCustodyRole::Reader` keyrings while restricting `Q17g` `PairwiseReaderSync` strictly to `RecipientEnvelopeSecret` (`IW-05@v2`), and return any unconsumed `AtRestCustodySubject` and `pairwise_session_key` by move inside `AtRestCipherError::new` (`into_recoverable_input`) on every `ValueRefusal` or `PreEffectFailure`.
//!     - Authenticated `Seal` binds `AT_REST_AAD_DOMAIN_TAG`-prefixed `AtRestAssociatedDataContext` bytes into AEAD authentication and commits single-use subjects only after encryption succeeds; `Open` authenticates ciphertext, tag, key binding, and associated-data transcript fail-closed (refusing tampered context, wrong keys, erased ciphertexts, and repeated single-use claims as `AlreadyClaimedSingleUseOutput`); `Erase` idempotently zeroizes and retires the target key slot or custody entry on claim, lease expiry, reader revocation, verified upgrade retirement, or compensation purge so later `Open` calls fail closed; and every returned output carries an injected `clock-port`-issued `completed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` with zero OS clock reads (`CR-07@v2`, `IW-05@v2`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Default`-deriving `<Type>Overrides` structs and `build_<type>` builders for every owned struct in this folder (including `Option<u64>` `call_started_at_unix_millis` on `AtRestCipherPayloadOverrides` and `Option<u64>` `completed_at_unix_millis` on `AtRestSealOutputOverrides`, `AtRestOpenOutputOverrides`, and `AtRestEraseOutputOverrides`, each defaulting to valid `>= MIN_ISSUED_AT_UNIX_MILLIS` timestamps):
//!     - Input and call parameter/payload builders: `AtRestSealInputOverrides`, `build_at_rest_seal_input`, `AtRestOpenInputOverrides`, `build_at_rest_open_input`, `AtRestEraseInputOverrides`, `build_at_rest_erase_input`, `AtRestCipherPortParamsOverrides`, `build_at_rest_cipher_port_params`, `AtRestCipherPayloadOverrides`, and `build_at_rest_cipher_payload`.
//!     - Output builders: `AtRestSealOutputOverrides`, `build_at_rest_seal_output`, `AtRestOpenOutputOverrides`, `build_at_rest_open_output`, `AtRestEraseOutputOverrides`, and `build_at_rest_erase_output`.
//!
//! Branches (`into_recoverable_input`, `AtRestCipherOutput::completed_at_unix_millis`, secret-free `Debug`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-PORT-INTO-RECOVERABLE-INPUT`: Condition: `into_recoverable_input(self)` is called on `AtRestSealInput` (with `pairwise_session_key` `None` or `Some(key)`), `AtRestOpenInput` (with `pairwise_session_key` `None` or `Some(key)`), `AtRestCipherInput` (`Seal`, `Open`, or `Erase`), `AtRestCipherInvocationEnvelope` (`Fresh` or `ResumeByKey`), or `AtRestCipherPayload`.
//!   Decision: total exhaustive consuming `match` maps `AtRestSealInput` with `None` to `AtRestRecoverableInput::CustodySubject(subject)` and with `Some(pairwise_session_key)` to `AtRestRecoverableInput::SubjectWithPairwise { subject, pairwise_session_key }`, maps `AtRestOpenInput` with `Some(key)` to `Some(AtRestRecoverableInput::PairwiseSessionKey(key))` and with `None` to `None`, delegates `AtRestCipherInput::Seal` and `Open` while mapping `Erase` to `None`, and delegates `AtRestCipherInvocationEnvelope::Fresh` and `AtRestCipherPayload` while mapping `ResumeByKey` to `None`, dropping non-secret metadata without reading or copying secret bytes (`CR-07@v2`, `IW-05@v2`).
//!   Dependency: none.
//!   Outcome: returns `AtRestRecoverableInput` on `AtRestSealInput` and `Option<AtRestRecoverableInput>` on `AtRestOpenInput`, `AtRestCipherInput`, `AtRestCipherInvocationEnvelope`, and `AtRestCipherPayload`.
//! - `BRANCH-PORT-OUTPUT-COMPLETED-TIMESTAMP`: Condition: `AtRestCipherOutput::completed_at_unix_millis(&self)` is evaluated on `SealedCiphertext(AtRestSealOutput)`, `OpenedPlaintext(AtRestOpenOutput)`, or `ErasureConfirmed(AtRestEraseOutput)`.
//!   Decision: exhaustive `match` projects the carried variant's `completed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) without consuming or cloning move-only `AtRestOpenOutput`.
//!   Dependency: none.
//!   Outcome: returns the variant's `u64` `completed_at_unix_millis`.
//! - `BRANCH-PORT-DEBUG-AND-TEST-CONSTANT-TIME-EQ`: Condition: `AtRestSealInput`, `AtRestOpenInput`, `AtRestCipherInput`, `AtRestCipherInvocationEnvelope`, `AtRestCipherPayload`, `AtRestOpenOutput`, or `AtRestCipherOutput` is formatted via `std::fmt::Debug`, or compared via `PartialEq::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug` renders closed form descriptors, `clock-port` timestamps, and non-secret products/identifiers alone without exposing raw secret or single-use bytes (`CR-07@v2`), and test-configuration `PartialEq`/`Eq` compares carried `AtRestCustodySubject` and `SecretWrapper` fields via constant-time equality alongside structural fields (`context`, `ciphertext`, `erasure_receipt`, `single_use_commit_receipt`, `idempotency_key`, `call_started_at_unix_millis`, `completed_at_unix_millis`).
//!   Dependency: form-descriptor-only `Debug` and test-configuration `PartialEq`/`Eq` on `AtRestCustodySubject` in [`crate::declaration`] and `SecretWrapper` in [`boundary_wrappers::secret_wrapper`].
//!   Outcome: writes secret-free diagnostic output returning `std::fmt::Result`, or returns `true` when all variant tags, metadata, timestamps, and wrapper contents match and `false` on any mismatch.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod port_traits;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conversions;
#[cfg(test)]
mod test_custody_and_roles;
#[cfg(test)]
mod test_port_dispatch;
#[cfg(test)]
mod test_port_harness;
#[cfg(test)]
mod test_port_recovery;

pub use self::interface::{
    AtRestCipherCallFuture, AtRestCipherCallReturn, AtRestCipherInput,
    AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPortParams, AtRestEraseInput, AtRestEraseOutput, AtRestOpenInput, AtRestOpenOutput,
    AtRestSealInput, AtRestSealOutput, IAtRestCipherPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AtRestCipherPayloadOverrides, AtRestCipherPortParamsOverrides, AtRestEraseInputOverrides,
    AtRestEraseOutputOverrides, AtRestOpenInputOverrides, AtRestOpenOutputOverrides,
    AtRestSealInputOverrides, AtRestSealOutputOverrides, build_at_rest_cipher_payload,
    build_at_rest_cipher_port_params, build_at_rest_erase_input, build_at_rest_erase_output,
    build_at_rest_open_input, build_at_rest_open_output, build_at_rest_seal_input,
    build_at_rest_seal_output,
};

use crate::declaration::AtRestRecoverableInput;

impl AtRestSealInput {
    /// Total infallible consuming conversion into 3-arm [`AtRestRecoverableInput`], dropping non-secret metadata without reading or copying secret bytes (`CR-07@v2`, `IW-05@v2`).
    #[must_use]
    pub fn into_recoverable_input(self) -> AtRestRecoverableInput {
        let Self {
            subject,
            context: _,
            pairwise_session_key,
        } = self;
        match pairwise_session_key {
            None => AtRestRecoverableInput::CustodySubject(subject),
            Some(pairwise_session_key) => AtRestRecoverableInput::SubjectWithPairwise {
                subject,
                pairwise_session_key,
            },
        }
    }
}

impl AtRestOpenInput {
    /// Total infallible consuming conversion into `Option<AtRestRecoverableInput>`, preserving any `Q17g` `pairwise_session_key` without reading or copying secret bytes (`CR-07@v2`, `IW-05@v2`).
    #[must_use]
    pub fn into_recoverable_input(self) -> Option<AtRestRecoverableInput> {
        let Self {
            ciphertext: _,
            context: _,
            pairwise_session_key,
        } = self;
        pairwise_session_key.map(AtRestRecoverableInput::PairwiseSessionKey)
    }
}

impl AtRestCipherInput {
    /// Total infallible consuming conversion into `Option<AtRestRecoverableInput>` across `Seal`, `Open`, and `Erase`.
    #[must_use]
    pub fn into_recoverable_input(self) -> Option<AtRestRecoverableInput> {
        match self {
            Self::Seal(input) => Some(input.into_recoverable_input()),
            Self::Open(input) => input.into_recoverable_input(),
            Self::Erase(_) => None,
        }
    }
}

impl AtRestCipherInvocationEnvelope {
    /// Total infallible consuming conversion into `Option<AtRestRecoverableInput>` across `Fresh` and `ResumeByKey`.
    #[must_use]
    pub fn into_recoverable_input(self) -> Option<AtRestRecoverableInput> {
        match self {
            Self::Fresh(input) => input.into_recoverable_input(),
            Self::ResumeByKey => None,
        }
    }
}

impl AtRestCipherPayload {
    /// Total infallible consuming conversion delegating to [`AtRestCipherInvocationEnvelope::into_recoverable_input`].
    #[must_use]
    pub fn into_recoverable_input(self) -> Option<AtRestRecoverableInput> {
        self.envelope.into_recoverable_input()
    }
}

impl AtRestCipherOutput {
    /// Projects the carried variant's `clock-port`-issued completion Unix timestamp in milliseconds without consuming move-only `AtRestOpenOutput`.
    #[must_use]
    pub const fn completed_at_unix_millis(&self) -> u64 {
        match self {
            Self::SealedCiphertext(output) => output.completed_at_unix_millis,
            Self::OpenedPlaintext(output) => output.completed_at_unix_millis,
            Self::ErasureConfirmed(output) => output.completed_at_unix_millis,
        }
    }
}
