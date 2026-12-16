//! Concrete-independent byte-only dynamically dispatchable `IHashingPort` trait and port invocation boundary types over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::merkle_commitment`].
//!
//! Exposes the cohesive synchronous `dyn`-compatible `IHashingPort` surface for verified-streaming Merkle commitments, outboard, slice, and custody-challenge verification, raw `bytes64` digests, and extendable-output (`XOF`) derivation with zero `SHAKE256` or concrete sponge pinning, exchanging plan parameters and single-family products from [`crate::declaration`], secret and single-use boundary custody from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], execution idempotency keys from [`boundary_wrappers::idempotency_primitives`], Merkle commitment products from [`protocol_products::merkle_commitment`], and typed failures from [`crate::error`].
//! Sits above [`crate::declaration`] and [`crate::error`] with zero concrete package dependencies and zero leaked algebraic-capability types so `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` concretes implement one uniform byte-only port behind `hashing-port`'s family call entrypoint.
//!
//! Requirements:
//! - `CR-02`
//! - `EC-02`
//! - `SW-04`
//!
//! Architectural surface and owned types:
//! - Closed stage-invocation mode identifier `HashingInvocationKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `Fresh` and `ResumeByKey` with zero shared prefix or suffix:
//!   - Exposes `HashingInvocationKind::ALL` (`[Self::Fresh, Self::ResumeByKey]`) in strictly ascending `Ord` and `wire_code` order, total canonical snake-case spelling `name(self) -> &'static str` (`"fresh"`, `"resume_by_key"`), nonzero `wire_code(self) -> u8` (`1_u8`, `2_u8`, reserving `0_u8` so zeroed bytes never masquerade as valid discriminants), and `admits_in_process_hashing(self) -> bool` (`true` for `Fresh`; `false` for `ResumeByKey`).
//!   - `ResumeByKey` classification rationale: `HashingInvocationEnvelope` carries both `Fresh(HashingInput)` and `ResumeByKey` to satisfy the uniform stage-invocation envelope contract across orchestrated DAG stages, while every `hashing-port` member declares `HashingEffectProfile::PureInProcessDeterministic` with zero `idempotency-store-port` custody, so `admits_in_process_hashing` classifies `ResumeByKey` as `false` for fail-closed pre-effect `ValueRefusal` handling.
//! - Port call parameter struct `HashingPortParams { pub plan_params: HashingStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Carries the stage plan parameters from [`crate::declaration`] and exposes deterministic read-only projections over [`crate::declaration`], [`protocol_products::merkle_commitment`], and [`boundary_wrappers::secret_wrapper`]:
//!     - `operation_kind(&self) -> HashingOperationKind` delegating to `self.plan_params.operation_kind()`.
//!     - `target_root_form(&self) -> Option<MerkleRootForm>` projecting `Some(target_root_form)` on `HashingStagePlanParams::CommitMerkle { target_root_form, .. }` and `None` on all other operations.
//!     - `target_commitment_scheme_id(&self) -> Option<CommitmentSchemeId>` delegating `CommitMerkle { target_root_form, .. }` to `target_root_form.scheme_id()` (yielding universal Option C1 `Some(CommitmentSchemeId::CtMerkle512_4kV1)` on `PlaintextPublic` and `ClaimSet`, `Some(scheme_id)` on `PlaintextKeyed`, `Ciphertext`, and `Sidecar`, and `None` on `PlaintextAbsent` and non-`CommitMerkle` operations).
//!     - `target_disclosure_mode(&self) -> Option<PlaintextRootDisclosureMode>` delegating `CommitMerkle { target_root_form, .. }` to `target_root_form.disclosure_mode()` and returning `None` on non-plaintext roles and non-`CommitMerkle` operations.
//!     - `merkle_codec_kind(&self) -> Option<MerkleCodecKind>` projecting `Some(target_root_form.codec_kind())` on `CommitMerkle { target_root_form, .. }`, `Some(output_codec_kind)` on `AnswerCustodyChallenge { output_codec_kind }`, and `None` on `ExtractVerifiedSlice`, `VerifySliceProof`, `AuditCustodyResponse`, `DigestBytes64`, and `ExpandXof`.
//!     - `secret_output_descriptor(&self) -> Option<SecretFormDescriptor>` projecting `Some(secret_form)` on `DigestBytes64 { secret_output_form: Some(secret_form), .. }` and `ExpandXof { output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form: secret_form }, .. }`, and `None` on public-output digest, public-stream `XOF`, and Merkle commitment, slice, and custody-challenge operations.
//! - Move-only stage invocation envelope `HashingInvocationEnvelope` and port call payload `HashingPortPayload`:
//!   - `HashingInvocationEnvelope` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) enumerating `Fresh(HashingInput)` and `ResumeByKey`.
//!   - `HashingPortPayload { pub idempotency_key: StageIdempotencyKey, pub envelope: HashingInvocationEnvelope }` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) pairing issue-time `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] with `HashingInvocationEnvelope`.
//!   - Custody and equality rationale: `Clone` and `Copy` are omitted because `HashingInput` carries move-only `SingleUseWrapper` custody from [`boundary_wrappers::single_use_wrapper`], and `PartialEq` and `Eq` are gated behind `#[cfg(any(test, feature = "test-support"))]` because `SecretWrapper` ([`boundary_wrappers::secret_wrapper`]) and `SingleUseWrapper` omit content equality in production builds to prevent secret-byte comparison oracles while rendering only closed form descriptors in `Debug` and `Display`.
//!   - Non-consuming inspection and consuming single-use recovery:
//!     - `HashingInvocationEnvelope` exposes `kind(&self) -> HashingInvocationKind`, `input(&self) -> Option<&HashingInput>`, `input_form(&self) -> Option<HashingInputForm>`, `operation_kind(&self) -> Option<HashingOperationKind>`, `single_use_input_descriptor(&self) -> Option<SingleUseFormDescriptor>`, and `into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper>`.
//!     - `HashingPortPayload` exposes `idempotency_key(&self) -> StageIdempotencyKey`, `kind(&self) -> HashingInvocationKind`, `input_form(&self) -> Option<HashingInputForm>`, `operation_kind(&self) -> Option<HashingOperationKind>`, `single_use_input_descriptor(&self) -> Option<SingleUseFormDescriptor>`, and `into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper>`.
//! - Named return and trait-object aliases and cohesive `dyn`-compatible `IHashingPort` trait:
//!   - `HashingPortReturn = Result<HashingOutput, HashingError>` returning `HashingOutput` from [`crate::declaration`] or `HashingError` from [`crate::error`] directly with zero per-function return wrapper, alongside trait-object handle aliases `SharedHashingPort = std::sync::Arc<dyn IHashingPort>`, `BoxedHashingPort = Box<dyn IHashingPort>`, and `BorrowedHashingPort<'a> = &'a dyn IHashingPort`.
//!   - `pub trait IHashingPort: Send + Sync` declaring `fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn;`:
//!     - Synchronous `dyn`-compatibility rationale: declares zero `Sized` bound on implementers or supertraits, zero associated constants, zero associated types, zero generic methods, `&self` shared-reference receiver, zero `async fn`, and zero `impl Trait` return, and returns `HashingPortReturn` synchronously because every `hashing-port` member declares uninhabited `HashingInnerSelection` with zero direct or transitive calls to future-returning families, avoiding per-slice and per-digest heap future allocation across verified-streaming paths.
//!     - Cohesiveness and concrete-independence rationale: one cohesive three-argument `invoke` method spans verified-streaming Merkle root and outboard commitment (`CommitMerkle`, `CR-02`), slice extraction and proof verification (`ExtractVerifiedSlice` and `VerifySliceProof`, `CR-02`, `EC-02`), custody-challenge answering and audit verification (`AnswerCustodyChallenge` and `AuditCustodyResponse`, `CR-02`, `SW-04`), raw `bytes64` digests (`DigestBytes64`, `CR-02`), and extendable-output derivation (`ExpandXof`, `CR-02`) over byte-only boundary products with zero `SHAKE256` or concrete sponge naming on the port.
//!     - Implementer boundary contract: every `IHashingPort` concrete refuses `HashingInvocationEnvelope::ResumeByKey` as a pre-effect `ValueRefusal`, checks receipt acceptance against its static `HashingMemberDeclaration`, `params.plan_params`, and `input.form()` ahead of product `decode_receipt`, borrows `HashingSingleUseInputProduct` without consuming `SingleUseWrapper` custody until valid output construction succeeds, commits single-use inputs via `commit_for_output_emission` solely upon output emission, and returns `HashingError` (`ValueRefusal` or `PreEffectFailure`) carrying opaque member sources and unconsumed `SingleUseWrapper` inputs by move on refusal.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct: `HashingPortParamsOverrides`, `build_hashing_port_params`, `HashingPortPayloadOverrides`, and `build_hashing_port_payload`.
//!
//! Branches (`HashingInvocationKind` and `HashingPortParams` canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `HashingInvocationKind::ALL` is compared across adjacent pairs and `BTreeSet` insertion, and `HashingPortParams` values are compared across declared `HashingStagePlanParams` variants and differing carried descriptor fields.
//!   Decision: derived `Ord` orders `HashingInvocationKind` strictly in ascending `ALL` and `wire_code` (`1_u8`, `2_u8`) order and orders `HashingPortParams` deterministically by `plan_params`.
//!   Dependency: `Ord::cmp`, `HashingInvocationKind::wire_code`, `HashingStagePlanParams::cmp`.
//!   Outcome: returns `std::cmp::Ordering` with `HashingInvocationKind::ALL` and `wire_code` strictly ascending, `BTreeSet` iteration matching `ALL`, and `HashingPortParams` strictly ordered across variants and carried plan-parameter fields.
//!
//! Branches (`HashingInvocationKind::name`, `wire_code`, and `admits_in_process_hashing`):
//! - `BRANCH-INVOCATION-KIND-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed `HashingInvocationKind` variant (`Fresh` or `ResumeByKey`).
//!   Decision: exhaustive `match` maps `Fresh` to `"fresh"` (`1_u8`) and `ResumeByKey` to `"resume_by_key"` (`2_u8`), reserving `0_u8` across wire codes.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling for `name` or distinct nonzero `u8` discriminant for `wire_code`.
//! - `BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH`: Condition: `self` is `HashingInvocationKind::Fresh`.
//!   Decision: exhaustive `match` classifies fresh in-memory input envelopes as executable by pure in-process deterministic `hashing-port` concretes.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY`: Condition: `self` is `HashingInvocationKind::ResumeByKey`.
//!   Decision: exhaustive `match` classifies key-only resume envelopes as unsupported on pure in-process deterministic `hashing-port` concretes holding zero durable idempotency-store custody.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`HashingPortParams::operation_kind`, `target_root_form`, `target_commitment_scheme_id`, `target_disclosure_mode`, `merkle_codec_kind`, and `secret_output_descriptor`):
//! - `BRANCH-PORT-PARAMS-OPERATION-KIND`: Condition: `self.plan_params` is any closed `HashingStagePlanParams` variant (`CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, `AuditCustodyResponse`, `DigestBytes64`, or `ExpandXof`).
//!   Decision: delegates directly to `self.plan_params.operation_kind()`.
//!   Dependency: `HashingStagePlanParams::operation_kind`.
//!   Outcome: returns the matching `HashingOperationKind`.
//! - `BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS`: Condition: `self.plan_params` is `HashingStagePlanParams::CommitMerkle { target_root_form, .. }`.
//!   Decision: exhaustive `match` projects `Some(target_root_form)` for `target_root_form`, delegates `target_commitment_scheme_id` to `target_root_form.scheme_id()`, delegates `target_disclosure_mode` to `target_root_form.disclosure_mode()`, projects `Some(target_root_form.codec_kind())` for `merkle_codec_kind`, and returns `None` for `secret_output_descriptor`.
//!   Dependency: `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::codec_kind`.
//!   Outcome: returns the projected `Option<MerkleRootForm>`, `Option<CommitmentSchemeId>`, `Option<PlaintextRootDisclosureMode>`, `Option<MerkleCodecKind>`, or `None` (`Option<SecretFormDescriptor>`).
//! - `BRANCH-PORT-PARAMS-ANSWER-CHALLENGE-CODEC-PROJECTION`: Condition: `self.plan_params` is `HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind }`.
//!   Decision: exhaustive `match` projects `Some(output_codec_kind)` for `merkle_codec_kind` and `None` across `target_root_form`, `target_commitment_scheme_id`, `target_disclosure_mode`, and `secret_output_descriptor`.
//!   Dependency: none.
//!   Outcome: returns `Some(output_codec_kind)` for `merkle_codec_kind` and `None` for root-form and secret-output projections.
//! - `BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS`: Condition: `self.plan_params` is `HashingStagePlanParams::ExtractVerifiedSlice { .. }`, `HashingStagePlanParams::VerifySliceProof { .. }`, or `HashingStagePlanParams::AuditCustodyResponse`.
//!   Decision: exhaustive `match` reports that verified-streaming slice extraction, slice proof verification, and custody-response audit inherit commitment scheme, disclosure mode, and codec metadata from received input slot forms rather than plan parameters and emit non-secret outputs.
//!   Dependency: none.
//!   Outcome: returns `None` across `target_root_form`, `target_commitment_scheme_id`, `target_disclosure_mode`, `merkle_codec_kind`, and `secret_output_descriptor`.
//! - `BRANCH-PORT-PARAMS-SECRET-OUTPUT-DESCRIPTOR-PRESENT`: Condition: `self.plan_params` is `HashingStagePlanParams::DigestBytes64 { secret_output_form: Some(secret_form), .. }` or `HashingStagePlanParams::ExpandXof { output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form: secret_form }, .. }`.
//!   Decision: exhaustive `match` projects `Some(secret_form)` for `secret_output_descriptor` and `None` across `target_root_form`, `target_commitment_scheme_id`, `target_disclosure_mode`, and `merkle_codec_kind`.
//!   Dependency: none.
//!   Outcome: returns `Some(secret_form)` for `secret_output_descriptor` and `None` for Merkle commitment projections.
//! - `BRANCH-PORT-PARAMS-PUBLIC-DIGEST-OR-XOF-PROJECTIONS`: Condition: `self.plan_params` is `HashingStagePlanParams::DigestBytes64 { secret_output_form: None, .. }` or `HashingStagePlanParams::ExpandXof { output_target: HashingXofOutputTarget::PublicBytes { .. }, .. }`.
//!   Decision: exhaustive `match` reports that public `bytes64` digest and public `XOF` expansion declare neither a Merkle commitment target nor a confidential output `SecretFormDescriptor`.
//!   Dependency: none.
//!   Outcome: returns `None` across `target_root_form`, `target_commitment_scheme_id`, `target_disclosure_mode`, `merkle_codec_kind`, and `secret_output_descriptor`.
//!
//! Branches (`HashingInvocationEnvelope` and `HashingPortPayload` non-consuming inspection: `idempotency_key`, `kind`, `input`, `input_form`, `operation_kind`, and `single_use_input_descriptor`):
//! - `BRANCH-ENVELOPE-INSPECT-FRESH`: Condition: `HashingInvocationEnvelope` (directly or carried on `HashingPortPayload`, where `HashingPortPayload::idempotency_key` copies `self.idempotency_key`) is `HashingInvocationEnvelope::Fresh(input)`.
//!   Decision: exhaustive `match` projects `HashingInvocationKind::Fresh` for `kind`, borrows `Some(input)` in place for `input`, computes `Some(input.form())` for `input_form`, and projects `Some(input.form().operation_kind())` for `operation_kind` without copying secret bytes or consuming move-only `SingleUseWrapper` custody.
//!   Dependency: `HashingInput::form`, `HashingInputForm::operation_kind`.
//!   Outcome: returns `StageIdempotencyKey`, `HashingInvocationKind::Fresh`, `Some(&HashingInput)`, `Some(HashingInputForm)`, or `Some(HashingOperationKind)`.
//! - `BRANCH-ENVELOPE-INSPECT-RESUME-BY-KEY`: Condition: `HashingInvocationEnvelope` (directly or carried on `HashingPortPayload`) is `HashingInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` projects `HashingInvocationKind::ResumeByKey` for `kind` and `None` across `input`, `input_form`, `operation_kind`, and `single_use_input_descriptor`.
//!   Dependency: none.
//!   Outcome: returns `HashingInvocationKind::ResumeByKey` for `kind` and `None` across `input`, `input_form`, `operation_kind`, and `single_use_input_descriptor`.
//! - `BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-PRESENT`: Condition: `HashingInvocationEnvelope` (directly or carried on `HashingPortPayload`) is `Fresh(HashingInput::DigestBytes64 { source: HashingDigestSourceInput::SingleUseMaterial(product), .. })` or `Fresh(HashingInput::ExpandXof { source: HashingDigestSourceInput::SingleUseMaterial(product), .. })`.
//!   Decision: exhaustive `match` reads `product.form().single_use_form` by copy without exposing or consuming the underlying `SingleUseWrapper`.
//!   Dependency: `HashingSingleUseInputProduct::form`.
//!   Outcome: returns `Some(SingleUseFormDescriptor)`.
//! - `BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE`: Condition: `HashingInvocationEnvelope` (directly or carried on `HashingPortPayload`) is `Fresh` carrying a `CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse` input, or a `DigestBytes64` or `ExpandXof` input whose `source` is `PublicBytes` or `SecretMaterial`.
//!   Decision: exhaustive `match` reports that zero move-only single-use input products are present in the envelope.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`HashingInvocationEnvelope::into_unconsumed_single_use_wrappers` and `HashingPortPayload::into_unconsumed_single_use_wrappers`):
//! - `BRANCH-RECOVER-SINGLE-USE-FRESH`: Condition: caller consumes `HashingInvocationEnvelope::Fresh(input)` or a `HashingPortPayload` holding `Fresh(input)` via `into_unconsumed_single_use_wrappers(self)` on a pre-effect `ValueRefusal` or `PreEffectFailure` path.
//!   Decision: delegates move extraction directly to `HashingInput::into_unconsumed_single_use_wrappers(input)` without cloning, copying, or committing any `SingleUseWrapper`.
//!   Dependency: `HashingInput::into_unconsumed_single_use_wrappers`.
//!   Outcome: returns `Vec<SingleUseWrapper>` carrying all unconsumed single-use inputs by move (yielding a single-element vector when `source` holds `SingleUseMaterial` and an empty vector otherwise).
//! - `BRANCH-RECOVER-SINGLE-USE-RESUME-EMPTY`: Condition: caller consumes `HashingInvocationEnvelope::ResumeByKey` or a `HashingPortPayload` holding `ResumeByKey` via `into_unconsumed_single_use_wrappers(self)`.
//!   Decision: exhaustive `match` returns an empty vector because `ResumeByKey` holds zero in-memory input wrappers.
//!   Dependency: none.
//!   Outcome: returns an empty `Vec<SingleUseWrapper>`.
//!
//! Branches (`std::fmt::Debug`, `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq` across `HashingInvocationEnvelope` and `HashingPortPayload`):
//! - `BRANCH-DIAGNOSTICS-AND-TEST-EQ-SECRET-FREE`: Condition: `HashingInvocationEnvelope` or `HashingPortPayload` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or compared via `PartialEq::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Display` formats `"fresh:<operation_kind>"` or `"resume_by_key"` on `HashingInvocationEnvelope` and `"HashingPortPayload(scope=<scope_kind>, envelope=<envelope>)"` (from `self.idempotency_key.scope_kind().name()`) on `HashingPortPayload`, while `Debug` delegates to `StageIdempotencyKey` and `HashingInput` (whose secret and single-use products render closed form descriptors alone), never reading or emitting raw secret or single-use payload bytes; under test/test-support configuration, `PartialEq::eq` compares `StageIdempotencyKey` and `HashingInvocationEnvelope` using constant-time wrapper equality on secret and single-use products.
//!   Dependency: `HashingInvocationKind::name`, `HashingOperationKind::name`, `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind::name`, `HashingInput::fmt`, `HashingInput::eq`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation (`std::fmt::Result`) or returns deterministic `bool` equality under `#[cfg(any(test, feature = "test-support"))]`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_envelope_and_payload;
#[cfg(test)]
mod test_port_dispatch;
#[cfg(test)]
mod test_recovery_and_diagnostics;

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingDigestSourceInput, HashingInput, HashingInputForm, HashingOperationKind,
    HashingStagePlanParams, HashingXofOutputTarget,
};

pub use self::interface::{
    BorrowedHashingPort, BoxedHashingPort, HashingInvocationEnvelope, HashingInvocationKind,
    HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort, SharedHashingPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    HashingPortParamsOverrides, HashingPortPayloadOverrides, build_hashing_port_params,
    build_hashing_port_payload,
};

impl HashingInvocationKind {
    /// Complete ordered list of all closed [`HashingInvocationKind`] variants in ascending `Ord` and `wire_code`
    /// (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Returns the total canonical snake-case spelling for this stage-invocation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Returns the distinct nonzero `u8` discriminant (`1_u8`, `2_u8`, reserving `0_u8`) for this stage-invocation
    /// mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Fresh => 1_u8,
            Self::ResumeByKey => 2_u8,
        }
    }

    /// Classifies whether pure in-process deterministic `hashing-port` concretes admit this invocation mode (`true`
    /// for [`Self::Fresh`]; `false` for [`Self::ResumeByKey`]).
    #[must_use]
    pub const fn admits_in_process_hashing(self) -> bool {
        match self {
            Self::Fresh => true,
            Self::ResumeByKey => false,
        }
    }
}

impl HashingPortParams {
    /// Projects the [`HashingOperationKind`] selected by `self.plan_params`.
    #[must_use]
    pub const fn operation_kind(&self) -> HashingOperationKind {
        self.plan_params.operation_kind()
    }

    /// Projects `Some(MerkleRootForm)` on [`HashingStagePlanParams::CommitMerkle`] and `None` on all other operations.
    #[must_use]
    pub const fn target_root_form(&self) -> Option<MerkleRootForm> {
        match &self.plan_params {
            HashingStagePlanParams::CommitMerkle {
                target_root_form, ..
            } => Some(*target_root_form),
            HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AnswerCustodyChallenge { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 { .. }
            | HashingStagePlanParams::ExpandXof { .. } => None,
        }
    }

    /// Projects the target [`CommitmentSchemeId`] on root-bearing [`HashingStagePlanParams::CommitMerkle`] plans, or
    /// `None` on `PlaintextAbsent` and non-`CommitMerkle` operations.
    #[must_use]
    pub const fn target_commitment_scheme_id(&self) -> Option<CommitmentSchemeId> {
        match &self.plan_params {
            HashingStagePlanParams::CommitMerkle {
                target_root_form, ..
            } => target_root_form.scheme_id(),
            HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AnswerCustodyChallenge { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 { .. }
            | HashingStagePlanParams::ExpandXof { .. } => None,
        }
    }

    /// Projects the [`PlaintextRootDisclosureMode`] on plaintext-role [`HashingStagePlanParams::CommitMerkle`] plans,
    /// or `None` on non-plaintext roles and non-`CommitMerkle` operations.
    #[must_use]
    pub const fn target_disclosure_mode(&self) -> Option<PlaintextRootDisclosureMode> {
        match &self.plan_params {
            HashingStagePlanParams::CommitMerkle {
                target_root_form, ..
            } => target_root_form.disclosure_mode(),
            HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AnswerCustodyChallenge { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 { .. }
            | HashingStagePlanParams::ExpandXof { .. } => None,
        }
    }

    /// Projects the emitted [`MerkleCodecKind`] on [`HashingStagePlanParams::CommitMerkle`] and
    /// [`HashingStagePlanParams::AnswerCustodyChallenge`], or `None` on operations without plan-selected Merkle framing.
    #[must_use]
    pub const fn merkle_codec_kind(&self) -> Option<MerkleCodecKind> {
        match &self.plan_params {
            HashingStagePlanParams::CommitMerkle {
                target_root_form, ..
            } => Some(target_root_form.codec_kind()),
            HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind } => {
                Some(*output_codec_kind)
            }
            HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 { .. }
            | HashingStagePlanParams::ExpandXof { .. } => None,
        }
    }

    /// Projects `Some(SecretFormDescriptor)` when `self.plan_params` emits a secret-wrapped `bytes64` digest or secret
    /// `XOF` output, or `None` on public-output and Merkle/slice/custody operations.
    #[must_use]
    pub const fn secret_output_descriptor(&self) -> Option<SecretFormDescriptor> {
        match &self.plan_params {
            HashingStagePlanParams::DigestBytes64 {
                secret_output_form: Some(secret_form),
                ..
            }
            | HashingStagePlanParams::ExpandXof {
                output_target:
                    HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: secret_form,
                    },
                ..
            } => Some(*secret_form),
            HashingStagePlanParams::CommitMerkle { .. }
            | HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AnswerCustodyChallenge { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 {
                secret_output_form: None,
                ..
            }
            | HashingStagePlanParams::ExpandXof {
                output_target: HashingXofOutputTarget::PublicBytes { .. },
                ..
            } => None,
        }
    }
}

impl HashingInvocationEnvelope {
    /// Classifies this stage invocation envelope into its closed [`HashingInvocationKind`].
    #[must_use]
    pub const fn kind(&self) -> HashingInvocationKind {
        match self {
            Self::Fresh(_) => HashingInvocationKind::Fresh,
            Self::ResumeByKey => HashingInvocationKind::ResumeByKey,
        }
    }

    /// Borrows the carried [`HashingInput`] in place on [`Self::Fresh`] without copying secrets or consuming single-use
    /// custody, or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub const fn input(&self) -> Option<&HashingInput> {
        match self {
            Self::Fresh(input) => Some(input),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(HashingInputForm)` on [`Self::Fresh`] without reading payload bytes or consuming single-use
    /// custody, or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub fn input_form(&self) -> Option<HashingInputForm> {
        match self {
            Self::Fresh(input) => Some(input.form()),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(HashingOperationKind)` from the carried [`HashingInputForm`] on [`Self::Fresh`], or `None` on
    /// [`Self::ResumeByKey`].
    #[must_use]
    pub fn operation_kind(&self) -> Option<HashingOperationKind> {
        match self {
            Self::Fresh(input) => Some(input.form().operation_kind()),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(SingleUseFormDescriptor)` when [`Self::Fresh`] carries a `DigestBytes64` or `ExpandXof`
    /// single-use input product without exposing or consuming the underlying [`SingleUseWrapper`], or `None` otherwise.
    #[must_use]
    pub const fn single_use_input_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::Fresh(
                HashingInput::DigestBytes64 {
                    source: HashingDigestSourceInput::SingleUseMaterial(product),
                    ..
                }
                | HashingInput::ExpandXof {
                    source: HashingDigestSourceInput::SingleUseMaterial(product),
                    ..
                },
            ) => Some(product.form().single_use_form),
            Self::Fresh(
                HashingInput::CommitMerkle { .. }
                | HashingInput::ExtractVerifiedSlice { .. }
                | HashingInput::VerifySliceProof { .. }
                | HashingInput::AnswerCustodyChallenge { .. }
                | HashingInput::AuditCustodyResponse { .. }
                | HashingInput::DigestBytes64 {
                    source:
                        HashingDigestSourceInput::PublicBytes(_)
                        | HashingDigestSourceInput::SecretMaterial(_),
                    ..
                }
                | HashingInput::ExpandXof {
                    source:
                        HashingDigestSourceInput::PublicBytes(_)
                        | HashingDigestSourceInput::SecretMaterial(_),
                    ..
                },
            )
            | Self::ResumeByKey => None,
        }
    }

    /// Consumes this envelope on a pre-effect refusal path and moves out all unconsumed [`SingleUseWrapper`] inputs
    /// without cloning, copying, or committing single-use custody.
    #[must_use]
    pub fn into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper> {
        match self {
            Self::Fresh(input) => input.into_unconsumed_single_use_wrappers(),
            Self::ResumeByKey => Vec::new(),
        }
    }
}

impl HashingPortPayload {
    /// Copies this stage invocation's [`StageIdempotencyKey`].
    #[must_use]
    pub const fn idempotency_key(&self) -> StageIdempotencyKey {
        self.idempotency_key
    }

    /// Classifies `self.envelope` into its closed [`HashingInvocationKind`].
    #[must_use]
    pub const fn kind(&self) -> HashingInvocationKind {
        self.envelope.kind()
    }

    /// Projects `Some(HashingInputForm)` when `self.envelope` is [`HashingInvocationEnvelope::Fresh`], or `None` on
    /// [`HashingInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub fn input_form(&self) -> Option<HashingInputForm> {
        self.envelope.input_form()
    }

    /// Projects `Some(HashingOperationKind)` when `self.envelope` is [`HashingInvocationEnvelope::Fresh`], or `None` on
    /// [`HashingInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub fn operation_kind(&self) -> Option<HashingOperationKind> {
        self.envelope.operation_kind()
    }

    /// Projects `Some(SingleUseFormDescriptor)` when `self.envelope` carries a single-use `DigestBytes64` or
    /// `ExpandXof` source product without consuming custody, or `None` otherwise.
    #[must_use]
    pub const fn single_use_input_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.envelope.single_use_input_descriptor()
    }

    /// Consumes this payload on a pre-effect refusal path and moves out all unconsumed [`SingleUseWrapper`] inputs
    /// without cloning, copying, or committing single-use custody.
    #[must_use]
    pub fn into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper> {
        self.envelope.into_unconsumed_single_use_wrappers()
    }
}

impl Display for HashingInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => write!(
                f,
                "{}:{}",
                HashingInvocationKind::Fresh.name(),
                input.form().operation_kind().name()
            ),
            Self::ResumeByKey => write!(f, "{}", HashingInvocationKind::ResumeByKey.name()),
        }
    }
}

impl Display for HashingPortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingPortPayload(scope={}, envelope={})",
            self.idempotency_key.scope_kind().name(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingInvocationEnvelope {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingPortPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingPortPayload {}
