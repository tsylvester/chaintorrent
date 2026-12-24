//! Uniquely owned secret-free thread-safe `Blake3KeyedKdfError` confining derivation and framing refusals and recovering `KdfUnconsumedInputs` by move over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`kdf_port::declaration`], and [`kdf_port::error`].
//!
//! This concrete error folder sits directly above [`crate::declaration`] with zero inner family selections (`Blake3KeyedInnerSelections::None`), zero process-boundary dependencies, zero `Arc` or `Rc` reference sharing, zero raw secret bytes, and zero vendor (`blake3`) or framing (`canonical-codec`) types on the public surface.
//! Because `KdfIdentifier::Blake3Keyed` declares `KdfFinalityDeclaration::NoIrreversibleEffect`, `KdfCrashRepetition::StatelessDeterministic`, `can_raise_post_admission_refusal == true`, and `post_effect_refusal_possible == false` in [`crate::declaration`] and [`kdf_port::declaration`], every refusal raised by classical `BLAKE3` keyed derivation is a pre-effect `KdfDisposition::ValueRefusal` (`KdfPreEffectDisposition::ValueRefusal`) that preserves every move-only single-use secret input inside `KdfUnconsumedInputs` from [`kdf_port::error`] for by-move recovery.
//! Classical confinement refusals, input/customization/context/output bound refusals, canonical transcript framing refusals, key-schedule length refusals, and boundary-wrapper custody refusals (`SecretWrapperError` from [`boundary_wrappers::secret_wrapper`] and `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`]) are captured in owned secret-free variants of `Blake3KeyedKdfFailureDetail`, carried inside `Blake3KeyedKdfError`, and lifted into `KdfError` from [`kdf_port::error`] as a uniquely owned `OpaqueKdfMemberError` recoverable by reference via `KdfError::downcast_member_source::<Blake3KeyedKdfError>()` while transferring `KdfUnconsumedInputs` intact by move into `KdfError`.
//!
//! Requirements:
//! - `CR-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed unit-variant diagnostic classifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `pub const fn name(self) -> &'static str` so workspace instrumentation and callers inspect failure categories without parsing `Debug` or `Display` text:
//!   - `Blake3KeyedFramingStage` (`DomainCustomization`, `KeyMaterial`, `PublicTranscript`, `OutputDescriptor`, spellings `"domain_customization"`, `"key_material"`, `"public_transcript"`, `"output_descriptor"`): identifies which classical `BLAKE3` transcript-framing stage failed without exposing `canonical-codec` types on `error`'s public surface.
//!   - `Blake3KeyedFramingReason` (`LengthPrefixOverflow`, `BufferLimitExceeded`, `MalformedContextEncoding`, `FieldCountMismatch`, spellings `"length_prefix_overflow"`, `"buffer_limit_exceeded"`, `"malformed_context_encoding"`, `"field_count_mismatch"`): classifies why canonical transcript framing refused an input without retaining raw bytes or vendor/codec error types.
//!   - `Blake3KeyedKdfErrorKind` (`OperationModeRefused`, `DomainProfileRefused`, `ContextKindRefused`, `SecondaryKeyForbidden`, `PrimaryKeyLengthInvalid`, `CustomizationLabelInvalid`, `DerivationContextEmpty`, `DerivationContextOversized`, `OutputWidthInvalid`, `CanonicalFramingFailed`, `KeyMaterialScheduleFailed`, `SecretBoundaryCustody`, `SingleUseBoundaryCustody`, canonical snake-case spellings): mirrors each variant of `Blake3KeyedKdfFailureDetail` as a closed identifier.
//! - Owned secret-free failure detail `Blake3KeyedKdfFailureDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `String`, zero `Vec<u8>`, zero `Arc`/`Rc`, and zero raw secret bytes):
//!   - Classical confinement refusals: `OperationModeRefused { operation_mode: KdfOperationMode }`, `DomainProfileRefused { domain_profile: KdfDomainProfile }`, `ContextKindRefused { context_kind: KdfContextKind }`, and `SecondaryKeyForbidden` (enforcing `BLAKE3_KEYED_ACCEPTED_OPERATION_MODES`, `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`, `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS`, and empty secondary-key confinement from [`crate::declaration`] and [`kdf_port::declaration`]).
//!   - Byte-bound and context-presence refusals: `PrimaryKeyLengthInvalid { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `CustomizationLabelInvalid { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `DerivationContextEmpty { context_kind: KdfContextKind }`, `DerivationContextOversized { actual_bytes: usize, max_bytes: usize }`, and `OutputWidthInvalid { requested_bytes: usize, expected_min_bytes: usize, expected_max_bytes: usize }` (enforcing `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES`, `MIN_KDF_CUSTOMIZATION_BYTES..=MAX_KDF_CUSTOMIZATION_BYTES`, `MAX_KDF_CONTEXT_BYTES`, `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES`, and declared slot/output widths from [`kdf_port::declaration`]).
//!   - Framing and derivation refusals: `CanonicalFramingFailed { stage: Blake3KeyedFramingStage, reason: Blake3KeyedFramingReason, actual_bytes: usize, max_bytes: usize }` and `KeyMaterialScheduleFailed { expected_bytes: usize, actual_bytes: usize }` (confining fixed-width key-schedule or XOF output-length discrepancies without panicking or leaking `blake3` or `canonical-codec` types).
//!   - Boundary-wrapper custody refusals: `SecretBoundaryCustody { source: SecretWrapperError }` over [`boundary_wrappers::secret_wrapper`] and `SingleUseBoundaryCustody { source: SingleUseWrapperError }` over [`boundary_wrappers::single_use_wrapper`], preserving upstream boundary-wrapper errors unchanged with `Error::source` chaining and exact `PartialEq`/`Eq` equality.
//!   - Exposes `pub const fn kind(self) -> Blake3KeyedKdfErrorKind`.
//! - Uniquely owned secret-free thread-safe member error `Blake3KeyedKdfError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, zero `Arc`/`Rc`, zero raw secret bytes):
//!   - Holds private fields `member: KdfIdentifier` (pinned by construction to `BLAKE3_KEYED_KDF_IDENTIFIER` from [`crate::declaration`]), `domain_profile: Option<KdfDomainProfile>`, `detail: Blake3KeyedKdfFailureDetail`, and `unconsumed_inputs: KdfUnconsumedInputs` from [`kdf_port::error`].
//!   - Constructed via `Blake3KeyedKdfError::new(params: Blake3KeyedKdfErrorParams) -> Self` over `Blake3KeyedKdfErrorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `pub domain_profile: Option<KdfDomainProfile>`, `pub detail: Blake3KeyedKdfFailureDetail`, `pub unconsumed_inputs: KdfUnconsumedInputs`), pinning `member` to `KdfIdentifier::Blake3Keyed` so another member identifier is unrepresentable.
//!   - Borrow accessors: `pub const fn member(&self) -> KdfIdentifier`, `pub const fn disposition(&self) -> KdfDisposition` (`KdfDisposition::ValueRefusal`), `pub const fn pre_effect_disposition(&self) -> KdfPreEffectDisposition` (`KdfPreEffectDisposition::ValueRefusal`), `pub const fn domain_profile(&self) -> Option<KdfDomainProfile>`, `pub const fn detail(&self) -> Blake3KeyedKdfFailureDetail`, `pub const fn kind(&self) -> Blake3KeyedKdfErrorKind`, `pub const fn secret_wrapper_source(&self) -> Option<SecretWrapperError>`, `pub const fn single_use_wrapper_source(&self) -> Option<SingleUseWrapperError>`, `pub const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs`, and `pub const fn has_unconsumed_inputs(&self) -> bool`.
//!   - Consuming move-recovery and family-error lifting:
//!     - `pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs` — recovers move-only single-use inputs by value with zero copies.
//!     - `pub fn into_parts(self) -> Blake3KeyedKdfErrorParts` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, form-descriptor-only `Debug`; `pub member: KdfIdentifier`, `pub domain_profile: Option<KdfDomainProfile>`, `pub detail: Blake3KeyedKdfFailureDetail`, `pub unconsumed_inputs: KdfUnconsumedInputs`).
//!     - `pub fn split_unconsumed_inputs(self) -> Blake3KeyedKdfErrorSplit` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, form-descriptor-only `Debug`; `pub member_error: Blake3KeyedKdfError`, `pub unconsumed_inputs: KdfUnconsumedInputs`), moving `unconsumed_inputs` out while retaining identical `member`, `domain_profile`, and `detail` on `member_error` with `KdfUnconsumedInputs::empty()` so callers (including `concrete` attaching an optional `StageIdempotencyKey`) can box `member_error` as `OpaqueKdfMemberError` while transferring move-only inputs into `KdfError`.
//!     - `pub fn into_kdf_error(self, params: IntoKdfErrorParams) -> KdfError` over `IntoKdfErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub disposition: KdfPreEffectDisposition`): splits `self` via `split_unconsumed_inputs`, boxes `split.member_error` as `OpaqueKdfMemberError`, and constructs `KdfError::pre_effect_member_source` with `stage_key: None` (declarative rationale: this folder does not depend on `boundary_wrappers::idempotency_primitives`, so `into_kdf_error` supplies `stage_key: None` for direct member-to-family lifting while callers attaching a `StageIdempotencyKey` use `split_unconsumed_inputs` and invoke `KdfError::pre_effect_member_source` directly).
//!   - Unconditional outer equality (`PartialEq`, `Eq` on `Blake3KeyedKdfError`, `Blake3KeyedKdfErrorParts`, and `Blake3KeyedKdfErrorSplit`): compares `member`, `domain_profile`, `detail`, and `unconsumed_inputs` via `KdfUnconsumedInputs::eq` (constant-time form-descriptor and secret-content equality) under `#[cfg(any(test, feature = "test-support"))]` and via slot form descriptors `(primary_key_form(), secondary_key_form())` under `#[cfg(not(any(test, feature = "test-support")))]` so production code exposes zero secret-comparison oracle while tests assert whole member errors after opaque-source downcasting across all feature sets.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and builders: `Blake3KeyedKdfErrorParamsOverrides`, `build_blake3_keyed_kdf_error_params`, `build_blake3_keyed_kdf_error`, `Blake3KeyedKdfErrorPartsOverrides`, `build_blake3_keyed_kdf_error_parts`, `Blake3KeyedKdfErrorSplitOverrides`, `build_blake3_keyed_kdf_error_split`, `IntoKdfErrorParamsOverrides`, and `build_into_kdf_error_params`.
//!
//! Branches (closed-set identifier spellings and canonical ordering across `Blake3KeyedFramingStage`, `Blake3KeyedFramingReason`, and `Blake3KeyedKdfErrorKind`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `Blake3KeyedFramingStage`, `Blake3KeyedFramingReason`, or `Blake3KeyedKdfErrorKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `Blake3KeyedFramingStage::ALL`, `Blake3KeyedFramingReason::ALL`, and `Blake3KeyedKdfErrorKind::ALL` are inspected across adjacent pairs, compared via `PartialOrd` / `Ord`, or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum strictly in declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending and matching `BTreeSet` iteration order.
//!
//! Branches (`Blake3KeyedKdfFailureDetail::kind`, secret-free `std::fmt::Display`, and `std::error::Error::source`):
//! - `BRANCH-FAILURE-DETAIL-CONFINEMENT-AND-BOUNDS`: Condition: `self` is `OperationModeRefused`, `DomainProfileRefused`, `ContextKindRefused`, `SecondaryKeyForbidden`, `PrimaryKeyLengthInvalid`, `CustomizationLabelInvalid`, `DerivationContextEmpty`, `DerivationContextOversized`, `OutputWidthInvalid`, `CanonicalFramingFailed`, or `KeyMaterialScheduleFailed`.
//!   Decision: exhaustive `match` maps each variant to its matching `Blake3KeyedKdfErrorKind`, formats a secret-free diagnostic message strictly from closed identifier `name()` spellings (`KdfOperationMode::name`, `KdfDomainProfile::name`, `KdfContextKind::name`, `Blake3KeyedFramingStage::name`, `Blake3KeyedFramingReason::name`) and numeric byte bounds, and returns `None` from `Error::source`.
//!   Dependency: `KdfOperationMode::name`, `KdfDomainProfile::name`, and `KdfContextKind::name` from [`kdf_port::declaration`], `Blake3KeyedFramingStage::name`, `Blake3KeyedFramingReason::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the matching `Blake3KeyedKdfErrorKind`, writes secret-free `Display` output (`std::fmt::Result`), and returns `None` from `Error::source`.
//! - `BRANCH-FAILURE-DETAIL-BOUNDARY-WRAPPER-SOURCE`: Condition: `self` is `SecretBoundaryCustody { source }` or `SingleUseBoundaryCustody { source }`.
//!   Decision: exhaustive `match` maps `SecretBoundaryCustody` to `Blake3KeyedKdfErrorKind::SecretBoundaryCustody` and `SingleUseBoundaryCustody` to `Blake3KeyedKdfErrorKind::SingleUseBoundaryCustody`, formats a secret-free diagnostic message delegating to `SecretWrapperError::fmt` or `SingleUseWrapperError::fmt`, and exposes `Some(source)` from `Error::source` without altering the upstream boundary-wrapper error.
//!   Dependency: `SecretWrapperError::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapperError::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the matching `Blake3KeyedKdfErrorKind`, writes secret-free `Display` output (`std::fmt::Result`), and returns `Some(&(dyn std::error::Error + 'static))` pointing to the underlying `SecretWrapperError` or `SingleUseWrapperError`.
//!
//! Branches (`Blake3KeyedKdfError::new` and borrow accessors `member`, `disposition`, `pre_effect_disposition`, `domain_profile`, `detail`, `kind`, `secret_wrapper_source`, `single_use_wrapper_source`, `unconsumed_inputs`, and `has_unconsumed_inputs`):
//! - `BRANCH-MEMBER-ERROR-CONSTRUCT-AND-ACCESSORS`: Condition: `Blake3KeyedKdfError::new(params: Blake3KeyedKdfErrorParams)` constructs an owned member error from any `domain_profile`, `detail`, and `unconsumed_inputs` (empty or carrying move-only `KdfUnconsumedKeyInput` slots), and borrow accessors query the resulting error.
//!   Decision: pins `member` unconditionally to `BLAKE3_KEYED_KDF_IDENTIFIER` (`KdfIdentifier::Blake3Keyed`), moves `domain_profile`, `detail`, and `unconsumed_inputs` directly into private fields with zero copying, returns `KdfDisposition::ValueRefusal` and `KdfPreEffectDisposition::ValueRefusal` reflecting `KdfFinalityDeclaration::NoIrreversibleEffect`, delegates `kind()` to `self.detail.kind()`, and projects `&self.unconsumed_inputs` and `!self.unconsumed_inputs.is_empty()` without inspecting secret bytes.
//!   Dependency: `BLAKE3_KEYED_KDF_IDENTIFIER` from [`crate::declaration`], `Blake3KeyedKdfFailureDetail::kind`, and `KdfUnconsumedInputs::is_empty` from [`kdf_port::error`].
//!   Outcome: returns `Blake3KeyedKdfError` whose accessors yield `KdfIdentifier::Blake3Keyed`, `KdfDisposition::ValueRefusal`, `KdfPreEffectDisposition::ValueRefusal`, `domain_profile`, `detail`, `kind`, `&KdfUnconsumedInputs`, and occupancy `bool`.
//! - `BRANCH-MEMBER-ERROR-BOUNDARY-SOURCE-PROJECTION`: Condition: `secret_wrapper_source(&self)` or `single_use_wrapper_source(&self)` is called on any `Blake3KeyedKdfError`.
//!   Decision: exhaustive `match` over `self.detail` extracts `Some(source)` for `SecretBoundaryCustody { source }` in `secret_wrapper_source` and `Some(source)` for `SingleUseBoundaryCustody { source }` in `single_use_wrapper_source`, returning `None` for all other variants.
//!   Dependency: none.
//!   Outcome: returns `Option<SecretWrapperError>` or `Option<SingleUseWrapperError>` preserving exact upstream boundary-wrapper error values.
//!
//! Branches (`Blake3KeyedKdfError` consuming move-recovery and family-error lifting: `into_unconsumed_inputs`, `into_parts`, `split_unconsumed_inputs`, and `into_kdf_error`):
//! - `BRANCH-RECOVER-UNCONSUMED-INPUTS-BY-MOVE`: Condition: a `Blake3KeyedKdfError` holding empty or populated `KdfUnconsumedInputs` is consumed via `into_unconsumed_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_inputs` out by value (dropping metadata cleanly in `into_unconsumed_inputs`, or returning `Blake3KeyedKdfErrorParts` carrying `member`, `domain_profile`, `detail`, and `unconsumed_inputs` in `into_parts`) with zero secret copies and zero `Clone`.
//!   Dependency: none.
//!   Outcome: returns `KdfUnconsumedInputs` or `Blake3KeyedKdfErrorParts` carrying the exact moved single-use wrappers.
//! - `BRANCH-SPLIT-FOR-OPAQUE-MEMBER-SOURCE`: Condition: a `Blake3KeyedKdfError` holding empty or populated `KdfUnconsumedInputs` is consumed via `split_unconsumed_inputs(self)`.
//!   Decision: moves `self.unconsumed_inputs` into `Blake3KeyedKdfErrorSplit::unconsumed_inputs` and builds `Blake3KeyedKdfErrorSplit::member_error` preserving `member`, `domain_profile`, and `detail` with `KdfUnconsumedInputs::empty()` so callers can wrap `member_error` inside `OpaqueKdfMemberError` without dropping or duplicating move-only single-use wrappers.
//!   Dependency: `KdfUnconsumedInputs::empty` from [`kdf_port::error`].
//!   Outcome: returns `Blake3KeyedKdfErrorSplit` whose `member_error.unconsumed_inputs().is_empty()` holds and whose `unconsumed_inputs` holds the original moved single-use wrappers.
//! - `BRANCH-LIFT-INTO-KDF-ERROR-WITH-DOWNCAST-AND-RECOVERY`: Condition: a `Blake3KeyedKdfError` is consumed via `into_kdf_error(self, params: IntoKdfErrorParams)` across `KdfPreEffectDisposition::ALL` (`ValueRefusal` or `PreEffectFailure`), optional `domain_profile`, any `detail`, and empty or populated `KdfUnconsumedInputs`.
//!   Decision: splits `self` via `split_unconsumed_inputs`, boxes `split.member_error` as `OpaqueKdfMemberError`, and invokes `KdfError::pre_effect_member_source` over `KdfPreEffectMemberErrorParams { disposition: params.disposition, member: BLAKE3_KEYED_KDF_IDENTIFIER, domain_profile, stage_key: None, source, unconsumed_inputs: split.unconsumed_inputs }`.
//!   Dependency: `Blake3KeyedKdfError::split_unconsumed_inputs` and `KdfError::pre_effect_member_source` from [`kdf_port::error`].
//!   Outcome: returns `KdfError` carrying `member() == Some(KdfIdentifier::Blake3Keyed)`, `params.disposition.to_disposition()`, `domain_profile`, `stage_key() == None`, uniquely owned opaque source recoverable via `downcast_member_source::<Blake3KeyedKdfError>()` equal to `split.member_error`, and moved `KdfUnconsumedInputs` recoverable via `KdfError::into_unconsumed_inputs`.
//!
//! Branches (`Blake3KeyedKdfError`, `Blake3KeyedKdfErrorParts`, and `Blake3KeyedKdfErrorSplit` form-descriptor-only `Debug`, `Display`, `std::error::Error::source`, and unconditional `PartialEq` / `Eq`):
//! - `BRANCH-MEMBER-ERROR-DEBUG-DISPLAY-AND-SOURCE`: Condition: `Blake3KeyedKdfError` (or `Blake3KeyedKdfErrorParts` / `Blake3KeyedKdfErrorSplit` for `Debug`) is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `Blake3KeyedKdfError` is queried via `std::error::Error::source`.
//!   Decision: formats `member.name()`, optional `domain_profile` (`name()`), secret-free `detail`, and `unconsumed_inputs` exclusively through `KdfUnconsumedInputs`'s form-descriptor-only `Debug` and `Display` implementations without reading or emitting raw secret bytes; `Error::source` delegates to `self.detail.source()`.
//!   Dependency: `KdfIdentifier::name` and `KdfDomainProfile::name` from [`kdf_port::declaration`], `KdfUnconsumedInputs::fmt` from [`kdf_port::error`], `Blake3KeyedKdfFailureDetail::{fmt, source}`, and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only secret-free diagnostic output (`std::fmt::Result`) and returns `Some(boundary_source)` on `SecretBoundaryCustody` / `SingleUseBoundaryCustody` or `None` on confinement, bound, framing, and key-schedule refusals.
//! - `BRANCH-MEMBER-ERROR-OUTER-EQUALITY`: Condition: two `Blake3KeyedKdfError`, `Blake3KeyedKdfErrorParts`, or `Blake3KeyedKdfErrorSplit` values are compared via `PartialEq::eq`.
//!   Decision: compares `member`, `domain_profile`, and `detail` (or `member_error` on `Blake3KeyedKdfErrorSplit`), and compares `unconsumed_inputs` via `KdfUnconsumedInputs::eq` (constant-time descriptor-and-secret-content equality) under `#[cfg(any(test, feature = "test-support"))]` or via `(primary_key_form(), secondary_key_form())` under `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Dependency: `Blake3KeyedKdfFailureDetail::eq` and `KdfUnconsumedInputs::{eq, primary_key_form, secondary_key_form}` from [`kdf_port::error`].
//!   Outcome: returns `true` iff all metadata, failure detail, and unconsumed-input checks match, and `false` otherwise.

mod diagnostics;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_equality_and_builders;
#[cfg(test)]
mod test_lifting_and_diagnostics;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier};
use kdf_port::error::{
    KdfDisposition, KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfUnconsumedInputs,
};

use crate::declaration::BLAKE3_KEYED_KDF_IDENTIFIER;
use interface::Blake3KeyedKdfErrorState;

pub use interface::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorKind, Blake3KeyedKdfErrorParams, Blake3KeyedKdfErrorParts,
    Blake3KeyedKdfErrorSplit, Blake3KeyedKdfFailureDetail, IntoKdfErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    Blake3KeyedKdfErrorParamsOverrides, Blake3KeyedKdfErrorPartsOverrides,
    Blake3KeyedKdfErrorSplitOverrides, IntoKdfErrorParamsOverrides, build_blake3_keyed_kdf_error,
    build_blake3_keyed_kdf_error_params, build_blake3_keyed_kdf_error_parts,
    build_blake3_keyed_kdf_error_split, build_into_kdf_error_params,
};

fn unconsumed_inputs_outer_eq(lhs: &KdfUnconsumedInputs, rhs: &KdfUnconsumedInputs) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        lhs == rhs
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        (lhs.primary_key_form(), lhs.secondary_key_form())
            == (rhs.primary_key_form(), rhs.secondary_key_form())
    }
}

impl Blake3KeyedKdfError {
    /// Constructs a uniquely owned [`Blake3KeyedKdfError`] pinned unconditionally to
    /// [`BLAKE3_KEYED_KDF_IDENTIFIER`] ([`KdfIdentifier::Blake3Keyed`]) and moving
    /// `params.unconsumed_inputs` directly into private state with zero copies.
    #[must_use]
    pub fn new(params: Blake3KeyedKdfErrorParams) -> Self {
        Self {
            state: Box::new(Blake3KeyedKdfErrorState {
                member: BLAKE3_KEYED_KDF_IDENTIFIER,
                domain_profile: params.domain_profile,
                detail: params.detail,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Returns the pinned `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]).
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        self.state.member
    }

    /// Returns the concrete-independent failure disposition ([`KdfDisposition::ValueRefusal`])
    /// reflecting `KdfFinalityDeclaration::NoIrreversibleEffect`.
    #[must_use]
    pub const fn disposition(&self) -> KdfDisposition {
        KdfDisposition::ValueRefusal
    }

    /// Returns the narrowed pre-effect failure disposition
    /// ([`KdfPreEffectDisposition::ValueRefusal`]).
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> KdfPreEffectDisposition {
        KdfPreEffectDisposition::ValueRefusal
    }

    /// Returns the optional [`KdfDomainProfile`] context.
    #[must_use]
    pub const fn domain_profile(&self) -> Option<KdfDomainProfile> {
        self.state.domain_profile
    }

    /// Returns the owned secret-free [`Blake3KeyedKdfFailureDetail`].
    #[must_use]
    pub const fn detail(&self) -> Blake3KeyedKdfFailureDetail {
        self.state.detail
    }

    /// Classifies [`Self::detail`] onto its closed [`Blake3KeyedKdfErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> Blake3KeyedKdfErrorKind {
        self.state.detail.kind()
    }

    /// Extracts the underlying [`SecretWrapperError`] when [`Self::detail`] is
    /// [`Blake3KeyedKdfFailureDetail::SecretBoundaryCustody`], or `None` otherwise.
    #[must_use]
    pub const fn secret_wrapper_source(&self) -> Option<SecretWrapperError> {
        match self.state.detail {
            Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source } => Some(source),
            Blake3KeyedKdfFailureDetail::OperationModeRefused { .. }
            | Blake3KeyedKdfFailureDetail::DomainProfileRefused { .. }
            | Blake3KeyedKdfFailureDetail::ContextKindRefused { .. }
            | Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden
            | Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid { .. }
            | Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid { .. }
            | Blake3KeyedKdfFailureDetail::DerivationContextEmpty { .. }
            | Blake3KeyedKdfFailureDetail::DerivationContextOversized { .. }
            | Blake3KeyedKdfFailureDetail::OutputWidthInvalid { .. }
            | Blake3KeyedKdfFailureDetail::CanonicalFramingFailed { .. }
            | Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed { .. }
            | Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { .. } => None,
        }
    }

    /// Extracts the underlying [`SingleUseWrapperError`] when [`Self::detail`] is
    /// [`Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody`], or `None` otherwise.
    #[must_use]
    pub const fn single_use_wrapper_source(&self) -> Option<SingleUseWrapperError> {
        match self.state.detail {
            Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source } => Some(source),
            Blake3KeyedKdfFailureDetail::OperationModeRefused { .. }
            | Blake3KeyedKdfFailureDetail::DomainProfileRefused { .. }
            | Blake3KeyedKdfFailureDetail::ContextKindRefused { .. }
            | Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden
            | Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid { .. }
            | Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid { .. }
            | Blake3KeyedKdfFailureDetail::DerivationContextEmpty { .. }
            | Blake3KeyedKdfFailureDetail::DerivationContextOversized { .. }
            | Blake3KeyedKdfFailureDetail::OutputWidthInvalid { .. }
            | Blake3KeyedKdfFailureDetail::CanonicalFramingFailed { .. }
            | Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed { .. }
            | Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { .. } => None,
        }
    }

    /// Borrows the move-only [`KdfUnconsumedInputs`] record.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs {
        &self.state.unconsumed_inputs
    }

    /// Reports whether at least one unconsumed single-use key input is carried for recovery.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.state.unconsumed_inputs.is_empty()
    }

    /// Consumes this error by value and returns [`KdfUnconsumedInputs`] by move with zero copies.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        self.state.unconsumed_inputs
    }

    /// Consumes this error by value and decomposes all owned fields into
    /// [`Blake3KeyedKdfErrorParts`] by move.
    #[must_use]
    pub fn into_parts(self) -> Blake3KeyedKdfErrorParts {
        let state = *self.state;
        Blake3KeyedKdfErrorParts {
            member: state.member,
            domain_profile: state.domain_profile,
            detail: state.detail,
            unconsumed_inputs: state.unconsumed_inputs,
        }
    }

    /// Moves [`KdfUnconsumedInputs`] out while retaining identical `member`, `domain_profile`, and
    /// `detail` on `member_error` with [`KdfUnconsumedInputs::empty()`] for opaque member-source
    /// boxing.
    #[must_use]
    pub fn split_unconsumed_inputs(self) -> Blake3KeyedKdfErrorSplit {
        let state = *self.state;
        Blake3KeyedKdfErrorSplit {
            member_error: Self {
                state: Box::new(Blake3KeyedKdfErrorState {
                    member: state.member,
                    domain_profile: state.domain_profile,
                    detail: state.detail,
                    unconsumed_inputs: KdfUnconsumedInputs::empty(),
                }),
            },
            unconsumed_inputs: state.unconsumed_inputs,
        }
    }

    /// Splits `self` via [`Self::split_unconsumed_inputs`], boxes `split.member_error` as
    /// [`kdf_port::error::OpaqueKdfMemberError`], and lifts directly into
    /// [`KdfError::pre_effect_member_source`] with `stage_key: None`.
    #[must_use]
    pub fn into_kdf_error(self, params: IntoKdfErrorParams) -> KdfError {
        let split = self.split_unconsumed_inputs();
        let member = split.member_error.member();
        let domain_profile = split.member_error.domain_profile();
        KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
            disposition: params.disposition,
            member,
            domain_profile,
            stage_key: None,
            source: Box::new(split.member_error),
            unconsumed_inputs: split.unconsumed_inputs,
        })
    }
}

impl PartialEq for Blake3KeyedKdfError {
    fn eq(&self, other: &Self) -> bool {
        self.state.member == other.state.member
            && self.state.domain_profile == other.state.domain_profile
            && self.state.detail == other.state.detail
            && unconsumed_inputs_outer_eq(
                &self.state.unconsumed_inputs,
                &other.state.unconsumed_inputs,
            )
    }
}

impl Eq for Blake3KeyedKdfError {}

impl PartialEq for Blake3KeyedKdfErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.member == other.member
            && self.domain_profile == other.domain_profile
            && self.detail == other.detail
            && unconsumed_inputs_outer_eq(&self.unconsumed_inputs, &other.unconsumed_inputs)
    }
}

impl Eq for Blake3KeyedKdfErrorParts {}

impl PartialEq for Blake3KeyedKdfErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.member_error == other.member_error
            && unconsumed_inputs_outer_eq(&self.unconsumed_inputs, &other.unconsumed_inputs)
    }
}

impl Eq for Blake3KeyedKdfErrorSplit {}
