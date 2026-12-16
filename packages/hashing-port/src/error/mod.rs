//! Concrete-independent hashing failure disposition, family-level refusal detail, and thread-safe family error with opaque member sources and single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::merkle_commitment`].
//!
//! Defines `HashingDisposition`, `HashingRefusalDetail`, and `HashingError` pairing concrete-independent failure classifications with uniquely owned opaque member error sources or family-level refusal details over member identifiers and hashing slot forms from [`crate::declaration`], form-descriptor-only secret diagnostic safety from [`boundary_wrappers::secret_wrapper`], unconsumed single-use input recovery from [`boundary_wrappers::single_use_wrapper`], data-only settlement outcome records from [`boundary_wrappers::idempotency_primitives`], and Merkle commitment slot forms from [`protocol_products::merkle_commitment`].
//! Sits directly above [`crate::declaration`] with zero concrete-specific variants, zero concrete or adapter package dependencies, and zero `SHAKE256` or concrete sponge pinning on the port, so every hashing concrete (`CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao`) and every downstream stage or adapter surfaces fail-closed commitment, slice-verification, custody-challenge, raw `bytes64` digest, and extendable-output (`XOF`) refusals with full opaque-source type recovery and move-only single-use input preservation.
//!
//! Requirements:
//! - `CR-02`
//!
//! Architectural surface and owned types:
//! - Closed failure dispositions (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, reserving `0_u8` across wire codes so zeroed bytes never masquerade as valid discriminants):
//!   - `HashingDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) with `ALL`, total canonical snake-case spelling `name(self) -> &'static str` (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), nonzero `wire_code(self) -> u8` (`1_u8..=4_u8`), and `admits_single_use_recovery(self) -> bool` (`true` for `ValueRefusal | PreEffectFailure`; `false` for `SettledPostEffectFailure | AmbiguousInFlightFailure`).
//!   - `HashingRecoverableDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL`, `name`, `wire_code` `1_u8..=2_u8`, `into_disposition(self) -> HashingDisposition`) and `HashingPostCustodyDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; `ALL`, `name` `"settled_post_effect"` / `"ambiguous_in_flight"`, `wire_code` `1_u8..=2_u8`, `into_disposition(self) -> HashingDisposition`) partitioning single-use-recoverable pre-effect dispositions from post-custody dispositions at the type level with zero shared prefix or suffix across variants.
//! - Closed receipt-refusal slot and form descriptors (carrying typed identifiers and closed form descriptors rather than string slot names):
//!   - `HashingReceiptSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `InputSlot(HashingInputSlot)`, `StageInputEnvelope(HashingOperationKind)`, and `StageOutputEnvelope(HashingOperationKind)` over `HashingInputSlot` and `HashingOperationKind` from [`crate::declaration`], exposing `kind_name(&self) -> &'static str` (`"input_slot"`, `"stage_input_envelope"`, `"stage_output_envelope"`) and `target_name(&self) -> &'static str`.
//!   - `HashingSlotForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) uniting all 21 closed form descriptors accepted or emitted across `hashing-port`, exposing `kind_name(&self) -> &'static str`:
//!     - Single-family stage and slot forms from [`crate::declaration`]: `StageInput(HashingInputForm)`, `StageOutput(HashingOutputForm)`, `ByteInput(HashingByteInputForm)`, `SecretInput(HashingSecretInputForm)`, `SingleUseInput(HashingSingleUseInputForm)`, `SliceRange(HashingSliceRangeForm)`, `DigestSource(HashingDigestSourceForm)`, `VerifiedBytes(HashingVerifiedBytesForm)`, `CustodyAuditOutcome(HashingCustodyAuditOutcomeForm)`, `Bytes64Digest(HashingBytes64DigestForm)`, `XofOutput(HashingXofOutputForm)`, `SecretXofOutput(HashingSecretXofOutputForm)`, `DigestOutput(HashingDigestOutputForm)`, and `XofEnvelope(HashingXofOutputEnvelopeForm)`.
//!     - Multi-family Merkle commitment slot forms from [`protocol_products::merkle_commitment`]: `MerkleRoot(MerkleRootForm)`, `VerificationSecret(MerkleVerificationSecretForm)`, `MerkleOutboard(MerkleOutboardForm)`, `MerkleVerifiedSlice(MerkleVerifiedSliceForm)`, and `MerkleCustodyChallenge(MerkleCustodyChallengeForm)`.
//!     - Underlying confidential and move-only wrapper descriptors from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]: `SecretWrapperDescriptor(SecretFormDescriptor)` and `SingleUseWrapperDescriptor(SingleUseFormDescriptor)`.
//! - Closed family-level refusal details, opaque member-source aliases, and compile-time-valid error origins:
//!   - Named trait-object aliases: `OpaqueHashingMemberError = Box<dyn std::error::Error + Send + Sync + 'static>`, `BorrowedHashingMemberSource<'a> = Option<&'a (dyn std::error::Error + Send + Sync + 'static)>`, and `BorrowedStdErrorSource<'a> = Option<&'a (dyn std::error::Error + 'static)>`.
//!   - `HashingRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating `ReceiptFormRefusal { slot: HashingReceiptSlot, expected_form: Option<HashingSlotForm>, received_form: HashingSlotForm }`, `UnselectedIdentifier { identifier: HashingIdentifier }`, `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (carrying the data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors, error strings, or error codes), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - `HashingRecoverableRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating the pre-effect single-use-recoverable refusal subset `ReceiptForm { slot: HashingReceiptSlot, expected_form: Option<HashingSlotForm>, received_form: HashingSlotForm }`, `UnselectedIdentifier { identifier: HashingIdentifier }`, `LiveLeaseConflict`, and `KeyPayloadMismatch`, exposing `into_refusal_detail(self) -> HashingRefusalDetail`.
//!   - `HashingErrorCause` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `MemberSource { member_identifier: HashingIdentifier, source: OpaqueHashingMemberError }` and `RefusalDetail(HashingRefusalDetail)`.
//!   - `HashingErrorOrigin` (move-only, omitting `Clone` and `Copy`, `Debug`, `Send + Sync + 'static`) and `HashingErrorConstructorParams { pub origin: HashingErrorOrigin }` (`Debug`, `Send + Sync + 'static`):
//!     Enumerates `PreEffectMember { disposition: HashingRecoverableDisposition, member_identifier: HashingIdentifier, source: OpaqueHashingMemberError, unconsumed_single_use_inputs: Vec<SingleUseWrapper> }`, `PreEffectRefusal { disposition: HashingRecoverableDisposition, detail: HashingRecoverableRefusalDetail, unconsumed_single_use_inputs: Vec<SingleUseWrapper> }`, `ReplayedSettlement { disposition: HashingDisposition, outcome: SettlementOutcomeEnvelope }`, `AlreadyClaimedOutput { disposition: HashingDisposition }`, `PostCustodyMember { disposition: HashingPostCustodyDisposition, member_identifier: HashingIdentifier, source: OpaqueHashingMemberError }`, and `PostCustodyRefusal { disposition: HashingPostCustodyDisposition, detail: HashingRefusalDetail }`.
//! - Thread-safe family error `HashingError` and consuming decomposition `HashingErrorParts`:
//!   - `HashingError` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) holding private `disposition: HashingDisposition`, private `cause: HashingErrorCause`, and private `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`, constructed exclusively via `HashingError::new(params: HashingErrorConstructorParams) -> HashingError` (`From<HashingErrorConstructorParams> for HashingError`):
//!     - Constructor totality rationale: `HashingErrorOrigin` makes illegal pairings of `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ReplayedFailure`, or `AlreadyClaimedSingleUseOutput` with non-empty `SingleUseWrapper` recovery vectors unrepresentable at compile time; because every `HashingErrorConstructorParams` value is valid by construction and workspace lints deny `unwrap_used`, `expect_used`, and `panic` in production code, `HashingError::new` is total (`-> HashingError`) so sibling `hashing-port` entrypoints and external hashing concretes construct `HashingError` inside `-> Result<HashingOutput, HashingError>` paths without fallible error-of-error recursion or panicking unwraps, while keeping `HashingError`'s fields private so `HashingRefusalDetail` is borrowed in place and `SingleUseWrapper` custody is extracted exclusively by move.
//!     - Non-consuming inspection and opaque-source recovery: `disposition(&self) -> HashingDisposition`, `cause(&self) -> &HashingErrorCause`, `member_identifier(&self) -> Option<HashingIdentifier>`, `refusal_detail(&self) -> Option<&HashingRefusalDetail>`, `member_source(&self) -> BorrowedHashingMemberSource<'_>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `std::error::Error::source(&self) -> BorrowedStdErrorSource<'_>`, and `unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper]`.
//!     - Consuming single-use recovery and decomposition: `into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper>` and `into_parts(self) -> HashingErrorParts` over `HashingErrorParts { pub disposition: HashingDisposition, pub cause: HashingErrorCause, pub unconsumed_single_use_inputs: Vec<SingleUseWrapper> }` (`Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!     - Outer equality rationale: `HashingError`, `HashingErrorCause`, and `HashingErrorParts` implement `PartialEq` and `Eq` across all build configurations — comparing `disposition`, `cause` discriminant (`member_identifier` on `MemberSource` while omitting opaque `source` comparison; structural `HashingRefusalDetail` equality on `RefusalDetail`), and `unconsumed_single_use_inputs` (comparing length and `SingleUseWrapper::form_descriptor` metadata in production where `SingleUseWrapper` omits content equality to prevent secret-byte comparison oracles, and delegating to constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`) — so downstream concrete and adapter member errors carrying `HashingError` unchanged satisfy `PartialEq` and `Eq` in production builds while tests assert constant-time single-use content equality alongside reference downcasting and move extraction.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Deterministic secret-free synthetic member error `HashingSyntheticMemberError { pub operation: HashingOperationKind, pub detail_code: u16 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`) for opaque member-source downcasting fixtures.
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct: `HashingSyntheticMemberErrorOverrides`, `build_hashing_synthetic_member_error`, `HashingErrorConstructorParamsOverrides`, `build_hashing_error_constructor_params`, `build_hashing_error` (constructing a real `HashingError` via `HashingError::new`), `HashingErrorPartsOverrides`, and `build_hashing_error_parts`.
//!
//! Branches (`HashingDisposition`, `HashingRecoverableDisposition`, `HashingPostCustodyDisposition`, `HashingReceiptSlot`, and `HashingSlotForm` canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `HashingDisposition::ALL`, `HashingRecoverableDisposition::ALL`, and `HashingPostCustodyDisposition::ALL` are compared across adjacent pairs and `BTreeSet` insertion, and `HashingReceiptSlot` and `HashingSlotForm` values are compared across declared variant order and distinct carried descriptor fields.
//!   Decision: derived `Ord` orders every parameterless disposition variant strictly in ascending `ALL` and `wire_code` order, and orders `HashingReceiptSlot` and `HashingSlotForm` by declared variant discriminant then carried field order.
//!   Dependency: `Ord::cmp`, `HashingDisposition::wire_code`, `HashingRecoverableDisposition::wire_code`, `HashingPostCustodyDisposition::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice and `wire_code` sequence strictly ascending, `BTreeSet` iteration matching `ALL`, and parameterized variants strictly ascending across declared variants and differing carried fields.
//!
//! Branches (`HashingDisposition::name`, `wire_code`, and `admits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed `HashingDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`) for `name` or distinct nonzero `u8` discriminant (`1_u8..=4_u8`, reserving `0_u8`) for `wire_code`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY`: Condition: `self` is `HashingDisposition::ValueRefusal` or `HashingDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect and value refusals as eligible to carry unconsumed `SingleUseWrapper` inputs by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` is `HashingDisposition::SettledPostEffectFailure` or `HashingDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-effect and in-flight failures as holding zero unconsumed `SingleUseWrapper` inputs outside store custody.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`HashingRecoverableDisposition` and `HashingPostCustodyDisposition` `name`, `wire_code`, and `into_disposition`):
//! - `BRANCH-RECOVERABLE-DISPOSITION-PROJECTION`: Condition: `self` is `HashingRecoverableDisposition::ValueRefusal` or `HashingRecoverableDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` projects canonical spelling (`"value_refusal"`, `"pre_effect_failure"`), nonzero `u8` wire code (`1_u8`, `2_u8`), or `HashingDisposition::ValueRefusal` / `HashingDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling, nonzero `u8` wire code, or `HashingDisposition`.
//! - `BRANCH-POST-CUSTODY-DISPOSITION-PROJECTION`: Condition: `self` is `HashingPostCustodyDisposition::SettledPostEffect` or `HashingPostCustodyDisposition::AmbiguousInFlight`.
//!   Decision: exhaustive `match` projects canonical spelling (`"settled_post_effect"`, `"ambiguous_in_flight"`), nonzero `u8` wire code (`1_u8`, `2_u8`), or `HashingDisposition::SettledPostEffectFailure` / `HashingDisposition::AmbiguousInFlightFailure`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling, nonzero `u8` wire code, or `HashingDisposition`.
//!
//! Branches (`HashingReceiptSlot` and `HashingSlotForm` metadata accessors and `std::fmt::Display`):
//! - `BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY`: Condition: `self` is `HashingReceiptSlot::InputSlot(slot)`, `HashingReceiptSlot::StageInputEnvelope(operation)`, or `HashingReceiptSlot::StageOutputEnvelope(operation)`.
//!   Decision: exhaustive `match` maps the variant to `"input_slot"`, `"stage_input_envelope"`, or `"stage_output_envelope"` for `kind_name`, delegates `target_name` to `HashingInputSlot::name` or `HashingOperationKind::name`, and formats `<kind_name>:<target_name>` in `Display`.
//!   Dependency: `HashingInputSlot::name`, `HashingOperationKind::name`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the canonical `&'static str` classification or target name, or writes `<kind_name>:<target_name>` and returns `std::fmt::Result`.
//! - `BRANCH-SLOT-FORM-KIND-AND-SECRET-FREE-DISPLAY`: Condition: `self` is any of the 21 closed `HashingSlotForm` variants across [`crate::declaration`], [`protocol_products::merkle_commitment`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`].
//!   Decision: exhaustive `match` maps each variant to its distinct snake-case `&'static str` kind spelling for `kind_name` and formats `<kind_name>(<descriptor>)` in `Display` from non-secret form-descriptor metadata alone (`SecretFormDescriptor` and `SingleUseFormDescriptor` rendering only material, scope, custody, and declared byte-length metadata).
//!   Dependency: `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the distinct `&'static str` kind spelling or writes a secret-free form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`HashingRecoverableRefusalDetail::into_refusal_detail`):
//! - `BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL`: Condition: `self` is any closed `HashingRecoverableRefusalDetail` variant (`ReceiptForm { slot, expected_form, received_form }`, `UnselectedIdentifier { identifier }`, `LiveLeaseConflict`, or `KeyPayloadMismatch`).
//!   Decision: exhaustive `match` lifts the pre-effect refusal detail into its corresponding `HashingRefusalDetail` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`) without cloning or altering carried descriptors.
//!   Dependency: none.
//!   Outcome: returns the matching `HashingRefusalDetail`.
//!
//! Branches (`HashingError::new` and `From<HashingErrorConstructorParams> for HashingError`):
//! - `BRANCH-NEW-PRE-EFFECT-MEMBER`: Condition: `params.origin` is `HashingErrorOrigin::PreEffectMember { disposition, member_identifier, source, unconsumed_single_use_inputs }`.
//!   Decision: maps `disposition.into_disposition()` onto `ValueRefusal` or `PreEffectFailure` and moves `member_identifier`, uniquely owned opaque `source`, and `unconsumed_single_use_inputs` directly into private `HashingError` custody without copying or consuming single-use payloads.
//!   Dependency: `HashingRecoverableDisposition::into_disposition`.
//!   Outcome: returns `HashingError` holding `HashingErrorCause::MemberSource { member_identifier, source }` and the moved `unconsumed_single_use_inputs`.
//! - `BRANCH-NEW-PRE-EFFECT-REFUSAL`: Condition: `params.origin` is `HashingErrorOrigin::PreEffectRefusal { disposition, detail, unconsumed_single_use_inputs }`.
//!   Decision: maps `disposition.into_disposition()` onto `ValueRefusal` or `PreEffectFailure`, lifts `detail.into_refusal_detail()`, and moves `unconsumed_single_use_inputs` directly into private `HashingError` custody.
//!   Dependency: `HashingRecoverableDisposition::into_disposition`, `HashingRecoverableRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `HashingError` holding `HashingErrorCause::RefusalDetail(detail)` and the moved `unconsumed_single_use_inputs`.
//! - `BRANCH-NEW-REPLAYED-OR-ALREADY-CLAIMED-ZERO-SINGLE-USE`: Condition: `params.origin` is `HashingErrorOrigin::ReplayedSettlement { disposition, outcome }` or `HashingErrorOrigin::AlreadyClaimedOutput { disposition }`.
//!   Decision: wraps data-only `SettlementOutcomeEnvelope` in `HashingRefusalDetail::ReplayedFailure { outcome }` or selects `HashingRefusalDetail::AlreadyClaimedSingleUseOutput`, initializing `unconsumed_single_use_inputs` to an empty `Vec<SingleUseWrapper>` because single-use wrappers were already returned on the initial refusal or consumed on settlement.
//!   Dependency: none.
//!   Outcome: returns `HashingError` carrying `ReplayedFailure { outcome }` or `AlreadyClaimedSingleUseOutput` and zero `SingleUseWrapper`s.
//! - `BRANCH-NEW-POST-CUSTODY-ZERO-SINGLE-USE`: Condition: `params.origin` is `HashingErrorOrigin::PostCustodyMember { disposition, member_identifier, source }` or `HashingErrorOrigin::PostCustodyRefusal { disposition, detail }`.
//!   Decision: maps `disposition.into_disposition()` onto `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, stores `MemberSource { member_identifier, source }` or `RefusalDetail(detail)`, and fixes `unconsumed_single_use_inputs` to an empty `Vec<SingleUseWrapper>`.
//!   Dependency: `HashingPostCustodyDisposition::into_disposition`.
//!   Outcome: returns `HashingError` under `SettledPostEffectFailure` or `AmbiguousInFlightFailure` with zero unconsumed `SingleUseWrapper`s.
//!
//! Branches (`HashingError::disposition`, `cause`, `member_identifier`, `refusal_detail`, and `unconsumed_single_use_inputs`):
//! - `BRANCH-INSPECT-DISPOSITION-CAUSE-AND-SINGLE-USE-SLICE`: Condition: `HashingError` is borrowed by shared reference for `disposition`, `cause`, or `unconsumed_single_use_inputs`.
//!   Decision: returns `self.disposition` by copy, `&self.cause` in place, or `&self.unconsumed_single_use_inputs` as `&[SingleUseWrapper]` without consuming `self` or exposing raw secret bytes.
//!   Dependency: none.
//!   Outcome: returns `HashingDisposition`, `&HashingErrorCause`, or `&[SingleUseWrapper]`.
//! - `BRANCH-INSPECT-MEMBER-IDENTIFIER-PRESENT-OR-ABSENT`: Condition: `member_identifier(&self)` is queried on `HashingError`.
//!   Decision: exhaustive `match` on `&self.cause` returns `Some(member_identifier)` on `HashingErrorCause::MemberSource { member_identifier, .. }` and `None` on `HashingErrorCause::RefusalDetail(_)`.
//!   Dependency: none.
//!   Outcome: returns `Option<HashingIdentifier>`.
//! - `BRANCH-INSPECT-REFUSAL-DETAIL-PRESENT-OR-ABSENT`: Condition: `refusal_detail(&self)` is queried on `HashingError`.
//!   Decision: exhaustive `match` on `&self.cause` borrows `Some(detail)` in place on `HashingErrorCause::RefusalDetail(detail)` and returns `None` on `HashingErrorCause::MemberSource { .. }`.
//!   Dependency: none.
//!   Outcome: returns `Option<&HashingRefusalDetail>`.
//!
//! Branches (`std::error::Error::source`, `HashingError::member_source`, and `HashingError::downcast_member_source`):
//! - `BRANCH-OPAQUE-SOURCE-BORROW-AND-STD-ERROR-SOURCE-MEMBER`: Condition: `std::error::Error::source(&self)` or `member_source(&self)` is called when `self.cause` is `HashingErrorCause::MemberSource { source, .. }`.
//!   Decision: borrows the uniquely owned thread-safe opaque member error trait object in place (`Some(source.as_ref())`) without cloning, altering, or erasing its concrete runtime type.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` or `Some(&(dyn std::error::Error + Send + Sync + 'static))`.
//! - `BRANCH-OPAQUE-SOURCE-BORROW-AND-STD-ERROR-SOURCE-REFUSAL-NONE`: Condition: `std::error::Error::source(&self)` or `member_source(&self)` is called when `self.cause` is `HashingErrorCause::RefusalDetail(_)`.
//!   Decision: exhaustive `match` reports that family-level refusal details carry zero live member error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH`: Condition: `downcast_member_source::<E>(&self)` is called when `self.cause` is `HashingErrorCause::MemberSource { source, .. }` and `source` dynamically holds concrete member error type `E`.
//!   Decision: delegates reference recovery to `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref::<E>()`.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `Some(&E)` borrowing the intact member error (preserving any nested inner-family opaque source inside `E`).
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH-OR-REFUSAL`: Condition: `downcast_member_source::<E>(&self)` is called when `self.cause` is `HashingErrorCause::RefusalDetail(_)` or holds a concrete member error type other than `E`.
//!   Decision: returns absent typed reference without panicking or coercing the error.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `None`.
//!
//! Branches (`HashingError::into_unconsumed_single_use_inputs`, `HashingError::into_parts`, and unrecovered drop zeroization):
//! - `BRANCH-CONSUME-INTO-SINGLE-USE-INPUTS-AND-PARTS`: Condition: caller consumes `HashingError` by value via `into_unconsumed_single_use_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_single_use_inputs` out by value (alongside `self.disposition` and `self.cause` inside `HashingErrorParts` for `into_parts`) without cloning, copying, or committing any `SingleUseWrapper`, yielding an empty `Vec<SingleUseWrapper>` when none were carried (including on `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`).
//!   Dependency: none.
//!   Outcome: returns `Vec<SingleUseWrapper>` or `HashingErrorParts`.
//! - `BRANCH-DROP-UNRECOVERED-SCRUBS-SINGLE-USE-INPUTS`: Condition: a `HashingError` or `HashingErrorParts` holding unconsumed `SingleUseWrapper` values drops without caller extraction.
//!   Decision: drops `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`, invoking `SingleUseWrapper::drop` across every element so private `SecretWrapper` or public single-use byte buffers zeroize in place before heap release.
//!   Dependency: `SingleUseWrapper::drop`.
//!   Outcome: leaves zero residual secret or single-use payload bytes in memory on error unwind.
//!
//! Branches (`std::fmt::Debug` and `std::fmt::Display` across `HashingRefusalDetail`, `HashingRecoverableRefusalDetail`, `HashingErrorCause`, `HashingError`, `HashingErrorParts`, and `#[cfg(any(test, feature = "test-support"))]` `HashingSyntheticMemberError`):
//! - `BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `HashingRefusalDetail`, `HashingRecoverableRefusalDetail`, `HashingErrorCause`, `HashingError`, `HashingErrorParts`, or `#[cfg(any(test, feature = "test-support"))]` `HashingSyntheticMemberError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`HashingDisposition::name`, `HashingIdentifier::name`, `HashingReceiptSlot`, `HashingSlotForm`, `HashingOperationKind::name`), data-only `SettlementOutcomeEnvelope` metadata (`record_version`, `outcome_kind`, `fencing_token`, `settled_at_unix_millis`), opaque member error diagnostics, and `SingleUseWrapper` form-descriptor-only `Debug` and `Display` summaries, never reading, encoding, or emitting raw secret or single-use payload bytes.
//!   Dependency: `HashingDisposition::name`, `HashingIdentifier::name`, `HashingReceiptSlot::fmt`, `HashingSlotForm::fmt`, `SettlementOutcomeEnvelope::outcome_kind`, `SingleUseWrapper::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation and returns `std::fmt::Result`.
//!
//! Branches (`PartialEq::eq` across `HashingErrorCause`, `HashingError`, and `HashingErrorParts`):
//! - `BRANCH-OUTER-EQ-MEMBER-SOURCE-IGNORES-OPAQUE-PAYLOAD`: Condition: `HashingErrorCause::eq` (or `HashingError::eq` / `HashingErrorParts::eq` with equal `disposition` and equal `unconsumed_single_use_inputs`) compares two `MemberSource` values carrying equal `member_identifier` values (`self_id == other_id`), regardless of the concrete runtime error values inside their opaque `source` boxes.
//!   Decision: compares `member_identifier` (plus `disposition` and `unconsumed_single_use_inputs` on `HashingError` and `HashingErrorParts`) while omitting comparison of the opaque `Box<dyn std::error::Error + Send + Sync + 'static>` trait objects.
//!   Dependency: `SingleUseWrapper::eq` (under `#[cfg(any(test, feature = "test-support"))]`) or `SingleUseWrapper::form_descriptor` (under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Outcome: returns `true`.
//! - `BRANCH-OUTER-EQ-REFUSAL-DETAIL-MATCH`: Condition: `HashingErrorCause::eq` (or `HashingError::eq` / `HashingErrorParts::eq` with equal `disposition` and equal `unconsumed_single_use_inputs`) compares two `RefusalDetail` values with structurally equal `HashingRefusalDetail` payloads.
//!   Decision: compares `HashingRefusalDetail` structurally alongside `disposition` and `unconsumed_single_use_inputs`.
//!   Dependency: `HashingRefusalDetail::eq`, `SingleUseWrapper::eq` (under `#[cfg(any(test, feature = "test-support"))]`) or `SingleUseWrapper::form_descriptor` (under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Outcome: returns `true`.
//! - `BRANCH-OUTER-EQ-DISPOSITION-CAUSE-OR-SINGLE-USE-MISMATCH`: Condition: two `HashingError`, `HashingErrorCause`, or `HashingErrorParts` values differ in `disposition`, differ between `MemberSource` and `RefusalDetail`, carry unequal `member_identifier` or unequal `HashingRefusalDetail` values, or differ in `unconsumed_single_use_inputs` (length, `SingleUseFormDescriptor`, or under `#[cfg(any(test, feature = "test-support"))]` constant-time `SingleUseWrapper` payload bytes).
//!   Decision: detects the mismatch across outer fields or single-use wrappers, using constant-time `SingleUseWrapper::eq` under test/test-support configuration and form-descriptor metadata equality in production without reading raw secret bytes.
//!   Dependency: `HashingRefusalDetail::eq`, `SingleUseWrapper::eq` (under `#[cfg(any(test, feature = "test-support"))]`) or `SingleUseWrapper::form_descriptor` (under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Outcome: returns `false`.

mod descriptors;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_slot_forms;

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::HashingIdentifier;

pub use self::interface::{
    BorrowedHashingMemberSource, BorrowedStdErrorSource, HashingDisposition, HashingError,
    HashingErrorCause, HashingErrorConstructorParams, HashingErrorOrigin, HashingErrorParts,
    HashingPostCustodyDisposition, HashingReceiptSlot, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail, HashingRefusalDetail, HashingSlotForm,
    OpaqueHashingMemberError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    HashingErrorConstructorParamsOverrides, HashingErrorPartsOverrides,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_error_constructor_params, build_hashing_error_parts,
    build_hashing_synthetic_member_error,
};

impl HashingError {
    /// Constructs a [`HashingError`] from compile-time-valid [`HashingErrorConstructorParams`] without panicking or
    /// fallible error-of-error recursion.
    #[must_use]
    pub fn new(params: HashingErrorConstructorParams) -> Self {
        match params.origin {
            HashingErrorOrigin::PreEffectMember {
                disposition,
                member_identifier,
                source,
                unconsumed_single_use_inputs,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: HashingErrorCause::MemberSource {
                    member_identifier,
                    source,
                },
                unconsumed_single_use_inputs,
            },
            HashingErrorOrigin::PreEffectRefusal {
                disposition,
                detail,
                unconsumed_single_use_inputs,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: HashingErrorCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_single_use_inputs,
            },
            HashingErrorOrigin::ReplayedSettlement {
                disposition,
                outcome,
            } => Self {
                disposition,
                cause: HashingErrorCause::RefusalDetail(HashingRefusalDetail::ReplayedFailure {
                    outcome,
                }),
                unconsumed_single_use_inputs: Vec::new(),
            },
            HashingErrorOrigin::AlreadyClaimedOutput { disposition } => Self {
                disposition,
                cause: HashingErrorCause::RefusalDetail(
                    HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                unconsumed_single_use_inputs: Vec::new(),
            },
            HashingErrorOrigin::PostCustodyMember {
                disposition,
                member_identifier,
                source,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: HashingErrorCause::MemberSource {
                    member_identifier,
                    source,
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
            HashingErrorOrigin::PostCustodyRefusal {
                disposition,
                detail,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: HashingErrorCause::RefusalDetail(detail),
                unconsumed_single_use_inputs: Vec::new(),
            },
        }
    }

    /// Returns this error's concrete-independent [`HashingDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> HashingDisposition {
        self.disposition
    }

    /// Borrows this error's closed [`HashingErrorCause`] in place.
    #[must_use]
    pub const fn cause(&self) -> &HashingErrorCause {
        &self.cause
    }

    /// Projects `Some(HashingIdentifier)` when `self.cause` is [`HashingErrorCause::MemberSource`], or `None` on a
    /// family-level refusal detail.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<HashingIdentifier> {
        match &self.cause {
            HashingErrorCause::MemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            HashingErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows `Some(&HashingRefusalDetail)` when `self.cause` is [`HashingErrorCause::RefusalDetail`], or `None` on a
    /// concrete member error source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&HashingRefusalDetail> {
        match &self.cause {
            HashingErrorCause::RefusalDetail(detail) => Some(detail),
            HashingErrorCause::MemberSource { .. } => None,
        }
    }

    /// Borrows the uniquely owned thread-safe opaque concrete member error trait object when present.
    #[must_use]
    pub fn member_source(&self) -> BorrowedHashingMemberSource<'_> {
        match &self.cause {
            HashingErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            HashingErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a typed shared reference `Some(&E)` when `self.cause` carries a concrete member error of runtime type
    /// `E`, or `None` on refusal details and non-matching concrete error types.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            HashingErrorCause::MemberSource { source, .. } => source.as_ref().downcast_ref::<E>(),
            HashingErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the slice of unconsumed [`SingleUseWrapper`] inputs preserved inside this error without consuming them.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper] {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes this error and extracts all unconsumed [`SingleUseWrapper`] inputs by move for caller recovery.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this error into its owned [`HashingErrorParts`] decomposition.
    #[must_use]
    pub fn into_parts(self) -> HashingErrorParts {
        HashingErrorParts {
            disposition: self.disposition,
            cause: self.cause,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
        }
    }
}

impl From<HashingErrorConstructorParams> for HashingError {
    fn from(params: HashingErrorConstructorParams) -> Self {
        Self::new(params)
    }
}

impl Error for HashingError {
    fn source(&self) -> BorrowedStdErrorSource<'_> {
        match &self.cause {
            HashingErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            HashingErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl Display for HashingRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                slot,
                expected_form: Some(expected),
                received_form,
            } => write!(
                f,
                "receipt_form_refusal(slot={slot}, expected={expected}, received={received_form})"
            ),
            Self::ReceiptFormRefusal {
                slot,
                expected_form: None,
                received_form,
            } => write!(
                f,
                "receipt_form_refusal(slot={slot}, expected=none, received={received_form})"
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, outcome_kind={}, fencing_token={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict => write!(f, "live_lease_conflict"),
            Self::KeyPayloadMismatch => write!(f, "key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => write!(f, "already_claimed_single_use_output"),
        }
    }
}

impl Display for HashingErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => write!(
                f,
                "member_source(member_identifier={}, source={source})",
                member_identifier.name()
            ),
            Self::RefusalDetail(detail) => write!(f, "refusal_detail({detail})"),
        }
    }
}

fn fmt_single_use_slice(inputs: &[SingleUseWrapper], f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "[")?;
    for (index, wrapper) in inputs.iter().enumerate() {
        if index > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{wrapper}")?;
    }
    write!(f, "]")
}

impl Display for HashingError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingError(disposition={}, cause={}, unconsumed_single_use_inputs=",
            self.disposition.name(),
            self.cause
        )?;
        fmt_single_use_slice(&self.unconsumed_single_use_inputs, f)?;
        write!(f, ")")
    }
}

impl Display for HashingErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingErrorParts(disposition={}, cause={}, unconsumed_single_use_inputs=",
            self.disposition.name(),
            self.cause
        )?;
        fmt_single_use_slice(&self.unconsumed_single_use_inputs, f)?;
        write!(f, ")")
    }
}

impl PartialEq for HashingErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_identifier: left_id,
                    ..
                },
                Self::MemberSource {
                    member_identifier: right_id,
                    ..
                },
            ) => left_id == right_id,
            (Self::RefusalDetail(left_detail), Self::RefusalDetail(right_detail)) => {
                left_detail == right_detail
            }
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for HashingErrorCause {}

#[cfg(any(test, feature = "test-support"))]
fn single_use_inputs_eq(left: &[SingleUseWrapper], right: &[SingleUseWrapper]) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn single_use_inputs_eq(left: &[SingleUseWrapper], right: &[SingleUseWrapper]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left_item, right_item)| {
                left_item.form_descriptor() == right_item.form_descriptor()
            })
}

impl PartialEq for HashingError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for HashingError {}

impl PartialEq for HashingErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for HashingErrorParts {}
