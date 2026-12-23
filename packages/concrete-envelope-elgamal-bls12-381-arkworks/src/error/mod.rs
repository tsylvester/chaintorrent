//! Uniquely owned secret-safe thread-safe `ElgamalBls12_381ArkworksError` preserving inner `EntropyError` and `HashingError` failures unchanged and returning unconsumed single-use `WrapCoinsProduct` inputs by move with zero vendor or algebraic-capability type leakage over [`crate::declaration`], [`entropy_port::declaration`], [`entropy_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`envelope_port::declaration`], and [`envelope_port::error`].
//!
//! This member-error folder sits directly above [`crate::declaration`] inside `concrete-envelope-elgamal-bls12-381-arkworks` with zero process-boundary dependencies and zero vendor or algebraic-capability types on its surface.
//! `ElgamalBls12_381ArkworksError` captures runtime failures raised across all four `EnvelopeOperation` transforms (`GenerateKeys`, `VerifyPop`, `Wrap`, and `Unwrap` from [`envelope_port::declaration`]) for `EnvelopeIdentifier::ElgamalBls12_381Arkworks`: carrying inner `EntropyError` from [`entropy_port::error`], `EntropyDeclarationError` from [`entropy_port::declaration`], `HashingError` from [`hashing_port::error`], and `HashingDeclarationError` from [`hashing_port::declaration`] completely unchanged alongside concrete-originated `BLS12-381` ElGamal and Schnorr proof-of-possession refusals, holding any unconsumed single-use wrap-coins input by move inside `EnvelopeUnconsumedSingleUseInputs` from [`envelope_port::error`], implementing outer `PartialEq`/`Eq` and secret-free `Debug`/`Display` without reading private secret bytes, and lifting losslessly into `EnvelopeError` from [`envelope_port::error`] with full nested opaque-source recovery.
//!
//! Requirements:
//! - `CR-04`
//! - `CR-07`
//!
//! Architectural surface and owned types (zero shared prefix or suffix across every closed enum's variants, zero `Arc`/`Rc` reference sharing, and zero raw secret bytes):
//! - Closed classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` for structured diagnostics without `Debug` formatting:
//!   - `ElgamalBls12_381ErrorKind`: `{ Entropy, EntropyDeclaration, Hashing, HashingDeclaration, ConcreteRefusal }` with canonical spellings `"entropy"`, `"entropy_declaration"`, `"hashing"`, `"hashing_declaration"`, and `"concrete_refusal"`.
//!   - `ElgamalBls12_381RefusalKind`: `{ InputReceiptDecode, OutputProductEncode, SeedWidthOutOfBounds, DegenerateKeyMaterial, MalformedGroupElement, IdentityGroupElement, InvalidSchnorrPop, DegenerateWrapCoins, TrivialTargetElement, KeyPairMismatch, MalformedCiphertext, HashToScalarFailed }` with canonical snake-case spellings `"input_receipt_decode"` through `"hash_to_scalar_failed"`.
//! - Closed concrete refusal detail `ElgamalBls12_381RefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, carrying typed `EnvelopeInputSlot` and `EnvelopeOutputSlot` identifiers from [`envelope_port::declaration`] with zero text names, zero raw secret bytes, and zero vendor or algebraic-capability types):
//!   - `InputReceiptDecode { slot: EnvelopeInputSlot }`, `OutputProductEncode { slot: EnvelopeOutputSlot }`, `SeedWidthOutOfBounds { actual_byte_length: usize, min_byte_length: usize, max_byte_length: usize }`, `DegenerateKeyMaterial`, `MalformedGroupElement { slot: EnvelopeInputSlot }`, `IdentityGroupElement { slot: EnvelopeInputSlot }`, `InvalidSchnorrPop`, `DegenerateWrapCoins`, `TrivialTargetElement`, `KeyPairMismatch`, `MalformedCiphertext`, and `HashToScalarFailed`.
//!   - Exposes `const fn kind(&self) -> ElgamalBls12_381RefusalKind`, `const fn input_slot(&self) -> Option<EnvelopeInputSlot>`, and `const fn output_slot(&self) -> Option<EnvelopeOutputSlot>`.
//! - Move-only error cause `ElgamalBls12_381ArkworksErrorCause` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`), naming each inner-dependency variant by its distinguishing noun:
//!   - `Entropy(EntropyError)` preserving inner `EntropyError` from [`entropy_port::error`] unchanged;
//!   - `EntropyDeclaration(EntropyDeclarationError)` preserving inner `EntropyDeclarationError` from [`entropy_port::declaration`] unchanged;
//!   - `Hashing(HashingError)` preserving inner `HashingError` from [`hashing_port::error`] unchanged;
//!   - `HashingDeclaration(HashingDeclarationError)` preserving inner `HashingDeclarationError` from [`hashing_port::declaration`] unchanged;
//!   - `ConcreteRefusal(ElgamalBls12_381RefusalDetail)` carrying concrete-originated `BLS12-381` ElGamal and Schnorr proof-of-possession refusals.
//!   - Exposes `const fn kind(&self) -> ElgamalBls12_381ErrorKind`, `const fn inner_family(&self) -> Option<ElgamalBls12_381InnerFamily>` (from [`crate::declaration`]), `fn envelope_disposition(&self) -> EnvelopeDisposition` (from [`envelope_port::error`]), `const fn entropy_error(&self) -> Option<&EntropyError>`, `const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError>`, `const fn hashing_error(&self) -> Option<&HashingError>`, `const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError>`, `const fn concrete_refusal(&self) -> Option<ElgamalBls12_381RefusalDetail>`, and `fn downcast_inner_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//! - Constructor parameter struct, consuming decomposition struct, and uniquely owned thread-safe member error:
//!   - `ElgamalBls12_381ArkworksErrorConstructorParams` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, zero `Arc`/`Rc`): `{ pub operation: EnvelopeOperation, pub cause: ElgamalBls12_381ArkworksErrorCause, pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }` over `EnvelopeOperation` from [`envelope_port::declaration`] and `EnvelopeUnconsumedSingleUseInputs` from [`envelope_port::error`].
//!   - `ElgamalBls12_381ArkworksErrorParts` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`): `{ pub operation: EnvelopeOperation, pub cause: ElgamalBls12_381ArkworksErrorCause, pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }`.
//!   - `ElgamalBls12_381ArkworksError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, private fields) constructed exclusively through total `ElgamalBls12_381ArkworksError::new(params: ElgamalBls12_381ArkworksErrorConstructorParams) -> Self` (`From<ElgamalBls12_381ArkworksErrorConstructorParams>`):
//!     - Constructor totality rationale: `EnvelopeIdentifier::ElgamalBls12_381Arkworks` is a stateless in-process envelope member (`EnvelopeDeclaredEffect::StatelessInProcess` in [`crate::declaration`]), so every failure it raises maps strictly to pre-effect `EnvelopeDisposition::ValueRefusal` or `EnvelopeDisposition::PreEffectFailure` and preserves any move-only `EnvelopeUnconsumedSingleUseInputs` without post-custody conflicts, making every `ElgamalBls12_381ArkworksErrorConstructorParams` value valid by construction and avoiding fallible error-of-error recursion or panicking unwraps.
//!     - Outer equality rationale: `ElgamalBls12_381ArkworksError` and `ElgamalBls12_381ArkworksErrorParts` implement `PartialEq` and `Eq` across all build configurations by comparing `operation`, `cause` (delegating to `EntropyError::eq`, `EntropyDeclarationError::eq`, `HashingError::eq`, `HashingDeclarationError::eq`, and `ElgamalBls12_381RefusalDetail::eq`), and `unconsumed_single_use_inputs.wrap_coins_form()` metadata without reading private secret bytes or changing equality semantics across Cargo feature sets, while tests assert constant-time single-use content equality through `&EnvelopeUnconsumedSingleUseInputs` or consuming move extraction alongside nested opaque-source reference downcasting.
//!     - Non-consuming identity, cause, and disposition inspection: `const fn member_identifier(&self) -> EnvelopeIdentifier`, `const fn operation(&self) -> EnvelopeOperation`, `const fn cause(&self) -> &ElgamalBls12_381ArkworksErrorCause`, `const fn kind(&self) -> ElgamalBls12_381ErrorKind`, `const fn inner_family(&self) -> Option<ElgamalBls12_381InnerFamily>`, `fn envelope_disposition(&self) -> EnvelopeDisposition`, `const fn has_unconsumed_single_use_inputs(&self) -> bool`, and `const fn unconsumed_single_use_inputs(&self) -> &EnvelopeUnconsumedSingleUseInputs`.
//!     - Non-consuming inner-error access and nested recovery: `const fn entropy_error(&self) -> Option<&EntropyError>`, `const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError>`, `const fn hashing_error(&self) -> Option<&HashingError>`, `const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError>`, `const fn concrete_refusal(&self) -> Option<ElgamalBls12_381RefusalDetail>`, `fn downcast_inner_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, and `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>`.
//!     - Consuming single-use recovery, decomposition, and family-error lifting: `fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs`, `fn into_parts(self) -> ElgamalBls12_381ArkworksErrorParts`, and `fn into_envelope_error(self) -> EnvelopeError` (`From<ElgamalBls12_381ArkworksError> for EnvelopeError`).
//! - Test support (behind `#[cfg(any(test, feature = "test-support"))]`, providing `<StructName>Overrides` (`#[derive(Default)]`) and `build_<struct_name>` for every owned struct, with zero builders on closed enums whose carried errors compose upstream builders from [`entropy_port::error`], [`hashing_port::error`], and [`envelope_port::error`]):
//!   - `ElgamalBls12_381ArkworksErrorConstructorParamsOverrides`, `build_elgamal_bls12_381_arkworks_error_constructor_params`, `build_elgamal_bls12_381_arkworks_error`, `ElgamalBls12_381ArkworksErrorPartsOverrides`, and `build_elgamal_bls12_381_arkworks_error_parts`.
//!
//! Branches (`ElgamalBls12_381ErrorKind::name`, `ElgamalBls12_381RefusalKind::name`, and canonical closed-set ordering across `ElgamalBls12_381ErrorKind`, `ElgamalBls12_381RefusalKind`, and `ElgamalBls12_381RefusalDetail`):
//! - `BRANCH-ERROR-KIND-SPELLING`: Condition: any closed `ElgamalBls12_381ErrorKind` variant (`Entropy`, `EntropyDeclaration`, `Hashing`, `HashingDeclaration`, or `ConcreteRefusal`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct lowercase snake-case spelling (`"entropy"`, `"entropy_declaration"`, `"hashing"`, `"hashing_declaration"`, or `"concrete_refusal"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-REFUSAL-KIND-SPELLING`: Condition: any closed `ElgamalBls12_381RefusalKind` variant (`InputReceiptDecode` through `HashToScalarFailed`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct lowercase snake-case spelling (`"input_receipt_decode"`, `"output_product_encode"`, `"seed_width_out_of_bounds"`, `"degenerate_key_material"`, `"malformed_group_element"`, `"identity_group_element"`, `"invalid_schnorr_pop"`, `"degenerate_wrap_coins"`, `"trivial_target_element"`, `"key_pair_mismatch"`, `"malformed_ciphertext"`, or `"hash_to_scalar_failed"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `ElgamalBls12_381ErrorKind`, `ElgamalBls12_381RefusalKind`, or `ElgamalBls12_381RefusalDetail` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `ElgamalBls12_381ErrorKind::ALL` and `ElgamalBls12_381RefusalKind::ALL` strictly ascending in declaration order and orders `ElgamalBls12_381RefusalDetail` by declared variant discriminant then carried field order.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and `ElgamalBls12_381RefusalDetail` values order deterministically by variant and carried fields.
//!
//! Branches (`ElgamalBls12_381RefusalDetail` projections and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-PROJECTIONS`: Condition: any closed `ElgamalBls12_381RefusalDetail` variant is queried via `kind(&self)`, `input_slot(&self)`, or `output_slot(&self)`.
//!   Decision: exhaustive `match` maps each variant to its matching `ElgamalBls12_381RefusalKind`, returns `Some(slot)` on `InputReceiptDecode`, `MalformedGroupElement`, and `IdentityGroupElement` (`None` on all other variants) for `input_slot`, and returns `Some(slot)` on `OutputProductEncode` (`None` on all other variants) for `output_slot` (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `ElgamalBls12_381RefusalKind`, `Option<EnvelopeInputSlot>`, or `Option<EnvelopeOutputSlot>`.
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE`: Condition: any `ElgamalBls12_381RefusalDetail` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical `self.kind().name()` alongside `EnvelopeInputSlot::name` from [`envelope_port::declaration`], `EnvelopeOutputSlot::name` from [`envelope_port::declaration`], or `SeedWidthOutOfBounds` byte-length integers without `Debug` formatting or raw secret bytes (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381RefusalDetail::kind`, `ElgamalBls12_381RefusalKind::name`, `EnvelopeInputSlot::name` and `EnvelopeOutputSlot::name` from [`envelope_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free canonical refusal diagnostic and returns `std::fmt::Result`.
//!
//! Branches (`ElgamalBls12_381ArkworksErrorCause` projections, disposition mapping, nested opaque-source recovery, `PartialEq`, and `std::fmt::Display`):
//! - `BRANCH-CAUSE-ENTROPY-ERROR`: Condition: `self` is `ElgamalBls12_381ArkworksErrorCause::Entropy(error)` queried via `kind`, `inner_family`, `envelope_disposition`, `entropy_error`, `entropy_declaration_error`, `hashing_error`, `hashing_declaration_error`, or `concrete_refusal`.
//!   Decision: preserves `EntropyError` from [`entropy_port::error`] unchanged, reports `ElgamalBls12_381ErrorKind::Entropy`, `Some(ElgamalBls12_381InnerFamily::Entropy)` from [`crate::declaration`], and `Some(error)` from `entropy_error` (`None` on all other typed cause accessors), and maps `error.disposition()` via exhaustive `match` (`EntropyDisposition::ValueRefusal` to `EnvelopeDisposition::ValueRefusal`; `EntropyDisposition::PreEffectFailure | SettledPostEffectFailure | AmbiguousInFlightFailure` to `EnvelopeDisposition::PreEffectFailure` because this stateless member performs no irreversible envelope effect) (`CR-04`, `CR-07`).
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`].
//!   Outcome: returns `ElgamalBls12_381ErrorKind::Entropy`, `Some(ElgamalBls12_381InnerFamily::Entropy)`, `EnvelopeDisposition::ValueRefusal` or `EnvelopeDisposition::PreEffectFailure`, `Some(&EntropyError)`, or `None`.
//! - `BRANCH-CAUSE-ENTROPY-DECLARATION-ERROR`: Condition: `self` is `ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(error)` queried via `kind`, `inner_family`, `envelope_disposition`, or typed cause accessors.
//!   Decision: preserves `EntropyDeclarationError` from [`entropy_port::declaration`] unchanged, reports `ElgamalBls12_381ErrorKind::EntropyDeclaration`, `Some(ElgamalBls12_381InnerFamily::Entropy)` from [`crate::declaration`], `EnvelopeDisposition::PreEffectFailure`, and `Some(error)` from `entropy_declaration_error` (`None` on all other typed cause accessors) (`CR-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `ElgamalBls12_381ErrorKind::EntropyDeclaration`, `Some(ElgamalBls12_381InnerFamily::Entropy)`, `EnvelopeDisposition::PreEffectFailure`, `Some(&EntropyDeclarationError)`, or `None`.
//! - `BRANCH-CAUSE-HASHING-ERROR`: Condition: `self` is `ElgamalBls12_381ArkworksErrorCause::Hashing(error)` queried via `kind`, `inner_family`, `envelope_disposition`, or typed cause accessors.
//!   Decision: preserves `HashingError` from [`hashing_port::error`] unchanged, reports `ElgamalBls12_381ErrorKind::Hashing`, `Some(ElgamalBls12_381InnerFamily::Hashing)` from [`crate::declaration`], and `Some(error)` from `hashing_error` (`None` on all other typed cause accessors), and maps `error.disposition()` via exhaustive `match` (`HashingDisposition::ValueRefusal` to `EnvelopeDisposition::ValueRefusal`; `HashingDisposition::PreEffectFailure | SettledPostEffectFailure | AmbiguousInFlightFailure` to `EnvelopeDisposition::PreEffectFailure`) (`CR-04`, `CR-07`).
//!   Dependency: `HashingError::disposition` from [`hashing_port::error`].
//!   Outcome: returns `ElgamalBls12_381ErrorKind::Hashing`, `Some(ElgamalBls12_381InnerFamily::Hashing)`, `EnvelopeDisposition::ValueRefusal` or `EnvelopeDisposition::PreEffectFailure`, `Some(&HashingError)`, or `None`.
//! - `BRANCH-CAUSE-HASHING-DECLARATION-ERROR`: Condition: `self` is `ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(error)` queried via `kind`, `inner_family`, `envelope_disposition`, or typed cause accessors.
//!   Decision: preserves `HashingDeclarationError` from [`hashing_port::declaration`] unchanged, reports `ElgamalBls12_381ErrorKind::HashingDeclaration`, `Some(ElgamalBls12_381InnerFamily::Hashing)` from [`crate::declaration`], `EnvelopeDisposition::PreEffectFailure`, and `Some(error)` from `hashing_declaration_error` (`None` on all other typed cause accessors) (`CR-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `ElgamalBls12_381ErrorKind::HashingDeclaration`, `Some(ElgamalBls12_381InnerFamily::Hashing)`, `EnvelopeDisposition::PreEffectFailure`, `Some(&HashingDeclarationError)`, or `None`.
//! - `BRANCH-CAUSE-CONCRETE-REFUSAL`: Condition: `self` is `ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(detail)` queried via `kind`, `inner_family`, `envelope_disposition`, or typed cause accessors.
//!   Decision: reports `ElgamalBls12_381ErrorKind::ConcreteRefusal`, `None` from `inner_family`, `Some(detail)` from `concrete_refusal` (`None` on all inner error accessors), and maps `ElgamalBls12_381RefusalDetail::OutputProductEncode { .. }` to `EnvelopeDisposition::PreEffectFailure` and every other `ElgamalBls12_381RefusalDetail` variant to `EnvelopeDisposition::ValueRefusal` (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `ElgamalBls12_381ErrorKind::ConcreteRefusal`, `None`, `EnvelopeDisposition::PreEffectFailure` or `EnvelopeDisposition::ValueRefusal`, or `Some(ElgamalBls12_381RefusalDetail)`.
//! - `BRANCH-CAUSE-DOWNCAST-INNER-MEMBER-SOURCE-MATCH`: Condition: `downcast_inner_member_source::<E>(&self)` is called on `Entropy(error)` or `Hashing(error)` when the inner family error carries an opaque member source whose runtime type equals `E: std::error::Error + 'static`.
//!   Decision: delegates typed reference downcasting without cloning or altering the inner error to `EntropyError::downcast_member_source::<E>` from [`entropy_port::error`] or `HashingError::downcast_member_source::<E>` from [`hashing_port::error`] (`CR-04`, `CR-07`).
//!   Dependency: `EntropyError::downcast_member_source` from [`entropy_port::error`] and `HashingError::downcast_member_source` from [`hashing_port::error`].
//!   Outcome: returns `Some(&E)` borrowing the nested inner member error intact.
//! - `BRANCH-CAUSE-DOWNCAST-INNER-MEMBER-SOURCE-MISMATCH-OR-ABSENT`: Condition: `downcast_inner_member_source::<E>(&self)` is called on `Entropy(error)` or `Hashing(error)` carrying a family refusal detail or a different member error type than `E`, or on `EntropyDeclaration(_)`, `HashingDeclaration(_)`, or `ConcreteRefusal(_)`.
//!   Decision: delegates inner family downcasting on `Entropy` and `Hashing` (returning `None` on type mismatch or refusal detail) and returns `None` directly on non-family-error arms (`CR-04`).
//!   Dependency: `EntropyError::downcast_member_source` from [`entropy_port::error`] and `HashingError::downcast_member_source` from [`hashing_port::error`].
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-EQUALITY-AND-DISPLAY`: Condition: two `ElgamalBls12_381ArkworksErrorCause` values are compared via `PartialEq::eq` or one value is formatted via `std::fmt::Display`.
//!   Decision: exhaustive pair `match` compares matching arms via `EntropyError::eq`, `EntropyDeclarationError::eq`, `HashingError::eq`, `HashingDeclarationError::eq`, or `ElgamalBls12_381RefusalDetail::eq` and returns `false` across differing arms; `Display::fmt` writes `self.kind().name()` followed by the wrapped error's or refusal detail's secret-free `Display` output (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381ArkworksErrorCause::kind`, `ElgamalBls12_381ErrorKind::name`, `PartialEq::eq` and `std::fmt::Display` on `EntropyError`, `EntropyDeclarationError`, `HashingError`, `HashingDeclarationError`, and `ElgamalBls12_381RefusalDetail`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `eq` returns `true` or `false`, and `fmt` writes secret-free diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`ElgamalBls12_381ArkworksError::new` and `From<ElgamalBls12_381ArkworksErrorConstructorParams> for ElgamalBls12_381ArkworksError`):
//! - `BRANCH-ERROR-NEW-FROM-PARAMS`: Condition: `params: ElgamalBls12_381ArkworksErrorConstructorParams` is passed by value with `operation`, `cause`, and `unconsumed_single_use_inputs`.
//!   Decision: moves `params.operation`, uniquely owned `params.cause`, and move-only `params.unconsumed_single_use_inputs` directly into private `ElgamalBls12_381ArkworksError` custody without cloning, copying, or exposing secret bytes (`CR-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `ElgamalBls12_381ArkworksError`.
//!
//! Branches (`ElgamalBls12_381ArkworksError` non-consuming accessors and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-AND-DOWNCAST`: Condition: `ElgamalBls12_381ArkworksError` is borrowed via `member_identifier`, `operation`, `cause`, `kind`, `inner_family`, `envelope_disposition`, `entropy_error`, `entropy_declaration_error`, `hashing_error`, `hashing_declaration_error`, `concrete_refusal`, `downcast_inner_member_source::<E>`, `has_unconsumed_single_use_inputs`, or `unconsumed_single_use_inputs`.
//!   Decision: returns `EnvelopeIdentifier::ElgamalBls12_381Arkworks` and `self.operation` by copy, delegates cause inspection, disposition mapping, and nested inner-source reference downcasting to `ElgamalBls12_381ArkworksErrorCause`, and delegates single-use presence and borrow access to `EnvelopeUnconsumedSingleUseInputs` from [`envelope_port::error`] without consuming `self` or reading private secret bytes (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381ArkworksErrorCause` projections/downcasting and `EnvelopeUnconsumedSingleUseInputs::has_any` from [`envelope_port::error`].
//!   Outcome: returns the exact typed identifier, operation, cause reference, kind, inner family, disposition, inner error reference, concrete refusal detail, downcast reference, `bool`, or `&EnvelopeUnconsumedSingleUseInputs`.
//! - `BRANCH-ERROR-STD-SOURCE-INNER`: Condition: `std::error::Error::source(&self)` is called when `self.cause` is `Entropy(error)`, `EntropyDeclaration(error)`, `Hashing(error)`, or `HashingDeclaration(error)`.
//!   Decision: exhaustive `match` exposes `Some(error)` via implicit unsized coercion without altering the inner error or erasing its dynamic type so standard error-chain traversal and downcasting reach the inner family or declaration error intact (`CR-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-STD-SOURCE-NONE-ON-CONCRETE-REFUSAL`: Condition: `std::error::Error::source(&self)` is called when `self.cause` is `ConcreteRefusal(_)`.
//!   Decision: exhaustive `match` reports no lower dependency error source for concrete-originated refusals.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`ElgamalBls12_381ArkworksError` consuming single-use recovery, `into_envelope_error`, `From<ElgamalBls12_381ArkworksError> for EnvelopeError`, and unrecovered drop zeroization):
//! - `BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS`: Condition: `ElgamalBls12_381ArkworksError` is consumed by value via `into_unconsumed_single_use_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_single_use_inputs` (alongside `self.operation` and `self.cause` inside `ElgamalBls12_381ArkworksErrorParts` for `into_parts`) out by value without cloning or committing any single-use wrap-coins input (`CR-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `EnvelopeUnconsumedSingleUseInputs` or `ElgamalBls12_381ArkworksErrorParts` by move.
//! - `BRANCH-ERROR-INTO-ENVELOPE-ERROR-VALUE-REFUSAL`: Condition: `into_envelope_error(self)` or `EnvelopeError::from(self)` is called when `self.envelope_disposition()` is `EnvelopeDisposition::ValueRefusal`.
//!   Decision: splits `self` into moved `unconsumed_single_use_inputs` and a retained `ElgamalBls12_381ArkworksError` preserving `operation` and `cause` intact alongside `EnvelopeUnconsumedSingleUseInputs::empty()`, boxes the retained member error into `EnvelopeInfallibleErrorCause::MemberSource(Box::new(retained))`, and lifts into `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause, unconsumed_single_use_inputs })` with zero panics and zero dropped single-use inputs (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381ArkworksError::envelope_disposition`, `EnvelopeUnconsumedSingleUseInputs::empty` and `EnvelopeError::new` from [`envelope_port::error`], and `Box::new`.
//!   Outcome: returns `EnvelopeError` with `EnvelopeDisposition::ValueRefusal`, recoverable `ElgamalBls12_381ArkworksError` member source, and moved `unconsumed_single_use_inputs`.
//! - `BRANCH-ERROR-INTO-ENVELOPE-ERROR-PRE-EFFECT-FAILURE`: Condition: `into_envelope_error(self)` or `EnvelopeError::from(self)` is called when `self.envelope_disposition()` is `EnvelopeDisposition::PreEffectFailure`.
//!   Decision: splits `self` into moved `unconsumed_single_use_inputs` and a retained `ElgamalBls12_381ArkworksError` preserving `operation` and `cause` intact alongside `EnvelopeUnconsumedSingleUseInputs::empty()`, boxes the retained member error into `EnvelopeInfallibleErrorCause::MemberSource(Box::new(retained))`, and lifts into `EnvelopeError::new(EnvelopeInfallibleErrorParams::PreEffectFailure { cause, unconsumed_single_use_inputs })` with zero panics and zero dropped single-use inputs (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381ArkworksError::envelope_disposition`, `EnvelopeUnconsumedSingleUseInputs::empty` and `EnvelopeError::new` from [`envelope_port::error`], and `Box::new`.
//!   Outcome: returns `EnvelopeError` with `EnvelopeDisposition::PreEffectFailure`, recoverable `ElgamalBls12_381ArkworksError` member source, and moved `unconsumed_single_use_inputs`.
//! - `BRANCH-ERROR-DROP-UNRECOVERED-SINGLE-USE`: Condition: an `ElgamalBls12_381ArkworksError` or `ElgamalBls12_381ArkworksErrorParts` holding populated `EnvelopeUnconsumedSingleUseInputs` (or an inner `HashingError` holding single-use inputs) drops without caller extraction.
//!   Decision: drops `unconsumed_single_use_inputs` and `cause` in place so wrapped secret and single-use byte buffers zeroize automatically prior to heap release (`CR-07`).
//!   Dependency: `Drop` on `EnvelopeUnconsumedSingleUseInputs` from [`envelope_port::error`] and on `HashingError` from [`hashing_port::error`].
//!   Outcome: leaves zero residual secret or single-use bytes in memory on error drop or unwind.
//!
//! Branches (`ElgamalBls12_381ArkworksError` and `ElgamalBls12_381ArkworksErrorParts` outer `PartialEq`/`Eq` and secret-free `std::fmt::Debug`/`std::fmt::Display`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `ElgamalBls12_381ArkworksError` values or two `ElgamalBls12_381ArkworksErrorParts` values are compared via `PartialEq::eq`.
//!   Decision: compares `self.operation == other.operation`, `self.cause == other.cause`, and `self.unconsumed_single_use_inputs.wrap_coins_form() == other.unconsumed_single_use_inputs.wrap_coins_form()` without reading private secret bytes across all build configurations (`CR-04`, `CR-07`).
//!   Dependency: `PartialEq::eq` on `EnvelopeOperation` from [`envelope_port::declaration`], `ElgamalBls12_381ArkworksErrorCause::eq`, and `EnvelopeUnconsumedSingleUseInputs::wrap_coins_form` from [`envelope_port::error`].
//!   Outcome: returns `true` when operation, cause, and unconsumed single-use form metadata match, and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `ElgamalBls12_381ArkworksError` or `ElgamalBls12_381ArkworksErrorParts` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` emits struct fields `member` (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`), `operation`, `cause`, and `unconsumed_single_use_inputs` via `Formatter::debug_struct`; `Display` writes canonical `EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()`, `operation.name()`, `ElgamalBls12_381ArkworksErrorCause::fmt`, and form-descriptor-only `EnvelopeUnconsumedSingleUseInputs::fmt` without emitting raw secret bytes or `Debug` identifier text (`CR-04`, `CR-07`).
//!   Dependency: `EnvelopeIdentifier::name` and `EnvelopeOperation::name` from [`envelope_port::declaration`], `ElgamalBls12_381ArkworksErrorCause::fmt`, `EnvelopeUnconsumedSingleUseInputs::fmt` from [`envelope_port::error`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free `Debug` or `Display` diagnostics and returns `std::fmt::Result`.

mod cause;
mod diagnostics;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause;
#[cfg(test)]
mod test_cause_downcast_and_fmt;
#[cfg(test)]
mod test_error_lifecycle;
#[cfg(test)]
mod test_error_lifting_and_fmt;

use std::error::Error;
use std::fmt;

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::EntropyError;
use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeOperation};
use envelope_port::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeInfallibleErrorCause,
    EnvelopeInfallibleErrorParams, EnvelopeUnconsumedSingleUseInputs,
};
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::HashingError;

use crate::declaration::ElgamalBls12_381InnerFamily;

use self::cause::StatelessEnvelopeDisposition;

pub use self::interface::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381ArkworksErrorParts,
    ElgamalBls12_381ErrorKind, ElgamalBls12_381RefusalDetail, ElgamalBls12_381RefusalKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ElgamalBls12_381ArkworksErrorConstructorParamsOverrides,
    ElgamalBls12_381ArkworksErrorPartsOverrides, build_elgamal_bls12_381_arkworks_error,
    build_elgamal_bls12_381_arkworks_error_constructor_params,
    build_elgamal_bls12_381_arkworks_error_parts,
};

impl PartialEq for ElgamalBls12_381ArkworksErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.cause == other.cause
            && self.unconsumed_single_use_inputs.wrap_coins_form()
                == other.unconsumed_single_use_inputs.wrap_coins_form()
    }
}

impl Eq for ElgamalBls12_381ArkworksErrorParts {}

impl fmt::Debug for ElgamalBls12_381ArkworksErrorParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElgamalBls12_381ArkworksErrorParts")
            .field("member", &EnvelopeIdentifier::ElgamalBls12_381Arkworks)
            .field("operation", &self.operation)
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl fmt::Display for ElgamalBls12_381ArkworksErrorParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ({}): {}",
            EnvelopeIdentifier::ElgamalBls12_381Arkworks.name(),
            self.operation.name(),
            self.unconsumed_single_use_inputs,
            self.cause,
        )
    }
}

impl ElgamalBls12_381ArkworksError {
    /// Totally constructs a uniquely owned [`ElgamalBls12_381ArkworksError`] by moving `params` into boxed private custody (`CR-04`, `CR-07`).
    #[must_use]
    pub fn new(params: ElgamalBls12_381ArkworksErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(ElgamalBls12_381ArkworksErrorParts {
                operation: params.operation,
                cause: params.cause,
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        }
    }

    /// Returns the fixed [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] member identifier (`CR-04`).
    #[must_use]
    pub const fn member_identifier(&self) -> EnvelopeIdentifier {
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    }

    /// Returns the cohesive [`EnvelopeOperation`] during which this failure arose (`CR-04`).
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        self.inner.operation
    }

    /// Borrows the preserved [`ElgamalBls12_381ArkworksErrorCause`] without consuming `self` (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn cause(&self) -> &ElgamalBls12_381ArkworksErrorCause {
        &self.inner.cause
    }

    /// Projects this error onto its closed [`ElgamalBls12_381ErrorKind`] (`CR-04`).
    #[must_use]
    pub const fn kind(&self) -> ElgamalBls12_381ErrorKind {
        self.inner.cause.kind()
    }

    /// Projects the owning [`ElgamalBls12_381InnerFamily`] when backed by an inner dependency failure, or `None` on concrete refusals (`CR-04`).
    #[must_use]
    pub const fn inner_family(&self) -> Option<ElgamalBls12_381InnerFamily> {
        self.inner.cause.inner_family()
    }

    /// Projects this error onto its pre-effect [`EnvelopeDisposition`] (`CR-04`, `CR-07`).
    #[must_use]
    pub fn envelope_disposition(&self) -> EnvelopeDisposition {
        self.inner.cause.envelope_disposition()
    }

    /// Returns `true` when this error holds an unconsumed single-use `WrapCoinsProduct` (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn has_unconsumed_single_use_inputs(&self) -> bool {
        self.inner.unconsumed_single_use_inputs.has_any()
    }

    /// Borrows the move-only [`EnvelopeUnconsumedSingleUseInputs`] bundle without consuming `self` (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn unconsumed_single_use_inputs(&self) -> &EnvelopeUnconsumedSingleUseInputs {
        &self.inner.unconsumed_single_use_inputs
    }

    /// Borrows the preserved inner [`EntropyError`] when present (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        self.inner.cause.entropy_error()
    }

    /// Borrows the preserved inner [`EntropyDeclarationError`] when present (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError> {
        self.inner.cause.entropy_declaration_error()
    }

    /// Borrows the preserved inner [`HashingError`] when present (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        self.inner.cause.hashing_error()
    }

    /// Borrows the preserved inner [`HashingDeclarationError`] when present (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError> {
        self.inner.cause.hashing_declaration_error()
    }

    /// Projects the concrete [`ElgamalBls12_381RefusalDetail`] when present (`CR-04`).
    #[must_use]
    pub const fn concrete_refusal(&self) -> Option<ElgamalBls12_381RefusalDetail> {
        self.inner.cause.concrete_refusal()
    }

    /// Recovers a nested opaque inner-member error `E` by reference without cloning or altering the inner error (`CR-04`, `CR-07`).
    #[must_use]
    pub fn downcast_inner_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.inner.cause.downcast_inner_member_source::<E>()
    }

    /// Consumes `self` by value and moves out any unconsumed [`EnvelopeUnconsumedSingleUseInputs`] (`CR-04`, `CR-07`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs {
        self.inner.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value and moves out its owned [`ElgamalBls12_381ArkworksErrorParts`] (`CR-04`, `CR-07`).
    #[must_use]
    pub fn into_parts(self) -> ElgamalBls12_381ArkworksErrorParts {
        *self.inner
    }

    /// Lifts `self` losslessly into [`EnvelopeError`], moving unconsumed single-use inputs onto the family error and boxing the retained member error for reference downcasting (`CR-04`, `CR-07`).
    #[must_use]
    pub fn into_envelope_error(self) -> EnvelopeError {
        let disposition = self.inner.cause.stateless_disposition();
        let ElgamalBls12_381ArkworksErrorParts {
            operation,
            cause,
            unconsumed_single_use_inputs,
        } = *self.inner;
        let retained = Self::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation,
            cause,
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
        let envelope_cause = EnvelopeInfallibleErrorCause::MemberSource(Box::new(retained));
        let params = match disposition {
            StatelessEnvelopeDisposition::ValueRefusal => {
                EnvelopeInfallibleErrorParams::ValueRefusal {
                    cause: envelope_cause,
                    unconsumed_single_use_inputs,
                }
            }
            StatelessEnvelopeDisposition::PreEffectFailure => {
                EnvelopeInfallibleErrorParams::PreEffectFailure {
                    cause: envelope_cause,
                    unconsumed_single_use_inputs,
                }
            }
        };
        EnvelopeError::new(params)
    }
}

impl From<ElgamalBls12_381ArkworksErrorConstructorParams> for ElgamalBls12_381ArkworksError {
    fn from(params: ElgamalBls12_381ArkworksErrorConstructorParams) -> Self {
        Self::new(params)
    }
}

impl From<ElgamalBls12_381ArkworksError> for EnvelopeError {
    fn from(error: ElgamalBls12_381ArkworksError) -> Self {
        error.into_envelope_error()
    }
}

impl PartialEq for ElgamalBls12_381ArkworksError {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for ElgamalBls12_381ArkworksError {}

impl fmt::Debug for ElgamalBls12_381ArkworksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElgamalBls12_381ArkworksError")
            .field("member", &EnvelopeIdentifier::ElgamalBls12_381Arkworks)
            .field("operation", &self.inner.operation)
            .field("cause", &self.inner.cause)
            .field(
                "unconsumed_single_use_inputs",
                &self.inner.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl fmt::Display for ElgamalBls12_381ArkworksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.inner, f)
    }
}

impl Error for ElgamalBls12_381ArkworksError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            ElgamalBls12_381ArkworksErrorCause::Entropy(error) => Some(error),
            ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration(error) => Some(error),
            ElgamalBls12_381ArkworksErrorCause::Hashing(error) => Some(error),
            ElgamalBls12_381ArkworksErrorCause::HashingDeclaration(error) => Some(error),
            ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(_) => None,
        }
    }
}
