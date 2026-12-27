//! Uniquely owned secret-safe thread-safe `Bb1Bls12_381ArkworksError` over [`crate::declaration`], [`entropy_port::declaration`], [`entropy_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`kem_port::declaration`], and [`kem_port::error`].
//!
//! Preserves inner `EntropyError`, `HashingError`, and `KdfError` failures unchanged alongside `Bb1Bls12_381ArkworksDeclarationError`, `KemDeclarationError`, and closed concrete `BLS12-381` Boneh–Boyen value, pairing-verification, scalar-arithmetic, cross-slot-binding, and `CD-08` entitlement-grant refusals, and lifts every failure into `KemError` while returning unconsumed move-only single-use `KemUnconsumedInput` wrappers intact by move with zero vendor or algebraic-capability type leakage.
//!
//! This concrete error folder sits directly above [`crate::declaration`] with zero `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`, or `arkworks` dependencies on its surface, zero `Arc` or `Rc` sharing, and zero raw secret bytes in any variant or diagnostic formatting.
//! Every inner `EntropyError` from [`entropy_port::error`], `HashingError` from [`hashing_port::error`], and `KdfError` from [`kdf_port::error`] is owned intact inside `Bb1Bls12_381ArkworksError` so callers that downcast `KemError` from [`kem_port::error`] by reference to `&Bb1Bls12_381ArkworksError` can inspect the inner family error directly or traverse `std::error::Error::source` to recover nested opaque inner member errors by reference.
//!
//! Requirements:
//! - `CR-08`
//! - `CD-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero leaked vendor or algebraic-capability types):
//! - Closed-set failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (formatted directly by `std::fmt::Display`, with no wire codes because member errors are in-memory failure values that are never serialized into outcome records or reconstructed from stored codes):
//!   - `Bb1Bls12_381ArkworksErrorKind` (`Entropy`, `Hashing`, `Kdf`, `Declaration`, `KemDeclaration`, `HolderGrantForbidden`, `InputEncoding`, `PairingVerification`, `ScalarArithmetic`, `CrossSlotBinding`, `OutputEncoding`; `ALL: [Self; 11]`, spellings `"entropy"`, `"hashing"`, `"kdf"`, `"declaration"`, `"kem_declaration"`, `"holder_grant_forbidden"`, `"input_encoding"`, `"pairing_verification"`, `"scalar_arithmetic"`, `"cross_slot_binding"`, `"output_encoding"`) classifying every closed cause arm of `Bb1Bls12_381ArkworksError` without text comparison.
//!   - `Bb1Bls12_381ArkworksPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`, spellings `"value_refusal"`, `"pre_effect_failure"`), exposing `const fn to_kem_disposition(self) -> KemDisposition` over [`kem_port::error`].
//!     Rationale: `KemIdentifier::Bb1Bls12_381Arkworks` declares `KemEffectPosture::PureInProcessZeroIrreversibleEffects` and `KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery` in [`crate::declaration`] and [`kem_port::declaration`], so every failure of this concrete occurs strictly before any irreversible effect and admits by-move `KemUnconsumedInput` recovery without ever constructing `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   - `Bb1Bls12_381ArkworksPairingCheckFailure` (`MalformedGroupPoint`, `IdentityElement`, `CredentialEquation`, `CapsuleWellFormedness`, `TargetGroupEncoding`; `ALL: [Self; 5]`, spellings `"malformed_group_point"`, `"identity_element"`, `"credential_equation"`, `"capsule_well_formedness"`, `"target_group_encoding"`) confining `BLS12-381` `G1`/`G2`/`Fp12` pairing and `PublicPairingCredentialAndCapsuleCheck` verification failures locally without exposing vendor or curve types (`CR-08`).
//!   - `Bb1Bls12_381ArkworksScalarFailure` (`NonInvertibleDenominator`, `ZeroBlindingScalar`, `HashToScalarReduction`; `ALL: [Self; 3]`, spellings `"non_invertible_denominator"`, `"zero_blinding_scalar"`, `"hash_to_scalar_reduction"`) confining `Keccak256` hash-to-scalar and `BLS12-381` scalar-field arithmetic refusals locally without exposing scalar types (`CR-08`).
//!   - `Bb1Bls12_381ArkworksCodecFailure` (`TruncatedPayload`, `OversizedPayload`, `UnsupportedVersionTag`, `MalformedHeader`, `UnexpectedByteWidth`; `ALL: [Self; 5]`, spellings `"truncated_payload"`, `"oversized_payload"`, `"unsupported_version_tag"`, `"malformed_header"`, `"unexpected_byte_width"`) classifying concrete slot byte-frame decoding and encoding refusals (including `576`-byte `Bls12_381CfrgEip2537` encapsulated keys and `833`-byte capsules).
//!   - `Bb1Bls12_381ArkworksBindingMismatch` (`ParameterSetDigest`, `DeploymentIdentity`, `EntitlementIdentity`, `ScopeBoundary`; `ALL: [Self; 4]`, spellings `"parameter_set_digest"`, `"deployment_identity"`, `"entitlement_identity"`, `"scope_boundary"`) classifying cross-slot runtime digest, identity, and `Asset`/`Entitlement` scope mismatches (`CR-08`, `CD-08`).
//! - Uniquely owned member-error cause `Bb1Bls12_381ArkworksErrorCause` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and naming every callee-error variant by its distinguishing callee noun alone):
//!   - `Entropy { member: EntropyIdentifier, requested_bytes: usize, source: EntropyError }` preserving `EntropyError` from [`entropy_port::error`] unchanged alongside `EntropyIdentifier` from [`entropy_port::declaration`] and the requested draw byte width.
//!   - `Hashing { member: HashingIdentifier, hashing_operation: HashingOperationKind, source: HashingError }` preserving `HashingError` from [`hashing_port::error`] unchanged alongside `HashingIdentifier` and `HashingOperationKind` from [`hashing_port::declaration`].
//!   - `Kdf { member: KdfIdentifier, operation_mode: KdfOperationMode, domain_profile: KdfDomainProfile, source: KdfError }` preserving `KdfError` from [`kdf_port::error`] unchanged alongside `KdfIdentifier`, `KdfOperationMode`, and `KdfDomainProfile` from [`kdf_port::declaration`].
//!   - `Declaration(Bb1Bls12_381ArkworksDeclarationError)` preserving `Bb1Bls12_381ArkworksDeclarationError` from [`crate::declaration`] unchanged.
//!   - `KemDeclaration(KemDeclarationError)` preserving `KemDeclarationError` from [`kem_port::declaration`] unchanged.
//!   - `HolderGrantForbidden` refusing holder-assisted `DeliveryPurpose::Grant` authorship under `IdentityScope::Entitlement` (`CD-08`).
//!   - `InputEncoding { slot: KemInputSlot, reason: Bb1Bls12_381ArkworksCodecFailure }` over `KemInputSlot` from [`kem_port::declaration`].
//!   - `PairingVerification { posture: Bb1Bls12_381ArkworksVerificationPosture, reason: Bb1Bls12_381ArkworksPairingCheckFailure }` over `Bb1Bls12_381ArkworksVerificationPosture` from [`crate::declaration`].
//!   - `ScalarArithmetic { reason: Bb1Bls12_381ArkworksScalarFailure }`.
//!   - `CrossSlotBinding { input_slot: KemInputSlot, mismatch: Bb1Bls12_381ArkworksBindingMismatch }` over `KemInputSlot` from [`kem_port::declaration`].
//!   - `OutputEncoding { slot: KemOutputSlot, reason: Bb1Bls12_381ArkworksCodecFailure }` over `KemOutputSlot` from [`kem_port::declaration`].
//!   - Exposes `const fn kind(&self) -> Bb1Bls12_381ArkworksErrorKind`, `fn pre_effect_disposition(&self) -> Bb1Bls12_381ArkworksPreEffectDisposition`, `const fn entropy_error(&self) -> Option<&EntropyError>`, `const fn hashing_error(&self) -> Option<&HashingError>`, `const fn kdf_error(&self) -> Option<&KdfError>`, `const fn declaration_error(&self) -> Option<&Bb1Bls12_381ArkworksDeclarationError>`, `const fn kem_declaration_error(&self) -> Option<&KemDeclarationError>`, and `fn std_error_source(&self) -> Option<KemStdErrorSource<'_>>` over `KemStdErrorSource` from [`kem_port::error`].
//! - Constructor params, consuming parts, single-use recovery params, and uniquely owned member error `Bb1Bls12_381ArkworksError`:
//!   - `Bb1Bls12_381ArkworksErrorParams` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub operation: KemOperation, pub cause: Bb1Bls12_381ArkworksErrorCause }` over `KemOperation` from [`kem_port::declaration`]).
//!   - `Bb1Bls12_381ArkworksErrorParts` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub member: KemIdentifier, pub operation: KemOperation, pub cause: Bb1Bls12_381ArkworksErrorCause }` over `KemIdentifier` and `KemOperation` from [`kem_port::declaration`]).
//!   - `Bb1Bls12_381ArkworksRecoveryParams` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `{ pub unconsumed_single_use: Option<KemUnconsumedInput> }` over `KemUnconsumedInput` from [`kem_port::error`]).
//!     Rationale: keeping `unconsumed_single_use: Option<KemUnconsumedInput>` in `Bb1Bls12_381ArkworksRecoveryParams` rather than inside `Bb1Bls12_381ArkworksError` ensures `Bb1Bls12_381ArkworksError` implements unconditional `PartialEq` and `Eq` across all build configurations while lifting transfers `KemUnconsumedInput` directly into `KemError`'s own by-move recovery slot so `KemError::into_unconsumed_single_use` always recovers it intact.
//!   - `Bb1Bls12_381ArkworksError` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!     - Keeps private fields `member: KemIdentifier` (fixed to `KemIdentifier::Bb1Bls12_381Arkworks` by construction), `operation: KemOperation`, and `cause: Box<Bb1Bls12_381ArkworksErrorCause>`, constructed exclusively through total infallible `Bb1Bls12_381ArkworksError::new(params: Bb1Bls12_381ArkworksErrorParams) -> Self` (paired with `From<Bb1Bls12_381ArkworksErrorParams> for Bb1Bls12_381ArkworksError`).
//!     - Exposes non-consuming accessors `const fn member(&self) -> KemIdentifier`, `const fn operation(&self) -> KemOperation`, `const fn kind(&self) -> Bb1Bls12_381ArkworksErrorKind`, `const fn cause(&self) -> &Bb1Bls12_381ArkworksErrorCause`, `fn pre_effect_disposition(&self) -> Bb1Bls12_381ArkworksPreEffectDisposition`, `fn kem_disposition(&self) -> KemDisposition`, `const fn entropy_error(&self) -> Option<&EntropyError>`, `const fn hashing_error(&self) -> Option<&HashingError>`, `const fn kdf_error(&self) -> Option<&KdfError>`, `const fn declaration_error(&self) -> Option<&Bb1Bls12_381ArkworksDeclarationError>`, and `const fn kem_declaration_error(&self) -> Option<&KemDeclarationError>`.
//!     - Exposes `std::error::Error::source(&self) -> Option<KemStdErrorSource<'_>>` returning the preserved inner `EntropyError`, `HashingError`, `KdfError`, `Bb1Bls12_381ArkworksDeclarationError`, or `KemDeclarationError` unchanged by reference and `None` for local concrete refusals.
//!     - Exposes consuming extractors `into_parts(self) -> Bb1Bls12_381ArkworksErrorParts` (enabling callers holding `Bb1Bls12_381ArkworksError` by value to recover inner `HashingError` or `KdfError` single-use inputs by move) and `into_kem_error(self, params: Bb1Bls12_381ArkworksRecoveryParams) -> KemError` lifting `self` as an opaque member source on `KemError` alongside `params.unconsumed_single_use` via `KemError::from_value_refusal_member` or `KemError::from_pre_effect_member`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object builders `Bb1Bls12_381ArkworksErrorParamsOverrides`, `build_bb1_bls12_381_arkworks_error_params`, `build_bb1_bls12_381_arkworks_error`, `Bb1Bls12_381ArkworksErrorPartsOverrides`, `build_bb1_bls12_381_arkworks_error_parts`, `Bb1Bls12_381ArkworksRecoveryParamsOverrides`, and `build_bb1_bls12_381_arkworks_recovery_params`.
//!
//! Branches (`Bb1Bls12_381ArkworksErrorKind`, `Bb1Bls12_381ArkworksPreEffectDisposition`, `Bb1Bls12_381ArkworksPairingCheckFailure`, `Bb1Bls12_381ArkworksScalarFailure`, `Bb1Bls12_381ArkworksCodecFailure`, and `Bb1Bls12_381ArkworksBindingMismatch` `name` and `std::fmt::Display`):
//! - `BRANCH-CLASSIFICATION-IDENTIFIER-NAME-AND-DISPLAY`:
//!   Condition: any closed variant of `Bb1Bls12_381ArkworksErrorKind`, `Bb1Bls12_381ArkworksPreEffectDisposition`, `Bb1Bls12_381ArkworksPairingCheckFailure`, `Bb1Bls12_381ArkworksScalarFailure`, `Bb1Bls12_381ArkworksCodecFailure`, or `Bb1Bls12_381ArkworksBindingMismatch` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `std::fmt::Display::fmt` writes `self.name()` directly without emitting secret bytes.
//!   Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_str`.
//!   Outcome: `name(self)` returns the variant's distinct static `&'static str` spelling and `fmt` returns `std::fmt::Result`.
//!
//! Branches (`Bb1Bls12_381ArkworksPreEffectDisposition::to_kem_disposition`):
//! - `BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-VALUE-REFUSAL`:
//!   Condition: `self` is `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` projects `ValueRefusal` onto `KemDisposition::ValueRefusal`.
//!   Dependency: none.
//!   Outcome: returns `KemDisposition::ValueRefusal` from [`kem_port::error`].
//! - `BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-PRE-EFFECT`:
//!   Condition: `self` is `Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` projects `PreEffectFailure` onto `KemDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `KemDisposition::PreEffectFailure` from [`kem_port::error`].
//!
//! Branches (`Bb1Bls12_381ArkworksErrorCause::kind`):
//! - `BRANCH-CAUSE-KIND-PROJECTION`:
//!   Condition: `self` is any of the eleven closed `Bb1Bls12_381ArkworksErrorCause` variants (`Entropy`, `Hashing`, `Kdf`, `Declaration`, `KemDeclaration`, `HolderGrantForbidden`, `InputEncoding`, `PairingVerification`, `ScalarArithmetic`, `CrossSlotBinding`, or `OutputEncoding`).
//!   Decision: exhaustive `match` maps each cause arm to its matching `Bb1Bls12_381ArkworksErrorKind` variant without inspecting text or downcasting.
//!   Dependency: none.
//!   Outcome: returns the corresponding `Bb1Bls12_381ArkworksErrorKind`.
//!
//! Branches (`Bb1Bls12_381ArkworksErrorCause::pre_effect_disposition`):
//! - `BRANCH-CAUSE-DISPOSITION-INNER-VALUE-REFUSAL`:
//!   Condition: `self` is `Entropy { source, .. }` with `source.disposition() == EntropyDisposition::ValueRefusal`, `Hashing { source, .. }` with `source.disposition() == HashingDisposition::ValueRefusal`, or `Kdf { source, .. }` with `source.disposition() == KdfDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` over the inner family disposition preserves the inner value-refusal classification as `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal` without modifying `source`.
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`], `HashingError::disposition` from [`hashing_port::error`], and `KdfError::disposition` from [`kdf_port::error`].
//!   Outcome: returns `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal`.
//! - `BRANCH-CAUSE-DISPOSITION-INNER-NON-VALUE-PRE-EFFECT`:
//!   Condition: `self` is `Entropy { source, .. }`, `Hashing { source, .. }`, or `Kdf { source, .. }` whose inner disposition is `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` over all three non-`ValueRefusal` inner dispositions maps the outer `Bb1Bls12_381Arkworks` failure to `Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure` while keeping the inner family error unchanged with its original disposition (because `Bb1Bls12_381Arkworks` performs zero irreversible effects and must retain by-move `KemUnconsumedInput` recovery).
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`], `HashingError::disposition` from [`hashing_port::error`], and `KdfError::disposition` from [`kdf_port::error`].
//!   Outcome: returns `Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure`.
//! - `BRANCH-CAUSE-DISPOSITION-LOCAL-VALUE-REFUSAL`:
//!   Condition: `self` is `Declaration(_)`, `KemDeclaration(_)`, `HolderGrantForbidden`, `InputEncoding { .. }`, `PairingVerification { .. }`, `ScalarArithmetic { .. }`, `CrossSlotBinding { .. }`, or `OutputEncoding { .. }`.
//!   Decision: exhaustive `match` classifies every concrete-local validation, declaration, `CD-08` entitlement-grant, pairing, scalar, binding, or slot-encoding refusal as `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal`.
//!   Dependency: none.
//!   Outcome: returns `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal`.
//!
//! Branches (`Bb1Bls12_381ArkworksErrorCause::entropy_error`, `hashing_error`, `kdf_error`, `declaration_error`, `kem_declaration_error`, and `std_error_source`):
//! - `BRANCH-CAUSE-BORROW-PRESERVED-INNER-ERROR`:
//!   Condition: `self` is `Entropy { source, .. }`, `Hashing { source, .. }`, `Kdf { source, .. }`, `Declaration(source)`, or `KemDeclaration(source)`.
//!   Decision: exhaustive `match` borrows `&source` unchanged in the matching typed accessor (`Some(source)`), returns `None` from the four non-matching typed accessors, and returns `Some(source)` coerced to `KemStdErrorSource<'_>` from `std_error_source` without `as` casts so callers can traverse nested opaque member sources via `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(&InnerError)` on the matching accessor, `None` on non-matching accessors, and `Some(KemStdErrorSource<'_>)` from `std_error_source`.
//! - `BRANCH-CAUSE-LOCAL-NO-INNER-SOURCE`:
//!   Condition: `self` is `HolderGrantForbidden`, `InputEncoding { .. }`, `PairingVerification { .. }`, `ScalarArithmetic { .. }`, `CrossSlotBinding { .. }`, or `OutputEncoding { .. }`.
//!   Decision: exhaustive `match` reports no wrapped inner family or declaration error across all five typed accessors and `std_error_source`.
//!   Dependency: none.
//!   Outcome: returns `None` from every inner-error accessor and from `std_error_source`.
//!
//! Branches (`Bb1Bls12_381ArkworksErrorCause::fmt` for `std::fmt::Display`):
//! - `BRANCH-CAUSE-DISPLAY-SECRET-FREE`:
//!   Condition: any closed `Bb1Bls12_381ArkworksErrorCause` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats inner family errors from their closed metadata (`EntropyIdentifier::name`, `requested_bytes`, `HashingIdentifier::name`, `HashingOperationKind::name`, `KdfIdentifier::name`, `KdfOperationMode::name`, `KdfDomainProfile::name`) and each inner error's secret-free `Display`, formats `Declaration`/`KemDeclaration` via their secret-free `Display`, and formats local concrete refusals strictly from closed identifier spellings (`KemInputSlot::name`, `KemOutputSlot::name`, `Bb1Bls12_381ArkworksVerificationPosture::name`, `Bb1Bls12_381ArkworksCodecFailure::name`, `Bb1Bls12_381ArkworksPairingCheckFailure::name`, `Bb1Bls12_381ArkworksScalarFailure::name`, `Bb1Bls12_381ArkworksBindingMismatch::name`) with zero raw secret bytes or vendor types.
//!   Dependency: closed identifier `name` methods across [`crate::declaration`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`kdf_port::declaration`], [`kem_port::declaration`], inner error `std::fmt::Display::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic description and returns `std::fmt::Result`.
//!
//! Branches (`Bb1Bls12_381ArkworksError::new` and `From<Bb1Bls12_381ArkworksErrorParams> for Bb1Bls12_381ArkworksError`):
//! - `BRANCH-ERROR-NEW-FIXES-MEMBER-IDENTITY`:
//!   Condition: `params: Bb1Bls12_381ArkworksErrorParams` (`operation` and uniquely owned `cause`) is passed by value to `Bb1Bls12_381ArkworksError::new` or `From::from`.
//!   Decision: binds private `member` unconditionally to `KemIdentifier::Bb1Bls12_381Arkworks` from [`kem_port::declaration`] and moves `params.operation` and `params.cause` intact into private custody without cloning or altering any wrapped inner error.
//!   Dependency: none.
//!   Outcome: returns `Bb1Bls12_381ArkworksError` owning `member = KemIdentifier::Bb1Bls12_381Arkworks`, `operation`, and `cause`.
//!
//! Branches (`Bb1Bls12_381ArkworksError::member`, `operation`, `kind`, `cause`, `pre_effect_disposition`, `kem_disposition`, `entropy_error`, `hashing_error`, `kdf_error`, `declaration_error`, `kem_declaration_error`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-AND-DELEGATE`:
//!   Condition: a constructed `Bb1Bls12_381ArkworksError` is borrowed via any non-consuming accessor or `std::error::Error::source`.
//!   Decision: projects `self.member` (`KemIdentifier::Bb1Bls12_381Arkworks`), `self.operation`, `&self.cause`, delegates `kind`, `pre_effect_disposition`, `entropy_error`, `hashing_error`, `kdf_error`, `declaration_error`, `kem_declaration_error`, and `Error::source` directly to `Bb1Bls12_381ArkworksErrorCause`, and delegates `kem_disposition` to `self.pre_effect_disposition().to_kem_disposition()`.
//!   Dependency: `Bb1Bls12_381ArkworksErrorCause::{kind, pre_effect_disposition, entropy_error, hashing_error, kdf_error, declaration_error, kem_declaration_error, std_error_source}` and `Bb1Bls12_381ArkworksPreEffectDisposition::to_kem_disposition`.
//!   Outcome: returns `KemIdentifier::Bb1Bls12_381Arkworks`, `KemOperation`, `Bb1Bls12_381ArkworksErrorKind`, `&Bb1Bls12_381ArkworksErrorCause`, `Bb1Bls12_381ArkworksPreEffectDisposition`, `KemDisposition`, the borrowed preserved inner error (`Some` on matching arm, `None` otherwise), or `Option<KemStdErrorSource<'_>>`.
//!
//! Branches (`Bb1Bls12_381ArkworksError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: `Bb1Bls12_381ArkworksError` is formatted via `std::fmt::Display`.
//!   Decision: formats `self.member.name()`, `self.operation.name()`, `self.kind().name()`, and `&self.cause` via `Bb1Bls12_381ArkworksErrorCause::fmt` without emitting raw secret bytes or vendor identifiers.
//!   Dependency: `KemIdentifier::name`, `KemOperation::name` from [`kem_port::declaration`], `Bb1Bls12_381ArkworksErrorKind::name`, `Bb1Bls12_381ArkworksErrorCause::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free member-error diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`Bb1Bls12_381ArkworksError::into_parts`):
//! - `BRANCH-ERROR-INTO-PARTS-BY-MOVE`:
//!   Condition: `into_parts(self)` is called on an owned `Bb1Bls12_381ArkworksError`.
//!   Decision: dismantles `self` by move into `Bb1Bls12_381ArkworksErrorParts { member: self.member, operation: self.operation, cause: self.cause }` so callers holding the member error by value can extract an inner `HashingError` or `KdfError` and recover any nested single-use wrappers without dropping them.
//!   Dependency: none.
//!   Outcome: returns `Bb1Bls12_381ArkworksErrorParts` owning `member`, `operation`, and `cause`.
//!
//! Branches (`Bb1Bls12_381ArkworksError::into_kem_error`):
//! - `BRANCH-LIFT-INTO-KEM-ERROR-VALUE-REFUSAL`:
//!   Condition: `self.pre_effect_disposition()` equals `Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal` and `params: Bb1Bls12_381ArkworksRecoveryParams` carries `unconsumed_single_use: Option<KemUnconsumedInput>` (`Some` for single-use-consuming `Issue` or `Reissue` failures, or `None` for non-consuming `Setup`, `Encapsulate`, or `Decapsulate` failures).
//!   Decision: moves `self` intact as the opaque member source and `params.unconsumed_single_use` intact into `KemError::from_value_refusal_member` so callers recover `&Bb1Bls12_381ArkworksError` by reference via `KemError::downcast_member_source_ref` and recover any unconsumed single-use wrapper by move via `KemError::into_unconsumed_single_use`.
//!   Dependency: `Bb1Bls12_381ArkworksError::pre_effect_disposition` and `KemError::from_value_refusal_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError`, `params.unconsumed_single_use` preserved by move, and `is_recovery_consistent() == true`.
//! - `BRANCH-LIFT-INTO-KEM-ERROR-PRE-EFFECT-FAILURE`:
//!   Condition: `self.pre_effect_disposition()` equals `Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure` and `params: Bb1Bls12_381ArkworksRecoveryParams` carries `unconsumed_single_use: Option<KemUnconsumedInput>`.
//!   Decision: moves `self` intact as the opaque member source (preserving the inner `EntropyError`, `HashingError`, or `KdfError` unchanged) and `params.unconsumed_single_use` intact into `KemError::from_pre_effect_member`.
//!   Dependency: `Bb1Bls12_381ArkworksError::pre_effect_disposition` and `KemError::from_pre_effect_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `KemDisposition::PreEffectFailure`, opaque member source `Bb1Bls12_381ArkworksError`, `params.unconsumed_single_use` preserved by move, and `is_recovery_consistent() == true`.
//!
//! Branches (canonical closed-set ordering across `Bb1Bls12_381ArkworksErrorKind`, `Bb1Bls12_381ArkworksPreEffectDisposition`, `Bb1Bls12_381ArkworksPairingCheckFailure`, `Bb1Bls12_381ArkworksScalarFailure`, `Bb1Bls12_381ArkworksCodecFailure`, and `Bb1Bls12_381ArkworksBindingMismatch`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of any of the six closed classification enums are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod cause_and_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause;
#[cfg(test)]
mod test_cause_display;
#[cfg(test)]
mod test_error_and_lift;

use kem_port::error::KemDisposition;

pub use self::interface::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorKind,
    Bb1Bls12_381ArkworksErrorParams, Bb1Bls12_381ArkworksErrorParts,
    Bb1Bls12_381ArkworksPairingCheckFailure, Bb1Bls12_381ArkworksPreEffectDisposition,
    Bb1Bls12_381ArkworksRecoveryParams, Bb1Bls12_381ArkworksScalarFailure,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Bb1Bls12_381ArkworksErrorParamsOverrides, Bb1Bls12_381ArkworksErrorPartsOverrides,
    Bb1Bls12_381ArkworksRecoveryParamsOverrides, build_bb1_bls12_381_arkworks_error,
    build_bb1_bls12_381_arkworks_error_params, build_bb1_bls12_381_arkworks_error_parts,
    build_bb1_bls12_381_arkworks_recovery_params,
};

impl Bb1Bls12_381ArkworksErrorKind {
    /// Complete ordered array of all eleven closed [`Bb1Bls12_381ArkworksErrorKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::Entropy,
        Self::Hashing,
        Self::Kdf,
        Self::Declaration,
        Self::KemDeclaration,
        Self::HolderGrantForbidden,
        Self::InputEncoding,
        Self::PairingVerification,
        Self::ScalarArithmetic,
        Self::CrossSlotBinding,
        Self::OutputEncoding,
    ];

    /// Total canonical lowercase snake-case spelling for this error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy",
            Self::Hashing => "hashing",
            Self::Kdf => "kdf",
            Self::Declaration => "declaration",
            Self::KemDeclaration => "kem_declaration",
            Self::HolderGrantForbidden => "holder_grant_forbidden",
            Self::InputEncoding => "input_encoding",
            Self::PairingVerification => "pairing_verification",
            Self::ScalarArithmetic => "scalar_arithmetic",
            Self::CrossSlotBinding => "cross_slot_binding",
            Self::OutputEncoding => "output_encoding",
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Bb1Bls12_381ArkworksPreEffectDisposition {
    /// Complete ordered array of both closed [`Bb1Bls12_381ArkworksPreEffectDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Projects this concrete pre-effect disposition onto its matching [`KemDisposition`] variant.
    #[must_use]
    pub const fn to_kem_disposition(self) -> KemDisposition {
        match self {
            Self::ValueRefusal => KemDisposition::ValueRefusal,
            Self::PreEffectFailure => KemDisposition::PreEffectFailure,
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksPreEffectDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Bb1Bls12_381ArkworksPairingCheckFailure {
    /// Complete ordered array of all five closed [`Bb1Bls12_381ArkworksPairingCheckFailure`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::MalformedGroupPoint,
        Self::IdentityElement,
        Self::CredentialEquation,
        Self::CapsuleWellFormedness,
        Self::TargetGroupEncoding,
    ];

    /// Total canonical lowercase snake-case spelling for this pairing check failure.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MalformedGroupPoint => "malformed_group_point",
            Self::IdentityElement => "identity_element",
            Self::CredentialEquation => "credential_equation",
            Self::CapsuleWellFormedness => "capsule_well_formedness",
            Self::TargetGroupEncoding => "target_group_encoding",
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksPairingCheckFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Bb1Bls12_381ArkworksScalarFailure {
    /// Complete ordered array of all three closed [`Bb1Bls12_381ArkworksScalarFailure`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::NonInvertibleDenominator,
        Self::ZeroBlindingScalar,
        Self::HashToScalarReduction,
    ];

    /// Total canonical lowercase snake-case spelling for this scalar arithmetic failure.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonInvertibleDenominator => "non_invertible_denominator",
            Self::ZeroBlindingScalar => "zero_blinding_scalar",
            Self::HashToScalarReduction => "hash_to_scalar_reduction",
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksScalarFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Bb1Bls12_381ArkworksCodecFailure {
    /// Complete ordered array of all five closed [`Bb1Bls12_381ArkworksCodecFailure`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::TruncatedPayload,
        Self::OversizedPayload,
        Self::UnsupportedVersionTag,
        Self::MalformedHeader,
        Self::UnexpectedByteWidth,
    ];

    /// Total canonical lowercase snake-case spelling for this slot codec failure.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TruncatedPayload => "truncated_payload",
            Self::OversizedPayload => "oversized_payload",
            Self::UnsupportedVersionTag => "unsupported_version_tag",
            Self::MalformedHeader => "malformed_header",
            Self::UnexpectedByteWidth => "unexpected_byte_width",
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksCodecFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Bb1Bls12_381ArkworksBindingMismatch {
    /// Complete ordered array of all four closed [`Bb1Bls12_381ArkworksBindingMismatch`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ParameterSetDigest,
        Self::DeploymentIdentity,
        Self::EntitlementIdentity,
        Self::ScopeBoundary,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot binding mismatch.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::DeploymentIdentity => "deployment_identity",
            Self::EntitlementIdentity => "entitlement_identity",
            Self::ScopeBoundary => "scope_boundary",
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksBindingMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
