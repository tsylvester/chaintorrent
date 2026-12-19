//! Uniquely owned secret-safe thread-safe `C12MpCat5Error` preserving inner `EntropyError`, `HashingError`, and `KdfError` failures unchanged and confining Category 5 `C12-MP` refusal details with zero vendor or algebraic-capability type leakage.
//!
//! Composes [`crate::declaration`], [`entropy_port::declaration`], [`entropy_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`kem_port::declaration`], and [`kem_port::error`].
//!
//! This error folder of `concrete-kem-c12-mp-cat5` sits directly above [`crate::declaration`] with zero process-boundary calls, zero pairing or hash-to-scalar collaborator dependencies, zero `Arc` or `Rc` reference-shared handles, zero raw secret bytes, and zero vendor or algebraic-capability types on its public surface (`CR-08`).
//! It owns the Category 5 `[MP12]` `Module-LWE` `C12-MP` (`KemIdentifier::C12MpCat5`, `IdentityScope::Asset`) member error vocabulary surfaced by `concrete-kem-c12-mp-cat5` across `setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate`:
//! - Preserves inner `EntropyError` failures from [`entropy_port::error`], inner `HashingError` failures from [`hashing_port::error`] (including any move-only `SingleUseWrapper` recovery vectors), and inner `KdfError` failures from [`kdf_port::error`] (including any move-only `KdfUnconsumedInputs`) unchanged by value.
//! - Preserves static member and inner-collaborator declaration refusals from [`crate::declaration`] (`C12MpCat5DeclarationError`), `kem-port` declaration refusals from [`kem_port::declaration`] (`KemDeclarationError`), and inner-family product framing or plan-parameter refusals from [`entropy_port::declaration`] (`EntropyDeclarationError`), [`hashing_port::declaration`] (`HashingDeclarationError`), and [`kdf_port::declaration`] (`KdfDeclarationError`) unchanged.
//! - Confines Category 5 `C12-MP` input-slot receipt refusals, cross-slot parameter-set digest and deployment-binding mismatches, single-use custody commit refusals, output-slot encoding refusals, inner collaborator output-form mismatches, and structured-lattice `[MP12]` trapdoor, Gaussian preimage, `I_nu` `a_head` reconstruction, `R09` 1D integer coset `reissue`, and `SHAKE256` Fujisaki–Okamoto `0`-byte `checkCapsule` refusals into closed secret-free refusal details without exposing `lattice-capability` types across the concrete boundary.
//! - Maps every failure deterministically onto its concrete-independent `KemDisposition` and lifts `C12MpCat5Error` into `KemError` from [`kem_port::error`] as a uniquely owned opaque member source (`KemErrorCause::from_member_error`) preserving any unconsumed `KemUnconsumedInput` single-use wrapper by move and admitting typed reference recovery (`KemError::downcast_member_source_ref::<C12MpCat5Error>`).
//!
//! Requirements:
//! - `CR-08`
//!
//! Architectural surface and owned symbols (with zero production `Default` derives and zero shared prefix or suffix across every closed enum's variants):
//! - Closed in-memory failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in declared and strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` without declaring wire codes or untrusted boundary decoders (rationale: errors and failure classifications are in-memory values that are never persisted in settlement outcome records or reconstructed from stored codes or untrusted text):
//!   - `C12MpCat5ErrorKind` (`ALL: [Self; 9]`; `Entropy`, `Hashing`, `Kdf`, `Declaration`, `KemDeclaration`, `EntropyDeclaration`, `HashingDeclaration`, `KdfDeclaration`, `Refusal`, spellings `"entropy"`, `"hashing"`, `"kdf"`, `"declaration"`, `"kem_declaration"`, `"entropy_declaration"`, `"hashing_declaration"`, `"kdf_declaration"`, `"refusal"`), exposing `const fn inner_family(self) -> Option<C12MpCat5InnerFamily>` (`Some(C12MpCat5InnerFamily::Entropy)` on `Entropy | EntropyDeclaration`, `Some(C12MpCat5InnerFamily::Hashing)` on `Hashing | HashingDeclaration`, `Some(C12MpCat5InnerFamily::Kdf)` on `Kdf | KdfDeclaration`, and `None` on `Declaration | KemDeclaration | Refusal`) over [`crate::declaration`].
//!   - `C12MpCat5RefusalKind` (`ALL: [Self; 8]`; `InputProductReceipt`, `CrossSlotBinding`, `SingleUseCustody`, `OutputProductEncoding`, `EntropyOutputWidth`, `HashingOutputForm`, `KdfOutputForm`, `AlgebraicInvariant`, spellings `"input_product_receipt"`, `"cross_slot_binding"`, `"single_use_custody"`, `"output_product_encoding"`, `"entropy_output_width"`, `"hashing_output_form"`, `"kdf_output_form"`, `"algebraic_invariant"`), exposing `const fn inner_family(self) -> Option<C12MpCat5InnerFamily>` (`Some(C12MpCat5InnerFamily::Entropy)` on `EntropyOutputWidth`, `Some(C12MpCat5InnerFamily::Hashing)` on `HashingOutputForm`, `Some(C12MpCat5InnerFamily::Kdf)` on `KdfOutputForm`, and `None` on the five KEM-local refusal kinds) over [`crate::declaration`].
//!   - `C12MpCat5AlgebraicReason` (`ALL: [Self; 9]`; `TrapdoorGeneration`, `ParameterSetGeometry`, `IssuanceTrapdoorGeometry`, `PreimageGaussianSampling`, `CredentialHeadReconstruction`, `CosetReissueSampling`, `CosetInvariantMismatch`, `FoDerandomizedNoiseBounds`, `FoCapsuleReencryptionMismatch`, spellings `"trapdoor_generation"`, `"parameter_set_geometry"`, `"issuance_trapdoor_geometry"`, `"preimage_gaussian_sampling"`, `"credential_head_reconstruction"`, `"coset_reissue_sampling"`, `"coset_invariant_mismatch"`, `"fo_derandomized_noise_bounds"`, `"fo_capsule_reencryption_mismatch"`):
//!     Confines Category 5 `[MP12]` `Module-LWE` `C12-MP` structured-lattice and Fujisaki–Okamoto failure causes without exposing `lattice-capability` types, and exposes `const fn kem_disposition(self) -> KemDisposition` (`KemDisposition::PreEffectFailure` on `TrapdoorGeneration`, `PreimageGaussianSampling`, and `CosetReissueSampling`; `KemDisposition::ValueRefusal` on `ParameterSetGeometry`, `IssuanceTrapdoorGeometry`, `CredentialHeadReconstruction`, `CosetInvariantMismatch`, `FoDerandomizedNoiseBounds`, and `FoCapsuleReencryptionMismatch`) over [`kem_port::error`].
//! - Closed Category 5 `C12-MP` concrete refusal detail `C12MpCat5RefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), exposing `const fn kind(self) -> C12MpCat5RefusalKind`, `const fn inner_family(self) -> Option<C12MpCat5InnerFamily>`, `const fn operation(self) -> Option<KemOperation>`, and `const fn kem_disposition(self) -> KemDisposition`:
//!   - `InputProductReceipt { operation: KemOperation, slot: KemInputSlot }` over [`kem_port::declaration`] (`KemDisposition::ValueRefusal` when a `kem-port` input product fails canonical framing or form-descriptor receipt verification);
//!   - `CrossSlotBinding { operation: KemOperation, relation: KemCrossSlotRelation, slot: KemInputSlot }` over [`kem_port::declaration`] (`KemDisposition::ValueRefusal` when decoded parameter-set digests, deployment bindings, or asset-scope credential forms disagree across slots);
//!   - `SingleUseCustody { operation: KemOperation, product_kind: KemSingleUseProductKind }` over [`kem_port::declaration`] and [`kem_port::error`] (`KemDisposition::PreEffectFailure` when a move-only single-use wrapper commit or scope transition fails prior to output emission);
//!   - `OutputProductEncoding { operation: KemOperation, slot: KemOutputSlot }` over [`kem_port::declaration`] (`KemDisposition::PreEffectFailure` when output product framing fails prior to output emission);
//!   - `EntropyOutputWidth { member: EntropyIdentifier, expected_bytes: usize, actual_bytes: usize }` over [`entropy_port::declaration`] (`KemDisposition::PreEffectFailure` when an inner `entropy-port` draw view returns a byte width outside the requested Category 5 draw length);
//!   - `HashingOutputForm { member: HashingIdentifier, expected_operation: HashingOperationKind, expected_bytes: usize, actual_bytes: usize }` over [`hashing_port::declaration`] (`KemDisposition::PreEffectFailure` when an inner `hashing-port` call returns an output variant or byte width disagreeing with the requested `DigestBytes64` or `ExpandXof` operation);
//!   - `KdfOutputForm { member: KdfIdentifier, operation_mode: KdfOperationMode, domain_profile: KdfDomainProfile, expected_bytes: usize, actual_bytes: usize }` over [`kdf_port::declaration`] (`KemDisposition::PreEffectFailure` when an inner `kdf-port` call returns a derived output product or byte width disagreeing with Category 5 `KMAC256` derivation);
//!   - `AlgebraicInvariant { operation: KemOperation, reason: C12MpCat5AlgebraicReason }` over [`kem_port::declaration`] (delegating `kem_disposition` to `reason.kem_disposition()` across `[MP12]` trapdoor setup, Gaussian preimage issuance, `I_nu` `a_head` reconstruction, `R09` 1D integer coset `reissue`, and `SHAKE256` `FO` `0`-byte `checkCapsule` verification).
//! - Named trait-object source and two-arm consuming extraction aliases, closed move-only failure origin, and uniquely owned member error:
//!   - Named signature aliases `C12MpCat5StdErrorSource<'a>` (`&'a (dyn std::error::Error + 'static)`), `C12MpCat5ExtractEntropyErrorReturn` (`Result<EntropyError, C12MpCat5Error>`), `C12MpCat5ExtractHashingErrorReturn` (`Result<HashingError, C12MpCat5Error>`), and `C12MpCat5ExtractKdfErrorReturn` (`Result<KdfError, C12MpCat5Error>`) keeping every method and trait signature free of inline trait-object or `Result` compositions.
//!   - Closed move-only failure origin `C12MpCat5ErrorOrigin` (omitting `Clone` and `Copy` because `EntropyError`, `HashingError`, and `KdfError` enforce unique ownership without `Clone`, `Arc`, or `Rc`; deriving `Debug`, `PartialEq`, `Eq`; implementing `Display`, `Send + Sync + 'static`, and `From` for each of its nine carried types):
//!     - Inner family-call arms (`CR-08`): `Entropy(EntropyError)` over [`entropy_port::error`], `Hashing(HashingError)` over [`hashing_port::error`], and `Kdf(KdfError)` over [`kdf_port::error`].
//!     - Member, family, and inner-product declaration arms: `Declaration(C12MpCat5DeclarationError)` over [`crate::declaration`], `KemDeclaration(KemDeclarationError)` over [`kem_port::declaration`], `EntropyDeclaration(EntropyDeclarationError)` over [`entropy_port::declaration`], `HashingDeclaration(HashingDeclarationError)` over [`hashing_port::declaration`], and `KdfDeclaration(KdfDeclarationError)` over [`kdf_port::declaration`].
//!     - Concrete refusal arm: `Refusal(C12MpCat5RefusalDetail)`.
//!     - Exposes `const fn kind(&self) -> C12MpCat5ErrorKind`, `const fn inner_family(&self) -> Option<C12MpCat5InnerFamily>`, and `fn kem_disposition(&self) -> KemDisposition` (projecting `EntropyDisposition`, `HashingDisposition`, and `KdfDisposition` 1-to-1 onto `KemDisposition`, mapping all five declaration/product-framing arms to `KemDisposition::PreEffectFailure`, and delegating `Refusal(detail)` to `detail.kem_disposition()`).
//!   - Constructor parameter struct `C12MpCat5ErrorConstructorParams` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub origin: C12MpCat5ErrorOrigin }`) and uniquely owned secret-safe thread-safe member error `C12MpCat5Error` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding private `origin: C12MpCat5ErrorOrigin` with zero `Arc`/`Rc` handles and zero raw secret bytes):
//!     - Constructed via total `fn new(params: C12MpCat5ErrorConstructorParams) -> Self` (paired with `From<C12MpCat5ErrorConstructorParams>`, `From<C12MpCat5ErrorOrigin>`, `From<EntropyError>`, `From<HashingError>`, `From<KdfError>`, `From<C12MpCat5DeclarationError>`, `From<KemDeclarationError>`, `From<EntropyDeclarationError>`, `From<HashingDeclarationError>`, `From<KdfDeclarationError>`, and `From<C12MpCat5RefusalDetail>`).
//!       Rationale: `C12MpCat5ErrorOrigin` encodes every valid Category 5 `C12-MP` failure arm as a closed sum of validated upstream errors and closed refusal descriptors with zero illegal field combinations, and `EntropyError`, `HashingError`, `KdfError`, and all five declaration errors implement `PartialEq` and `Eq` across all build configurations without exposing secret comparison oracles; `C12MpCat5Error::new` is therefore total (`-> Self`) under workspace `unwrap_used`/`expect_used`/`panic` denials while keeping `C12MpCat5Error`'s representation private and deriving `PartialEq` and `Eq` across all feature sets.
//!     - Member, origin, kind, inner-family, and disposition projections: `const fn member_identifier(&self) -> KemIdentifier` (returning `C12_MP_CAT5_DECLARATION_MEMBER`, `KemIdentifier::C12MpCat5`), `const fn origin(&self) -> &C12MpCat5ErrorOrigin`, `const fn kind(&self) -> C12MpCat5ErrorKind`, `const fn inner_family(&self) -> Option<C12MpCat5InnerFamily>`, and `fn kem_disposition(&self) -> KemDisposition`.
//!     - Typed inner-error and refusal-detail reference accessors: `const fn entropy_error(&self) -> Option<&EntropyError>`, `const fn hashing_error(&self) -> Option<&HashingError>`, `const fn kdf_error(&self) -> Option<&KdfError>`, `const fn declaration_error(&self) -> Option<&C12MpCat5DeclarationError>`, `const fn kem_declaration_error(&self) -> Option<&KemDeclarationError>`, `const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError>`, `const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError>`, `const fn kdf_declaration_error(&self) -> Option<&KdfDeclarationError>`, and `const fn refusal_detail(&self) -> Option<C12MpCat5RefusalDetail>`.
//!     - Consuming decomposition and two-arm inner family error extraction: `into_origin(self) -> C12MpCat5ErrorOrigin`, `try_into_entropy_error(self) -> C12MpCat5ExtractEntropyErrorReturn`, `try_into_hashing_error(self) -> C12MpCat5ExtractHashingErrorReturn`, and `try_into_kdf_error(self) -> C12MpCat5ExtractKdfErrorReturn` (returning `Err(self)` unconsumed by move on variant mismatch so move-only inner family errors and any single-use wrappers inside `HashingError` or `KdfError` are never dropped on a mismatched probe).
//!     - Family-port `KemError` lifting and reference downcasting over [`kem_port::error`]: `into_kem_error(self, unconsumed_single_use: Option<KemUnconsumedInput>) -> KemError` and `recover_from_kem_error(kem_error: &KemError) -> Option<&Self>`.
//!       Rationale: `From<C12MpCat5Error> for KemError` is deliberately omitted so `?` inside `issue`, `reissue`, or `decapsulate` can never implicitly default `unconsumed_single_use` to `None` and drop a caller's move-only single-use input; when `unconsumed_single_use` is `Some(unconsumed)` alongside a synthetic post-custody inner `SettledPostEffectFailure` or `AmbiguousInFlightFailure` disposition, `into_kem_error` lifts through `KemError::from_pre_effect_member(self, Some(unconsumed))` because `KemIdentifier::C12MpCat5` declares `KemEffectPosture::PureInProcessZeroIrreversibleEffects` and never transfers single-use custody to a durable store, preserving single-use move recovery while keeping the exact inner disposition recoverable on `&C12MpCat5Error`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders: `C12MpCat5ErrorConstructorParamsOverrides` (`#[derive(Default)]`, `{ pub origin: Option<C12MpCat5ErrorOrigin> }`), `build_c12_mp_cat5_error_constructor_params(overrides: C12MpCat5ErrorConstructorParamsOverrides) -> C12MpCat5ErrorConstructorParams`, and `build_c12_mp_cat5_error(overrides: C12MpCat5ErrorConstructorParamsOverrides) -> C12MpCat5Error` (constructing a real `C12MpCat5Error` via `C12MpCat5Error::new`).
//!
//! Branches (`C12MpCat5ErrorKind::name`, `C12MpCat5RefusalKind::name`, `C12MpCat5AlgebraicReason::name`, and `std::fmt::Display` on those closed identifiers):
//! - `BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `C12MpCat5ErrorKind`, `C12MpCat5RefusalKind`, or `C12MpCat5AlgebraicReason` is queried via `name(self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `std::fmt::Display::fmt` writes `self.name()` directly to the formatter without allocating or invoking `Debug`.
//!   Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_str`.
//!   Outcome: `name(self)` returns the variant's distinct `&'static str` spelling and `fmt` returns `std::fmt::Result`.
//!
//! Branches (`C12MpCat5ErrorKind::inner_family`, `C12MpCat5RefusalKind::inner_family`):
//! - `BRANCH-CLASSIFICATION-INNER-FAMILY-MATCH`:
//!   Condition: `self` is `C12MpCat5ErrorKind::Entropy | EntropyDeclaration`, `Hashing | HashingDeclaration`, or `Kdf | KdfDeclaration`, or `C12MpCat5RefusalKind::EntropyOutputWidth`, `HashingOutputForm`, or `KdfOutputForm`.
//!   Decision: exhaustive `match` maps the entropy, hashing, or KDF classification onto `C12MpCat5InnerFamily::Entropy`, `C12MpCat5InnerFamily::Hashing`, or `C12MpCat5InnerFamily::Kdf` from [`crate::declaration`], carrying zero pairing or hash-to-scalar collaborator variant (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Some(C12MpCat5InnerFamily::Entropy)`, `Some(C12MpCat5InnerFamily::Hashing)`, or `Some(C12MpCat5InnerFamily::Kdf)`.
//! - `BRANCH-CLASSIFICATION-INNER-FAMILY-NONE`:
//!   Condition: `self` is `C12MpCat5ErrorKind::Declaration | KemDeclaration | Refusal` or `C12MpCat5RefusalKind::InputProductReceipt | CrossSlotBinding | SingleUseCustody | OutputProductEncoding | AlgebraicInvariant`.
//!   Decision: exhaustive `match` reports that the classification originates in `concrete-kem-c12-mp-cat5` or `kem-port` rather than an inner collaborator family.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`C12MpCat5AlgebraicReason::kem_disposition`):
//! - `BRANCH-ALGEBRAIC-REASON-VALUE-REFUSAL`:
//!   Condition: `self` is `C12MpCat5AlgebraicReason::ParameterSetGeometry`, `IssuanceTrapdoorGeometry`, `CredentialHeadReconstruction`, `CosetInvariantMismatch`, `FoDerandomizedNoiseBounds`, or `FoCapsuleReencryptionMismatch`.
//!   Decision: exhaustive `match` classifies decoded parameter-set, trapdoor, compact `e_{rest}` `a_head` reconstruction, `R09` integer coset invariant, `SHAKE256` `FO` derandomized noise-box, and `0`-byte `checkCapsule` re-encryption failures as payload value refusals with zero irreversible effect performed.
//!   Dependency: none.
//!   Outcome: returns `KemDisposition::ValueRefusal`.
//! - `BRANCH-ALGEBRAIC-REASON-PRE-EFFECT-FAILURE`:
//!   Condition: `self` is `C12MpCat5AlgebraicReason::TrapdoorGeneration`, `PreimageGaussianSampling`, or `CosetReissueSampling`.
//!   Decision: exhaustive `match` classifies pre-output `[MP12]` trapdoor generation, discrete Gaussian preimage sampling, and 1D integer Gaussian coset resampling failures as pre-effect failures before output emission.
//!   Dependency: none.
//!   Outcome: returns `KemDisposition::PreEffectFailure`.
//!
//! Branches (`C12MpCat5RefusalDetail::kind`, `C12MpCat5RefusalDetail::inner_family`, `C12MpCat5RefusalDetail::operation`, `C12MpCat5RefusalDetail::kem_disposition`, `C12MpCat5RefusalDetail::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-INNER-FAMILY`:
//!   Condition: any closed `C12MpCat5RefusalDetail` variant is queried via `kind(self)` or `inner_family(self)`.
//!   Decision: exhaustive `match` maps each variant to its `C12MpCat5RefusalKind` and delegates `inner_family(self)` to `self.kind().inner_family()`.
//!   Dependency: `C12MpCat5RefusalKind::inner_family`.
//!   Outcome: returns the matching `C12MpCat5RefusalKind` or `Option<C12MpCat5InnerFamily>`.
//! - `BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT`:
//!   Condition: `operation(self)` is called on `InputProductReceipt`, `CrossSlotBinding`, `SingleUseCustody`, `OutputProductEncoding`, or `AlgebraicInvariant`.
//!   Decision: exhaustive `match` extracts the `KemOperation` carried by the operation-scoped refusal detail.
//!   Dependency: none.
//!   Outcome: returns `Some(operation)`.
//! - `BRANCH-REFUSAL-DETAIL-OPERATION-NONE`:
//!   Condition: `operation(self)` is called on `EntropyOutputWidth`, `HashingOutputForm`, or `KdfOutputForm`.
//!   Decision: exhaustive `match` identifies an inner-collaborator output-form refusal independent of a single `KemOperation` slot envelope.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-VALUE-REFUSAL`:
//!   Condition: `kem_disposition(self)` is called on `InputProductReceipt`, `CrossSlotBinding`, or `AlgebraicInvariant { reason, .. }` where `reason.kem_disposition()` is `KemDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` classifies input-product receipt, cross-slot binding, and payload-invalid algebraic/Fujisaki–Okamoto failures as `KemDisposition::ValueRefusal`, delegating `AlgebraicInvariant` to `C12MpCat5AlgebraicReason::kem_disposition`.
//!   Dependency: `C12MpCat5AlgebraicReason::kem_disposition`.
//!   Outcome: returns `KemDisposition::ValueRefusal`.
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT`:
//!   Condition: `kem_disposition(self)` is called on `SingleUseCustody`, `OutputProductEncoding`, `EntropyOutputWidth`, `HashingOutputForm`, `KdfOutputForm`, or `AlgebraicInvariant { reason, .. }` where `reason.kem_disposition()` is `KemDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-output single-use custody, output framing, inner-collaborator output-form mismatch, and pre-output trapdoor/Gaussian sampling failures as `KemDisposition::PreEffectFailure`.
//!   Dependency: `C12MpCat5AlgebraicReason::kem_disposition`.
//!   Outcome: returns `KemDisposition::PreEffectFailure`.
//! - `BRANCH-REFUSAL-DETAIL-SECRET-FREE-DISPLAY`:
//!   Condition: any `C12MpCat5RefusalDetail` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic summary strictly from `self.kind().name()`, canonical identifier `.name()` spellings (`KemOperation::name`, `KemInputSlot::name`, `KemCrossSlotRelation::name`, `KemOutputSlot::name` from [`kem_port::declaration`]; `KemSingleUseProductKind::name` from [`kem_port::error`]; `EntropyIdentifier::name` from [`entropy_port::declaration`]; `HashingIdentifier::name` and `HashingOperationKind::name` from [`hashing_port::declaration`]; `KdfIdentifier::name`, `KdfOperationMode::name`, and `KdfDomainProfile::name` from [`kdf_port::declaration`]; `C12MpCat5AlgebraicReason::name`), and non-secret `usize` byte lengths, omitting `Debug` output and raw secret bytes.
//!   Dependency: closed identifier `name` methods across [`kem_port::declaration`], [`kem_port::error`], [`entropy_port::declaration`], [`hashing_port::declaration`], and [`kdf_port::declaration`], `C12MpCat5RefusalKind::name`, `C12MpCat5AlgebraicReason::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`C12MpCat5ErrorOrigin::kind`, `C12MpCat5ErrorOrigin::inner_family`, `C12MpCat5ErrorOrigin::kem_disposition`, `C12MpCat5ErrorOrigin::fmt` for `std::fmt::Display`, and `From` into `C12MpCat5ErrorOrigin`):
//! - `BRANCH-ORIGIN-WRAP-INNER-FAMILY-ERRORS`:
//!   Condition: `EntropyError`, `HashingError`, or `KdfError` is converted into `C12MpCat5ErrorOrigin` via `From` and inspected via `kind(&self)`, `inner_family(&self)`, or `kem_disposition(&self)`.
//!   Decision: moves the inner family error unchanged into `C12MpCat5ErrorOrigin::Entropy`, `Hashing`, or `Kdf` without cloning or `Arc`/`Rc` wrapping (`CR-08`), projects `C12MpCat5ErrorKind::Entropy`, `Hashing`, or `Kdf` and `Some(C12MpCat5InnerFamily::Entropy | Hashing | Kdf)`, and maps `EntropyError::disposition`, `HashingError::disposition`, or `KdfError::disposition` exhaustively onto the matching `KemDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`], `HashingError::disposition` from [`hashing_port::error`], `KdfError::disposition` from [`kdf_port::error`], and `C12MpCat5ErrorKind::inner_family`.
//!   Outcome: returns `C12MpCat5ErrorOrigin`, its `C12MpCat5ErrorKind`, `Some(C12MpCat5InnerFamily)`, and the 1-to-1 mapped `KemDisposition`.
//! - `BRANCH-ORIGIN-WRAP-DECLARATION-AND-FRAMING-ERRORS`:
//!   Condition: `C12MpCat5DeclarationError`, `KemDeclarationError`, `EntropyDeclarationError`, `HashingDeclarationError`, or `KdfDeclarationError` is converted into `C12MpCat5ErrorOrigin` via `From` and inspected via `kind(&self)`, `inner_family(&self)`, or `kem_disposition(&self)`.
//!   Decision: moves the declaration or inner-product framing error unchanged into `Declaration`, `KemDeclaration`, `EntropyDeclaration`, `HashingDeclaration`, or `KdfDeclaration`, delegates `inner_family(&self)` to `self.kind().inner_family()`, and classifies `kem_disposition(&self)` as `KemDisposition::PreEffectFailure`.
//!   Dependency: `C12MpCat5ErrorKind::inner_family`.
//!   Outcome: returns `C12MpCat5ErrorOrigin`, its matching `C12MpCat5ErrorKind`, `Option<C12MpCat5InnerFamily>`, and `KemDisposition::PreEffectFailure`.
//! - `BRANCH-ORIGIN-WRAP-CONCRETE-REFUSAL-DETAIL`:
//!   Condition: `C12MpCat5RefusalDetail` is converted into `C12MpCat5ErrorOrigin::Refusal(detail)` via `From` and inspected via `kind(&self)`, `inner_family(&self)`, or `kem_disposition(&self)`.
//!   Decision: wraps `detail` in `C12MpCat5ErrorOrigin::Refusal`, reports `C12MpCat5ErrorKind::Refusal`, and delegates `inner_family(&self)` and `kem_disposition(&self)` to `detail.inner_family()` and `detail.kem_disposition()`.
//!   Dependency: `C12MpCat5RefusalDetail::inner_family` and `C12MpCat5RefusalDetail::kem_disposition`.
//!   Outcome: returns `C12MpCat5ErrorOrigin::Refusal(detail)`, `C12MpCat5ErrorKind::Refusal`, `detail.inner_family()`, and `detail.kem_disposition()`.
//! - `BRANCH-ORIGIN-SECRET-FREE-DISPLAY`:
//!   Condition: any `C12MpCat5ErrorOrigin` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates formatting directly to the carried error's or `C12MpCat5RefusalDetail`'s secret-free `std::fmt::Display` implementation, preserving form-descriptor-only rendering of any single-use wrappers held inside `HashingError` or `KdfError`.
//!   Dependency: `std::fmt::Display::fmt` across [`entropy_port::error`], [`hashing_port::error`], [`kdf_port::error`], [`crate::declaration`], [`kem_port::declaration`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`kdf_port::declaration`], and `C12MpCat5RefusalDetail`.
//!   Outcome: writes the underlying secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`C12MpCat5Error::new`, `From` into `C12MpCat5Error`, `C12MpCat5Error::member_identifier`, `C12MpCat5Error::origin`, `C12MpCat5Error::kind`, `C12MpCat5Error::inner_family`, `C12MpCat5Error::kem_disposition`, and typed reference accessors):
//! - `BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA`:
//!   Condition: `C12MpCat5Error` is constructed via `C12MpCat5Error::new(params)` or `From` (`C12MpCat5ErrorConstructorParams`, `C12MpCat5ErrorOrigin`, `EntropyError`, `HashingError`, `KdfError`, `C12MpCat5DeclarationError`, `KemDeclarationError`, `EntropyDeclarationError`, `HashingDeclarationError`, `KdfDeclarationError`, or `C12MpCat5RefusalDetail`) and queried via `member_identifier`, `origin`, `kind`, `inner_family`, or `kem_disposition`.
//!   Decision: moves `origin` into private `C12MpCat5Error` custody without runtime checks or unwraps, returns `C12_MP_CAT5_DECLARATION_MEMBER` (`KemIdentifier::C12MpCat5`) from `member_identifier`, borrows `&self.origin` on `origin`, and delegates `kind`, `inner_family`, and `kem_disposition` to `self.origin`.
//!   Dependency: `C12_MP_CAT5_DECLARATION_MEMBER` from [`crate::declaration`] and `C12MpCat5ErrorOrigin::{kind, inner_family, kem_disposition}`.
//!   Outcome: returns `C12MpCat5Error`, `KemIdentifier::C12MpCat5`, `&C12MpCat5ErrorOrigin`, `C12MpCat5ErrorKind`, `Option<C12MpCat5InnerFamily>`, or `KemDisposition`.
//! - `BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH`:
//!   Condition: `entropy_error`, `hashing_error`, `kdf_error`, `declaration_error`, `kem_declaration_error`, `entropy_declaration_error`, `hashing_declaration_error`, `kdf_declaration_error`, or `refusal_detail` is called on a `C12MpCat5Error` whose `origin` matches that accessor's arm.
//!   Decision: exhaustive `match` borrows the carried error in place (or copies `C12MpCat5RefusalDetail` on `refusal_detail`) so callers naming `C12MpCat5Error` inspect the preserved inner error or refusal detail with full type fidelity (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Some(&inner)` for the eight wrapped error accessors or `Some(detail)` for `refusal_detail`.
//! - `BRANCH-ERROR-INSPECT-TYPED-ARM-MISMATCH`:
//!   Condition: any of the nine typed arm accessors on `C12MpCat5Error` is called when `self.origin` holds a different arm.
//!   Decision: exhaustive `match` rejects mismatched arm projections without altering `self`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`C12MpCat5Error::into_origin`, `C12MpCat5Error::try_into_entropy_error`, `C12MpCat5Error::try_into_hashing_error`, `C12MpCat5Error::try_into_kdf_error`):
//! - `BRANCH-ERROR-EXTRACT-INNER-FAMILY-MATCH`:
//!   Condition: `into_origin(self)` is called on any `C12MpCat5Error`, or `try_into_entropy_error(self)`, `try_into_hashing_error(self)`, or `try_into_kdf_error(self)` is called when `self.origin` holds the matching `Entropy`, `Hashing`, or `Kdf` variant.
//!   Decision: consumes `self` by value and moves `self.origin` (on `into_origin`) or the preserved `EntropyError`, `HashingError`, or `KdfError` unchanged out of `self.origin` (`CR-08`), preserving any unconsumed single-use wrappers held inside `HashingError` or `KdfError`.
//!   Dependency: none.
//!   Outcome: returns `C12MpCat5ErrorOrigin` or `Ok(inner)` transferring unique ownership by move.
//! - `BRANCH-ERROR-EXTRACT-INNER-FAMILY-MISMATCH-PRESERVES-ERROR`:
//!   Condition: `try_into_entropy_error(self)`, `try_into_hashing_error(self)`, or `try_into_kdf_error(self)` is called when `self.origin` holds a different variant.
//!   Decision: exhaustive `match` refuses extraction and reconstructs `Err(Self { origin })` by move without dropping `self` or any move-only inner error.
//!   Dependency: none.
//!   Outcome: returns `Err(self)` carrying the original `C12MpCat5Error` unchanged.
//!
//! Branches (`C12MpCat5Error::into_kem_error`, `C12MpCat5Error::recover_from_kem_error`):
//! - `BRANCH-ERROR-INTO-KEM-ERROR-VALUE-REFUSAL`:
//!   Condition: `into_kem_error(self, unconsumed_single_use)` is called when `self.kem_disposition()` is `KemDisposition::ValueRefusal`.
//!   Decision: boxes `self` unchanged as a uniquely owned opaque member source via `KemError::from_value_refusal_member` from [`kem_port::error`] and moves `unconsumed_single_use` into the returned `KemError::ValueRefusal`.
//!   Dependency: `C12MpCat5Error::kem_disposition` and `KemError::from_value_refusal_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `disposition() == KemDisposition::ValueRefusal`, `self` recoverable by reference, and `unconsumed_single_use` preserved by move.
//! - `BRANCH-ERROR-INTO-KEM-ERROR-PRE-EFFECT`:
//!   Condition: `into_kem_error(self, unconsumed_single_use)` is called when `self.kem_disposition()` is `KemDisposition::PreEffectFailure`.
//!   Decision: boxes `self` unchanged via `KemError::from_pre_effect_member` from [`kem_port::error`] and moves `unconsumed_single_use` into the returned `KemError::PreEffectFailure`.
//!   Dependency: `C12MpCat5Error::kem_disposition` and `KemError::from_pre_effect_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `disposition() == KemDisposition::PreEffectFailure`, `self` recoverable by reference, and `unconsumed_single_use` preserved by move.
//! - `BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-WITHOUT-SINGLE-USE`:
//!   Condition: `into_kem_error(self, None)` is called when `self.kem_disposition()` is `KemDisposition::SettledPostEffectFailure` or `KemDisposition::AmbiguousInFlightFailure`.
//!   Decision: boxes `self` unchanged via `KemError::from_settled_post_effect_member` or `KemError::from_ambiguous_in_flight_member` from [`kem_port::error`], preserving the inner collaborator's post-custody disposition when no unconsumed single-use wrapper is held.
//!   Dependency: `C12MpCat5Error::kem_disposition`, `KemError::from_settled_post_effect_member`, and `KemError::from_ambiguous_in_flight_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `SettledPostEffectFailure` or `AmbiguousInFlightFailure` and `has_unconsumed_single_use() == false`.
//! - `BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-PRESERVING-SINGLE-USE`:
//!   Condition: `into_kem_error(self, Some(unconsumed))` is called when `self.kem_disposition()` is `KemDisposition::SettledPostEffectFailure` or `KemDisposition::AmbiguousInFlightFailure`.
//!   Decision: routes through `KemError::from_pre_effect_member(self, Some(unconsumed))` so a zero-irreversible-effect `KemIdentifier::C12MpCat5` call never drops a caller's unconsumed `KemUnconsumedInput`, while preserving `self` and its inner post-custody disposition intact inside `KemErrorCause::MemberSource`.
//!   Dependency: `C12MpCat5Error::kem_disposition` and `KemError::from_pre_effect_member` from [`kem_port::error`].
//!   Outcome: returns `KemError` with `disposition() == KemDisposition::PreEffectFailure`, `Some(unconsumed)` preserved by move, and `&C12MpCat5Error` recoverable by reference.
//! - `BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH`:
//!   Condition: `C12MpCat5Error::recover_from_kem_error(kem_error)` is called on a `KemError` whose `KemErrorCause::MemberSource` boxes a `C12MpCat5Error`.
//!   Decision: downcasts the borrowed opaque member source by reference via `KemError::downcast_member_source_ref::<C12MpCat5Error>` from [`kem_port::error`].
//!   Dependency: `KemError::downcast_member_source_ref` from [`kem_port::error`].
//!   Outcome: returns `Some(&C12MpCat5Error)`.
//! - `BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MISMATCH-OR-REFUSAL`:
//!   Condition: `C12MpCat5Error::recover_from_kem_error(kem_error)` is called on a `KemError` carrying `KemErrorCause::RefusalDetail(_)` or a foreign concrete's member error.
//!   Decision: reference downcast fails closed without altering `kem_error`.
//!   Dependency: `KemError::downcast_member_source_ref` from [`kem_port::error`].
//!   Outcome: returns `None`.
//!
//! Branches (`C12MpCat5Error::fmt` for `std::fmt::Display`, `C12MpCat5Error::source` for `std::error::Error`, and `PartialEq::eq` across `C12MpCat5Error`, `C12MpCat5ErrorConstructorParams`, and `C12MpCat5ErrorOrigin`):
//! - `BRANCH-ERROR-SECRET-FREE-DISPLAY`:
//!   Condition: `C12MpCat5Error` is formatted through `std::fmt::Display`.
//!   Decision: writes `"<member>: <kind>: <origin>"` from `self.member_identifier().name()` (`"c12_mp_cat5"`), `self.kind().name()`, and `C12MpCat5ErrorOrigin::fmt` without invoking `Debug` on identifiers or exposing raw secret bytes.
//!   Dependency: `KemIdentifier::name` from [`kem_port::declaration`], `C12MpCat5Error::member_identifier`, `C12MpCat5Error::kind`, `C12MpCat5ErrorKind::name`, `C12MpCat5ErrorOrigin::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-WRAPPED`:
//!   Condition: `std::error::Error::source` is called on a `C12MpCat5Error` whose `origin` is `Entropy`, `Hashing`, `Kdf`, `Declaration`, `KemDeclaration`, `EntropyDeclaration`, `HashingDeclaration`, or `KdfDeclaration`.
//!   Decision: exhaustive `match` borrows the carried error as `Option<C12MpCat5StdErrorSource<'_>>` via implicit unsized coercion with zero `as` casts for standard error-chain traversal and downcasting (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE`:
//!   Condition: `std::error::Error::source` is called on a `C12MpCat5Error` whose `origin` is `C12MpCat5ErrorOrigin::Refusal(_)`.
//!   Decision: reports no lower `std::error::Error` source on a Category 5 `C12-MP` refusal detail originating directly in `concrete-kem-c12-mp-cat5`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-EQUALITY`:
//!   Condition: `PartialEq::eq` compares two `C12MpCat5Error`, `C12MpCat5ErrorConstructorParams`, or `C12MpCat5ErrorOrigin` values across any build configuration.
//!   Decision: derived `PartialEq` compares variant discriminants and carried values (`EntropyError::eq`, `HashingError::eq`, `KdfError::eq`, declaration error equality, or `C12MpCat5RefusalDetail::eq`).
//!   Dependency: `PartialEq::eq` across [`entropy_port::error`], [`hashing_port::error`], [`kdf_port::error`], [`crate::declaration`], [`kem_port::declaration`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`kdf_port::declaration`], and `C12MpCat5RefusalDetail`.
//!   Outcome: returns `true` when both values hold the same arm with equal payloads and `false` otherwise.
//!
//! Branches (canonical closed-set ordering across `C12MpCat5ErrorKind`, `C12MpCat5RefusalKind`, `C12MpCat5AlgebraicReason`, and `C12MpCat5RefusalDetail`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set values of `C12MpCat5ErrorKind`, `C12MpCat5RefusalKind`, `C12MpCat5AlgebraicReason`, or `C12MpCat5RefusalDetail` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `C12MpCat5ErrorKind::ALL`, `C12MpCat5RefusalKind::ALL`, and `C12MpCat5AlgebraicReason::ALL` strictly in ascending declaration order, and orders `C12MpCat5RefusalDetail` strictly by declared variant discriminant then carried field order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending, `BTreeSet` iteration matching `ALL`, and parameterized `C12MpCat5RefusalDetail` variants strictly ascending across declared variants and differing carried fields.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod origin_and_error;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_accessors_and_extraction;
#[cfg(test)]
mod test_kem_lifting;
#[cfg(test)]
mod test_origin_and_error;

use kem_port::declaration::KemOperation;
use kem_port::error::KemDisposition;

use crate::declaration::C12MpCat5InnerFamily;

pub use self::interface::{
    C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5ErrorConstructorParams, C12MpCat5ErrorKind,
    C12MpCat5ErrorOrigin, C12MpCat5ExtractEntropyErrorReturn, C12MpCat5ExtractHashingErrorReturn,
    C12MpCat5ExtractKdfErrorReturn, C12MpCat5RefusalDetail, C12MpCat5RefusalKind,
    C12MpCat5StdErrorSource,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    C12MpCat5ErrorConstructorParamsOverrides, build_c12_mp_cat5_error,
    build_c12_mp_cat5_error_constructor_params,
};

impl C12MpCat5ErrorKind {
    /// Complete ordered array of all nine closed [`C12MpCat5ErrorKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::Entropy,
        Self::Hashing,
        Self::Kdf,
        Self::Declaration,
        Self::KemDeclaration,
        Self::EntropyDeclaration,
        Self::HashingDeclaration,
        Self::KdfDeclaration,
        Self::Refusal,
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
            Self::EntropyDeclaration => "entropy_declaration",
            Self::HashingDeclaration => "hashing_declaration",
            Self::KdfDeclaration => "kdf_declaration",
            Self::Refusal => "refusal",
        }
    }

    /// Projects the inner collaborator family (`Entropy`, `Hashing`, or `Kdf`) when this error kind originates in an inner port, or `None` otherwise (`CR-08`).
    #[must_use]
    pub const fn inner_family(self) -> Option<C12MpCat5InnerFamily> {
        match self {
            Self::Entropy | Self::EntropyDeclaration => Some(C12MpCat5InnerFamily::Entropy),
            Self::Hashing | Self::HashingDeclaration => Some(C12MpCat5InnerFamily::Hashing),
            Self::Kdf | Self::KdfDeclaration => Some(C12MpCat5InnerFamily::Kdf),
            Self::Declaration | Self::KemDeclaration | Self::Refusal => None,
        }
    }
}

impl std::fmt::Display for C12MpCat5ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl C12MpCat5RefusalKind {
    /// Complete ordered array of all eight closed [`C12MpCat5RefusalKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::InputProductReceipt,
        Self::CrossSlotBinding,
        Self::SingleUseCustody,
        Self::OutputProductEncoding,
        Self::EntropyOutputWidth,
        Self::HashingOutputForm,
        Self::KdfOutputForm,
        Self::AlgebraicInvariant,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InputProductReceipt => "input_product_receipt",
            Self::CrossSlotBinding => "cross_slot_binding",
            Self::SingleUseCustody => "single_use_custody",
            Self::OutputProductEncoding => "output_product_encoding",
            Self::EntropyOutputWidth => "entropy_output_width",
            Self::HashingOutputForm => "hashing_output_form",
            Self::KdfOutputForm => "kdf_output_form",
            Self::AlgebraicInvariant => "algebraic_invariant",
        }
    }

    /// Projects the inner collaborator family (`Entropy`, `Hashing`, or `Kdf`) for collaborator output-form refusals, or `None` for KEM-local refusals (`CR-08`).
    #[must_use]
    pub const fn inner_family(self) -> Option<C12MpCat5InnerFamily> {
        match self {
            Self::EntropyOutputWidth => Some(C12MpCat5InnerFamily::Entropy),
            Self::HashingOutputForm => Some(C12MpCat5InnerFamily::Hashing),
            Self::KdfOutputForm => Some(C12MpCat5InnerFamily::Kdf),
            Self::InputProductReceipt
            | Self::CrossSlotBinding
            | Self::SingleUseCustody
            | Self::OutputProductEncoding
            | Self::AlgebraicInvariant => None,
        }
    }
}

impl std::fmt::Display for C12MpCat5RefusalKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl C12MpCat5AlgebraicReason {
    /// Complete ordered array of all nine closed [`C12MpCat5AlgebraicReason`] variants in ascending `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::TrapdoorGeneration,
        Self::ParameterSetGeometry,
        Self::IssuanceTrapdoorGeometry,
        Self::PreimageGaussianSampling,
        Self::CredentialHeadReconstruction,
        Self::CosetReissueSampling,
        Self::CosetInvariantMismatch,
        Self::FoDerandomizedNoiseBounds,
        Self::FoCapsuleReencryptionMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this algebraic refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TrapdoorGeneration => "trapdoor_generation",
            Self::ParameterSetGeometry => "parameter_set_geometry",
            Self::IssuanceTrapdoorGeometry => "issuance_trapdoor_geometry",
            Self::PreimageGaussianSampling => "preimage_gaussian_sampling",
            Self::CredentialHeadReconstruction => "credential_head_reconstruction",
            Self::CosetReissueSampling => "coset_reissue_sampling",
            Self::CosetInvariantMismatch => "coset_invariant_mismatch",
            Self::FoDerandomizedNoiseBounds => "fo_derandomized_noise_bounds",
            Self::FoCapsuleReencryptionMismatch => "fo_capsule_reencryption_mismatch",
        }
    }

    /// Maps this algebraic or Fujisaki–Okamoto refusal reason onto its concrete-independent [`KemDisposition`].
    #[must_use]
    pub const fn kem_disposition(self) -> KemDisposition {
        match self {
            Self::TrapdoorGeneration
            | Self::PreimageGaussianSampling
            | Self::CosetReissueSampling => KemDisposition::PreEffectFailure,
            Self::ParameterSetGeometry
            | Self::IssuanceTrapdoorGeometry
            | Self::CredentialHeadReconstruction
            | Self::CosetInvariantMismatch
            | Self::FoDerandomizedNoiseBounds
            | Self::FoCapsuleReencryptionMismatch => KemDisposition::ValueRefusal,
        }
    }
}

impl std::fmt::Display for C12MpCat5AlgebraicReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl C12MpCat5RefusalDetail {
    /// Projects the closed [`C12MpCat5RefusalKind`] classifier for this refusal detail.
    #[must_use]
    pub const fn kind(self) -> C12MpCat5RefusalKind {
        match self {
            Self::InputProductReceipt { .. } => C12MpCat5RefusalKind::InputProductReceipt,
            Self::CrossSlotBinding { .. } => C12MpCat5RefusalKind::CrossSlotBinding,
            Self::SingleUseCustody { .. } => C12MpCat5RefusalKind::SingleUseCustody,
            Self::OutputProductEncoding { .. } => C12MpCat5RefusalKind::OutputProductEncoding,
            Self::EntropyOutputWidth { .. } => C12MpCat5RefusalKind::EntropyOutputWidth,
            Self::HashingOutputForm { .. } => C12MpCat5RefusalKind::HashingOutputForm,
            Self::KdfOutputForm { .. } => C12MpCat5RefusalKind::KdfOutputForm,
            Self::AlgebraicInvariant { .. } => C12MpCat5RefusalKind::AlgebraicInvariant,
        }
    }

    /// Projects the originating inner collaborator family (`Entropy`, `Hashing`, or `Kdf`), or `None` for KEM-local refusals.
    #[must_use]
    pub const fn inner_family(self) -> Option<C12MpCat5InnerFamily> {
        self.kind().inner_family()
    }

    /// Projects the target [`KemOperation`] on operation-scoped refusal details, or `None` on inner-collaborator output-form refusals.
    #[must_use]
    pub const fn operation(self) -> Option<KemOperation> {
        match self {
            Self::InputProductReceipt { operation, .. }
            | Self::CrossSlotBinding { operation, .. }
            | Self::SingleUseCustody { operation, .. }
            | Self::OutputProductEncoding { operation, .. }
            | Self::AlgebraicInvariant { operation, .. } => Some(operation),
            Self::EntropyOutputWidth { .. }
            | Self::HashingOutputForm { .. }
            | Self::KdfOutputForm { .. } => None,
        }
    }

    /// Maps this refusal detail onto its concrete-independent [`KemDisposition`].
    #[must_use]
    pub const fn kem_disposition(self) -> KemDisposition {
        match self {
            Self::InputProductReceipt { .. } | Self::CrossSlotBinding { .. } => {
                KemDisposition::ValueRefusal
            }
            Self::SingleUseCustody { .. }
            | Self::OutputProductEncoding { .. }
            | Self::EntropyOutputWidth { .. }
            | Self::HashingOutputForm { .. }
            | Self::KdfOutputForm { .. } => KemDisposition::PreEffectFailure,
            Self::AlgebraicInvariant { reason, .. } => reason.kem_disposition(),
        }
    }
}

impl std::fmt::Display for C12MpCat5RefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::InputProductReceipt { operation, slot } => write!(
                f,
                "{}: operation={} slot={}",
                self.kind().name(),
                operation.name(),
                slot.name()
            ),
            Self::CrossSlotBinding {
                operation,
                relation,
                slot,
            } => write!(
                f,
                "{}: operation={} relation={} slot={}",
                self.kind().name(),
                operation.name(),
                relation.name(),
                slot.name()
            ),
            Self::SingleUseCustody {
                operation,
                product_kind,
            } => write!(
                f,
                "{}: operation={} product_kind={}",
                self.kind().name(),
                operation.name(),
                product_kind.name()
            ),
            Self::OutputProductEncoding { operation, slot } => write!(
                f,
                "{}: operation={} slot={}",
                self.kind().name(),
                operation.name(),
                slot.name()
            ),
            Self::EntropyOutputWidth {
                member,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}: member={} expected_bytes={expected_bytes} actual_bytes={actual_bytes}",
                self.kind().name(),
                member.name()
            ),
            Self::HashingOutputForm {
                member,
                expected_operation,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}: member={} expected_operation={} expected_bytes={expected_bytes} actual_bytes={actual_bytes}",
                self.kind().name(),
                member.name(),
                expected_operation.name()
            ),
            Self::KdfOutputForm {
                member,
                operation_mode,
                domain_profile,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}: member={} operation_mode={} domain_profile={} expected_bytes={expected_bytes} actual_bytes={actual_bytes}",
                self.kind().name(),
                member.name(),
                operation_mode.name(),
                domain_profile.name()
            ),
            Self::AlgebraicInvariant { operation, reason } => write!(
                f,
                "{}: operation={} reason={}",
                self.kind().name(),
                operation.name(),
                reason.name()
            ),
        }
    }
}
