//! Move-only single-use boundary wrapper with borrow-only receipt inspection, scope-gated holder-grant admission, single commit consumption, pre-effect move recovery, form-descriptor-only diagnostic rendering, and test-configuration constant-time equality over [`crate::secret_wrapper`].
//!
//! This shared-product folder depends solely on [`crate::secret_wrapper`] and owns the move-only single-use custody surface consumed across multi-family protocol products, algebraic capabilities, family ports, durable idempotency custody, and DAG saga error recovery:
//! - Closed single-use identity-scope classification `SingleUseScope` (`Unscoped`, `AssetScope`, `EntitlementScope`) with total canonical spelling `SingleUseScope::name` (`"unscoped"`, `"asset_scope"`, `"entitlement_scope"`), distinct nonzero discriminant tag `SingleUseScope::tag` (`1_u8`, `2_u8`, `3_u8`), and scope-governed grant admission predicate `SingleUseScope::admits_holder_assisted_grant` admitting `AssetScope` and refusing `EntitlementScope` and `Unscoped`.
//! - Closed consumption-transition classification `SingleUseCommitMode` (`DurableStoreCustody`, `OutputEmission`, `HolderAssistedGrantEmission`) with total canonical spelling `SingleUseCommitMode::name` (`"durable_store_custody"`, `"output_emission"`, `"holder_assisted_grant_emission"`) and distinct nonzero discriminant tag `SingleUseCommitMode::tag` (`1_u8`, `2_u8`, `3_u8`).
//! - Closed bounded form descriptor `SingleUseFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`) enumerating `Unscoped { secret_form: SecretFormDescriptor }`, `AssetScoped { secret_form: SecretFormDescriptor }`, and `EntitlementScoped { secret_form: SecretFormDescriptor }`, with `SingleUseFormDescriptor::scope`, `SingleUseFormDescriptor::secret_form`, `SingleUseFormDescriptor::material_kind`, `SingleUseFormDescriptor::custody_class`, and `SingleUseFormDescriptor::declared_byte_length`.
//! - Move-only owned wrapper `SingleUseWrapper` (omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, `Send + Sync + 'static`) holding its `SingleUseFormDescriptor` alongside a private `SecretWrapper` (never exposing `&SecretWrapper` or `SecretWrapper`, preventing `SecretWrapper::clone` duplication), constructed exclusively through `SingleUseWrapper::try_new(params: SingleUseWrapperConstructorParams) -> SingleUseWrapperReturn` (`Result<SingleUseWrapper, SingleUseWrapperError>`).
//! - Non-consuming borrow-only inspection and receipt decoding via `SingleUseWrapper::form_descriptor(&self) -> SingleUseFormDescriptor`, `SingleUseWrapper::inspect_for_receipt(&self, params: ReceiptInspectionParams) -> SingleUseReceiptBytesReturn<'_>` (`Result<&[u8], SingleUseWrapperError>` over `ReceiptInspectionParams { accepted_form: SingleUseFormDescriptor }`), `SingleUseWrapper::expose_secret_bytes(&self) -> &[u8]`, `SingleUseWrapper::expose_for_custody(&self) -> SingleUseCustodyBytesReturn<'_>` (`Result<&[u8], SingleUseWrapperError>`), and `SingleUseWrapper::admit_holder_assisted_grant(&self) -> HolderGrantAdmissionReturn` (`Result<SingleUseFormDescriptor, SingleUseWrapperError>`).
//! - Non-consuming domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via `SingleUseWrapper::keyed_digest(&self, params: KeyedDigestParams<'_>) -> SingleUseKeyedDigestReturn` (`Result<KeyedDigest, SingleUseWrapperError>`) over `params.context` bounded to `0..=MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` (`MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH = 65_535`, `MAX_DIGEST_CONTEXT_BYTE_LENGTH - 1`), framing `[self.form_descriptor().scope().tag()]` ahead of `params.context` before delegating to `SecretWrapper::keyed_digest` without copying or exposing secret bytes.
//! - Consuming single transition via `SingleUseWrapper::commit(self, params: SingleUseCommitParams) -> SingleUseCommitReturn` (`Result<SingleUseCommitReceipt, SingleUseCommitError>` over `SingleUseCommitParams { mode: SingleUseCommitMode }`), returning secret-free `SingleUseCommitReceipt` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, carrying `form_descriptor: SingleUseFormDescriptor` and `commit_mode: SingleUseCommitMode`) while dropping and zeroizing the inner `SecretWrapper` when admitted, or returning move-only `SingleUseCommitError` (`Send + Sync + 'static`, carrying `reason: SingleUseWrapperError` and `unconsumed: SingleUseWrapper` with consuming extractor `SingleUseCommitError::into_unconsumed(self) -> SingleUseWrapper`) on pre-effect refusal.
//! - Secret-free typed error `SingleUseWrapperError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) enumerating `SecretFormMismatch { declared_secret_form: SecretFormDescriptor, actual_secret_form: SecretFormDescriptor }`, `ReceiptFormMismatch { expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }`, `HolderAssistedGrantRefusedForScope { scope: SingleUseScope }`, `DigestContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, and `SecretWrapper(SecretWrapperError)`.
//! - Form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` implementations on `SingleUseWrapper` and `SingleUseCommitError`, zeroize-on-drop secret scrubbing through the owned private `SecretWrapper` on every exit path, `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `SingleUseWrapper` alongside `PartialEq` and `Eq` on `SingleUseCommitError`, and `#[cfg(any(test, feature = "test-support"))]` builders (`SingleUseWrapperConstructorParamsOverrides`, `build_single_use_wrapper_constructor_params`, `build_single_use_wrapper`, `ReceiptInspectionParamsOverrides`, `build_receipt_inspection_params`, `SingleUseCommitParamsOverrides`, `build_single_use_commit_params`, `SingleUseCommitReceiptOverrides`, `build_single_use_commit_receipt`, `SingleUseCommitErrorOverrides`, `build_single_use_commit_error`).
//!
//! Requirements:
//! - `CR-07`
//! - `CD-08`
//!
//! Branches (`SingleUseScope::name`):
//! - `BRANCH-SCOPE-SPELLING`: Condition: `self` is any closed `SingleUseScope` variant (`Unscoped`, `AssetScope`, or `EntitlementScope`). Decision: exhaustive `match` maps `Unscoped` to `"unscoped"`, `AssetScope` to `"asset_scope"`, and `EntitlementScope` to `"entitlement_scope"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SingleUseScope::tag`):
//! - `BRANCH-SCOPE-TAG`: Condition: `self` is any closed `SingleUseScope` variant (`Unscoped`, `AssetScope`, or `EntitlementScope`). Decision: exhaustive `match` maps `Unscoped` to `1_u8`, `AssetScope` to `2_u8`, and `EntitlementScope` to `3_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SingleUseScope::admits_holder_assisted_grant`):
//! - `BRANCH-SCOPE-ADMITS-HOLDER-GRANT-ASSET`: Condition: `self` equals `SingleUseScope::AssetScope`. Decision: exhaustive `match` admits holder-assisted grant authorship under asset-scoped credential-KEM suites. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-SCOPE-REFUSES-HOLDER-GRANT-NON-ASSET`: Condition: `self` equals `SingleUseScope::EntitlementScope` or `SingleUseScope::Unscoped`. Decision: exhaustive `match` refuses holder-assisted grant authorship under entitlement-scoped credential-KEM suites and unscoped single-use material. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`SingleUseCommitMode::name`):
//! - `BRANCH-COMMIT-MODE-SPELLING`: Condition: `self` is any closed `SingleUseCommitMode` variant (`DurableStoreCustody`, `OutputEmission`, or `HolderAssistedGrantEmission`). Decision: exhaustive `match` maps `DurableStoreCustody` to `"durable_store_custody"`, `OutputEmission` to `"output_emission"`, and `HolderAssistedGrantEmission` to `"holder_assisted_grant_emission"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SingleUseCommitMode::tag`):
//! - `BRANCH-COMMIT-MODE-TAG`: Condition: `self` is any closed `SingleUseCommitMode` variant (`DurableStoreCustody`, `OutputEmission`, or `HolderAssistedGrantEmission`). Decision: exhaustive `match` maps `DurableStoreCustody` to `1_u8`, `OutputEmission` to `2_u8`, and `HolderAssistedGrantEmission` to `3_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SingleUseFormDescriptor::scope`):
//! - `BRANCH-FORM-DESCRIPTOR-SCOPE`: Condition: `self` is any closed `SingleUseFormDescriptor` variant (`Unscoped`, `AssetScoped`, or `EntitlementScoped`). Decision: exhaustive `match` maps `Unscoped` to `SingleUseScope::Unscoped`, `AssetScoped` to `SingleUseScope::AssetScope`, and `EntitlementScoped` to `SingleUseScope::EntitlementScope`. Dependency: none. Outcome: returns the descriptor's `SingleUseScope`.
//!
//! Branches (`SingleUseFormDescriptor::secret_form`):
//! - `BRANCH-FORM-DESCRIPTOR-SECRET-FORM`: Condition: `self` is any closed `SingleUseFormDescriptor` variant. Decision: exhaustive `match` extracts the variant's `secret_form: SecretFormDescriptor`. Dependency: none. Outcome: returns the underlying `SecretFormDescriptor` by value.
//!
//! Branches (`SingleUseFormDescriptor::material_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND`: Condition: `self` is any closed `SingleUseFormDescriptor` variant. Decision: delegates material classification to `SecretFormDescriptor::material_kind` over `self.secret_form()`. Dependency: `SingleUseFormDescriptor::secret_form` and `SecretFormDescriptor::material_kind`. Outcome: returns the underlying `SecretMaterialKind`.
//!
//! Branches (`SingleUseFormDescriptor::custody_class`):
//! - `BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS`: Condition: `self` is any closed `SingleUseFormDescriptor` variant. Decision: delegates custody classification to `SecretFormDescriptor::custody_class` over `self.secret_form()`. Dependency: `SingleUseFormDescriptor::secret_form` and `SecretFormDescriptor::custody_class`. Outcome: returns `SecretCustodyClass::CustodyProtected` or `SecretCustodyClass::MemoryOnly`.
//!
//! Branches (`SingleUseFormDescriptor::declared_byte_length`):
//! - `BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH`: Condition: `self` is any closed `SingleUseFormDescriptor` variant. Decision: delegates byte-length extraction to `SecretFormDescriptor::declared_byte_length` over `self.secret_form()`. Dependency: `SingleUseFormDescriptor::secret_form` and `SecretFormDescriptor::declared_byte_length`. Outcome: returns `declared_byte_length: usize`.
//!
//! Branches (`SingleUseFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-FORM-DESCRIPTOR-DISPLAY`: Condition: `SingleUseFormDescriptor` formatted through `std::fmt::Display`. Decision: formats `<scope>:<secret_form>` from `self.scope().name()` and `self.secret_form()`'s `Display` representation. Dependency: `SingleUseScope::name`, `SecretFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the canonical single-use form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::try_new`):
//! - `BRANCH-TRY-NEW-SECRET-FORM-MISMATCH`: Condition: `params.form_descriptor.secret_form() != params.secret.form_descriptor()`. Decision: rejects mismatched single-use construction and drops `params.secret` immediately so its private secret buffer zeroizes in place prior to error return. Dependency: `SingleUseFormDescriptor::secret_form`, `SecretWrapper::form_descriptor`, and `SecretWrapper::drop`. Outcome: drops and zeroizes `params.secret` and returns `Err(SingleUseWrapperError::SecretFormMismatch { declared_secret_form, actual_secret_form })`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: `params.form_descriptor.secret_form() == params.secret.form_descriptor()`. Decision: admits `params.form_descriptor` and moves `params.secret` directly into private `!Clone` single-use custody without copying the underlying heap allocation. Dependency: `SingleUseFormDescriptor::secret_form` and `SecretWrapper::form_descriptor`. Outcome: returns `Ok(SingleUseWrapper)` holding `form_descriptor` and private `SecretWrapper`.
//!
//! Branches (`SingleUseWrapper::form_descriptor`):
//! - `BRANCH-INSPECT-FORM-DESCRIPTOR`: Condition: `SingleUseWrapper` borrowed by shared reference. Decision: reads `form_descriptor` without touching private secret bytes or consuming `self`. Dependency: none. Outcome: returns `SingleUseFormDescriptor` by value.
//!
//! Branches (`SingleUseWrapper::inspect_for_receipt`):
//! - `BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses receipt decoding before exposing secret bytes and without consuming `self`, leaving `self` available for move into the caller's pre-effect refusal error. Dependency: none. Outcome: returns `Err(SingleUseWrapperError::ReceiptFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-INSPECT-FOR-RECEIPT-BORROW`: Condition: `self.form_descriptor == params.accepted_form`. Decision: borrows the private secret byte slice in place through the inner `SecretWrapper` with zero heap allocation, zero byte copy, zero `&SecretWrapper` exposure, and zero consumption of `self`. Dependency: `SecretWrapper::expose_secret_bytes`. Outcome: returns `Ok(&[u8])` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SingleUseWrapper::expose_secret_bytes`):
//! - `BRANCH-EXPOSE-SECRET-BYTES-BORROW`: Condition: `SingleUseWrapper` borrowed by shared reference for in-memory cryptographic evaluation. Decision: borrows the inner `SecretWrapper` byte slice in place without exposing `&SecretWrapper`, cloning, copying, or consuming `self`. Dependency: `SecretWrapper::expose_secret_bytes`. Outcome: returns `&[u8]` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SingleUseWrapper::expose_for_custody`):
//! - `BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY`: Condition: `self.form_descriptor().custody_class()` equals `SecretCustodyClass::MemoryOnly`. Decision: delegates to `SecretWrapper::expose_for_custody`, refusing persistent or at-rest custody exposure for memory-only material without exposing secret bytes or consuming `self`. Dependency: `SecretWrapper::expose_for_custody`. Outcome: returns `Err(SingleUseWrapperError::SecretWrapper(SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind: self.form_descriptor().material_kind() }))`.
//! - `BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED`: Condition: `self.form_descriptor().custody_class()` equals `SecretCustodyClass::CustodyProtected`. Decision: delegates to `SecretWrapper::expose_for_custody`, borrowing custody-eligible secret bytes in place for encrypted custody persistence without copying or consuming `self`. Dependency: `SecretWrapper::expose_for_custody`. Outcome: returns `Ok(&[u8])` borrowing the private secret bytes.
//!
//! Branches (`SingleUseWrapper::admit_holder_assisted_grant`):
//! - `BRANCH-HOLDER-GRANT-ADMITTED-ASSET-SCOPE`: Condition: `self.form_descriptor().scope()` equals `SingleUseScope::AssetScope`. Decision: evaluates `SingleUseScope::admits_holder_assisted_grant` to admit holder-assisted zero-price grant authorship under asset scope without consuming `self`. Dependency: `SingleUseFormDescriptor::scope` and `SingleUseScope::admits_holder_assisted_grant`. Outcome: returns `Ok(self.form_descriptor())`.
//! - `BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE`: Condition: `self.form_descriptor().scope()` equals `SingleUseScope::EntitlementScope` or `SingleUseScope::Unscoped`. Decision: evaluates `SingleUseScope::admits_holder_assisted_grant` to refuse holder-assisted grant authorship outside asset scope without consuming `self`, preserving `self` for pre-effect move recovery. Dependency: `SingleUseFormDescriptor::scope` and `SingleUseScope::admits_holder_assisted_grant`. Outcome: returns `Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope: self.form_descriptor().scope() })`.
//!
//! Branches (`SingleUseWrapper::keyed_digest`):
//! - `BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM`: Condition: `params.context.len() > MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` (`65_535`). Decision: refuses oversized public context exceeding `MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` before scope-prefix framing or sponge initialization without exposing secret bytes or consuming `self`. Dependency: none. Outcome: returns `Err(SingleUseWrapperError::DigestContextExceedsMaximum { actual_byte_length: params.context.len(), max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH })`.
//! - `BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL`: Condition: `params.context.len() <= MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` and `params.digest_key` or `params.customization` violates `SecretWrapper::keyed_digest` bounds. Decision: prepends the non-secret `[self.form_descriptor().scope().tag()]` byte to `params.context`, delegates to `SecretWrapper::keyed_digest`, and carries the parameter bound refusal unchanged without exposing secret bytes or consuming `self`. Dependency: `SingleUseScope::tag` and `SecretWrapper::keyed_digest`. Outcome: returns `Err(SingleUseWrapperError::SecretWrapper(error))`.
//! - `BRANCH-KEYED-DIGEST-SUCCESS`: Condition: `params.context.len() <= MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` and `params.digest_key` and `params.customization` satisfy `SecretWrapper::keyed_digest` bounds. Decision: prepends the non-secret `[self.form_descriptor().scope().tag()]` byte to `params.context` and delegates to `SecretWrapper::keyed_digest` to finalize a `64`-byte `NIST SP 800-185` `KMAC256` digest binding single-use scope, material kind, custody class, declared byte length, public context, and private secret bytes without copying secret bytes or consuming `self`. Dependency: `SingleUseScope::tag` and `SecretWrapper::keyed_digest`. Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`SingleUseWrapper::commit`):
//! - `BRANCH-COMMIT-DURABLE-CUSTODY-REFUSED-MEMORY-ONLY`: Condition: `params.mode` equals `SingleUseCommitMode::DurableStoreCustody` and `self.form_descriptor().custody_class()` equals `SecretCustodyClass::MemoryOnly`. Decision: checks custody eligibility via `SecretWrapper::expose_for_custody`, refuses durable store custody on memory-only material prior to consumption, and preserves `self` unconsumed inside `SingleUseCommitError`. Dependency: `SecretWrapper::expose_for_custody`. Outcome: returns `Err(SingleUseCommitError { reason: SingleUseWrapperError::SecretWrapper(SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind }), unconsumed: self })`.
//! - `BRANCH-COMMIT-DURABLE-CUSTODY-SUCCESS`: Condition: `params.mode` equals `SingleUseCommitMode::DurableStoreCustody` and `self.form_descriptor().custody_class()` equals `SecretCustodyClass::CustodyProtected`. Decision: verifies custody eligibility via `SecretWrapper::expose_for_custody`, consumes `self` by value, and drops the inner `SecretWrapper` so its in-memory secret bytes zeroize in place upon durable store custody transfer. Dependency: `SecretWrapper::expose_for_custody` and `SecretWrapper::drop`. Outcome: zeroizes the inner `SecretWrapper` on drop and returns `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::DurableStoreCustody })`.
//! - `BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE`: Condition: `params.mode` equals `SingleUseCommitMode::HolderAssistedGrantEmission` and `self.form_descriptor().scope()` equals `SingleUseScope::EntitlementScope` or `SingleUseScope::Unscoped`. Decision: checks grant admission via `SingleUseWrapper::admit_holder_assisted_grant`, refuses holder-assisted grant consumption outside `SingleUseScope::AssetScope` prior to consumption, and preserves `self` unconsumed inside `SingleUseCommitError`. Dependency: `SingleUseWrapper::admit_holder_assisted_grant`. Outcome: returns `Err(SingleUseCommitError { reason: SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope }, unconsumed: self })`.
//! - `BRANCH-COMMIT-HOLDER-GRANT-SUCCESS`: Condition: `params.mode` equals `SingleUseCommitMode::HolderAssistedGrantEmission` and `self.form_descriptor().scope()` equals `SingleUseScope::AssetScope`. Decision: verifies grant admission via `SingleUseWrapper::admit_holder_assisted_grant`, consumes `self` by value, and drops the inner `SecretWrapper` so its secret bytes zeroize in place upon holder-assisted grant output emission. Dependency: `SingleUseWrapper::admit_holder_assisted_grant` and `SecretWrapper::drop`. Outcome: zeroizes the inner `SecretWrapper` on drop and returns `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission })`.
//! - `BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS`: Condition: `params.mode` equals `SingleUseCommitMode::OutputEmission`. Decision: consumes `self` by value upon non-irreversible transform or stage output emission and drops the inner `SecretWrapper` so its secret bytes zeroize in place. Dependency: `SecretWrapper::drop`. Outcome: zeroizes the inner `SecretWrapper` on drop and returns `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::OutputEmission })`.
//!
//! Branches (`SingleUseWrapper::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY`: Condition: `SingleUseWrapper` formatted via `std::fmt::Debug` (including inside product wrappers, family or orchestrator recovery errors, or direct workspace instrumentation). Decision: emits struct diagnostic output containing `form_descriptor` alone and never reads, encodes, summarizes, or formats any byte of the private `SecretWrapper`. Dependency: `std::fmt::Formatter::debug_struct`. Outcome: writes the form-descriptor-only `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::fmt` for `std::fmt::Display`):
//! - `BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY`: Condition: `SingleUseWrapper` formatted via `std::fmt::Display`. Decision: formats `SingleUseWrapper(<form_descriptor>)` delegating exclusively to `SingleUseFormDescriptor`'s `Display` output and never reads or emits any byte of the private `SecretWrapper`. Dependency: `SingleUseFormDescriptor::fmt` and `std::fmt::Formatter::write_fmt`. Outcome: writes the form-descriptor-only `Display` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::drop`):
//! - `BRANCH-DROP-ZEROIZES-INNER-SECRET`: Condition: `SingleUseWrapper` drops upon `commit` consumption, scope exit, interval-end purge, cancellation, or unrecovered error unwind. Decision: drops the owned private `SecretWrapper`, overwriting every byte of the private secret buffer in place with `0_u8` prior to heap deallocation. Dependency: `SecretWrapper::drop` (`zeroize::Zeroize::zeroize`). Outcome: leaves zero residual secret bytes in memory after wrapper drop.
//!
//! Branches (`SingleUseWrapperError::fmt` for `std::fmt::Display`):
//! - `BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE`: Condition: any `SingleUseWrapperError` variant formatted via `std::fmt::Display`. Decision: exhaustive `match` formats the descriptor mismatch, scope refusal, context bound violation, or underlying `SecretWrapperError` message from non-secret form descriptors, `SingleUseScope::name`, or length bounds alone. Dependency: `SingleUseScope::name`, `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapperError::source` for `std::error::Error`):
//! - `BRANCH-WRAPPER-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SingleUseWrapperError::SecretWrapper(inner)`. Decision: exhaustive `match` surfaces the carried `SecretWrapperError` reference as the underlying error source. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-WRAPPER-ERROR-SOURCE-NONE`: Condition: `self` is `SecretFormMismatch`, `ReceiptFormMismatch`, `HolderAssistedGrantRefusedForScope`, or `DigestContextExceedsMaximum`. Decision: exhaustive `match` identifies the error as originating directly in `single_use_wrapper` with zero lower source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`SingleUseCommitError::into_unconsumed`):
//! - `BRANCH-COMMIT-ERROR-INTO-UNCONSUMED`: Condition: caller holds a `SingleUseCommitError` from a refused `SingleUseWrapper::commit` transition. Decision: consumes `self` by value and moves out `self.unconsumed` intact without cloning or exposing secret bytes. Dependency: none. Outcome: returns the unconsumed `SingleUseWrapper` by move.
//!
//! Branches (`SingleUseCommitError::fmt` for `std::fmt::Debug`):
//! - `BRANCH-COMMIT-ERROR-DEBUG-FORM-DESCRIPTOR-ONLY`: Condition: `SingleUseCommitError` formatted via `std::fmt::Debug`. Decision: emits struct diagnostic output containing `reason` and `unconsumed`'s form-descriptor-only `Debug` representation, never reading or formatting raw secret bytes. Dependency: `SingleUseWrapper::fmt` and `std::fmt::Formatter::debug_struct`. Outcome: writes the secret-free `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseCommitError::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMMIT-ERROR-DISPLAY-SECRET-FREE`: Condition: `SingleUseCommitError` formatted via `std::fmt::Display`. Decision: formats `reason` alongside `unconsumed.form_descriptor()` without reading or exposing raw secret bytes. Dependency: `SingleUseWrapperError::fmt`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseCommitError::source` for `std::error::Error`):
//! - `BRANCH-COMMIT-ERROR-SOURCE`: Condition: `SingleUseCommitError` inspected via `std::error::Error::source`. Decision: exposes `&self.reason` as the underlying `SingleUseWrapperError` source without touching `self.unconsumed`. Dependency: none. Outcome: returns `Some(&self.reason)`.
//!
//! Branches (`SingleUseWrapper::ct_eq` and `SingleUseWrapper::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-CT-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry identical `SingleUseScope` tags and identical inner `SecretWrapper` values (matching `SecretFormDescriptor` and secret byte slices). Decision: combines constant-time `SingleUseScope::tag` comparison with `SecretWrapper::ct_eq` without early data-dependent branching, and `PartialEq::eq` converts the resulting `subtle::Choice` via `bool::from`. Dependency: `SingleUseScope::tag`, `subtle::ConstantTimeEq::ct_eq`, and `SecretWrapper::ct_eq`. Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-TEST-CT-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `SingleUseScope` tag, `SecretFormDescriptor`, or any secret byte position. Decision: combines constant-time `SingleUseScope::tag` comparison with `SecretWrapper::ct_eq`, yielding a zero `subtle::Choice` whenever scope, secret descriptor, or secret content differs, and `PartialEq::eq` converts that `subtle::Choice` via `bool::from`. Dependency: `SingleUseScope::tag`, `subtle::ConstantTimeEq::ct_eq`, and `SecretWrapper::ct_eq`. Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//!
//! Branches (`SingleUseCommitError::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry equal `reason` values and constant-time-equal `unconsumed` `SingleUseWrapper` values. Decision: compares `self.reason == other.reason` and delegates `self.unconsumed == other.unconsumed` to `SingleUseWrapper::eq`. Dependency: `SingleUseWrapperError::eq` and `SingleUseWrapper::eq`. Outcome: returns `true`.
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `reason` or in `unconsumed` (`SingleUseFormDescriptor` or secret content). Decision: compares `self.reason == other.reason` and delegates `self.unconsumed == other.unconsumed` to `SingleUseWrapper::eq`. Dependency: `SingleUseWrapperError::eq` and `SingleUseWrapper::eq`. Outcome: returns `false`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_commit_digest_and_lifecycle;
#[cfg(test)]
mod test_construction_and_inspection;
#[cfg(test)]
mod test_diagnostics_and_equality;

pub use self::interface::{
    HolderGrantAdmissionReturn, MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, ReceiptInspectionParams,
    SingleUseCommitError, SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
    SingleUseCommitReturn, SingleUseCustodyBytesReturn, SingleUseFormDescriptor,
    SingleUseKeyedDigestReturn, SingleUseReceiptBytesReturn, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError, SingleUseWrapperReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ReceiptInspectionParamsOverrides, SingleUseCommitErrorOverrides,
    SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseWrapperConstructorParamsOverrides, build_receipt_inspection_params,
    build_single_use_commit_error, build_single_use_commit_params, build_single_use_commit_receipt,
    build_single_use_wrapper, build_single_use_wrapper_constructor_params,
};

use crate::secret_wrapper::{
    KeyedDigestParams, SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};

impl SingleUseScope {
    /// Returns the total canonical snake-case spelling for this single-use scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unscoped => "unscoped",
            Self::AssetScope => "asset_scope",
            Self::EntitlementScope => "entitlement_scope",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=3_u8`) for this single-use scope.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Unscoped => 1_u8,
            Self::AssetScope => 2_u8,
            Self::EntitlementScope => 3_u8,
        }
    }

    /// Evaluates whether this single-use scope admits holder-assisted zero-price grant authorship.
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        match self {
            Self::AssetScope => true,
            Self::EntitlementScope | Self::Unscoped => false,
        }
    }
}

impl SingleUseCommitMode {
    /// Returns the total canonical snake-case spelling for this single-use commit mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DurableStoreCustody => "durable_store_custody",
            Self::OutputEmission => "output_emission",
            Self::HolderAssistedGrantEmission => "holder_assisted_grant_emission",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=3_u8`) for this single-use commit mode.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DurableStoreCustody => 1_u8,
            Self::OutputEmission => 2_u8,
            Self::HolderAssistedGrantEmission => 3_u8,
        }
    }
}

impl SingleUseFormDescriptor {
    /// Returns the [`SingleUseScope`] governing this single-use form descriptor.
    #[must_use]
    pub const fn scope(self) -> SingleUseScope {
        match self {
            Self::Unscoped { .. } => SingleUseScope::Unscoped,
            Self::AssetScoped { .. } => SingleUseScope::AssetScope,
            Self::EntitlementScoped { .. } => SingleUseScope::EntitlementScope,
        }
    }

    /// Extracts the underlying [`SecretFormDescriptor`] carried by this single-use form descriptor.
    #[must_use]
    pub const fn secret_form(self) -> SecretFormDescriptor {
        match self {
            Self::Unscoped { secret_form }
            | Self::AssetScoped { secret_form }
            | Self::EntitlementScoped { secret_form } => secret_form,
        }
    }

    /// Delegates secret material kind classification to [`SecretFormDescriptor::material_kind`].
    #[must_use]
    pub const fn material_kind(self) -> SecretMaterialKind {
        self.secret_form().material_kind()
    }

    /// Delegates secret custody persistence classification to [`SecretFormDescriptor::custody_class`].
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        self.secret_form().custody_class()
    }

    /// Extracts the `declared_byte_length` from the underlying [`SecretFormDescriptor`].
    #[must_use]
    pub const fn declared_byte_length(self) -> usize {
        self.secret_form().declared_byte_length()
    }
}

impl std::fmt::Display for SingleUseFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.scope().name(), self.secret_form())
    }
}

impl SingleUseWrapper {
    /// Validates that `params.form_descriptor.secret_form()` matches `params.secret.form_descriptor()` and moves `params.secret` into non-cloneable single-use custody, dropping and zeroizing `params.secret` immediately on mismatch.
    pub fn try_new(params: SingleUseWrapperConstructorParams) -> SingleUseWrapperReturn {
        let declared_secret_form = params.form_descriptor.secret_form();
        let actual_secret_form = params.secret.form_descriptor();
        if declared_secret_form != actual_secret_form {
            drop(params.secret);
            return Err(SingleUseWrapperError::SecretFormMismatch {
                declared_secret_form,
                actual_secret_form,
            });
        }
        Ok(Self {
            form_descriptor: params.form_descriptor,
            secret: params.secret,
        })
    }

    /// Returns this wrapper's closed [`SingleUseFormDescriptor`] without touching private secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.form_descriptor
    }

    /// Verifies `self.form_descriptor == params.accepted_form` and borrows the private secret byte slice in place for receipt decoding without consuming `self`.
    pub fn inspect_for_receipt(
        &self,
        params: ReceiptInspectionParams,
    ) -> SingleUseReceiptBytesReturn<'_> {
        if self.form_descriptor != params.accepted_form {
            return Err(SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        Ok(self.secret.expose_secret_bytes())
    }

    /// Borrows the private secret byte slice in place for in-memory cryptographic evaluation without consuming `self`.
    #[must_use]
    pub fn expose_secret_bytes(&self) -> &[u8] {
        self.secret.expose_secret_bytes()
    }

    /// Borrows the private secret byte slice for encrypted at-rest custody persistence, refusing [`SecretCustodyClass::MemoryOnly`] material without consuming `self`.
    pub fn expose_for_custody(&self) -> SingleUseCustodyBytesReturn<'_> {
        self.secret
            .expose_for_custody()
            .map_err(SingleUseWrapperError::SecretWrapper)
    }

    /// Verifies that this wrapper's [`SingleUseScope`] admits holder-assisted grant authorship without consuming `self`.
    pub fn admit_holder_assisted_grant(&self) -> HolderGrantAdmissionReturn {
        let scope = self.form_descriptor.scope();
        if scope.admits_holder_assisted_grant() {
            Ok(self.form_descriptor)
        } else {
            Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope })
        }
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`crate::secret_wrapper::KeyedDigest`] framing `[self.form_descriptor().scope().tag()]` ahead of `params.context` without copying secret bytes or consuming `self`.
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> SingleUseKeyedDigestReturn {
        if params.context.len() > MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH {
            return Err(SingleUseWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: params.context.len(),
                max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
            });
        }
        let mut framed_context = Vec::with_capacity(params.context.len().saturating_add(1));
        framed_context.push(self.form_descriptor.scope().tag());
        framed_context.extend_from_slice(params.context);
        let framed_params = KeyedDigestParams {
            digest_key: params.digest_key,
            customization: params.customization,
            context: &framed_context,
        };
        self.secret
            .keyed_digest(framed_params)
            .map_err(SingleUseWrapperError::SecretWrapper)
    }

    /// Consumes `self` once under `params.mode`, dropping and zeroizing the inner [`crate::secret_wrapper::SecretWrapper`] on admission or returning `self` unconsumed inside [`SingleUseCommitError`] on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseCommitReturn {
        let form_descriptor = self.form_descriptor;
        match params.mode {
            SingleUseCommitMode::DurableStoreCustody => {
                if let Err(secret_error) = self.secret.expose_for_custody() {
                    return Err(SingleUseCommitError {
                        reason: SingleUseWrapperError::SecretWrapper(secret_error),
                        unconsumed: self,
                    });
                }
                drop(self);
                Ok(SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                })
            }
            SingleUseCommitMode::HolderAssistedGrantEmission => {
                if let Err(reason) = self.admit_holder_assisted_grant() {
                    return Err(SingleUseCommitError {
                        reason,
                        unconsumed: self,
                    });
                }
                drop(self);
                Ok(SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                })
            }
            SingleUseCommitMode::OutputEmission => {
                drop(self);
                Ok(SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                })
            }
        }
    }
}

impl std::fmt::Debug for SingleUseWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseWrapper")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl std::fmt::Display for SingleUseWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SingleUseWrapper({})", self.form_descriptor)
    }
}

#[cfg(test)]
impl Drop for SingleUseWrapper {
    fn drop(&mut self) {
        test_commit_digest_and_lifecycle::record_wrapper_drop(self.form_descriptor);
    }
}

impl zeroize::ZeroizeOnDrop for SingleUseWrapper {}

impl std::fmt::Display for SingleUseWrapperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretFormMismatch {
                declared_secret_form,
                actual_secret_form,
            } => write!(
                f,
                "single-use form descriptor secret form {declared_secret_form} does not match wrapped secret form {actual_secret_form}"
            ),
            Self::ReceiptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "single-use receipt form {actual_form} does not match accepted form {expected_form}"
            ),
            Self::HolderAssistedGrantRefusedForScope { scope } => write!(
                f,
                "holder-assisted grant emission is refused for single-use scope {}",
                scope.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "single-use keyed digest context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::SecretWrapper(inner) => write!(f, "{inner}"),
        }
    }
}

impl std::error::Error for SingleUseWrapperError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SecretFormMismatch { .. }
            | Self::ReceiptFormMismatch { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::DigestContextExceedsMaximum { .. } => None,
        }
    }
}

impl SingleUseCommitError {
    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.unconsumed
    }
}

impl std::fmt::Debug for SingleUseCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl std::fmt::Display for SingleUseCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use commit refused for {}: {}",
            self.unconsumed.form_descriptor(),
            self.reason
        )
    }
}

impl std::error::Error for SingleUseCommitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseWrapper {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let scope_match = self
            .form_descriptor
            .scope()
            .tag()
            .ct_eq(&other.form_descriptor.scope().tag());
        let secret_match = self.secret.ct_eq(&other.secret);
        scope_match & secret_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseWrapper {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseWrapper {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCommitError {}
