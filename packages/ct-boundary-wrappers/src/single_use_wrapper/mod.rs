//! Move-only single-use boundary wrapper with borrow-only receipt inspection, scope-gated
//! holder-grant admission, single commit consumption, pre-effect move recovery,
//! form-descriptor-only diagnostic rendering, and test-configuration constant-time equality over
//! [`crate::secret_wrapper`].
//!
//! This `L0` shared-product folder in `ct-boundary-wrappers` depends solely on
//! [`crate::secret_wrapper`] (`wasm32-unknown-unknown --no-default-features` clean) and owns the
//! move-only single-use custody surface consumed across shared protocol products, algebraic
//! capabilities, family ports, durable idempotency custody, and DAG saga error recovery:
//! - Closed single-use identity-scope classification `SingleUseScope` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Unscoped`, `AssetScope`, `EntitlementScope`
//!   — `Unscoped` classifying non-KEM single-use artifacts that carry zero credential-KEM grant
//!   authority) with `SingleUseScope::ALL`, total canonical spelling `SingleUseScope::name`
//!   (`"unscoped"`, `"asset_scope"`, `"entitlement_scope"`), distinct nonzero discriminant tag
//!   `SingleUseScope::tag` (`1_u8`, `2_u8`, `3_u8` — nonzero so zeroed or uninitialized framing
//!   bytes never collide with a valid tag), and scope-governed grant admission predicate
//!   `SingleUseScope::admits_holder_assisted_grant` admitting `AssetScope` and refusing
//!   `EntitlementScope` and `Unscoped`.
//! - Closed payload-confidentiality classification `SingleUsePayloadKind` (`Clone`, `Copy`,
//!   `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Secret`, `Public`) with
//!   `SingleUsePayloadKind::ALL`, total canonical spelling `SingleUsePayloadKind::name`
//!   (`"secret"`, `"public"`), and distinct nonzero discriminant tag `SingleUsePayloadKind::tag`
//!   (`1_u8`, `2_u8` — nonzero so uninitialized framing bytes never collide with a valid
//!   payload-kind tag).
//! - Closed non-secret single-use artifact identifier `PublicSingleUseMaterialKind` (`Clone`,
//!   `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `DeploymentId`,
//!   `PayloadCipherIv`, `SignedIntent`, `ClaimVoucher`, `PresenceConfirmationNonce`) carrying
//!   `PublicSingleUseMaterialKind::ALL`, total snake-case canonical spelling
//!   `PublicSingleUseMaterialKind::name` (`"deployment_id"`, `"payload_cipher_iv"`,
//!   `"signed_intent"`, `"claim_voucher"`, `"presence_confirmation_nonce"`), and distinct nonzero
//!   discriminant tag `PublicSingleUseMaterialKind::tag` (`1_u8..=5_u8`).
//! - Closed consumption-transition classification `SingleUseCommitMode` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `DurableStoreCustody`, `OutputEmission`,
//!   `HolderAssistedGrantEmission`) with `SingleUseCommitMode::ALL`, total canonical spelling
//!   `SingleUseCommitMode::name` (`"durable_store_custody"`, `"output_emission"`,
//!   `"holder_assisted_grant_emission"`), and distinct nonzero discriminant tag
//!   `SingleUseCommitMode::tag` (`1_u8`, `2_u8`, `3_u8` — nonzero so zeroed framing bytes never
//!   collide with a valid commit-mode tag).
//! - Closed bounded form descriptor `SingleUseFormDescriptor` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating secret-backed
//!   `Unscoped { secret_form: SecretFormDescriptor }`,
//!   `AssetScoped { secret_form: SecretFormDescriptor }`, and
//!   `EntitlementScoped { secret_form: SecretFormDescriptor }` alongside non-secret
//!   `PublicUnscoped { material_kind: PublicSingleUseMaterialKind, declared_byte_length: usize }`
//!   (bounded on wrapper construction to `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`
//!   where `MIN_SINGLE_USE_BYTE_LENGTH = 1` and `MAX_SINGLE_USE_BYTE_LENGTH = 8_388_608`, matching
//!   `SecretWrapper` byte bounds), with `scope`, `payload_kind`, `secret_form`,
//!   `public_material_kind`, `material_kind`, `custody_class`, and `declared_byte_length`.
//! - Move-only constructor payload `SingleUseMaterial` (omitting `Clone` and `Copy`,
//!   `Send + Sync + 'static`, metadata-only `Debug` rendering `SecretWrapper` form descriptor or
//!   public byte length alone) enumerating `Secret(SecretWrapper)` and `Public(Vec<u8>)`, consumed
//!   by move-only owned wrapper `SingleUseWrapper` (omitting `Clone` and `Copy`, never
//!   reference-shared via `Arc` or `Rc`, `Send + Sync + 'static`) holding
//!   `SingleUseFormDescriptor` alongside private secret or public payload custody (never exposing
//!   `&SecretWrapper` or `SecretWrapper`, preventing `SecretWrapper::clone` duplication) and
//!   constructed exclusively through
//!   `SingleUseWrapper::try_new(params: SingleUseWrapperConstructorParams) -> SingleUseWrapperReturn`
//!   (`Result<SingleUseWrapper, SingleUseWrapperError>`).
//! - Non-consuming borrow-only inspection and receipt decoding via
//!   `SingleUseWrapper::form_descriptor(&self) -> SingleUseFormDescriptor`,
//!   `SingleUseWrapper::inspect_for_receipt(&self, params: ReceiptInspectionParams) -> SingleUseReceiptBytesReturn<'_>`
//!   (`Result<&[u8], SingleUseWrapperError>` over
//!   `ReceiptInspectionParams { accepted_form: SingleUseFormDescriptor }`),
//!   `SingleUseWrapper::expose_secret_bytes(&self) -> &[u8]`,
//!   `SingleUseWrapper::expose_for_custody(&self) -> SingleUseCustodyBytesReturn<'_>`
//!   (`Result<&[u8], SingleUseWrapperError>`, refusing `SecretCustodyClass::MemoryOnly` secrets
//!   while admitting `SecretCustodyClass::CustodyProtected` secrets and `PublicUnscoped`
//!   single-use artifacts), and
//!   `SingleUseWrapper::admit_holder_assisted_grant(&self) -> HolderGrantAdmissionReturn`
//!   (`Result<SingleUseFormDescriptor, SingleUseWrapperError>`).
//! - Non-consuming domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via
//!   `SingleUseWrapper::keyed_digest(&self, params: KeyedDigestParams<'_>) -> SingleUseKeyedDigestReturn`
//!   (`Result<KeyedDigest, SingleUseWrapperError>`) over `params.context` bounded to
//!   `0..=MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH`
//!   (`MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH = 65_535`, `MAX_DIGEST_CONTEXT_BYTE_LENGTH - 1`
//!   so the 1-byte scope-tag prefix plus `params.context` fits within
//!   `MAX_DIGEST_CONTEXT_BYTE_LENGTH`), delegating secret-backed wrappers to
//!   `SecretWrapper::keyed_digest` and framing `PublicUnscoped` wrappers under
//!   `PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG = 0x80_u8` (disjoint from `SecretMaterialKind::tag`
//!   `1_u8..=16_u8`) without copying or exposing raw bytes.
//! - Consuming single transition via
//!   `SingleUseWrapper::commit(self, params: SingleUseCommitParams) -> SingleUseCommitReturn`
//!   (`Result<SingleUseCommitReceipt, SingleUseCommitError>` over
//!   `SingleUseCommitParams { mode: SingleUseCommitMode }`), returning secret-free
//!   `SingleUseCommitReceipt` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, carrying
//!   `form_descriptor: SingleUseFormDescriptor` and `commit_mode: SingleUseCommitMode`) while
//!   dropping and scrubbing private payload custody when admitted, or returning move-only
//!   `SingleUseCommitError` (`Send + Sync + 'static`, carrying `reason: SingleUseWrapperError` and
//!   `unconsumed: SingleUseWrapper` with consuming extractor
//!   `SingleUseCommitError::into_unconsumed(self) -> SingleUseWrapper`) on pre-effect refusal.
//! - Secret-free typed error `SingleUseWrapperError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`,
//!   `Display`, `std::error::Error`, `Send + Sync + 'static`) enumerating `PayloadKindMismatch`,
//!   `SecretFormMismatch`, `ZeroDeclaredByteLength`, `DeclaredByteLengthExceedsMaximum`,
//!   `ByteLengthMismatch`, `ReceiptFormMismatch`, `HolderAssistedGrantRefusedForScope`,
//!   `DigestContextExceedsMaximum`, and `SecretWrapper(SecretWrapperError)`.
//! - Form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` implementations on
//!   `SingleUseWrapper` and `SingleUseCommitError`, zeroize-on-drop scrubbing of private payload
//!   buffers on every exit path, `#[cfg(any(test, feature = "test-support"))]`
//!   `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `SingleUseWrapper` alongside `PartialEq`
//!   and `Eq` on `SingleUseCommitError`, and `#[cfg(any(test, feature = "test-support"))]`
//!   builders (`SingleUseWrapperConstructorParamsOverrides`,
//!   `build_single_use_wrapper_constructor_params`, `build_single_use_wrapper`,
//!   `build_public_single_use_wrapper`, `ReceiptInspectionParamsOverrides`,
//!   `build_receipt_inspection_params`, `SingleUseCommitParamsOverrides`,
//!   `build_single_use_commit_params`, `SingleUseCommitReceiptOverrides`,
//!   `build_single_use_commit_receipt`, `SingleUseCommitErrorOverrides`,
//!   `build_single_use_commit_error`).
//!
//! Requirements:
//! - `CR-07@v2`
//! - `CD-08`
//! - `FF-04`
//!
//! Branches (`SingleUseScope`, `SingleUsePayloadKind`, `PublicSingleUseMaterialKind`, `SingleUseCommitMode`, and `SingleUseFormDescriptor` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `SingleUseScope::ALL`, `SingleUsePayloadKind::ALL`,
//!   `PublicSingleUseMaterialKind::ALL`, and `SingleUseCommitMode::ALL` are inspected across
//!   adjacent pairs and `BTreeSet` insertion, and `SingleUseFormDescriptor` values are compared
//!   across distinct variants and parameter values.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and
//!   `tag` order (`1_u8..=N_u8`) and orders `SingleUseFormDescriptor` deterministically by variant
//!   then carried descriptor fields.
//!   Dependency: `Ord::cmp`, `SingleUseScope::tag`, `SingleUsePayloadKind::tag`,
//!   `PublicSingleUseMaterialKind::tag`, and `SingleUseCommitMode::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags
//!   and deterministic descriptor ordering.
//!
//! Branches (`SingleUseScope::name`):
//! - `BRANCH-SCOPE-SPELLING`:
//!   Condition: `self` is any closed `SingleUseScope` variant (`Unscoped`, `AssetScope`, or
//!   `EntitlementScope`).
//!   Decision: exhaustive `match` maps `Unscoped` to `"unscoped"`, `AssetScope` to
//!   `"asset_scope"`, and `EntitlementScope` to `"entitlement_scope"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SingleUseScope::tag`):
//! - `BRANCH-SCOPE-TAG`:
//!   Condition: `self` is any closed `SingleUseScope` variant (`Unscoped`, `AssetScope`, or
//!   `EntitlementScope`).
//!   Decision: exhaustive `match` maps `Unscoped` to `1_u8`, `AssetScope` to `2_u8`, and
//!   `EntitlementScope` to `3_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SingleUseScope::admits_holder_assisted_grant`):
//! - `BRANCH-SCOPE-ADMITS-HOLDER-GRANT-ASSET`:
//!   Condition: `self` equals `SingleUseScope::AssetScope`.
//!   Decision: exhaustive `match` admits holder-assisted grant authorship under asset-scoped
//!   credential-KEM suites.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SCOPE-REFUSES-HOLDER-GRANT-NON-ASSET`:
//!   Condition: `self` equals `SingleUseScope::EntitlementScope` or `SingleUseScope::Unscoped`.
//!   Decision: exhaustive `match` refuses holder-assisted grant authorship under
//!   entitlement-scoped credential-KEM suites and unscoped single-use material.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`SingleUseCommitMode::name`):
//! - `BRANCH-COMMIT-MODE-SPELLING`:
//!   Condition: `self` is any closed `SingleUseCommitMode` variant (`DurableStoreCustody`,
//!   `OutputEmission`, or `HolderAssistedGrantEmission`).
//!   Decision: exhaustive `match` maps `DurableStoreCustody` to `"durable_store_custody"`,
//!   `OutputEmission` to `"output_emission"`, and `HolderAssistedGrantEmission` to
//!   `"holder_assisted_grant_emission"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SingleUseCommitMode::tag`):
//! - `BRANCH-COMMIT-MODE-TAG`:
//!   Condition: `self` is any closed `SingleUseCommitMode` variant (`DurableStoreCustody`,
//!   `OutputEmission`, or `HolderAssistedGrantEmission`).
//!   Decision: exhaustive `match` maps `DurableStoreCustody` to `1_u8`, `OutputEmission` to
//!   `2_u8`, and `HolderAssistedGrantEmission` to `3_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SingleUsePayloadKind::name`):
//! - `BRANCH-PAYLOAD-KIND-SPELLING`:
//!   Condition: `self` is any closed `SingleUsePayloadKind` variant (`Secret` or `Public`).
//!   Decision: exhaustive `match` maps `Secret` to `"secret"` and `Public` to `"public"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SingleUsePayloadKind::tag`):
//! - `BRANCH-PAYLOAD-KIND-TAG`:
//!   Condition: `self` is any closed `SingleUsePayloadKind` variant (`Secret` or `Public`).
//!   Decision: exhaustive `match` maps `Secret` to `1_u8` and `Public` to `2_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`PublicSingleUseMaterialKind::name`):
//! - `BRANCH-PUBLIC-MATERIAL-KIND-SPELLING`:
//!   Condition: `self` is any closed `PublicSingleUseMaterialKind` variant (`DeploymentId`,
//!   `PayloadCipherIv`, `SignedIntent`, `ClaimVoucher`, or `PresenceConfirmationNonce`).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case
//!   `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`PublicSingleUseMaterialKind::tag`):
//! - `BRANCH-PUBLIC-MATERIAL-KIND-TAG`:
//!   Condition: `self` is any closed `PublicSingleUseMaterialKind` variant.
//!   Decision: exhaustive `match` maps each of the 5 variants to its distinct nonzero `u8` framing
//!   tag in `1_u8..=5_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SingleUseFormDescriptor::scope`):
//! - `BRANCH-FORM-DESCRIPTOR-SCOPE@v2`:
//!   Condition: `self` is any closed `SingleUseFormDescriptor` variant (`Unscoped`, `AssetScoped`,
//!   `EntitlementScoped`, or `PublicUnscoped`).
//!   Decision: exhaustive `match` maps `Unscoped` and `PublicUnscoped` to
//!   `SingleUseScope::Unscoped`, `AssetScoped` to `SingleUseScope::AssetScope`, and
//!   `EntitlementScoped` to `SingleUseScope::EntitlementScope`.
//!   Dependency: none.
//!   Outcome: returns the descriptor's `SingleUseScope`.
//!
//! Branches (`SingleUseFormDescriptor::payload_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-PAYLOAD-KIND-SECRET`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped`.
//!   Decision: exhaustive `match` classifies secret-backed form variants as
//!   `SingleUsePayloadKind::Secret`.
//!   Dependency: none.
//!   Outcome: returns `SingleUsePayloadKind::Secret`.
//! - `BRANCH-FORM-DESCRIPTOR-PAYLOAD-KIND-PUBLIC`:
//!   Condition: `self` is `PublicUnscoped`.
//!   Decision: exhaustive `match` classifies non-secret single-use form variants as
//!   `SingleUsePayloadKind::Public`.
//!   Dependency: none.
//!   Outcome: returns `SingleUsePayloadKind::Public`.
//!
//! Branches (`SingleUseFormDescriptor::secret_form`):
//! - `BRANCH-FORM-DESCRIPTOR-SECRET-FORM@v2`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped`.
//!   Decision: exhaustive `match` extracts the variant's `secret_form: SecretFormDescriptor`.
//!   Dependency: none.
//!   Outcome: returns `Some(SecretFormDescriptor)` by value.
//! - `BRANCH-FORM-DESCRIPTOR-SECRET-FORM-NONE-PUBLIC`:
//!   Condition: `self` is `PublicUnscoped`.
//!   Decision: exhaustive `match` identifies that non-secret public single-use forms carry no
//!   `SecretFormDescriptor`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SingleUseFormDescriptor::public_material_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-PUBLIC-MATERIAL-KIND-SOME`:
//!   Condition: `self` is `PublicUnscoped { material_kind, .. }`.
//!   Decision: exhaustive `match` extracts `material_kind: PublicSingleUseMaterialKind`.
//!   Dependency: none.
//!   Outcome: returns `Some(material_kind)`.
//! - `BRANCH-FORM-DESCRIPTOR-PUBLIC-MATERIAL-KIND-NONE`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped`.
//!   Decision: exhaustive `match` identifies that secret-backed single-use forms carry no
//!   `PublicSingleUseMaterialKind`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SingleUseFormDescriptor::material_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND@v2`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped`.
//!   Decision: delegates secret material classification to `SecretFormDescriptor::material_kind`
//!   over the carried `secret_form`.
//!   Dependency: `SingleUseFormDescriptor::secret_form` and `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Some(SecretMaterialKind)`.
//! - `BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND-NONE-PUBLIC`:
//!   Condition: `self` is `PublicUnscoped`.
//!   Decision: returns absent secret material classification without misclassifying non-secret
//!   single-use artifacts as `SecretMaterialKind`.
//!   Dependency: `SingleUseFormDescriptor::secret_form`.
//!   Outcome: returns `None`.
//!
//! Branches (`SingleUseFormDescriptor::custody_class`):
//! - `BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS@v2`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped`.
//!   Decision: delegates secret custody classification to `SecretFormDescriptor::custody_class`
//!   over the carried `secret_form`.
//!   Dependency: `SingleUseFormDescriptor::secret_form` and `SecretFormDescriptor::custody_class`.
//!   Outcome: returns `Some(SecretCustodyClass::CustodyProtected)` or
//!   `Some(SecretCustodyClass::MemoryOnly)`.
//! - `BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS-NONE-PUBLIC`:
//!   Condition: `self` is `PublicUnscoped`.
//!   Decision: returns absent secret custody classification for non-secret public single-use
//!   material.
//!   Dependency: `SingleUseFormDescriptor::secret_form`.
//!   Outcome: returns `None`.
//!
//! Branches (`SingleUseFormDescriptor::declared_byte_length`):
//! - `BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH@v2`:
//!   Condition: `self` is any closed `SingleUseFormDescriptor` variant.
//!   Decision: exhaustive `match` delegates byte-length extraction to
//!   `SecretFormDescriptor::declared_byte_length` on secret-backed variants and returns
//!   `declared_byte_length` directly on `PublicUnscoped`.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `declared_byte_length: usize`.
//!
//! Branches (`SingleUseFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-FORM-DESCRIPTOR-DISPLAY@v2`:
//!   Condition: `self` is `Unscoped`, `AssetScoped`, or `EntitlementScoped` formatted through
//!   `std::fmt::Display`.
//!   Decision: formats `<scope>:<secret_form>` from `self.scope().name()` and `secret_form`'s
//!   `Display` representation.
//!   Dependency: `SingleUseScope::name`, `SecretFormDescriptor::fmt`, and
//!   `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the canonical secret-backed single-use form-descriptor summary and returns
//!   `std::fmt::Result`.
//! - `BRANCH-FORM-DESCRIPTOR-DISPLAY-PUBLIC`:
//!   Condition: `self` is `PublicUnscoped { material_kind, declared_byte_length }` formatted
//!   through `std::fmt::Display`.
//!   Decision: formats `unscoped:public:<material_kind>:<declared_byte_length>B` from
//!   `SingleUseScope::Unscoped.name()`, `SingleUsePayloadKind::Public.name()`,
//!   `material_kind.name()`, and `declared_byte_length`.
//!   Dependency: `SingleUseScope::name`, `SingleUsePayloadKind::name`,
//!   `PublicSingleUseMaterialKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the canonical public single-use form-descriptor summary and returns
//!   `std::fmt::Result`.
//!
//! Branches (`SingleUseMaterial::payload_kind` and `SingleUseMaterial::fmt` for `std::fmt::Debug`):
//! - `BRANCH-MATERIAL-PAYLOAD-KIND`:
//!   Condition: `self` is `SingleUseMaterial::Secret(_)` or `SingleUseMaterial::Public(_)`.
//!   Decision: exhaustive `match` maps `Secret` to `SingleUsePayloadKind::Secret` and `Public` to
//!   `SingleUsePayloadKind::Public` without reading payload bytes.
//!   Dependency: none.
//!   Outcome: returns the matching `SingleUsePayloadKind`.
//! - `BRANCH-MATERIAL-DEBUG-METADATA-ONLY`:
//!   Condition: `SingleUseMaterial` formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` renders `SecretWrapper`'s form-descriptor-only `Debug` on
//!   `Secret` and `byte_length` alone on `Public`, never reading or formatting raw payload bytes.
//!   Dependency: `SecretWrapper::fmt` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes metadata-only `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::try_new`):
//! - `BRANCH-TRY-NEW-PAYLOAD-KIND-MISMATCH`:
//!   Condition: `params.form_descriptor.payload_kind() != params.material.payload_kind()`.
//!   Decision: rejects mismatched secret-versus-public payload construction and drops
//!   `params.material` immediately (zeroizing any `SecretWrapper` or `Vec<u8>` buffer in place)
//!   prior to error return.
//!   Dependency: `SingleUseFormDescriptor::payload_kind`, `SingleUseMaterial::payload_kind`,
//!   `SecretWrapper::drop`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: scrubs and drops `params.material` and returns
//!   `Err(SingleUseWrapperError::PayloadKindMismatch { expected_kind, actual_kind })`.
//! - `BRANCH-TRY-NEW-SECRET-FORM-MISMATCH@v2`:
//!   Condition: `params.form_descriptor` carries `Some(declared_secret_form)` and
//!   `params.material` is `SingleUseMaterial::Secret(secret)` with
//!   `declared_secret_form != secret.form_descriptor()`.
//!   Decision: rejects mismatched secret form descriptor and drops `secret` immediately so its
//!   private secret buffer zeroizes in place prior to error return.
//!   Dependency: `SingleUseFormDescriptor::secret_form`, `SecretWrapper::form_descriptor`, and
//!   `SecretWrapper::drop`.
//!   Outcome: drops and zeroizes `secret` and returns
//!   `Err(SingleUseWrapperError::SecretFormMismatch { declared_secret_form, actual_secret_form })`.
//! - `BRANCH-TRY-NEW-PUBLIC-ZERO-DECLARED-LENGTH`:
//!   Condition: `params.form_descriptor` is `PublicUnscoped { declared_byte_length: 0, .. }` and
//!   `params.material` is `SingleUseMaterial::Public(bytes)`.
//!   Decision: rejects zero-width public single-use form descriptor below
//!   `MIN_SINGLE_USE_BYTE_LENGTH` (`1`) and scrubs `bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `bytes` and returns `Err(SingleUseWrapperError::ZeroDeclaredByteLength)`.
//! - `BRANCH-TRY-NEW-PUBLIC-DECLARED-LENGTH-EXCEEDS-MAXIMUM`:
//!   Condition: `params.form_descriptor` is `PublicUnscoped { declared_byte_length, .. }` with
//!   `declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH` (`8_388_608`) and `params.material` is
//!   `SingleUseMaterial::Public(bytes)`.
//!   Decision: rejects oversized public single-use form descriptor exceeding
//!   `MAX_SINGLE_USE_BYTE_LENGTH` and scrubs `bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `bytes` and returns
//!   `Err(SingleUseWrapperError::DeclaredByteLengthExceedsMaximum { declared_byte_length, max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-TRY-NEW-PUBLIC-BYTE-LENGTH-MISMATCH`:
//!   Condition: `params.form_descriptor` is `PublicUnscoped { declared_byte_length, .. }` within
//!   `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` and `params.material` is
//!   `SingleUseMaterial::Public(bytes)` with `bytes.len() != declared_byte_length`.
//!   Decision: rejects public single-use payload whose actual byte length disagrees with
//!   `declared_byte_length` and scrubs `bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `bytes` and returns
//!   `Err(SingleUseWrapperError::ByteLengthMismatch { declared_byte_length, actual_byte_length })`.
//! - `BRANCH-TRY-NEW-VALID@v2`:
//!   Condition: either `params.form_descriptor` carries `Some(declared_secret_form)` matching
//!   `SingleUseMaterial::Secret(secret)`, or `params.form_descriptor` is
//!   `PublicUnscoped { declared_byte_length, .. }` within
//!   `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` matching
//!   `SingleUseMaterial::Public(bytes)` (`bytes.len() == declared_byte_length`).
//!   Decision: admits `params.form_descriptor` and moves `params.material` directly into private
//!   `!Clone` single-use custody without copying the underlying heap allocation.
//!   Dependency: `SingleUseFormDescriptor::secret_form` and `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Ok(SingleUseWrapper)` holding `form_descriptor` and private payload custody.
//!
//! Branches (`SingleUseWrapper::form_descriptor`):
//! - `BRANCH-INSPECT-FORM-DESCRIPTOR`:
//!   Condition: `SingleUseWrapper` borrowed by shared reference.
//!   Decision: reads `form_descriptor` without touching private payload bytes or consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `SingleUseFormDescriptor` by value.
//!
//! Branches (`SingleUseWrapper::inspect_for_receipt`):
//! - `BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH`:
//!   Condition: `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses receipt decoding before exposing payload bytes and without consuming `self`,
//!   leaving `self` available for move into the caller's pre-effect refusal error.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(SingleUseWrapperError::ReceiptFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-INSPECT-FOR-RECEIPT-BORROW@v2`:
//!   Condition: `self.form_descriptor == params.accepted_form`.
//!   Decision: borrows the private secret byte slice (via `SecretWrapper::expose_secret_bytes`) or
//!   private public-payload byte slice in place with zero heap allocation, zero byte copy, zero
//!   `&SecretWrapper` exposure, and zero consumption of `self`.
//!   Dependency: `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `Ok(&[u8])` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SingleUseWrapper::expose_secret_bytes`):
//! - `BRANCH-EXPOSE-SECRET-BYTES-BORROW@v2`:
//!   Condition: `SingleUseWrapper` borrowed by shared reference for in-memory evaluation.
//!   Decision: borrows the inner `SecretWrapper` byte slice or private public-payload byte slice
//!   in place without exposing `&SecretWrapper`, cloning, copying, or consuming `self`.
//!   Dependency: `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `&[u8]` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SingleUseWrapper::expose_for_custody`):
//! - `BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY@v2`:
//!   Condition: `self.form_descriptor().custody_class()` equals
//!   `Some(SecretCustodyClass::MemoryOnly)`.
//!   Decision: delegates to `SecretWrapper::expose_for_custody`, refusing persistent or at-rest
//!   custody exposure for memory-only secret material without exposing secret bytes or consuming
//!   `self`.
//!   Dependency: `SecretWrapper::expose_for_custody`.
//!   Outcome: returns
//!   `Err(SingleUseWrapperError::SecretWrapper(SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind }))`.
//! - `BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED@v2`:
//!   Condition: `self.form_descriptor().custody_class()` equals
//!   `Some(SecretCustodyClass::CustodyProtected)`.
//!   Decision: delegates to `SecretWrapper::expose_for_custody`, borrowing custody-eligible secret
//!   bytes in place for encrypted custody persistence without copying or consuming `self`.
//!   Dependency: `SecretWrapper::expose_for_custody`.
//!   Outcome: returns `Ok(&[u8])` borrowing the private secret bytes.
//! - `BRANCH-EXPOSE-FOR-CUSTODY-PUBLIC-ADMITTED`:
//!   Condition: `self.form_descriptor().payload_kind()` equals `SingleUsePayloadKind::Public`.
//!   Decision: borrows the non-secret public single-use byte slice in place for durable idempotency
//!   store custody without copying or consuming `self`.
//!   Dependency: `SingleUseFormDescriptor::payload_kind`.
//!   Outcome: returns `Ok(&[u8])` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SingleUseWrapper::admit_holder_assisted_grant`):
//! - `BRANCH-HOLDER-GRANT-ADMITTED-ASSET-SCOPE`:
//!   Condition: `self.form_descriptor().scope()` equals `SingleUseScope::AssetScope`.
//!   Decision: evaluates `SingleUseScope::admits_holder_assisted_grant` to admit holder-assisted
//!   zero-price grant authorship under asset scope without consuming `self`.
//!   Dependency: `SingleUseFormDescriptor::scope` and
//!   `SingleUseScope::admits_holder_assisted_grant`.
//!   Outcome: returns `Ok(self.form_descriptor())`.
//! - `BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE`:
//!   Condition: `self.form_descriptor().scope()` equals `SingleUseScope::EntitlementScope` or
//!   `SingleUseScope::Unscoped`.
//!   Decision: evaluates `SingleUseScope::admits_holder_assisted_grant` to refuse holder-assisted
//!   grant authorship outside asset scope without consuming `self`, preserving `self` for
//!   pre-effect move recovery.
//!   Dependency: `SingleUseFormDescriptor::scope` and
//!   `SingleUseScope::admits_holder_assisted_grant`.
//!   Outcome: returns
//!   `Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope: self.form_descriptor().scope() })`.
//!
//! Branches (`SingleUseWrapper::keyed_digest`):
//! - `BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM`:
//!   Condition: `params.context.len() > MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` (`65_535`).
//!   Decision: refuses oversized public context exceeding
//!   `MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` before scope-prefix framing or sponge
//!   initialization without exposing payload bytes or consuming `self`.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(SingleUseWrapperError::DigestContextExceedsMaximum { actual_byte_length: params.context.len(), max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH })`.
//! - `BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2`:
//!   Condition: `params.context.len() <= MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` and
//!   `params.digest_key` (`1..=MAX_DIGEST_KEY_BYTE_LENGTH`) or `params.customization`
//!   (`1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`) violates `SecretWrapper::keyed_digest` bounds on
//!   either secret-backed or public single-use payloads.
//!   Decision: enforces identical key and customization bounds before finalizing any sponge state
//!   and carries the `SecretWrapperError` bound refusal unchanged without exposing payload bytes or
//!   consuming `self`.
//!   Dependency: `SingleUseScope::tag` and `SecretWrapper::keyed_digest`.
//!   Outcome: returns `Err(SingleUseWrapperError::SecretWrapper(error))`.
//! - `BRANCH-KEYED-DIGEST-SUCCESS@v2`:
//!   Condition: `params.context.len() <= MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` and
//!   `params.digest_key` and `params.customization` satisfy `SecretWrapper::keyed_digest` bounds.
//!   Decision: prepends `[self.form_descriptor().scope().tag()]` to `params.context`, delegating
//!   secret-backed wrappers to `SecretWrapper::keyed_digest` and feeding `PublicUnscoped` wrappers
//!   into `tiny_keccak::Kmac::v256(params.digest_key, params.customization)` with
//!   `[PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG, public_material_kind.tag()]` (`0x80_u8`),
//!   `u32::try_from(declared_byte_length)` little-endian bytes,
//!   `u32::try_from(framed_context.len())` little-endian bytes, `framed_context`, and the borrowed
//!   public slice without copying payload bytes or consuming `self`.
//!   Dependency: `SingleUseScope::tag`, `PublicSingleUseMaterialKind::tag`,
//!   `SecretWrapper::keyed_digest`, `tiny_keccak::Kmac::v256`, and `tiny_keccak::Hasher`.
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`SingleUseWrapper::commit`):
//! - `BRANCH-COMMIT-DURABLE-CUSTODY-REFUSED-MEMORY-ONLY@v2`:
//!   Condition: `params.mode` equals `SingleUseCommitMode::DurableStoreCustody` and
//!   `self.form_descriptor().custody_class()` equals `Some(SecretCustodyClass::MemoryOnly)`.
//!   Decision: checks custody eligibility via `SingleUseWrapper::expose_for_custody`, refuses
//!   durable store custody on memory-only secret material prior to consumption, and preserves
//!   `self` unconsumed inside `SingleUseCommitError`.
//!   Dependency: `SingleUseWrapper::expose_for_custody`.
//!   Outcome: returns
//!   `Err(SingleUseCommitError { reason: SingleUseWrapperError::SecretWrapper(SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind }), unconsumed: self })`.
//! - `BRANCH-COMMIT-DURABLE-CUSTODY-SUCCESS@v2`:
//!   Condition: `params.mode` equals `SingleUseCommitMode::DurableStoreCustody` and either
//!   `self.form_descriptor().custody_class()` equals `Some(SecretCustodyClass::CustodyProtected)`
//!   or `self.form_descriptor().payload_kind()` equals `SingleUsePayloadKind::Public`.
//!   Decision: verifies custody eligibility via `SingleUseWrapper::expose_for_custody`, consumes
//!   `self` by value, and drops private payload custody so in-memory payload bytes scrub in place
//!   upon durable store custody transfer.
//!   Dependency: `SingleUseWrapper::expose_for_custody` and `SingleUseWrapper::drop`.
//!   Outcome: scrubs private payload custody on drop and returns
//!   `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::DurableStoreCustody })`.
//! - `BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE`:
//!   Condition: `params.mode` equals `SingleUseCommitMode::HolderAssistedGrantEmission` and
//!   `self.form_descriptor().scope()` equals `SingleUseScope::EntitlementScope` or
//!   `SingleUseScope::Unscoped`.
//!   Decision: checks grant admission via `SingleUseWrapper::admit_holder_assisted_grant`, refuses
//!   holder-assisted grant consumption outside `SingleUseScope::AssetScope` prior to consumption,
//!   and preserves `self` unconsumed inside `SingleUseCommitError`.
//!   Dependency: `SingleUseWrapper::admit_holder_assisted_grant`.
//!   Outcome: returns
//!   `Err(SingleUseCommitError { reason: SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope }, unconsumed: self })`.
//! - `BRANCH-COMMIT-HOLDER-GRANT-SUCCESS`:
//!   Condition: `params.mode` equals `SingleUseCommitMode::HolderAssistedGrantEmission` and
//!   `self.form_descriptor().scope()` equals `SingleUseScope::AssetScope`.
//!   Decision: verifies grant admission via `SingleUseWrapper::admit_holder_assisted_grant`,
//!   consumes `self` by value, and drops the inner `SecretWrapper` so its secret bytes zeroize in
//!   place upon holder-assisted grant output emission.
//!   Dependency: `SingleUseWrapper::admit_holder_assisted_grant` and `SecretWrapper::drop`.
//!   Outcome: zeroizes the inner `SecretWrapper` on drop and returns
//!   `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission })`.
//! - `BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS@v2`:
//!   Condition: `params.mode` equals `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `self` by value upon non-irreversible transform or stage output emission
//!   and drops private payload custody so wrapped secret or public bytes scrub in place.
//!   Dependency: `SingleUseWrapper::drop`.
//!   Outcome: scrubs private payload custody on drop and returns
//!   `Ok(SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::OutputEmission })`.
//!
//! Branches (`SingleUseWrapper::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY@v2`:
//!   Condition: `SingleUseWrapper` formatted via `std::fmt::Debug` (including inside product
//!   wrappers, family or orchestrator recovery errors, or direct workspace instrumentation).
//!   Decision: emits struct diagnostic output containing `form_descriptor` alone and never reads,
//!   encodes, summarizes, or formats any byte of the private `SecretWrapper` or public payload
//!   buffer.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the form-descriptor-only `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::fmt` for `std::fmt::Display`):
//! - `BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY@v2`:
//!   Condition: `SingleUseWrapper` formatted via `std::fmt::Display`.
//!   Decision: formats `SingleUseWrapper(<form_descriptor>)` delegating exclusively to
//!   `SingleUseFormDescriptor`'s `Display` output and never reads or emits any byte of the private
//!   `SecretWrapper` or public payload buffer.
//!   Dependency: `SingleUseFormDescriptor::fmt` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the form-descriptor-only `Display` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapper::drop`):
//! - `BRANCH-DROP-ZEROIZES-INNER-SECRET@v2`:
//!   Condition: `SingleUseWrapper` drops upon `commit` consumption, scope exit, interval-end purge,
//!   cancellation, or unrecovered error unwind.
//!   Decision: drops the owned private `SecretWrapper` or scrubs the private public byte buffer in
//!   place with `0_u8` prior to heap deallocation.
//!   Dependency: `SecretWrapper::drop` and `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual wrapped bytes in memory after wrapper drop.
//!
//! Branches (`SingleUseWrapperError::fmt` for `std::fmt::Display`):
//! - `BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE@v2`:
//!   Condition: any `SingleUseWrapperError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats the payload-kind mismatch, descriptor mismatch,
//!   byte-length bound violation, scope refusal, context bound violation, or underlying
//!   `SecretWrapperError` message from non-secret form descriptors, `SingleUsePayloadKind::name`,
//!   `SingleUseScope::name`, or length bounds alone.
//!   Dependency: `SingleUsePayloadKind::name`, `SingleUseScope::name`, `SecretFormDescriptor::fmt`,
//!   `SingleUseFormDescriptor::fmt`, `SecretWrapperError::fmt`, and
//!   `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseWrapperError::source` for `std::error::Error`):
//! - `BRANCH-WRAPPER-ERROR-SOURCE-DELEGATE`:
//!   Condition: `self` is `SingleUseWrapperError::SecretWrapper(inner)`.
//!   Decision: exhaustive `match` surfaces the carried `SecretWrapperError` reference as the
//!   underlying error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-WRAPPER-ERROR-SOURCE-NONE@v2`:
//!   Condition: `self` is `PayloadKindMismatch`, `SecretFormMismatch`, `ZeroDeclaredByteLength`,
//!   `DeclaredByteLengthExceedsMaximum`, `ByteLengthMismatch`, `ReceiptFormMismatch`,
//!   `HolderAssistedGrantRefusedForScope`, or `DigestContextExceedsMaximum`.
//!   Decision: exhaustive `match` identifies the error as originating directly in
//!   `single_use_wrapper` with zero lower source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SingleUseCommitError::into_unconsumed`):
//! - `BRANCH-COMMIT-ERROR-INTO-UNCONSUMED`:
//!   Condition: caller holds a `SingleUseCommitError` from a refused `SingleUseWrapper::commit`
//!   transition.
//!   Decision: consumes `self` by value and moves out `self.unconsumed` intact without cloning or
//!   exposing secret bytes.
//!   Dependency: none.
//!   Outcome: returns the unconsumed `SingleUseWrapper` by move.
//!
//! Branches (`SingleUseCommitError::fmt` for `std::fmt::Debug`):
//! - `BRANCH-COMMIT-ERROR-DEBUG-FORM-DESCRIPTOR-ONLY`:
//!   Condition: `SingleUseCommitError` formatted via `std::fmt::Debug`.
//!   Decision: emits struct diagnostic output containing `reason` and `unconsumed`'s
//!   form-descriptor-only `Debug` representation, never reading or formatting raw secret bytes.
//!   Dependency: `SingleUseWrapper::fmt` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the secret-free `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseCommitError::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMMIT-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: `SingleUseCommitError` formatted via `std::fmt::Display`.
//!   Decision: formats `reason` alongside `unconsumed.form_descriptor()` without reading or
//!   exposing raw secret bytes.
//!   Dependency: `SingleUseWrapperError::fmt`, `SingleUseFormDescriptor::fmt`, and
//!   `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SingleUseCommitError::source` for `std::error::Error`):
//! - `BRANCH-COMMIT-ERROR-SOURCE`:
//!   Condition: `SingleUseCommitError` inspected via `std::error::Error::source`.
//!   Decision: exposes `&self.reason` as the underlying `SingleUseWrapperError` source without
//!   touching `self.unconsumed`.
//!   Dependency: none.
//!   Outcome: returns `Some(&self.reason)`.
//!
//! Branches (`SingleUseWrapper::ct_eq` and `SingleUseWrapper::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-CT-EQ-MATCH@v2`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry
//!   identical `SingleUsePayloadKind` tags, identical `SingleUseScope` tags, and either matching
//!   `SecretWrapper` values (`SecretFormDescriptor` and secret bytes) or matching `PublicUnscoped`
//!   values (`PublicSingleUseMaterialKind` tag, `declared_byte_length`, and public payload byte
//!   slices).
//!   Decision: combines constant-time tag and length comparisons with `SecretWrapper::ct_eq` or
//!   constant-time public slice `ct_eq` without early data-dependent branching, and
//!   `PartialEq::eq` converts the resulting `subtle::Choice` via `bool::from`.
//!   Dependency: `SingleUsePayloadKind::tag`, `SingleUseScope::tag`,
//!   `PublicSingleUseMaterialKind::tag`, `subtle::ConstantTimeEq::ct_eq`, and
//!   `SecretWrapper::ct_eq`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-TEST-CT-EQ-MISMATCH@v2`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in
//!   `SingleUsePayloadKind` tag, `SingleUseScope` tag, `SecretFormDescriptor` or `PublicUnscoped`
//!   descriptor fields, or any payload byte position.
//!   Decision: combines constant-time tag, length, and byte-slice comparisons across both wrappers,
//!   yielding a zero `subtle::Choice` whenever payload kind, scope, descriptor, or content differs,
//!   and `PartialEq::eq` converts that `subtle::Choice` via `bool::from`.
//!   Dependency: `SingleUsePayloadKind::tag`, `SingleUseScope::tag`,
//!   `PublicSingleUseMaterialKind::tag`, `subtle::ConstantTimeEq::ct_eq`, and
//!   `SecretWrapper::ct_eq`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns
//!   `false`.
//!
//! Branches (`SingleUseCommitError::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry equal
//!   `reason` values and constant-time-equal `unconsumed` `SingleUseWrapper` values.
//!   Decision: compares `self.reason == other.reason` and delegates
//!   `self.unconsumed == other.unconsumed` to `SingleUseWrapper::eq`.
//!   Dependency: `SingleUseWrapperError::eq` and `SingleUseWrapper::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in
//!   `reason` or in `unconsumed` (`SingleUseFormDescriptor` or secret content).
//!   Decision: compares `self.reason == other.reason` and delegates
//!   `self.unconsumed == other.unconsumed` to `SingleUseWrapper::eq`.
//!   Dependency: `SingleUseWrapperError::eq` and `SingleUseWrapper::eq`.
//!   Outcome: returns `false`.

mod descriptors;
mod diagnostics_and_equality;
mod interface;
mod interface_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_commit_digest_and_lifecycle;
#[cfg(test)]
mod test_construction;
#[cfg(test)]
mod test_construction_and_inspection;
#[cfg(test)]
mod test_ct_equality;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_keyed_digest;

use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroize;

pub use self::interface::{
    HolderGrantAdmissionReturn, MAX_SINGLE_USE_BYTE_LENGTH,
    MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
    PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG, PublicSingleUseMaterialKind, ReceiptInspectionParams,
    SingleUseCommitError, SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
    SingleUseCommitReturn, SingleUseCustodyBytesReturn, SingleUseFormDescriptor,
    SingleUseKeyedDigestReturn, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseReceiptBytesReturn, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError, SingleUseWrapperReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ReceiptInspectionParamsOverrides, SingleUseCommitErrorOverrides,
    SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_receipt_inspection_params, build_single_use_commit_error, build_single_use_commit_params,
    build_single_use_commit_receipt, build_single_use_wrapper,
    build_single_use_wrapper_constructor_params,
};

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperError,
};

fn scrub_material(material: SingleUseMaterial) {
    match material {
        SingleUseMaterial::Secret(secret) => drop(secret),
        SingleUseMaterial::Public(mut bytes) => {
            bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            test_commit_digest_and_lifecycle::observe_scrubbed_public_slice(&bytes);
            bytes.zeroize();
        }
    }
}

impl SingleUseWrapper {
    /// Validates `params.form_descriptor` against `params.material` and moves `params.material` into non-cloneable single-use custody, scrubbing and dropping `params.material` immediately on any refusal.
    pub fn try_new(params: SingleUseWrapperConstructorParams) -> SingleUseWrapperReturn {
        let expected_kind = params.form_descriptor.payload_kind();
        let actual_kind = params.material.payload_kind();
        if expected_kind != actual_kind {
            scrub_material(params.material);
            return Err(SingleUseWrapperError::PayloadKindMismatch {
                expected_kind,
                actual_kind,
            });
        }
        match (params.form_descriptor, &params.material) {
            (
                SingleUseFormDescriptor::Unscoped {
                    secret_form: declared_secret_form,
                }
                | SingleUseFormDescriptor::AssetScoped {
                    secret_form: declared_secret_form,
                }
                | SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: declared_secret_form,
                },
                SingleUseMaterial::Secret(secret),
            ) => {
                let actual_secret_form = secret.form_descriptor();
                if declared_secret_form != actual_secret_form {
                    scrub_material(params.material);
                    return Err(SingleUseWrapperError::SecretFormMismatch {
                        declared_secret_form,
                        actual_secret_form,
                    });
                }
            }
            (
                SingleUseFormDescriptor::PublicUnscoped {
                    declared_byte_length,
                    ..
                },
                SingleUseMaterial::Public(bytes),
            ) => {
                if declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH {
                    scrub_material(params.material);
                    return Err(SingleUseWrapperError::ZeroDeclaredByteLength);
                }
                if declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH {
                    scrub_material(params.material);
                    return Err(SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
                        declared_byte_length,
                        max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                    });
                }
                let actual_byte_length = bytes.len();
                if actual_byte_length != declared_byte_length {
                    scrub_material(params.material);
                    return Err(SingleUseWrapperError::ByteLengthMismatch {
                        declared_byte_length,
                        actual_byte_length,
                    });
                }
            }
            (
                SingleUseFormDescriptor::Unscoped { .. }
                | SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. },
                SingleUseMaterial::Public(_),
            )
            | (SingleUseFormDescriptor::PublicUnscoped { .. }, SingleUseMaterial::Secret(_)) => {
                scrub_material(params.material);
                return Err(SingleUseWrapperError::PayloadKindMismatch {
                    expected_kind,
                    actual_kind,
                });
            }
        }
        Ok(Self {
            form_descriptor: params.form_descriptor,
            material: params.material,
        })
    }

    /// Returns this wrapper's closed [`SingleUseFormDescriptor`] without touching private payload bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.form_descriptor
    }

    /// Verifies `self.form_descriptor == params.accepted_form` and borrows the private payload byte slice in place for receipt decoding without consuming `self`.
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
        Ok(self.expose_secret_bytes())
    }

    /// Borrows the private secret or public payload byte slice in place for in-memory evaluation without consuming `self`.
    #[must_use]
    pub fn expose_secret_bytes(&self) -> &[u8] {
        match &self.material {
            SingleUseMaterial::Secret(secret) => secret.expose_secret_bytes(),
            SingleUseMaterial::Public(bytes) => bytes.as_slice(),
        }
    }

    /// Borrows the private payload byte slice for durable store custody persistence, refusing [`crate::secret_wrapper::SecretCustodyClass::MemoryOnly`] secrets while admitting [`crate::secret_wrapper::SecretCustodyClass::CustodyProtected`] secrets and [`SingleUseFormDescriptor::PublicUnscoped`] artifacts without consuming `self`.
    pub fn expose_for_custody(&self) -> SingleUseCustodyBytesReturn<'_> {
        match &self.material {
            SingleUseMaterial::Secret(secret) => secret
                .expose_for_custody()
                .map_err(SingleUseWrapperError::SecretWrapper),
            SingleUseMaterial::Public(bytes) => Ok(bytes.as_slice()),
        }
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

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`KeyedDigest`] framing `[self.form_descriptor().scope().tag()]` ahead of `params.context` without copying payload bytes or consuming `self`.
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
        match (self.form_descriptor, &self.material) {
            (
                SingleUseFormDescriptor::Unscoped { .. }
                | SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. },
                SingleUseMaterial::Secret(secret),
            ) => {
                let framed_params = KeyedDigestParams {
                    digest_key: params.digest_key,
                    customization: params.customization,
                    context: &framed_context,
                };
                secret
                    .keyed_digest(framed_params)
                    .map_err(SingleUseWrapperError::SecretWrapper)
            }
            (
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind,
                    declared_byte_length,
                },
                SingleUseMaterial::Public(bytes),
            ) => {
                if params.digest_key.is_empty() {
                    return Err(SingleUseWrapperError::SecretWrapper(
                        SecretWrapperError::EmptyDigestKey,
                    ));
                }
                if params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
                    return Err(SingleUseWrapperError::SecretWrapper(
                        SecretWrapperError::DigestKeyExceedsMaximum {
                            actual_byte_length: params.digest_key.len(),
                            max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
                        },
                    ));
                }
                if params.customization.is_empty() {
                    return Err(SingleUseWrapperError::SecretWrapper(
                        SecretWrapperError::EmptyDigestCustomization,
                    ));
                }
                if params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH {
                    return Err(SingleUseWrapperError::SecretWrapper(
                        SecretWrapperError::DigestCustomizationExceedsMaximum {
                            actual_byte_length: params.customization.len(),
                            max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
                        },
                    ));
                }
                let Ok(declared_len_u32) = u32::try_from(declared_byte_length) else {
                    return Err(SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
                        declared_byte_length,
                        max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                    });
                };
                let Ok(context_len_u32) = u32::try_from(framed_context.len()) else {
                    return Err(SingleUseWrapperError::DigestContextExceedsMaximum {
                        actual_byte_length: params.context.len(),
                        max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
                    });
                };
                let mut kmac = Kmac::v256(params.digest_key, params.customization);
                kmac.update(&[PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG, material_kind.tag()]);
                kmac.update(&declared_len_u32.to_le_bytes());
                kmac.update(&context_len_u32.to_le_bytes());
                kmac.update(&framed_context);
                kmac.update(bytes);

                let mut digest_bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
                kmac.finalize(&mut digest_bytes);
                Ok(KeyedDigest {
                    bytes: digest_bytes,
                })
            }
            (
                SingleUseFormDescriptor::Unscoped { .. }
                | SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. },
                SingleUseMaterial::Public(_),
            )
            | (SingleUseFormDescriptor::PublicUnscoped { .. }, SingleUseMaterial::Secret(_)) => {
                Err(SingleUseWrapperError::PayloadKindMismatch {
                    expected_kind: self.form_descriptor.payload_kind(),
                    actual_kind: self.material.payload_kind(),
                })
            }
        }
    }

    /// Consumes `self` once under `params.mode`, dropping and scrubbing private payload custody on admission or returning `self` unconsumed inside [`SingleUseCommitError`] on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseCommitReturn {
        let form_descriptor = self.form_descriptor;
        match params.mode {
            SingleUseCommitMode::DurableStoreCustody => {
                if let Err(reason) = self.expose_for_custody() {
                    return Err(SingleUseCommitError {
                        reason,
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
