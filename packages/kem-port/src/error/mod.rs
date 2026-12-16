//! Concrete-independent failure dispositions, family-level refusal details, and thread-safe credential KEM error types with pre-effect single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!
//! This family-port error folder isolates `kem-port` callers, stage concretes, and saga orchestration from concrete, vendor, pairing, and lattice error vocabularies while preserving full member-error type fidelity and single-use secret custody.
//! Every failure pairs a concrete-independent `KemDisposition` with either a uniquely owned opaque member error source (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference downcasting solely by callers naming that concrete's error type) or a closed `KemRefusalDetail`, and returns any unconsumed move-only single-use `IssuanceSecretProduct`, `SingleUseCredentialProduct`, `ReissueWitnessProduct`, or `SingleUseEncapsulatedKeyProduct` wrapper by move on pre-effect refusal without `Arc`/`Rc` sharing or raw secret exposure.
//!
//! Requirements:
//! - `CD-08`
//! - `CR-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` without declaring wire codes or boundary decoders (because error classifications are in-memory failure values that are never persisted in outcome records or reconstructed from stored codes):
//!   - `KemDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn is_pre_effect(self) -> bool` and `const fn admits_single_use_recovery(self) -> bool` returning `true` on `ValueRefusal` and `PreEffectFailure` and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!   - `KemRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`), exposing `const fn admits_single_use_recovery(self) -> bool` returning `true` on `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, and `KeyPayloadMismatch`, and `false` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` (because `ReplayedFailure` returned any unconsumed single-use wrappers on the initial refusal and `AlreadyClaimedSingleUseOutput` arises only after a committed settlement erased the custodied input and delivered the recorded single-use output once).
//!   - `KemErrorCauseKind` (`MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`) classifying the two closed family-level cause arms without text comparison.
//!   - `KemSingleUseProductKind` (`IssuanceSecret`, `Credential`, `ReissueWitness`, `EncapsulatedKey`, spellings `"issuance_secret"`, `"single_use_credential"`, `"reissue_witness"`, `"single_use_encapsulated_key"`), exposing `const fn secret_material_kind(self) -> SecretMaterialKind` (`SecretMaterialKind::IssuanceSecret`, `DecryptedCredential`, `ProtocolWitness`, `DerivedKeyMaterial`) and `const fn secret_custody_class(self) -> SecretCustodyClass` (`CustodyProtected` on `IssuanceSecret`; `MemoryOnly` on `Credential`, `ReissueWitness`, and `EncapsulatedKey`) over [`boundary_wrappers::secret_wrapper`].
//! - Closed family-level refusal detail `KemRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), exposing `const fn kind(&self) -> KemRefusalKind` and `const fn admits_single_use_recovery(&self) -> bool`:
//!   - `ReceiptFormRefusal { operation: KemOperation, expected_slot: Option<KemInputSlot> }` over `KemOperation` and `KemInputSlot` from [`crate::declaration`] (carrying closed identifiers rather than text slot names; `expected_slot` is `Some(slot)` when an individual input slot's received form descriptor fails pre-decode receipt acceptance and `None` when pre-decode receipt acceptance refuses stage-level plan parameters or member scope, including holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` per `CD-08` or zero-input `KemOperation::Setup`);
//!   - `UnselectedIdentifier { identifier: KemIdentifier }` over `KemIdentifier` from [`crate::declaration`];
//!   - `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` over data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] (holding zero stored errors, error strings, or error codes);
//!   - `LiveLeaseConflict`;
//!   - `KeyPayloadMismatch`;
//!   - `AlreadyClaimedSingleUseOutput`.
//! - Opaque member-source aliases, closed cause, move-only single-use recovery payload, uniquely owned family error, and `test-support` builders:
//!   - Named opaque-source aliases `KemOpaqueMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `KemBorrowedMemberSource<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), and `KemStdErrorSource<'a>` (`&'a (dyn std::error::Error + 'static)`) keeping every method signature free of inline trait-object compositions.
//!   - Closed family-level cause `KemErrorCause` (`Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`; `MemberSource(KemOpaqueMemberSource)` and `RefusalDetail(KemRefusalDetail)`), exposing `from_member_error<E>(source: E) -> Self` (`E: std::error::Error + Send + Sync + 'static`), `const fn kind(&self) -> KemErrorCauseKind`, `const fn admits_single_use_recovery(&self) -> bool`, `member_source(&self) -> Option<KemBorrowedMemberSource<'_>>`, `downcast_member_source_ref<E>(&self) -> Option<&E>` (`E: std::error::Error + 'static`), and `const fn refusal_detail(&self) -> Option<&KemRefusalDetail>`, with unconditional outer `PartialEq` and `Eq` matching `(MemberSource(_), MemberSource(_))` as `true` (leaving member-error equality to typed reference downcasting) and comparing `(RefusalDetail(left), RefusalDetail(right))` by `KemRefusalDetail` equality.
//!   - Move-only single-use recovery payload `KemUnconsumedInput` (omitting `Clone` and `Copy`, `Send + Sync + 'static`; `IssuanceSecret(IssuanceSecretProduct)`, `Credential(SingleUseCredentialProduct)`, and `ReissueWitness(ReissueWitnessProduct)` over [`protocol_products::credential_forms`], plus `EncapsulatedKey(SingleUseEncapsulatedKeyProduct)` over [`protocol_products::capsule_and_key_forms`]):
//!     - Exposes `const fn kind(&self) -> KemSingleUseProductKind`, `credential_form(&self) -> CredentialForm`, `identity_scope(&self) -> IdentityScope`, `single_use_scope(&self) -> SingleUseScope` over [`boundary_wrappers::single_use_wrapper`], `admits_holder_assisted_grant(&self) -> bool` (`CD-08`), `const fn secret_material_kind(&self) -> SecretMaterialKind`, and `const fn secret_custody_class(&self) -> SecretCustodyClass` over [`boundary_wrappers::secret_wrapper`].
//!     - Exposes two-arm consuming extractors `try_into_issuance_secret(self) -> KemExtractIssuanceSecretReturn`, `try_into_credential(self) -> KemExtractSingleUseCredentialReturn`, `try_into_reissue_witness(self) -> KemExtractReissueWitnessReturn`, and `try_into_encapsulated_key(self) -> KemExtractSingleUseEncapsulatedKeyReturn` (`Result<Product, KemUnconsumedInput>`, returning `Err(self)` unconsumed by move on variant mismatch so single-use custody is never dropped on a mismatched probe).
//!     - Implements form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` (delegating to the wrapped product wrappers so raw secret bytes never reach diagnostics or logs), zeroize-on-drop secret scrubbing through the wrapped products, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` (gated to test configuration because secret-content equality is prohibited in production builds).
//!   - Dismantled error parts `KemErrorParts` (`{ pub disposition: KemDisposition, pub cause: KemErrorCause, pub unconsumed_single_use: Option<KemUnconsumedInput> }`, move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) and uniquely owned family error `KemError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero concrete variants, zero raw secret bytes):
//!     - Enumerates `ValueRefusal { cause: KemErrorCause, unconsumed_single_use: Option<KemUnconsumedInput> }`, `PreEffectFailure { cause: KemErrorCause, unconsumed_single_use: Option<KemUnconsumedInput> }`, `SettledPostEffectFailure { cause: KemErrorCause }`, and `AmbiguousInFlightFailure { cause: KemErrorCause }` (omitting `unconsumed_single_use` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure` so post-custody and in-flight failures cannot carry pre-effect single-use wrappers at compile time, and bounding pre-effect recovery to `Option<KemUnconsumedInput>` because every `kem-port` operation consumes at most one single-use input).
//!     - Exposes total panic-free constructors `from_value_refusal_member<E>`, `from_pre_effect_member<E>`, `from_settled_post_effect_member<E>`, `from_ambiguous_in_flight_member<E>` (`E: std::error::Error + Send + Sync + 'static`), `from_receipt_form_refusal`, `from_unselected_identifier`, `from_replayed_failure` (binding `unconsumed_single_use: None`), `from_live_lease_conflict`, `from_key_payload_mismatch`, and `from_already_claimed_single_use_output` (binding `unconsumed_single_use: None`).
//!     - Exposes non-consuming inspection `const fn disposition(&self) -> KemDisposition`, `const fn cause(&self) -> &KemErrorCause`, `const fn cause_kind(&self) -> KemErrorCauseKind`, `member_source(&self) -> Option<KemBorrowedMemberSource<'_>>`, `downcast_member_source_ref<E>(&self) -> Option<&E>` (`E: std::error::Error + 'static`), `const fn refusal_detail(&self) -> Option<&KemRefusalDetail>`, `const fn unconsumed_single_use(&self) -> Option<&KemUnconsumedInput>`, `const fn has_unconsumed_single_use(&self) -> bool`, and `const fn is_recovery_consistent(&self) -> bool`.
//!     - Exposes consuming by-value recovery extractors `into_unconsumed_single_use(self) -> Option<KemUnconsumedInput>` and `into_parts(self) -> KemErrorParts`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, `std::error::Error::source(&self) -> Option<KemStdErrorSource<'_>>`, and `#[cfg(any(test, feature = "test-support"))]` outer `PartialEq` and `Eq` over disposition, outer cause, and constant-time single-use wrapper equality.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: concrete-independent thread-safe test member error `SampleKemMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `AlgebraicInvariantRefused` and `InnerCollaboratorFailure`), single-use recovery fixture builder `build_kem_unconsumed_input_for_kind(kind: KemSingleUseProductKind) -> KemUnconsumedInput`, `KemErrorPartsOverrides`, `build_kem_error_parts`, `KemErrorOverrides`, and `build_kem_error`.
//!
//! Branches (`KemDisposition::name`, `KemRefusalKind::name`, `KemErrorCauseKind::name`, `KemSingleUseProductKind::name`, and `std::fmt::Display` on those four identifiers):
//! - `BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `KemDisposition`, `KemRefusalKind`, `KemErrorCauseKind`, or `KemSingleUseProductKind` is queried via `name(self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `std::fmt::Display::fmt` writes `self.name()` directly to the formatter.
//!   Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_str`.
//!   Outcome: `name(self)` returns the variant's distinct static `&'static str` spelling and `fmt` returns `std::fmt::Result`.
//!
//! Branches (`KemDisposition::is_pre_effect`, `KemDisposition::admits_single_use_recovery`, `KemRefusalKind::admits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY`:
//!   Condition: `self` is `KemDisposition::ValueRefusal` or `KemDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies the failure as occurring before any irreversible effect enters in-flight store custody, admitting by-move single-use input recovery.
//!   Dependency: none.
//!   Outcome: `is_pre_effect` and `admits_single_use_recovery` return `true`.
//! - `BRANCH-DISPOSITION-POST-OR-IN-FLIGHT-NO-RECOVERY`:
//!   Condition: `self` is `KemDisposition::SettledPostEffectFailure` or `KemDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies the failure as occurring after store custody transfer or settlement, refusing pre-effect single-use input recovery.
//!   Dependency: none.
//!   Outcome: `is_pre_effect` and `admits_single_use_recovery` return `false`.
//! - `BRANCH-REFUSAL-KIND-PRE-CUSTODY-ADMITS-RECOVERY`:
//!   Condition: `self` is `KemRefusalKind::ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`.
//!   Decision: exhaustive `match` identifies pre-custody family refusals capable of returning handed single-use inputs unconsumed by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSAL-KIND-REPLAY-OR-CLAIMED-NO-RECOVERY`:
//!   Condition: `self` is `KemRefusalKind::ReplayedFailure` or `KemRefusalKind::AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` refuses single-use wrapper attachment on settled-failure replay and duplicate claim-once output requests.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`KemSingleUseProductKind::secret_material_kind`, `KemSingleUseProductKind::secret_custody_class`):
//! - `BRANCH-SINGLE-USE-PRODUCT-KIND-CUSTODY-PROTECTED`:
//!   Condition: `self` is `KemSingleUseProductKind::IssuanceSecret`.
//!   Decision: exhaustive `match` maps `IssuanceSecret` onto `SecretMaterialKind::IssuanceSecret` and delegates custody classification to `SecretMaterialKind::custody_class`.
//!   Dependency: `SecretMaterialKind::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `SecretMaterialKind::IssuanceSecret` and `SecretCustodyClass::CustodyProtected`.
//! - `BRANCH-SINGLE-USE-PRODUCT-KIND-MEMORY-ONLY`:
//!   Condition: `self` is `KemSingleUseProductKind::Credential`, `ReissueWitness`, or `EncapsulatedKey`.
//!   Decision: exhaustive `match` maps `Credential` to `SecretMaterialKind::DecryptedCredential`, `ReissueWitness` to `SecretMaterialKind::ProtocolWitness`, and `EncapsulatedKey` to `SecretMaterialKind::DerivedKeyMaterial`, each resolving through `SecretMaterialKind::custody_class` to `SecretCustodyClass::MemoryOnly`.
//!   Dependency: `SecretMaterialKind::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns the matching memory-only `SecretMaterialKind` and `SecretCustodyClass::MemoryOnly`.
//!
//! Branches (`KemRefusalDetail::kind`, `KemRefusalDetail::admits_single_use_recovery`, `KemRefusalDetail::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-RECOVERY`:
//!   Condition: any closed `KemRefusalDetail` variant is queried via `kind(&self)` or `admits_single_use_recovery(&self)`.
//!   Decision: exhaustive `match` maps the variant onto its `KemRefusalKind` and delegates `admits_single_use_recovery` to `KemRefusalKind::admits_single_use_recovery`.
//!   Dependency: `KemRefusalKind::admits_single_use_recovery`.
//!   Outcome: returns the matching `KemRefusalKind` or `bool`.
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE`:
//!   Condition: any `KemRefusalDetail` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats `ReceiptFormRefusal` from `operation.name()` and `expected_slot` (`slot.name()` when `Some(slot)` or stage-level scope/purpose refusal when `None`), `UnselectedIdentifier` from `identifier.name()`, `ReplayedFailure` from non-secret `SettlementOutcomeEnvelope` metadata (`record_version().name()`, `outcome_kind().name()`, `fencing_token()`, `settled_at_unix_millis()`), and unit refusal variants from `self.kind().name()`.
//!   Dependency: `KemOperation::name`, `KemInputSlot::name`, and `KemIdentifier::name` from [`crate::declaration`], `SettlementOutcomeEnvelope` getters from [`boundary_wrappers::idempotency_primitives`], `KemRefusalKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`KemErrorCause::from_member_error`, `KemErrorCause::kind`, `KemErrorCause::admits_single_use_recovery`, `KemErrorCause::member_source`, `KemErrorCause::downcast_member_source_ref`, `KemErrorCause::refusal_detail`, `KemErrorCause::eq`, `KemErrorCause::fmt`):
//! - `BRANCH-ERROR-CAUSE-FROM-MEMBER-SOURCE-AND-DOWNCAST`:
//!   Condition: `KemErrorCause::from_member_error(source)` wraps a concrete member error of type `E: std::error::Error + Send + Sync + 'static`, and `kind`, `admits_single_use_recovery`, `member_source`, or `downcast_member_source_ref::<E>` is evaluated on `KemErrorCause::MemberSource(_)`.
//!   Decision: boxes `source` without altering it, reports `KemErrorCauseKind::MemberSource` and `admits_single_use_recovery() == true`, borrows `Some(&**source)` on `member_source`, and downcasts by reference to `Some(&E)` when the caller supplies the concrete's exact error type `E`.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `KemErrorCause::MemberSource`, `KemErrorCauseKind::MemberSource`, `true`, `Some(KemBorrowedMemberSource<'_>)`, and `Some(&E)`.
//! - `BRANCH-ERROR-CAUSE-DOWNCAST-MISMATCH-OR-REFUSAL`:
//!   Condition: `downcast_member_source_ref::<OtherError>` is called on `KemErrorCause::MemberSource(_)` with a non-matching error type `OtherError`, or `member_source` / `downcast_member_source_ref` is called on `KemErrorCause::RefusalDetail(_)`.
//!   Decision: trait-object reference downcast fails closed on type mismatch and `RefusalDetail` reports no opaque member source.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-CAUSE-REFUSAL-DETAIL-PROJECTION`:
//!   Condition: `kind`, `admits_single_use_recovery`, or `refusal_detail` is called on `KemErrorCause::RefusalDetail(detail)` or `refusal_detail` is called on `KemErrorCause::MemberSource(_)`.
//!   Decision: exhaustive `match` returns `KemErrorCauseKind::RefusalDetail`, delegates `admits_single_use_recovery` to `detail.admits_single_use_recovery()`, and returns `Some(detail)` on `RefusalDetail` or `None` on `MemberSource`.
//!   Dependency: `KemRefusalDetail::admits_single_use_recovery`.
//!   Outcome: returns `KemErrorCauseKind`, `bool`, or `Option<&KemRefusalDetail>`.
//! - `BRANCH-ERROR-CAUSE-OUTER-EQUALITY-MEMBER-SOURCES`:
//!   Condition: `PartialEq::eq` compares `(KemErrorCause::MemberSource(_), KemErrorCause::MemberSource(_))`.
//!   Decision: compares the outer cause classification as equal without inspecting opaque member payloads (whose concrete values are asserted independently via typed reference downcasting).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-CAUSE-OUTER-EQUALITY-REFUSAL-OR-CROSS-ARM`:
//!   Condition: `PartialEq::eq` compares `(RefusalDetail(left), RefusalDetail(right))` or a mixed `(MemberSource(_), RefusalDetail(_))` / `(RefusalDetail(_), MemberSource(_))` pair.
//!   Decision: delegates `(RefusalDetail(left), RefusalDetail(right))` to `KemRefusalDetail::eq` and returns `false` on cross-arm comparisons.
//!   Dependency: `KemRefusalDetail::eq`.
//!   Outcome: returns `left == right` on matching `RefusalDetail` arms and `false` across distinct arms.
//! - `BRANCH-ERROR-CAUSE-DISPLAY-DELEGATION`:
//!   Condition: `KemErrorCause` is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates `MemberSource(source)` to `source`'s `Display` implementation and `RefusalDetail(detail)` to `KemRefusalDetail::fmt`.
//!   Dependency: `std::fmt::Display::fmt` and `KemRefusalDetail::fmt`.
//!   Outcome: writes the underlying secret-free cause message and returns `std::fmt::Result`.
//!
//! Branches (`KemUnconsumedInput::kind`, `KemUnconsumedInput::credential_form`, `KemUnconsumedInput::identity_scope`, `KemUnconsumedInput::single_use_scope`, `KemUnconsumedInput::admits_holder_assisted_grant`, `KemUnconsumedInput::secret_material_kind`, `KemUnconsumedInput::secret_custody_class`):
//! - `BRANCH-UNCONSUMED-INPUT-PROJECTIONS-AND-ASSET-GRANT`:
//!   Condition: `KemUnconsumedInput` wraps an asset-scoped `IssuanceSecretProduct`, `SingleUseCredentialProduct`, `ReissueWitnessProduct`, or `SingleUseEncapsulatedKeyProduct` (`IdentityScope::Asset`).
//!   Decision: exhaustive `match` projects `KemSingleUseProductKind`, reads `credential_form` and `identity_scope` from the product's form descriptor, maps `IdentityScope::Asset` onto `SingleUseScope::AssetScope` via `IdentityScope::to_single_use_scope`, admits holder-assisted grant authorship via `SingleUseScope::admits_holder_assisted_grant` (`CD-08`), and delegates `secret_material_kind` and `secret_custody_class` to `KemSingleUseProductKind`.
//!   Dependency: product `form_descriptor` accessors in [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`], `IdentityScope::to_single_use_scope`, `SingleUseScope::admits_holder_assisted_grant` from [`boundary_wrappers::single_use_wrapper`], and `KemSingleUseProductKind` projections over [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns the matching `KemSingleUseProductKind`, `CredentialForm`, `IdentityScope::Asset`, `SingleUseScope::AssetScope`, `true` for `admits_holder_assisted_grant`, `SecretMaterialKind`, and `SecretCustodyClass`.
//! - `BRANCH-UNCONSUMED-INPUT-ENTITLEMENT-GRANT-REFUSED`:
//!   Condition: `KemUnconsumedInput` wraps an entitlement-scoped single-use product (`IdentityScope::Entitlement`).
//!   Decision: projects `IdentityScope::Entitlement` and `SingleUseScope::EntitlementScope` and refuses holder-assisted grant authorship via `SingleUseScope::admits_holder_assisted_grant` (`CD-08`).
//!   Dependency: product `form_descriptor` accessors in [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`], `IdentityScope::to_single_use_scope`, and `SingleUseScope::admits_holder_assisted_grant` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: `identity_scope` returns `IdentityScope::Entitlement`, `single_use_scope` returns `SingleUseScope::EntitlementScope`, and `admits_holder_assisted_grant` returns `false`.
//!
//! Branches (`KemUnconsumedInput::try_into_issuance_secret`, `KemUnconsumedInput::try_into_credential`, `KemUnconsumedInput::try_into_reissue_witness`, `KemUnconsumedInput::try_into_encapsulated_key`):
//! - `BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MATCH`:
//!   Condition: `self` matches the target `KemUnconsumedInput` variant requested by `try_into_issuance_secret`, `try_into_credential`, `try_into_reissue_witness`, or `try_into_encapsulated_key`.
//!   Decision: exhaustive `match` unwraps and moves the owned single-use product out of `self` without copying secret bytes.
//!   Dependency: none.
//!   Outcome: returns `Ok(product)` transferring single-use custody by move.
//! - `BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MISMATCH-PRESERVES-CUSTODY`:
//!   Condition: `self` holds a `KemUnconsumedInput` variant different from the requested `try_into_*` extractor.
//!   Decision: exhaustive `match` refuses extraction and returns `self` unchanged by move so unconsumed single-use custody is never dropped on a mismatched probe.
//!   Dependency: none.
//!   Outcome: returns `Err(self)` carrying the unconsumed single-use wrapper intact.
//!
//! Branches (`KemUnconsumedInput::fmt` for `Debug` and `Display`, `KemErrorParts::fmt` for `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `KemUnconsumedInput::ct_eq` and `KemUnconsumedInput::eq`):
//! - `BRANCH-UNCONSUMED-INPUT-FORM-DESCRIPTOR-FORMATTING`:
//!   Condition: `KemUnconsumedInput` (directly or inside `KemErrorParts` or `KemError`) is formatted through `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates exclusively to the wrapped single-use product's form-descriptor-only `Debug` and `Display` implementations without reading or formatting any private secret byte.
//!   Dependency: product `Debug::fmt` and `Display::fmt` in [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUT-TEST-CT-EQ-SAME-VARIANT`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` hold the same `KemUnconsumedInput` variant.
//!   Decision: delegates constant-time comparison to the wrapped product's `subtle::ConstantTimeEq::ct_eq` over form descriptor and secret content, and `PartialEq::eq` converts the resulting `subtle::Choice` via `bool::from`.
//!   Dependency: product `subtle::ConstantTimeEq::ct_eq` in [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`] and `subtle::Choice`.
//!   Outcome: returns `subtle::Choice` (`1_u8` when form descriptor and secret bytes match, `0_u8` when either differs) and `bool`.
//! - `BRANCH-UNCONSUMED-INPUT-TEST-CT-EQ-DISTINCT-VARIANTS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` hold different `KemUnconsumedInput` variants.
//!   Decision: exhaustive `match` returns `subtle::Choice::from(0_u8)` and `false` across distinct single-use product kinds.
//!   Dependency: `subtle::Choice::from`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//!
//! Branches (`KemError::from_value_refusal_member`, `KemError::from_pre_effect_member`, `KemError::from_settled_post_effect_member`, `KemError::from_ambiguous_in_flight_member`, `KemError::from_receipt_form_refusal`, `KemError::from_unselected_identifier`, `KemError::from_replayed_failure`, `KemError::from_live_lease_conflict`, `KemError::from_key_payload_mismatch`, `KemError::from_already_claimed_single_use_output`):
//! - `BRANCH-KEM-ERROR-CONSTRUCT-PRE-EFFECT-MEMBER-OR-REFUSAL`:
//!   Condition: `from_value_refusal_member`, `from_pre_effect_member`, `from_receipt_form_refusal`, `from_unselected_identifier`, `from_live_lease_conflict`, or `from_key_payload_mismatch` is invoked with `unconsumed_single_use: Option<KemUnconsumedInput>`.
//!   Decision: constructs `KemError::ValueRefusal` (`from_value_refusal_member`, `from_receipt_form_refusal`, `from_key_payload_mismatch`) or `KemError::PreEffectFailure` (`from_pre_effect_member`, `from_unselected_identifier`, `from_live_lease_conflict`) pairing the boxed opaque member source or `KemRefusalDetail` with `unconsumed_single_use` moved intact.
//!   Dependency: `KemErrorCause::from_member_error`.
//!   Outcome: returns the constructed pre-effect `KemError` preserving any unconsumed single-use wrapper by move.
//! - `BRANCH-KEM-ERROR-CONSTRUCT-POST-CUSTODY-OR-DEPLETED-REFUSAL`:
//!   Condition: `from_settled_post_effect_member`, `from_ambiguous_in_flight_member`, `from_replayed_failure`, or `from_already_claimed_single_use_output` is invoked.
//!   Decision: constructs `KemError::SettledPostEffectFailure` or `KemError::AmbiguousInFlightFailure` without a single-use recovery slot, or constructs `KemError::ValueRefusal` carrying `KemRefusalDetail::ReplayedFailure { outcome }` or `KemRefusalDetail::AlreadyClaimedSingleUseOutput` with `unconsumed_single_use: None`.
//!   Dependency: `KemErrorCause::from_member_error`.
//!   Outcome: returns `KemError` carrying zero unconsumed single-use wrappers (`has_unconsumed_single_use() == false`).
//!
//! Branches (`KemError::disposition`, `KemError::cause`, `KemError::cause_kind`, `KemError::member_source`, `KemError::downcast_member_source_ref`, `KemError::refusal_detail`, `KemError::unconsumed_single_use`, `KemError::has_unconsumed_single_use`, `KemError::is_recovery_consistent`):
//! - `BRANCH-KEM-ERROR-INSPECT-PRE-EFFECT-AND-RECOVERY-CONSISTENCY`:
//!   Condition: `KemError::ValueRefusal` or `KemError::PreEffectFailure` is queried via `KemError`'s non-consuming inspection methods.
//!   Decision: projects `KemDisposition::ValueRefusal` or `PreEffectFailure`, borrows `cause` and `unconsumed_single_use.as_ref()` in place, delegates member-source and refusal-detail inspection to `KemErrorCause`, and evaluates `is_recovery_consistent` as `!self.has_unconsumed_single_use() || (self.disposition().admits_single_use_recovery() && self.cause().admits_single_use_recovery())` (detecting any raw enum literal attaching `Some(_)` to `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Dependency: `KemDisposition::admits_single_use_recovery` and `KemErrorCause` inspection methods.
//!   Outcome: returns the projected `KemDisposition`, `&KemErrorCause`, `KemErrorCauseKind`, `Option<KemBorrowedMemberSource<'_>>`, `Option<&E>`, `Option<&KemRefusalDetail>`, `Option<&KemUnconsumedInput>`, or `bool`.
//! - `BRANCH-KEM-ERROR-INSPECT-POST-OR-IN-FLIGHT`:
//!   Condition: `KemError::SettledPostEffectFailure` or `KemError::AmbiguousInFlightFailure` is queried via `KemError`'s non-consuming inspection methods.
//!   Decision: projects `KemDisposition::SettledPostEffectFailure` or `AmbiguousInFlightFailure`, delegates cause inspection to `KemErrorCause`, and reports `unconsumed_single_use() == None`, `has_unconsumed_single_use() == false`, and `is_recovery_consistent() == true`.
//!   Dependency: `KemErrorCause` inspection methods.
//!   Outcome: returns the post-effect or in-flight disposition, borrowed cause projections, `None` for `unconsumed_single_use`, `false` for `has_unconsumed_single_use`, and `true` for `is_recovery_consistent`.
//!
//! Branches (`KemError::into_unconsumed_single_use`, `KemError::into_parts`):
//! - `BRANCH-KEM-ERROR-EXTRACT-UNCONSUMED-BY-MOVE`:
//!   Condition: `into_unconsumed_single_use(self)` or `into_parts(self)` is called on a `KemError::ValueRefusal` or `KemError::PreEffectFailure` carrying `Some(unconsumed)`.
//!   Decision: consumes `self` by value and moves `Some(unconsumed)` out (dropping `cause` on `into_unconsumed_single_use`, or returning `KemErrorParts { disposition, cause, unconsumed_single_use: Some(unconsumed) }` on `into_parts`).
//!   Dependency: none.
//!   Outcome: returns `Some(KemUnconsumedInput)` or `KemErrorParts` delivering the unconsumed single-use wrapper intact by move.
//! - `BRANCH-KEM-ERROR-EXTRACT-NONE-WHEN-ABSENT-OR-POST-EFFECT`:
//!   Condition: `into_unconsumed_single_use(self)` or `into_parts(self)` is called on a `KemError` carrying no unconsumed single-use wrapper (including `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`).
//!   Decision: consumes `self` by value and yields `None` for `unconsumed_single_use`.
//!   Dependency: none.
//!   Outcome: `into_unconsumed_single_use` returns `None` and `into_parts` returns `KemErrorParts` with `unconsumed_single_use: None`.
//!
//! Branches (`KemError::fmt` for `Debug` and `Display`, `KemError::source` for `std::error::Error`, and `#[cfg(any(test, feature = "test-support"))]` `KemError::eq` and `KemErrorParts::eq`):
//! - `BRANCH-KEM-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY`:
//!   Condition: `KemError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `self.disposition().name()`, `self.cause()`, and form-descriptor-only metadata of `self.unconsumed_single_use()` without reading or exposing raw secret bytes.
//!   Dependency: `KemDisposition::name`, `KemErrorCause::fmt`, `KemUnconsumedInput::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-KEM-ERROR-STD-ERROR-SOURCE-MEMBER`:
//!   Condition: `std::error::Error::source` is called on a `KemError` whose `cause` is `KemErrorCause::MemberSource(source)`.
//!   Decision: borrows `&**source` as `Option<KemStdErrorSource<'_>>` so callers naming the concrete's error type recover it by reference via standard `std::error::Error::source` downcasting.
//!   Dependency: `KemError::cause`.
//!   Outcome: returns `Some(&**source)`.
//! - `BRANCH-KEM-ERROR-STD-ERROR-SOURCE-REFUSAL-NONE`:
//!   Condition: `std::error::Error::source` is called on a `KemError` whose `cause` is `KemErrorCause::RefusalDetail(_)`.
//!   Decision: reports no underlying trait-object member error source.
//!   Dependency: `KemError::cause`.
//!   Outcome: returns `None`.
//! - `BRANCH-KEM-ERROR-TEST-OUTER-EQUALITY`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `PartialEq::eq` compares two `KemError` values or two `KemErrorParts` values.
//!   Decision: compares `disposition`, outer `cause` (`KemErrorCause::eq`, ignoring opaque member error payloads while comparing `KemErrorCauseKind` and `KemRefusalDetail`), and `unconsumed_single_use` (via `KemUnconsumedInput`'s constant-time `PartialEq`).
//!   Dependency: `KemDisposition::eq`, `KemErrorCause::eq`, and `KemUnconsumedInput::eq`.
//!   Outcome: returns `true` if and only if `disposition`, outer `cause`, and `unconsumed_single_use` all compare equal, and `false` otherwise.
//!
//! Branches (canonical closed-set ordering across `KemDisposition`, `KemRefusalKind`, `KemErrorCauseKind`, and `KemSingleUseProductKind`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set values in `error` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod cause_and_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause_and_unconsumed;
#[cfg(test)]
mod test_kem_error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

pub use self::interface::{
    KemBorrowedMemberSource, KemDisposition, KemError, KemErrorCause, KemErrorCauseKind,
    KemErrorParts, KemExtractIssuanceSecretReturn, KemExtractReissueWitnessReturn,
    KemExtractSingleUseCredentialReturn, KemExtractSingleUseEncapsulatedKeyReturn,
    KemOpaqueMemberSource, KemRefusalDetail, KemRefusalKind, KemSingleUseProductKind,
    KemStdErrorSource, KemUnconsumedInput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KemErrorOverrides, KemErrorPartsOverrides, SampleKemMemberError, build_kem_error,
    build_kem_error_parts, build_kem_unconsumed_input_for_kind,
};

impl KemDisposition {
    /// Complete ordered array of all four closed [`KemDisposition`] variants in ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Reports whether this failure occurred before any irreversible side effect entered in-flight store custody.
    #[must_use]
    pub const fn is_pre_effect(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Reports whether this failure disposition admits by-move pre-effect single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl std::fmt::Display for KemDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemRefusalKind {
    /// Complete ordered array of all six closed [`KemRefusalKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this family refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Reports whether this family refusal kind admits by-move pre-effect single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ReceiptFormRefusal
            | Self::UnselectedIdentifier
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => true,
            Self::ReplayedFailure | Self::AlreadyClaimedSingleUseOutput => false,
        }
    }
}

impl std::fmt::Display for KemRefusalKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemErrorCauseKind {
    /// Complete ordered array of both closed [`KemErrorCauseKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Total canonical lowercase snake-case spelling for this cause classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }
}

impl std::fmt::Display for KemErrorCauseKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemSingleUseProductKind {
    /// Complete ordered array of all four closed [`KemSingleUseProductKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::IssuanceSecret,
        Self::Credential,
        Self::ReissueWitness,
        Self::EncapsulatedKey,
    ];

    /// Total canonical lowercase snake-case spelling for this single-use product kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IssuanceSecret => "issuance_secret",
            Self::Credential => "single_use_credential",
            Self::ReissueWitness => "reissue_witness",
            Self::EncapsulatedKey => "single_use_encapsulated_key",
        }
    }

    /// Maps this single-use product kind onto its underlying [`SecretMaterialKind`].
    #[must_use]
    pub const fn secret_material_kind(self) -> SecretMaterialKind {
        match self {
            Self::IssuanceSecret => SecretMaterialKind::IssuanceSecret,
            Self::Credential => SecretMaterialKind::DecryptedCredential,
            Self::ReissueWitness => SecretMaterialKind::ProtocolWitness,
            Self::EncapsulatedKey => SecretMaterialKind::DerivedKeyMaterial,
        }
    }

    /// Maps this single-use product kind onto its [`SecretCustodyClass`] via [`SecretMaterialKind::custody_class`].
    #[must_use]
    pub const fn secret_custody_class(self) -> SecretCustodyClass {
        self.secret_material_kind().custody_class()
    }
}

impl std::fmt::Display for KemSingleUseProductKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemRefusalDetail {
    /// Projects the closed [`KemRefusalKind`] classifier for this refusal detail.
    #[must_use]
    pub const fn kind(&self) -> KemRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => KemRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => KemRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => KemRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => KemRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => KemRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => KemRefusalKind::AlreadyClaimedSingleUseOutput,
        }
    }

    /// Reports whether this refusal detail admits by-move pre-effect single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(&self) -> bool {
        self.kind().admits_single_use_recovery()
    }
}

impl std::fmt::Display for KemRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                operation,
                expected_slot: Some(slot),
            } => write!(
                f,
                "{}: operation={} expected_slot={}",
                self.kind().name(),
                operation.name(),
                slot.name()
            ),
            Self::ReceiptFormRefusal {
                operation,
                expected_slot: None,
            } => write!(
                f,
                "{}: operation={} stage_scope_or_purpose",
                self.kind().name(),
                operation.name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}: identifier={}",
                    self.kind().name(),
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}: record_version={} outcome_kind={} fencing_token={} settled_at_unix_millis={}",
                self.kind().name(),
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}
