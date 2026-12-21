//! Concrete-independent package-manager redirect failure dispositions, refusal details, and thread-safe family error with single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This folder sits directly above [`crate::declaration`] with zero concrete, adapter, or OS process-boundary dependencies and owns the closed failure dispositions, narrowed pre-effect/post-custody/replay disposition subsets, typed receipt-slot and refusal-kind identifiers, closed family-level refusal details, uniquely owned `Send + Sync + 'static` `RedirectError`, boundary admission and invariant-validation errors, and `#[cfg(any(test, feature = "test-support"))]` builders consumed across `port`, `call`, `reconcile`, `port_substitute`, `adapter-redirect-npm`, `install-stage-port`, `plan-orchestrator`, and control-surface diagnostics.
//! Adapter-specific host configuration errors (such as `.npmrc` drift, filesystem permission denials, or atomic rename failures) remain encapsulated behind a uniquely owned opaque member source recoverable by reference via standard `std::error::Error` downcasting only by code naming that member.
//! Family-level refusals carry typed [`crate::declaration`] identifiers and receipt errors (spanning `PrincipalId` / `DeploymentIdentityError` from [`protocol_products::deployment_identity`] and `MerkleRootProduct` / `MerkleCommitmentError` from [`protocol_products::merkle_commitment`]), data-only `ObservedSettlementOutcome` records from [`boundary_wrappers::idempotency_primitives`], and unconsumed move-only `SingleUseWrapper` tokens from [`boundary_wrappers::single_use_wrapper`] rendering only `SingleUseFormDescriptor` and `SecretFormDescriptor` metadata from [`boundary_wrappers::secret_wrapper`] so zero raw secret or single-use nonce bytes enter logs, diagnostics, or error messages.
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Bounds constant:
//!   - `MAX_ERROR_SOURCE_CHAIN_DEPTH` (`32_usize`): bounds iterative `std::error::Error::source` chain traversal in `RedirectError::find_source_in_chain` so typed source downcasting across family, member, inner-family, declaration, product, and wrapper errors terminates in bounded steps even against cyclic external `Error::source` implementations.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized bytes never alias a valid member), total canonical spelling `const fn name(self) -> &'static str`, boundary text admission `from_name(name: &str) -> <Identifier>Return` (`Result<<Identifier>, RedirectErrorAdmissionError>`, delegated by `TryFrom<&str>`), `const fn tag(self) -> u8`, and boundary tag admission `from_tag(tag: u8) -> <Identifier>Return` (delegated by `TryFrom<u8>`):
//!   - `RedirectErrorDomain` (`RedirectErrorDomainReturn`; `Domain`, `Disposition`, `PreEffectDisposition`, `PostCustodyDisposition`, `ReplayDisposition`, `ErrorCauseKind`, `RefusalKind`, `ReceiptSlot`, spellings `"domain"`, `"disposition"`, `"pre_effect_disposition"`, `"post_custody_disposition"`, `"replay_disposition"`, `"error_cause_kind"`, `"refusal_kind"`, `"receipt_slot"`, tags `1_u8..=8_u8`) typing unrecognized-name and out-of-range-tag admission refusals without holding closed-set domain names as raw strings.
//!   - `RedirectDisposition` (`RedirectDispositionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, tags `1_u8..=4_u8`) classifying concrete-independent failure states across payload or service refusal with zero irreversible effect (`ValueRefusal`), pre-custody failure (`PreEffectFailure`), settled post-effect failure (`SettledPostEffectFailure`), and unsettled in-flight failure (`AmbiguousInFlightFailure`), and exposing `const fn admits_unconsumed_single_use(self) -> bool`, `const fn admits_replayed_failure(self) -> bool`, `const fn into_custody_narrowing(self) -> RedirectDispositionCustodyNarrowing`, and `const fn into_replay_narrowing(self) -> RedirectDispositionReplayNarrowing`.
//!   - `RedirectPreEffectDisposition` (`RedirectPreEffectDispositionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, tags `1_u8`, `2_u8`) and `RedirectPostCustodyDisposition` (`RedirectPostCustodyDispositionReturn`; `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, tags `1_u8`, `2_u8`), each exposing `const fn into_disposition(self) -> RedirectDisposition` so pre-effect constructors admit optional unconsumed `SingleUseWrapper` recovery while post-custody constructors make carrying an unconsumed single-use input unrepresentable.
//!   - `RedirectReplayDisposition` (`RedirectReplayDispositionReturn`; `ValueRefusal`, `SettledPostEffectFailure`, spellings `"value_refusal"`, `"settled_post_effect_failure"`, tags `1_u8`, `2_u8`) exposing `const fn into_disposition(self) -> RedirectDisposition` so `ReplayedFailure` constructions admit only settled no-effect or settled post-effect outcome observations and exclude pre-custody or unsettled in-flight dispositions.
//!   - Closed consuming disposition-narrowing sums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `RedirectDispositionCustodyNarrowing` (`PreEffect(RedirectPreEffectDisposition)`, `PostCustody(RedirectPostCustodyDisposition)`) and `RedirectDispositionReplayNarrowing` (`Replay(RedirectReplayDisposition)`, `NonReplay(RedirectDisposition)`).
//!   - `RedirectErrorCauseKind` (`RedirectErrorCauseKindReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`, tags `1_u8`, `2_u8`) and `RedirectRefusalKind` (`RedirectRefusalKindReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, tags `1_u8..=6_u8`) providing canonical non-`Debug` identifiers for workspace instrumentation outcome events and IPC diagnostics.
//!   - `RedirectReceiptSlot` (`RedirectReceiptSlotReturn`; `ExecutionIdempotencyScope`, `InputScopeTarget`, `InputConsentNonce`, `InputPriorSnapshot`, `OutputOperation`, `OutputActiveScope`, `OutputBackupSnapshot`, spellings `"execution_idempotency_scope"`, `"input_scope_target"`, `"input_consent_nonce"`, `"input_prior_snapshot"`, `"output_operation"`, `"output_active_scope"`, `"output_backup_snapshot"`, tags `1_u8..=7_u8`), replacing raw slot strings on `ReceiptFormRefusal` and exposing `const fn from_input_slot(slot: RedirectInputSlot) -> Self` and `const fn as_input_slot(self) -> Option<RedirectInputSlot>` over `RedirectInputSlot` from [`crate::declaration`].
//!   - Secret-free identifier admission error `RedirectErrorAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `UnrecognizedIdentifierName { domain: RedirectErrorDomain, unrecognized_name: String }` and `OutOfRangeIdentifierTag { domain: RedirectErrorDomain, tag: u8 }`.
//! - Closed family-level refusal details and cause sums:
//!   - `RedirectLiveRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating live non-replay family-level refusal details (`ReceiptFormRefusal { expected_slot: RedirectReceiptSlot, declaration_error: Option<RedirectDeclarationError> }`, `UnselectedIdentifier { identifier: RedirectIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`) and exposing `const fn kind(&self) -> RedirectRefusalKind`, `const fn declaration_error(&self) -> Option<&RedirectDeclarationError>`, and infallible widening `into_refusal_detail(self) -> RedirectRefusalDetail`.
//!   - `RedirectRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) adding `ReplayedFailure { outcome: ObservedSettlementOutcome }` (`ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`]) alongside the live refusal variants, exposing `const fn kind(&self) -> RedirectRefusalKind`, `const fn declaration_error(&self) -> Option<&RedirectDeclarationError>`, `const fn replayed_outcome(&self) -> Option<&ObservedSettlementOutcome>`, and consuming narrowing `into_narrowing(self) -> RedirectRefusalDetailNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`; `Live(RedirectLiveRefusalDetail)`, `ReplayedFailure(ObservedSettlementOutcome)`).
//!   - `ReceiptFormRefusal` pairs closed `RedirectReceiptSlot` with `Option<RedirectDeclarationError>` so declaration and product receipt-decoder failures from [`crate::declaration`] are preserved intact when present while pre-decode acceptance form refusals pass `None` without coupling `error` to `crate::acceptance`; `ReplayedFailure` carries narrowed data-only `ObservedSettlementOutcome` so settled-failure replay never reconstructs a member error.
//!   - Named opaque-source alias `RedirectOpaqueMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`) and closed cause sum `RedirectErrorCause` (`Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, omitting `Clone` so opaque member sources remain uniquely owned without `Arc` or `Rc`; `MemberSource(RedirectOpaqueMemberError)` and `RefusalDetail(RedirectRefusalDetail)`), implementing structural outer equality (`MemberSource(_)` equals `MemberSource(_)`, `RefusalDetail(lhs)` equals `RefusalDetail(rhs)`, mixed arms return `false`) and exposing `const fn cause_kind(&self) -> RedirectErrorCauseKind`, `const fn refusal_detail(&self) -> Option<&RedirectRefusalDetail>`, `fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, and `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//! - Uniquely owned thread-safe family error `RedirectError` (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - Holds private `disposition: RedirectDisposition`, `cause: RedirectErrorCause`, and `unconsumed_single_use: Option<SingleUseWrapper>` (`SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]), gating `PartialEq` and `Eq` behind `#[cfg(any(test, feature = "test-support"))]` (alongside `RedirectErrorConstructorParams`, `RedirectPreEffectMemberErrorParams`, `RedirectPreEffectRefusalDetailParams`, `RedirectSingleUseCommitErrorParams`, `RedirectErrorSingleUseSplit`, and `RedirectErrorParts`, while `RedirectPostCustodyMemberErrorParams`, `RedirectPostCustodyRefusalDetailParams`, and `RedirectReplayedFailureParams` implement `PartialEq` and `Eq` unconditionally) so production code cannot invoke single-use content equality while tests assert whole-error constant-time equality.
//!   - Admitted at untrusted or assembled boundaries via `RedirectError::try_new(params: RedirectErrorConstructorParams) -> RedirectErrorTryNewReturn` (`Result<RedirectError, RedirectErrorValidationError>`) and constructed in production exclusively via infallible typed-params constructors (`from_pre_effect_member`, `from_post_custody_member`, `from_pre_effect_refusal_detail`, `from_post_custody_refusal_detail`, `from_replayed_failure`, and `from_single_use_commit_error` over `SingleUseCommitError` from [`boundary_wrappers::single_use_wrapper`]) that require explicit `Option<SingleUseWrapper>` handling on pre-effect errors and forbid `SingleUseWrapper` attachment on post-custody and `ReplayedFailure` errors.
//!   - Exposes `disposition`, `cause_kind`, `cause`, `refusal_detail`, `declaration_error`, `member_source`, `downcast_member_source`, bounded `find_source_in_chain` (`MAX_ERROR_SOURCE_CHAIN_DEPTH`), `has_unconsumed_single_use`, `unconsumed_single_use_form` (`Option<SingleUseFormDescriptor>`), `unconsumed_secret_form` (`Option<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`]), consuming `into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`, consuming `take_unconsumed_single_use(self) -> RedirectErrorSingleUseSplit` (`pub error: RedirectError, pub unconsumed_single_use: Option<SingleUseWrapper>`, extracting any unconsumed `SingleUseWrapper` by move while preserving `RedirectError` and its opaque member source intact for `plan-orchestrator` and enclosing stages), and consuming `into_parts(self) -> RedirectErrorParts` (`pub disposition: RedirectDisposition, pub cause: RedirectErrorCause, pub unconsumed_single_use: Option<SingleUseWrapper>`).
//! - Constructor invariant-validation error `RedirectErrorValidationError` (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) enumerating `PostCustodyCarriesSingleUse { disposition: RedirectDisposition, unconsumed_single_use: SingleUseWrapper }`, `ReplayedFailureCarriesSingleUse { unconsumed_single_use: SingleUseWrapper }`, and `InvalidReplayedFailureDisposition { disposition: RedirectDisposition }`, exposing `const fn has_unconsumed_single_use(&self) -> bool`, `fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, and consuming `fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: concrete test member error `SampleRedirectMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `SampleRedirectMemberErrorOverrides`, `build_sample_redirect_member_error`) and `<Type>Overrides` plus `build_<type>` builders for `RedirectErrorConstructorParams` (`build_redirect_error`), `RedirectPreEffectMemberErrorParams`, `RedirectPostCustodyMemberErrorParams`, `RedirectPreEffectRefusalDetailParams`, `RedirectPostCustodyRefusalDetailParams`, `RedirectReplayedFailureParams`, `RedirectSingleUseCommitErrorParams`, `RedirectErrorSingleUseSplit`, and `RedirectErrorParts` (with zero enum builders on closed sum types).
//!
//! Branches (closed-set `Ord` and `ALL` ordering across unit identifiers and disposition narrowings):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every unit closed-set identifier (`RedirectErrorDomain`, `RedirectDisposition`, `RedirectPreEffectDisposition`, `RedirectPostCustodyDisposition`, `RedirectReplayDisposition`, `RedirectErrorCauseKind`, `RedirectRefusalKind`, `RedirectReceiptSlot`) and distinct values of `RedirectDispositionCustodyNarrowing` and `RedirectDispositionReplayNarrowing` are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` orders unit variants in strictly ascending `ALL` and nonzero `u8` `tag` (`1_u8..=N_u8`) order and orders narrowing sum variants by arm in declared order then carried disposition in declared order.
//!   Dependency: `Ord::cmp` and each unit closed set's `tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags and deterministic narrowing ordering.
//!
//! Branches (`<Identifier>::name`, `<Identifier>::tag`, `<Identifier>::from_name`, `TryFrom<&str>`, `<Identifier>::from_tag`, and `TryFrom<u8>` across all unit closed-set identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: `self` is any closed variant of `RedirectErrorDomain`, `RedirectDisposition`, `RedirectPreEffectDisposition`, `RedirectPostCustodyDisposition`, `RedirectReplayDisposition`, `RedirectErrorCauseKind`, `RedirectRefusalKind`, or `RedirectReceiptSlot`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` tag.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches the `name()` spelling of a variant in the target identifier's `ALL` array.
//!   Decision: total spelling scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant spelling in the target identifier's `ALL` array.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed under the target `RedirectErrorDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedirectErrorAdmissionError::UnrecognizedIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG`: Condition: boundary `tag` equals the declared nonzero `u8` `tag()` of a variant in the target identifier's `ALL` array.
//!   Decision: total tag scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG`: Condition: boundary `tag` equals `0_u8` or exceeds the target identifier's declared `ALL` tag ceiling.
//!   Decision: tag scan exhausts `ALL` without match and fails closed under the target `RedirectErrorDomain`.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag { domain, tag })`.
//!
//! Branches (`RedirectDisposition` predicates, narrowings, and narrowed disposition widenings):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-PARTITION`: Condition: `self` is `RedirectDisposition::ValueRefusal` or `RedirectDisposition::PreEffectFailure` across `admits_unconsumed_single_use`, `into_custody_narrowing`, and `RedirectPreEffectDisposition::into_disposition`.
//!   Decision: exhaustive `match` classifies pre-custody dispositions as admitting optional unconsumed `SingleUseWrapper` recovery (`true`), narrows them to `RedirectDispositionCustodyNarrowing::PreEffect(RedirectPreEffectDisposition)`, and widens `RedirectPreEffectDisposition` infallibly back to `RedirectDisposition`.
//!   Dependency: none.
//!   Outcome: returns `true`, `RedirectDispositionCustodyNarrowing::PreEffect(...)`, and exact round-trip `RedirectDisposition`.
//! - `BRANCH-DISPOSITION-POST-CUSTODY-PARTITION`: Condition: `self` is `RedirectDisposition::SettledPostEffectFailure` or `RedirectDisposition::AmbiguousInFlightFailure` across `admits_unconsumed_single_use`, `into_custody_narrowing`, and `RedirectPostCustodyDisposition::into_disposition`.
//!   Decision: exhaustive `match` classifies post-custody dispositions as forbidding unconsumed `SingleUseWrapper` attachment (`false`), narrows them to `RedirectDispositionCustodyNarrowing::PostCustody(RedirectPostCustodyDisposition)`, and widens `RedirectPostCustodyDisposition` infallibly back to `RedirectDisposition`.
//!   Dependency: none.
//!   Outcome: returns `false`, `RedirectDispositionCustodyNarrowing::PostCustody(...)`, and exact round-trip `RedirectDisposition`.
//! - `BRANCH-DISPOSITION-REPLAY-ADMITTED`: Condition: `self` is `RedirectDisposition::ValueRefusal` or `RedirectDisposition::SettledPostEffectFailure` across `admits_replayed_failure`, `into_replay_narrowing`, and `RedirectReplayDisposition::into_disposition`.
//!   Decision: exhaustive `match` admits settled no-effect and settled post-effect failure dispositions for `ReplayedFailure` (`true`), narrows them to `RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition)`, and widens `RedirectReplayDisposition` infallibly back to `RedirectDisposition`.
//!   Dependency: none.
//!   Outcome: returns `true`, `RedirectDispositionReplayNarrowing::Replay(...)`, and exact round-trip `RedirectDisposition`.
//! - `BRANCH-DISPOSITION-REPLAY-DISALLOWED`: Condition: `self` is `RedirectDisposition::PreEffectFailure` or `RedirectDisposition::AmbiguousInFlightFailure` across `admits_replayed_failure` and `into_replay_narrowing`.
//!   Decision: exhaustive `match` rejects pre-custody and unsettled in-flight dispositions for settled `ReplayedFailure` replay (`false`) and preserves the unchanged wider disposition inside `RedirectDispositionReplayNarrowing::NonReplay(self)`.
//!   Dependency: none.
//!   Outcome: returns `false` and `RedirectDispositionReplayNarrowing::NonReplay(self)`.
//!
//! Branches (`RedirectReceiptSlot::from_input_slot` and `RedirectReceiptSlot::as_input_slot`):
//! - `BRANCH-RECEIPT-SLOT-INPUT-SLOT-ROUND-TRIP`: Condition: `RedirectReceiptSlot::from_input_slot(slot)` is evaluated on `RedirectInputSlot::ScopeTarget`, `ConsentNonce`, or `PriorSnapshot` from [`crate::declaration`], or `as_input_slot(self)` is evaluated on `InputScopeTarget`, `InputConsentNonce`, or `InputPriorSnapshot`.
//!   Decision: exhaustive `match` maps each `RedirectInputSlot` bijectively to its corresponding `Input*` `RedirectReceiptSlot` variant and projects it back to `Some(RedirectInputSlot)`.
//!   Dependency: none.
//!   Outcome: returns the matching `RedirectReceiptSlot` and `Some(slot)`.
//! - `BRANCH-RECEIPT-SLOT-NON-INPUT-NONE`: Condition: `RedirectReceiptSlot::as_input_slot(self)` is evaluated on `ExecutionIdempotencyScope`, `OutputOperation`, `OutputActiveScope`, or `OutputBackupSnapshot`.
//!   Decision: exhaustive `match` identifies execution-key and output receipt slots as carrying no `RedirectInputSlot` counterpart.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`RedirectLiveRefusalDetail` and `RedirectRefusalDetail` classification, projection, widening, and narrowing):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-DECLARATION-ERROR`: Condition: `kind(&self)` or `declaration_error(&self)` is evaluated across every variant of `RedirectLiveRefusalDetail` and `RedirectRefusalDetail`.
//!   Decision: exhaustive `match` maps each refusal-detail variant to its matching `RedirectRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`) and returns `declaration_error.as_ref()` on `ReceiptFormRefusal` and `None` on every other variant.
//!   Dependency: none.
//!   Outcome: returns the matching `RedirectRefusalKind` and `Option<&RedirectDeclarationError>`.
//! - `BRANCH-REFUSAL-DETAIL-LIVE-WIDEN-AND-NARROW`: Condition: `RedirectLiveRefusalDetail::into_refusal_detail(self)` widens a live variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`), or `RedirectRefusalDetail::into_narrowing(self)` and `replayed_outcome(&self)` inspect a non-replay variant.
//!   Decision: exhaustive `match` widens each live variant into its identical `RedirectRefusalDetail` arm without cloning, returns `None` from `replayed_outcome`, and narrows the live `RedirectRefusalDetail` to `RedirectRefusalDetailNarrowing::Live(RedirectLiveRefusalDetail)` checking nothing again.
//!   Dependency: none.
//!   Outcome: returns the matching `RedirectRefusalDetail`, `None` for `replayed_outcome`, and `RedirectRefusalDetailNarrowing::Live(...)`.
//! - `BRANCH-REFUSAL-DETAIL-REPLAYED-OUTCOME-AND-NARROW`: Condition: `self` is `RedirectRefusalDetail::ReplayedFailure { outcome }` across `replayed_outcome(&self)` and `into_narrowing(self)`.
//!   Decision: exhaustive `match` borrows `Some(outcome)` (`&ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`]) on `replayed_outcome` and moves `outcome` into `RedirectRefusalDetailNarrowing::ReplayedFailure(outcome)` on `into_narrowing`.
//!   Dependency: none.
//!   Outcome: returns `Some(&ObservedSettlementOutcome)` and `RedirectRefusalDetailNarrowing::ReplayedFailure(ObservedSettlementOutcome)`.
//!
//! Branches (`RedirectErrorCause` inspection, opaque member-source downcasting, and structural outer equality):
//! - `BRANCH-CAUSE-MEMBER-SOURCE-INSPECT-AND-DOWNCAST-HIT`: Condition: `self` is `RedirectErrorCause::MemberSource(source)` and `downcast_member_source::<E>(&self)` is invoked with `E` matching the concrete dynamic error type inside `source`.
//!   Decision: `cause_kind` returns `RedirectErrorCauseKind::MemberSource`, `refusal_detail` returns `None`, `member_source` borrows `Some(source.as_ref())`, and `downcast_member_source` delegates to `source.downcast_ref::<E>()`.
//!   Dependency: `<dyn std::error::Error + Send + Sync>::downcast_ref`.
//!   Outcome: returns `RedirectErrorCauseKind::MemberSource`, `None` for `refusal_detail`, `Some(...)` for `member_source`, and `Some(&E)` recovering the concrete member error by reference.
//! - `BRANCH-CAUSE-MEMBER-SOURCE-DOWNCAST-MISS`: Condition: `self` is `RedirectErrorCause::MemberSource(source)` and `downcast_member_source::<E>(&self)` is invoked with an error type `E` distinct from the concrete dynamic error type inside `source`.
//!   Decision: `source.downcast_ref::<E>()` declines the mismatched dynamic type without altering `source`.
//!   Dependency: `<dyn std::error::Error + Send + Sync>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-REFUSAL-DETAIL-INSPECT`: Condition: `self` is `RedirectErrorCause::RefusalDetail(detail)` across `cause_kind`, `refusal_detail`, `member_source`, and `downcast_member_source::<E>`.
//!   Decision: `cause_kind` returns `RedirectErrorCauseKind::RefusalDetail`, `refusal_detail` returns `Some(detail)`, and `member_source` and `downcast_member_source` return `None`.
//!   Dependency: none.
//!   Outcome: returns `RedirectErrorCauseKind::RefusalDetail`, `Some(&RedirectRefusalDetail)`, and `None` for member-source borrows and downcasts.
//! - `BRANCH-CAUSE-STRUCTURAL-EQUALITY`: Condition: two `RedirectErrorCause` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive `match` over `(self, other)` returns `true` for `(MemberSource(_), MemberSource(_))` (excluding opaque member payloads from outer equality while leaving concrete member assertions to typed reference downcasting), delegates `(RefusalDetail(lhs), RefusalDetail(rhs))` to `RedirectRefusalDetail::eq`, and returns `false` on mixed arms.
//!   Dependency: `RedirectRefusalDetail::eq`.
//!   Outcome: returns `true` on matching `MemberSource` arms or equal `RefusalDetail` payloads, and `false` otherwise.
//!
//! Branches (`RedirectError::try_new` and infallible typed-params constructors):
//! - `BRANCH-TRY-NEW-POST-CUSTODY-SINGLE-USE-REFUSED`: Condition: `RedirectError::try_new(params)` receives `params.disposition` narrowing to `RedirectDispositionCustodyNarrowing::PostCustody(post_disp)` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) with `params.cause` equal to `MemberSource(_)` or a live `RefusalDetail` (`RedirectRefusalDetailNarrowing::Live(_)`) while `params.unconsumed_single_use` is `Some(wrapper)`.
//!   Decision: refuses attaching an unconsumed `SingleUseWrapper` to a post-custody failure and returns `wrapper` intact by move inside `RedirectErrorValidationError`.
//!   Dependency: `RedirectDisposition::into_custody_narrowing` and `RedirectRefusalDetail::into_narrowing`.
//!   Outcome: returns `Err(RedirectErrorValidationError::PostCustodyCarriesSingleUse { disposition: post_disp.into_disposition(), unconsumed_single_use: wrapper })`.
//! - `BRANCH-TRY-NEW-REPLAYED-FAILURE-SINGLE-USE-REFUSED`: Condition: `RedirectError::try_new(params)` receives `params.cause` equal to `RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::ReplayedFailure { .. })` while `params.unconsumed_single_use` is `Some(wrapper)`.
//!   Decision: refuses attaching an unconsumed `SingleUseWrapper` to a settled `ReplayedFailure` ahead of disposition admission and preserves `wrapper` by move inside `RedirectErrorValidationError`.
//!   Dependency: `RedirectRefusalDetail::into_narrowing`.
//!   Outcome: returns `Err(RedirectErrorValidationError::ReplayedFailureCarriesSingleUse { unconsumed_single_use: wrapper })`.
//! - `BRANCH-TRY-NEW-REPLAYED-FAILURE-DISPOSITION-REFUSED`: Condition: `RedirectError::try_new(params)` receives `params.cause` equal to `RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::ReplayedFailure { .. })`, `params.unconsumed_single_use` is `None`, and `params.disposition.into_replay_narrowing()` yields `RedirectDispositionReplayNarrowing::NonReplay(disposition)` (`PreEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses pairing a settled `ObservedSettlementOutcome` replay with a pre-custody or unsettled in-flight disposition.
//!   Dependency: `RedirectRefusalDetail::into_narrowing` and `RedirectDisposition::into_replay_narrowing`.
//!   Outcome: returns `Err(RedirectErrorValidationError::InvalidReplayedFailureDisposition { disposition })`.
//! - `BRANCH-TRY-NEW-VALID-DELEGATES-INFALLIBLE`: Condition: `RedirectError::try_new(params)` satisfies custody-versus-single-use and `ReplayedFailure` invariants across `MemberSource`, live `RefusalDetail`, or `ReplayedFailure`.
//!   Decision: narrows `params.disposition` and `params.cause` exhaustively and delegates directly to `from_pre_effect_member`, `from_post_custody_member`, `from_pre_effect_refusal_detail`, `from_post_custody_refusal_detail`, or `from_replayed_failure` without re-checking invariants.
//!   Dependency: `RedirectDisposition::into_custody_narrowing`, `RedirectDisposition::into_replay_narrowing`, `RedirectRefusalDetail::into_narrowing`, and `RedirectError`'s infallible constructors.
//!   Outcome: returns `Ok(RedirectError)`.
//! - `BRANCH-INFALLIBLE-PRE-EFFECT-CONSTRUCTORS`: Condition: `RedirectError::from_pre_effect_member(params)`, `RedirectError::from_pre_effect_refusal_detail(params)`, or `RedirectError::from_single_use_commit_error(params)` is invoked.
//!   Decision: widens `params.disposition` via `RedirectPreEffectDisposition::into_disposition()`, stores `MemberSource(params.member_source)` or `RefusalDetail(params.detail.into_refusal_detail())` alongside `params.unconsumed_single_use` on the member and live-detail constructors, and on `from_single_use_commit_error` records `params.commit_error.reason` inside `RedirectLiveRefusalDetail::ReceiptFormRefusal { expected_slot: RedirectReceiptSlot::InputConsentNonce, declaration_error: Some(RedirectDeclarationError::SingleUseWrapper(reason)) }` while moving `params.commit_error.into_unconsumed()` (`SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`]) into `Some(wrapper)`.
//!   Dependency: `RedirectPreEffectDisposition::into_disposition`, `RedirectLiveRefusalDetail::into_refusal_detail`, and `SingleUseCommitError::into_unconsumed`.
//!   Outcome: returns `RedirectError` carrying the widened pre-effect disposition, opaque member or refusal-detail cause, and `Option<SingleUseWrapper>`.
//! - `BRANCH-INFALLIBLE-POST-CUSTODY-AND-REPLAY-CONSTRUCTORS`: Condition: `RedirectError::from_post_custody_member(params)`, `RedirectError::from_post_custody_refusal_detail(params)`, or `RedirectError::from_replayed_failure(params)` is invoked.
//!   Decision: widens `params.disposition` via `RedirectPostCustodyDisposition::into_disposition()` or `RedirectReplayDisposition::into_disposition()`, stores `MemberSource(params.member_source)`, `RefusalDetail(params.detail.into_refusal_detail())`, or `RefusalDetail(RedirectRefusalDetail::ReplayedFailure { outcome: params.outcome })`, and sets `unconsumed_single_use` to `None`.
//!   Dependency: `RedirectPostCustodyDisposition::into_disposition`, `RedirectReplayDisposition::into_disposition`, and `RedirectLiveRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `RedirectError` holding `unconsumed_single_use == None`.
//!
//! Branches (`RedirectError` inspection, bounded source-chain downcasting, and consuming single-use recovery):
//! - `BRANCH-ERROR-DISPOSITION-CAUSE-AND-MEMBER-DELEGATION`: Condition: `disposition`, `cause_kind`, `cause`, `refusal_detail`, `declaration_error`, `member_source`, or `downcast_member_source::<E>` is evaluated on `RedirectError`.
//!   Decision: returns `self.disposition` and `&self.cause`, delegates `cause_kind`, `refusal_detail`, `member_source`, and `downcast_member_source::<E>` to `self.cause`, and computes `self.cause.refusal_detail().and_then(RedirectRefusalDetail::declaration_error)` for `declaration_error`.
//!   Dependency: `RedirectErrorCause` accessors and `RedirectRefusalDetail::declaration_error`.
//!   Outcome: returns the `RedirectDisposition`, cause classification or reference, optional `&RedirectRefusalDetail`, optional `&RedirectDeclarationError`, optional `&(dyn std::error::Error + Send + Sync + 'static)`, or optional downcast `&E`.
//! - `BRANCH-ERROR-FIND-SOURCE-IN-CHAIN-HIT`: Condition: `RedirectError::find_source_in_chain::<E>(&self)` traverses `std::error::Error::source(self)` within `MAX_ERROR_SOURCE_CHAIN_DEPTH` (`32`) hops where an ancestor source (a member error, nested inner family error, `RedirectDeclarationError`, `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`], `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`], `DeploymentIdentityError` from [`protocol_products::deployment_identity`], or `MerkleCommitmentError` from [`protocol_products::merkle_commitment`]) matches type `E`.
//!   Decision: iterates bounded hops over `0..MAX_ERROR_SOURCE_CHAIN_DEPTH`, testing `src.downcast_ref::<E>()` at each step and returning on the matching source.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error>::downcast_ref`.
//!   Outcome: returns `Some(&E)` borrowing the matching error in the source chain.
//! - `BRANCH-ERROR-FIND-SOURCE-IN-CHAIN-EXHAUSTED-OR-BOUNDED`: Condition: `RedirectError::find_source_in_chain::<E>(&self)` reaches `None` from `Error::source` without matching `E` or exhausts `MAX_ERROR_SOURCE_CHAIN_DEPTH` hops.
//!   Decision: terminates traversal deterministically without unbounded recursion or looping.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-SINGLE-USE-DESCRIPTOR-INSPECTION`: Condition: `has_unconsumed_single_use`, `unconsumed_single_use_form`, or `unconsumed_secret_form` is evaluated on `RedirectError` holding `None`, a `PublicUnscoped` `SingleUseWrapper`, or a secret-backed `SingleUseWrapper`.
//!   Decision: borrows `self.unconsumed_single_use` without consuming it, returning `is_some()`, `as_ref().map(SingleUseWrapper::form_descriptor)`, and `unconsumed_single_use_form().and_then(SingleUseFormDescriptor::secret_form)` (`Option<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`]).
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `(false, None, None)` when absent, `(true, Some(SingleUseFormDescriptor), None)` on `PublicUnscoped`, and `(true, Some(SingleUseFormDescriptor), Some(SecretFormDescriptor))` on secret-backed single-use wrappers without touching raw payload bytes.
//! - `BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY`: Condition: `into_unconsumed_single_use(self)`, `take_unconsumed_single_use(self)`, or `into_parts(self)` consumes a `RedirectError`.
//!   Decision: moves out `self.unconsumed_single_use` (`into_unconsumed_single_use`), splits `self` into `RedirectErrorSingleUseSplit` pairing `RedirectError` with `unconsumed_single_use: None` alongside the extracted `Option<SingleUseWrapper>` (`take_unconsumed_single_use`), or decomposes `self` into `RedirectErrorParts { disposition, cause, unconsumed_single_use }` (`into_parts`).
//!   Dependency: none.
//!   Outcome: recovers any unconsumed `SingleUseWrapper` once by move while preserving `RedirectError`'s disposition and opaque member or refusal-detail cause on `take_unconsumed_single_use` or decomposing them in `RedirectErrorParts`.
//!
//! Branches (`RedirectErrorValidationError` single-use inspection and consuming recovery):
//! - `BRANCH-VALIDATION-ERROR-SINGLE-USE-SOME`: Condition: `RedirectErrorValidationError` is `PostCustodyCarriesSingleUse { unconsumed_single_use, .. }` or `ReplayedFailureCarriesSingleUse { unconsumed_single_use }`.
//!   Decision: exhaustive `match` returns `true` from `has_unconsumed_single_use`, borrows `Some(unconsumed_single_use.form_descriptor())` from `unconsumed_single_use_form`, and moves out `Some(unconsumed_single_use)` from `into_unconsumed_single_use`.
//!   Dependency: `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns `true`, `Some(SingleUseFormDescriptor)`, and `Some(SingleUseWrapper)` by move.
//! - `BRANCH-VALIDATION-ERROR-SINGLE-USE-NONE`: Condition: `RedirectErrorValidationError` is `InvalidReplayedFailureDisposition { .. }`.
//!   Decision: exhaustive `match` returns `false` from `has_unconsumed_single_use` and `None` from `unconsumed_single_use_form` and `into_unconsumed_single_use`.
//!   Dependency: none.
//!   Outcome: returns `false` and `None`.
//!
//! Branches (secret-free `Debug`, `Display`, `Error::source`, and test-configuration constant-time `PartialEq`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `RedirectErrorAdmissionError`, `RedirectLiveRefusalDetail`, `RedirectRefusalDetail`, `RedirectErrorCause`, `RedirectError`, or `RedirectErrorValidationError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats canonical `<Identifier>::name()` spellings, non-secret `ObservedSettlementOutcome` metadata, underlying member or declaration error messages, and `SingleUseFormDescriptor` metadata alone via `SingleUseWrapper::form_descriptor`, never reading, encoding, or emitting raw secret or public single-use payload bytes.
//!   Dependency: `<Identifier>::name`, `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::fmt`, and upstream error `Debug` and `Display` implementations.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-TRAIT-SOURCE-CHAIN`: Condition: `std::error::Error::source` is inspected on `RedirectError`, `RedirectErrorAdmissionError`, or `RedirectErrorValidationError`.
//!   Decision: `RedirectError::source` returns `Some(source.as_ref())` on `RedirectErrorCause::MemberSource(source)`, `Some(decl_err)` on `RedirectRefusalDetail::ReceiptFormRefusal { declaration_error: Some(decl_err), .. }`, and `None` on all other `RedirectRefusalDetail` variants (including `ReplayedFailure`, reconstructing zero member error from data-only `ObservedSettlementOutcome`), while `RedirectErrorAdmissionError::source` and `RedirectErrorValidationError::source` return `None`.
//!   Dependency: none.
//!   Outcome: returns the exact underlying `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-TEST-OUTER-AND-SINGLE-USE-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `RedirectError` or `RedirectErrorValidationError` values (and single-use-carrying constructor-params, split, or parts structs) are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, structural `RedirectErrorCause` equality, and `Option<SingleUseWrapper>` equality delegating to `SingleUseWrapper::eq` (constant-time comparison over `SingleUseFormDescriptor` and wrapped secret or public bytes).
//!   Dependency: `RedirectErrorCause::eq` and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` when disposition, non-opaque cause structure, and any unconsumed `SingleUseWrapper` form and payload bytes match identically, and `false` on any mismatch.

mod dispositions;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod redirect_error;
mod refusal_and_cause;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_constructors;
#[cfg(test)]
mod test_fmt_and_equality;
#[cfg(test)]
mod test_inspection_recovery_and_fmt;
#[cfg(test)]
mod test_refusal_and_cause;

pub use self::interface::{
    MAX_ERROR_SOURCE_CHAIN_DEPTH, RedirectDisposition, RedirectDispositionCustodyNarrowing,
    RedirectDispositionReplayNarrowing, RedirectDispositionReturn, RedirectError,
    RedirectErrorAdmissionError, RedirectErrorCause, RedirectErrorCauseKind,
    RedirectErrorCauseKindReturn, RedirectErrorConstructorParams, RedirectErrorDomain,
    RedirectErrorDomainReturn, RedirectErrorParts, RedirectErrorSingleUseSplit,
    RedirectErrorTryNewReturn, RedirectErrorValidationError, RedirectLiveRefusalDetail,
    RedirectOpaqueMemberError, RedirectPostCustodyDisposition,
    RedirectPostCustodyDispositionReturn, RedirectPostCustodyMemberErrorParams,
    RedirectPostCustodyRefusalDetailParams, RedirectPreEffectDisposition,
    RedirectPreEffectDispositionReturn, RedirectPreEffectMemberErrorParams,
    RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot, RedirectReceiptSlotReturn,
    RedirectRefusalDetail, RedirectRefusalDetailNarrowing, RedirectRefusalKind,
    RedirectRefusalKindReturn, RedirectReplayDisposition, RedirectReplayDispositionReturn,
    RedirectReplayedFailureParams, RedirectSingleUseCommitErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RedirectErrorConstructorParamsOverrides, RedirectErrorPartsOverrides,
    RedirectErrorSingleUseSplitOverrides, RedirectPostCustodyMemberErrorParamsOverrides,
    RedirectPostCustodyRefusalDetailParamsOverrides, RedirectPreEffectMemberErrorParamsOverrides,
    RedirectPreEffectRefusalDetailParamsOverrides, RedirectReplayedFailureParamsOverrides,
    RedirectSingleUseCommitErrorParamsOverrides, SampleRedirectMemberError,
    SampleRedirectMemberErrorOverrides, build_redirect_error,
    build_redirect_error_constructor_params, build_redirect_error_parts,
    build_redirect_error_single_use_split, build_redirect_post_custody_member_error_params,
    build_redirect_post_custody_refusal_detail_params,
    build_redirect_pre_effect_member_error_params, build_redirect_pre_effect_refusal_detail_params,
    build_redirect_replayed_failure_params, build_redirect_single_use_commit_error_params,
    build_sample_redirect_member_error,
};
