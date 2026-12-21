//! Reversible package-manager redirect member identifier (`npm`), redirect scope (`user`, `project`, `workspace`, `proxy`, `custom-registry`) and backup-snapshot form descriptors, and `compensable` finality declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This leaf folder of `redirect-port` sits at the root of the family-port package with zero sibling-folder or process-boundary dependencies and owns the closed identifiers, bounded form descriptors, field-inheritance rules, stage plan parameters, `compensable` member declaration, move-only consent-bearing input carrier, restorable backup-snapshot value object, execution-payload envelope, and `#[cfg(any(test, feature = "test-support"))]` builders and seeded `proptest` form strategies consumed across `error`, `port`, `acceptance`, `call`, `reconcile`, `port_substitute`, `adapter-redirect-npm`, `install-stage-port`, `settings-catalogue`, and `plan-orchestrator`.
//! Raw package-manager configuration files (such as `.npmrc` files carrying private registry `_authToken` or proxy credentials) remain private behind the OS adapter boundary while `redirect-port` exchanges secret-free `MerkleRootProduct` commitments from [`protocol_products::merkle_commitment`], `PrincipalId` control-principal products from [`protocol_products::deployment_identity`], move-only `SingleUseWrapper` presence-confirmation tokens from [`boundary_wrappers::single_use_wrapper`], and domain-separated `KMAC256` `InputFingerprint` digests computed over `KeyedDigest` and `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::idempotency_primitives`].
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//!
//! Architectural surface and owned types:
//! - Bounds and domain-separation constants:
//!   - `MIN_REDIRECT_LOOPBACK_PORT` (`1_024_u16`) and `MAX_REDIRECT_LOOPBACK_PORT` (`u16::MAX`, `65_535_u16`): refuses unbound port `0` and privileged system ports `1..=1_023` so ordinary-user daemon installs never redirect package managers to privileged OS service ports.
//!   - `MAX_PASSTHROUGH_SCOPE_COUNT` (`256_u16`): bounds preserved `@scope:registry` and private-registry passthrough rule counts per configuration snapshot ahead of allocation or persistence.
//!   - `MIN_PRESENCE_CONFIRMATION_NONCE_BYTES` (`16_usize`) and `MAX_PRESENCE_CONFIRMATION_NONCE_BYTES` (`128_usize`): requires at least `128`-bit collision and guessing resistance on `PublicSingleUseMaterialKind::PresenceConfirmationNonce` tokens from [`boundary_wrappers::single_use_wrapper`] while bounding per-call nonce buffers.
//!   - `REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION` (`b"chaintorrent.redirect-port.presence.v1"`, `38` bytes) and `REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.redirect-port.input.v1"`, `35` bytes): non-empty `NIST SP 800-185` `KMAC256` customization strings within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) from [`boundary_wrappers::secret_wrapper`], isolating presence-nonce and stage-input `InputFingerprint` digests from every other family.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized bytes never alias a valid member), total canonical spelling `const fn name(self) -> &'static str`, boundary text admission `from_name(name: &str) -> <Identifier>Return` (`Result<<Identifier>, RedirectDeclarationError>`, delegated by `TryFrom<&str>`), `const fn tag(self) -> u8`, and boundary tag admission `from_tag(tag: u8) -> <Identifier>Return` (delegated by `TryFrom<u8>`):
//!   - `RedirectDeclarationDomain` (`RedirectDeclarationDomainReturn`; `Domain`, `MemberIdentifier`, `RedirectScope`, `BackupPolicy`, `BackupBaselineState`, `SnapshotLifecycleState`, `OperationKind`, `FinalityMode`, `CrashRepetitionMode`, `TargetBindingKind`, `InputSlot`, `SnapshotInheritedField`, `CrossSlotRelation`, `InnerSelectionPosture`, `PrincipalForm`, `CommitmentScheme`, `MerkleCodec`, tags `1_u8..=17_u8`) typing unknown-name, unknown-tag, and empty-set refusals without holding closed-set domain names as raw strings.
//!   - `RedirectIdentifier` (`RedirectIdentifierReturn`; `Npm`, spelling `"npm"`, tag `1_u8`; keeping peer package ecosystems additive without altering port, acceptance, or call signatures).
//!   - `RedirectScope` (`RedirectScopeReturn`; `User`, `Project`, `Workspace`, `Proxy`, `CustomRegistry`, spellings `"user"`, `"project"`, `"workspace"`, `"proxy"`, `"custom-registry"`, tags `1_u8..=5_u8`) with `const fn requires_directory_root(self) -> bool` (`true` on `Project` and `Workspace`, `false` on `User`, `Proxy`, and `CustomRegistry`) and `const fn admits_target_binding_kind(self, kind: RedirectTargetBindingKind) -> bool`.
//!   - `RedirectBackupPolicy` (`RedirectBackupPolicyReturn`; `FailClosedOnConfigDrift`, `ForceRestoreFromSnapshotOnDrift`, spellings `"fail_closed_on_config_drift"`, `"force_restore_from_snapshot_on_drift"`, tags `1_u8`, `2_u8`), both requiring an exact pre-mutation backup snapshot with scoped and private registries passed through untouched while distinguishing drift-refusing transitions from repair or crash-rollback forced restoration.
//!   - `RedirectBackupBaselineState` (`RedirectBackupBaselineStateReturn`; `PriorAbsent`, `PriorPresent`, spellings `"prior_absent"`, `"prior_present"`, tags `1_u8`, `2_u8`) classifying whether a package-manager configuration existed prior to redirect.
//!   - `RedirectSnapshotLifecycleState` (`RedirectSnapshotLifecycleStateReturn`; `ProvisionalApplied`, `CompensatedRestored`, `FinalizedActive`, spellings `"provisional_applied"`, `"compensated_restored"`, `"finalized_active"`, tags `1_u8..=3_u8`) tracking `compensable` saga progression across apply, rollback/uninstall restoration, and saga finalization.
//!   - `RedirectOperationKind` (`RedirectOperationKindReturn`; `BackupAndApply`, `CompensateRestore`, `FinalizeRedirect`, spellings `"backup_and_apply"`, `"compensate_restore"`, `"finalize_redirect"`, tags `1_u8..=3_u8`) with `const fn admits_execution_scope(self, scope_kind: ExecutionIdempotencyScopeKind) -> bool` over `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] and `const fn emitted_lifecycle_state(self) -> RedirectSnapshotLifecycleState`.
//!   - `RedirectFinalityMode` (`RedirectFinalityModeReturn`; `Compensable`, `Resumable`, `Terminal`, spellings `"compensable"`, `"resumable"`, `"terminal"`, tags `1_u8..=3_u8`) with `const fn requires_compensation_and_finalizer(self) -> bool`.
//!   - `RedirectCrashRepetitionMode` (`RedirectCrashRepetitionModeReturn`; `IdempotentByRecordedIdentity`, `MayRepeatAfterCrash`, spellings `"idempotent_by_recorded_identity"`, `"may_repeat_after_crash"`, tags `1_u8`, `2_u8`).
//!   - `RedirectTargetBindingKind` (`RedirectTargetBindingKindReturn`; `UserConfig`, `DirectoryRootCommitted`, spellings `"user_config"`, `"directory_root_committed"`, tags `1_u8`, `2_u8`), `RedirectInputSlot` (`RedirectInputSlotReturn`; `ScopeTarget`, `ConsentNonce`, `PriorSnapshot`, spellings `"scope_target"`, `"consent_nonce"`, `"prior_snapshot"`, tags `1_u8..=3_u8`), `RedirectSnapshotInheritedField` (`RedirectSnapshotInheritedFieldReturn`; `Member`, `Scope`, `TargetBinding`, `BackupPolicy`, `PrincipalForm`, `ConfigRootForm`, spellings `"member"`, `"scope"`, `"target_binding"`, `"backup_policy"`, `"principal_form"`, `"config_root_form"`, tags `1_u8..=6_u8`), `RedirectCrossSlotRelation` (`RedirectCrossSlotRelationReturn`; `ScopeTargetMatchesPlanParams`, `ConsentSlotMatchesOperation`, `PriorSnapshotMatchesScopeTarget`, tags `1_u8..=3_u8`), and `RedirectInnerSelectionPosture` (`RedirectInnerSelectionPostureReturn`; `None`, spelling `"none"`, tag `1_u8`).
//! - Bounded value objects and closed form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, except `RedirectOutputSlotForms` which omits `Copy` for its `BTreeMap` inheritance table):
//!   - `RedirectLoopbackPort` holding private `port: u16` bounded to `MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT`, constructed via `RedirectLoopbackPort::try_new(params: RedirectLoopbackPortConstructorParams) -> RedirectLoopbackPortReturn` and exposing `const fn get(self) -> u16`.
//!   - `RedirectPassthroughCount` holding private `count: u16` bounded to `0..=MAX_PASSTHROUGH_SCOPE_COUNT`, constructed via `RedirectPassthroughCount::try_new(params: RedirectPassthroughCountConstructorParams) -> RedirectPassthroughCountReturn` and exposing `const fn get(self) -> u16`.
//!   - `RedirectPresenceNonceLength` holding private `declared_byte_length: usize` bounded to `MIN_PRESENCE_CONFIRMATION_NONCE_BYTES..=MAX_PRESENCE_CONFIRMATION_NONCE_BYTES`, constructed via `RedirectPresenceNonceLength::try_new(params: RedirectPresenceNonceLengthParams) -> RedirectPresenceNonceLengthReturn` or narrowed from `SingleUseFormDescriptor` ([`boundary_wrappers::single_use_wrapper`]) via `RedirectPresenceNonceLength::from_single_use_form(form: SingleUseFormDescriptor) -> RedirectPresenceNonceLengthReturn`, and exposing `const fn get(self) -> usize` and `const fn into_single_use_form_descriptor(self) -> SingleUseFormDescriptor`.
//!   - `RedirectPresentRootForm` (`PlaintextPublicCtMerkle512 { codec_kind: MerkleCodecKind }`, `PlaintextKeyed { scheme_id: CommitmentSchemeId, codec_kind: MerkleCodecKind }`) narrowing `MerkleRootForm` from [`protocol_products::merkle_commitment`] via `RedirectPresentRootForm::try_from_merkle_root_form(root_form: MerkleRootForm) -> RedirectPresentRootFormReturn` so `PlaintextAbsent`, `Ciphertext`, `Sidecar`, and `ClaimSet` forms are unrepresentable on present host configurations and directory roots, and exposing `const fn into_merkle_root_form(self) -> MerkleRootForm`, `const fn absent_merkle_root_form(self) -> MerkleRootForm`, `const fn scheme_id(self) -> CommitmentSchemeId`, and `const fn codec_kind(self) -> MerkleCodecKind`.
//!   - `RedirectScopedBindingForm` (`User`, `Project { directory_root_form: RedirectPresentRootForm }`, `Workspace { directory_root_form: RedirectPresentRootForm }`, `ProxyUser`, `ProxyDirectory { directory_root_form: RedirectPresentRootForm }`, `CustomRegistryUser`, `CustomRegistryDirectory { directory_root_form: RedirectPresentRootForm }`) making illegal `(RedirectScope, directory_root_form)` pairings (`User` with a project root or `Project`/`Workspace` without one) unrepresentable, constructed directly or admitted at a boundary via `RedirectScopedBindingForm::try_new(params: RedirectScopedBindingFormParams) -> RedirectScopedBindingFormReturn`, and exposing `const fn scope(self) -> RedirectScope`, `const fn target_binding_kind(self) -> RedirectTargetBindingKind`, and `const fn directory_root_form(self) -> Option<RedirectPresentRootForm>`.
//!   - `RedirectConsentSlotForm` (`SagaGoverned`, `PresenceConfirmed { nonce_length: RedirectPresenceNonceLength }`) with `validate_for_operation(self, operation: RedirectOperationKind) -> RedirectConsentSlotFormCheckReturn`, requiring `PresenceConfirmed` on `BackupAndApply`, admitting `SagaGoverned` or `PresenceConfirmed` on `CompensateRestore`, and requiring `SagaGoverned` on `FinalizeRedirect`.
//!   - `RedirectScopeForm` (`pub member: RedirectIdentifier`, `pub scoped_binding: RedirectScopedBindingForm`, `pub backup_policy: RedirectBackupPolicy`, `pub principal_form: PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], `pub applied_config_root_form: RedirectPresentRootForm`) and `RedirectBackupSnapshotForm` (`pub member: RedirectIdentifier`, `pub scoped_binding: RedirectScopedBindingForm`, `pub backup_policy: RedirectBackupPolicy`, `pub principal_form: PrincipalIdFormDescriptor`, `pub config_root_form: RedirectPresentRootForm`, `pub lifecycle_state: RedirectSnapshotLifecycleState`), computable from declarations, input forms, and plan parameters alone without reading runtime host filesystem state.
//!   - `RedirectInputSlotForms` (`pub scope_target: RedirectScopeForm`, `pub consent_nonce: RedirectConsentSlotForm`, `pub prior_snapshot: Option<RedirectBackupSnapshotForm>`), `RedirectOutputSlotFormsParams` (`pub operation: RedirectOperationKind`, `pub scope_form: RedirectScopeForm`), and `RedirectOutputSlotForms` (`pub operation: RedirectOperationKind`, `pub active_scope_form: RedirectScopeForm`, `pub backup_snapshot_form: RedirectBackupSnapshotForm`, `pub snapshot_inheritance: BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot>`) constructed infallibly via `RedirectOutputSlotForms::from_validated_slots(params: RedirectOutputSlotFormsParams) -> RedirectOutputSlotForms`.
//!   - `RedirectStagePlanParams` (`pub operation: RedirectOperationKind`, `pub scope: RedirectScope`, `pub backup_policy: RedirectBackupPolicy`, `pub finality_mode: RedirectFinalityMode`, `pub compensation_wired: bool`, `pub finalizer_wired: bool`, `pub allow_crash_repetition: bool`, `pub loopback_port: RedirectLoopbackPort`).
//! - Owned `compensable` member declaration `RedirectMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `identifier: RedirectIdentifier`, non-empty `accepted_scopes: BTreeSet<RedirectScope>`, `accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>`, `accepted_backup_policies: BTreeSet<RedirectBackupPolicy>`, `accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>`, `accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>`, `accepted_merkle_codecs: BTreeSet<MerkleCodecKind>`, complete cohesive `accepted_operations: BTreeSet<RedirectOperationKind>`, complete `required_relations: BTreeSet<RedirectCrossSlotRelation>`, `min_presence_nonce_bytes: RedirectPresenceNonceLength`, `max_presence_nonce_bytes: RedirectPresenceNonceLength`, `inner_selection_posture: RedirectInnerSelectionPosture`, `performs_irreversible_effect: bool`, `finality_mode: RedirectFinalityMode`, `crash_repetition_mode: RedirectCrashRepetitionMode`, `can_raise_post_admission_refusal: bool`, and `post_effect_refusal_possible: bool`.
//!   - Constructed via `RedirectMemberDeclaration::try_new(params: RedirectMemberDeclarationParams) -> RedirectMemberDeclarationReturn` enforcing irreversible `RedirectFinalityMode::Compensable` finality, complete three-operation cohesive coverage, complete cross-slot relation declarations, compatible scope-to-binding sets, ordered nonce bounds, and post-admission refusal capability.
//! - Runtime boundary objects, backup-snapshot value object, execution envelope, and typed error:
//!   - `RedirectScopedBinding` (`Clone`, `Debug`, `PartialEq`, `Eq`; `User`, `Project { directory_root: MerkleRootProduct }`, `Workspace { directory_root: MerkleRootProduct }`, `ProxyUser`, `ProxyDirectory { directory_root: MerkleRootProduct }`, `CustomRegistryUser`, `CustomRegistryDirectory { directory_root: MerkleRootProduct }`) exposing `scoped_binding_form(&self) -> RedirectScopedBindingFormReturn` and `verify_receipt(&self, expected_form: RedirectScopedBindingForm) -> RedirectScopedBindingReceiptReturn` (`Result<Option<MerkleRoot>, RedirectDeclarationError>`).
//!   - Move-only `RedirectConsentInput` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` omitting raw nonce bytes, `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq` with `PartialEq` delegating to `ct_eq` and `Eq`; `SagaGoverned`, `PresenceConfirmed { presence_nonce: SingleUseWrapper }`) exposing borrow-only `slot_form(&self) -> RedirectConsentSlotFormReturn`, borrow-only `inspect_for_receipt(&self, expected_form: RedirectConsentSlotForm) -> RedirectConsentReceiptReturn<'_>`, and consuming `into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`.
//!   - `RedirectPriorConfigBaseline` (`Clone`, `Debug`, `PartialEq`, `Eq`; `PriorAbsent { absent_root: MerkleRootProduct }`, `PriorPresent { prior_root: MerkleRootProduct, preserved_passthrough_count: RedirectPassthroughCount }`) exposing `baseline_state(&self) -> RedirectBackupBaselineState`, `merkle_root_product(&self) -> &MerkleRootProduct`, and `verify_receipt(&self, config_root_form: RedirectPresentRootForm) -> RedirectPriorBaselineReceiptReturn` (`Result<Option<MerkleRoot>, RedirectDeclarationError>`).
//!   - Owned `RedirectBackupSnapshot` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `form: RedirectBackupSnapshotForm`, `originating_key: ExecutionStageIdempotencyKey` ([`boundary_wrappers::idempotency_primitives`]), `authorizing_principal: PrincipalId` ([`protocol_products::deployment_identity`]), `scoped_binding: RedirectScopedBinding`, `loopback_port: RedirectLoopbackPort`, `prior_baseline: RedirectPriorConfigBaseline`, and `applied_config_root: MerkleRootProduct` ([`protocol_products::merkle_commitment`]), constructed via `RedirectBackupSnapshot::try_new(params: RedirectBackupSnapshotConstructorParams) -> RedirectBackupSnapshotReturn` and read via getters and `verify_receipt(&self, expected_form: RedirectBackupSnapshotForm) -> RedirectBackupSnapshotReceiptViewReturn` (`Result<RedirectBackupSnapshotReceiptView, RedirectDeclarationError>`).
//!   - Move-only `RedirectInput` (`pub scope_form: RedirectScopeForm`, `pub authorizing_principal: PrincipalId`, `pub scoped_binding: RedirectScopedBinding`, `pub loopback_port: RedirectLoopbackPort`, `pub consent: RedirectConsentInput`, `pub prior_snapshot: Option<RedirectBackupSnapshot>`, omitting `Clone` and `Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     Exposes borrow-only `input_slot_forms(&self) -> RedirectInputSlotFormsReturn`, borrow-only `decode_receipt(&self, params: RedirectInputReceiptParams) -> RedirectInputReceiptReturn<'_>` (`Result<RedirectValidatedInputView<'_>, RedirectDeclarationError>`, validating all slots before any single-use commit, with `Clone`, `Copy`, `PartialEq`, `Eq`, and metadata-only `Debug` on `RedirectValidatedInputView` reporting `presence_nonce_byte_length` in place of raw `presence_nonce_bytes`), borrow-only `compute_input_fingerprint(&self, params: RedirectInputFingerprintParams<'_>) -> RedirectInputFingerprintReturn` (`Result<InputFingerprint, RedirectDeclarationError>` over `KeyedDigestParams` and `KeyedDigest` from [`boundary_wrappers::secret_wrapper`] and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`]), and consuming `into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`.
//!   - Move-only `RedirectInvocationEnvelope` (`Fresh(Box<RedirectInput>)`, `ResumeByKey`), boxing `RedirectInput` against unit `ResumeByKey` to bound variant size skew and exposing `into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`, and move-only `RedirectExecutionPayload` (`pub idempotency_key: ExecutionStageIdempotencyKey`, `pub envelope: RedirectInvocationEnvelope`) exposing `validate_scope_for_operation(&self, operation: RedirectOperationKind) -> RedirectExecutionScopeCheckReturn` (`Result<ExecutionIdempotencyScopeKind, RedirectDeclarationError>`) and `into_unconsumed_single_use(self) -> Option<SingleUseWrapper>`, both `Send + Sync + 'static`, omitting `Clone` and `Copy`, deriving `Debug`, and implementing `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` via `RedirectConsentInput`'s constant-time `PartialEq`.
//!   - `RedirectOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub operation: RedirectOperationKind`, `pub active_scope_form: RedirectScopeForm`, `pub backup_snapshot: RedirectBackupSnapshot`) exposing `verify_receipt(&self, expected_forms: &RedirectOutputSlotForms) -> RedirectOutputReceiptReturn` (`Result<RedirectValidatedOutputView, RedirectDeclarationError>`).
//!   - Secret-free uniquely owned `RedirectDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) carrying `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, and `MerkleCommitment(MerkleCommitmentError)` unchanged alongside closed-set, bound, declaration, cross-slot, and receipt refusal variants with zero shared prefix or suffix across variants.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for every owned struct, constructor/method parameter struct (handing borrowed `digest_key` and `context` slices ahead of `RedirectInputFingerprintParamsOverrides`), and validated view struct (handing borrowed `presence_nonce_bytes: Option<&'a [u8]>` ahead of `RedirectValidatedInputViewOverrides`; with zero enum builders on closed sum types), plus deterministic seeded `proptest` form strategies (`arb_redirect_scope_form`, `arb_redirect_backup_snapshot_form`, `arb_redirect_stage_plan_params`, `arb_redirect_backup_snapshot_for_form`, `arb_redirect_output_for_forms`) covering all closed-set variants and boundary extremes.
//!
//! Branches (closed-set `Ord` and `ALL` ordering across unit identifiers and form descriptors):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every unit closed-set identifier (`RedirectDeclarationDomain`, `RedirectIdentifier`, `RedirectScope`, `RedirectBackupPolicy`, `RedirectBackupBaselineState`, `RedirectSnapshotLifecycleState`, `RedirectOperationKind`, `RedirectFinalityMode`, `RedirectCrashRepetitionMode`, `RedirectTargetBindingKind`, `RedirectInputSlot`, `RedirectSnapshotInheritedField`, `RedirectCrossSlotRelation`, `RedirectInnerSelectionPosture`) and distinct values of parameter-carrying form descriptors (`RedirectPresentRootForm`, `RedirectScopedBindingForm`, `RedirectConsentSlotForm`, `RedirectScopeForm`, `RedirectBackupSnapshotForm`, `RedirectInputSlotForms`, `RedirectStagePlanParams`) are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` orders unit variants in strictly ascending `ALL` and `tag` (`1_u8..=N_u8`) order and orders parameter-carrying form descriptors by variant in declared order then fields in declared order.
//!   Dependency: `Ord::cmp` and each unit closed set's `tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags and deterministic form-descriptor ordering.
//!
//! Branches (`<Identifier>::name`, `<Identifier>::tag`, `<Identifier>::from_name`, `TryFrom<&str>`, `<Identifier>::from_tag`, and `TryFrom<u8>` across all unit closed-set identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: `self` is any closed variant of one of the unit closed-set identifier types.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical `&'static str` spelling (`"npm"` on `RedirectIdentifier`; `"user"`, `"project"`, `"workspace"`, `"proxy"`, `"custom-registry"` on `RedirectScope`; snake-case spellings on the remaining closed sets) and distinct nonzero `u8` tag (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` tag.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches the `name()` spelling of a variant in the target identifier's `ALL` array.
//!   Decision: total spelling scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant spelling in the target identifier's `ALL` array.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedirectDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG`: Condition: boundary `tag` equals the declared nonzero `u8` `tag()` of a variant in the target identifier's `ALL` array.
//!   Decision: total tag scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG`: Condition: boundary `tag` equals `0_u8` or exceeds the target identifier's declared `ALL` tag ceiling.
//!   Decision: tag scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Err(RedirectDeclarationError::UnknownIdentifierTag { domain, tag })`.
//!
//! Branches (`RedirectScope::requires_directory_root` and `RedirectScope::admits_target_binding_kind`):
//! - `BRANCH-SCOPE-USER-TARGET-BINDING`: Condition: `self` equals `RedirectScope::User`.
//!   Decision: exhaustive `match` classifies user-level package-manager configuration as forbidding a project or workspace directory root (`requires_directory_root == false`), admitting `RedirectTargetBindingKind::UserConfig` and refusing `RedirectTargetBindingKind::DirectoryRootCommitted`.
//!   Dependency: none.
//!   Outcome: returns `false` from `requires_directory_root`, `true` for `UserConfig`, and `false` for `DirectoryRootCommitted`.
//! - `BRANCH-SCOPE-DIRECTORY-REQUIRED-TARGET-BINDING`: Condition: `self` equals `RedirectScope::Project` or `RedirectScope::Workspace`.
//!   Decision: exhaustive `match` classifies project and workspace scopes as requiring a committed directory root (`requires_directory_root == true`), admitting `RedirectTargetBindingKind::DirectoryRootCommitted` and refusing `RedirectTargetBindingKind::UserConfig`.
//!   Dependency: none.
//!   Outcome: returns `true` from `requires_directory_root`, `true` for `DirectoryRootCommitted`, and `false` for `UserConfig`.
//! - `BRANCH-SCOPE-FLEXIBLE-TARGET-BINDING`: Condition: `self` equals `RedirectScope::Proxy` or `RedirectScope::CustomRegistry`.
//!   Decision: exhaustive `match` classifies proxy and pre-existing custom-registry scopes as applicable at either user-level or project/workspace configuration (`requires_directory_root == false`), admitting both `UserConfig` and `DirectoryRootCommitted`.
//!   Dependency: none.
//!   Outcome: returns `false` from `requires_directory_root` and `true` for both `RedirectTargetBindingKind` variants.
//!
//! Branches (`RedirectOperationKind::admits_execution_scope`, `RedirectOperationKind::emitted_lifecycle_state`, and `RedirectFinalityMode::requires_compensation_and_finalizer`):
//! - `BRANCH-OPERATION-EXECUTION-SCOPE-ADMITTED`: Condition: `(self, scope_kind)` is `(BackupAndApply, StageExecution | InnerFamilyCall)`, `(CompensateRestore, SagaCompensation | StageExecution | InnerFamilyCall)`, or `(FinalizeRedirect, SagaFinalizer | InnerFamilyCall)`.
//!   Decision: exhaustive `match` over `(RedirectOperationKind, ExecutionIdempotencyScopeKind)` admits forward stage/inner-call keys on apply, compensation or direct uninstall/revert keys on restore, and finalizer or inner-call keys on finalization.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-OPERATION-EXECUTION-SCOPE-REFUSED`: Condition: `(self, scope_kind)` is `(BackupAndApply, SagaCompensation | SagaFinalizer)`, `(CompensateRestore, SagaFinalizer)`, or `(FinalizeRedirect, StageExecution | SagaCompensation)`.
//!   Decision: exhaustive `match` refuses execution idempotency scopes incompatible with the redirect lifecycle transition.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-OPERATION-EMITTED-LIFECYCLE-STATE`: Condition: `self` is any `RedirectOperationKind` variant, or `RedirectFinalityMode::requires_compensation_and_finalizer` is evaluated on any `RedirectFinalityMode` variant.
//!   Decision: exhaustive `match` maps `BackupAndApply` to `ProvisionalApplied`, `CompensateRestore` to `CompensatedRestored`, and `FinalizeRedirect` to `FinalizedActive`, and maps `RedirectFinalityMode::Compensable` to `true` while mapping `Resumable` and `Terminal` to `false`.
//!   Dependency: none.
//!   Outcome: returns the corresponding `RedirectSnapshotLifecycleState` or `bool`.
//!
//! Branches (`RedirectLoopbackPort::try_new`, `RedirectPassthroughCount::try_new`, `RedirectPresenceNonceLength::try_new`, and `RedirectPresenceNonceLength::from_single_use_form`):
//! - `BRANCH-LOOPBACK-PORT-PRIVILEGED-OR-ZERO`: Condition: `params.port < MIN_REDIRECT_LOOPBACK_PORT` (`1_024_u16`).
//!   Decision: rejects unbound port `0` and privileged ports `1..=1_023`.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: params.port })`.
//! - `BRANCH-LOOPBACK-PORT-VALID`: Condition: `params.port >= MIN_REDIRECT_LOOPBACK_PORT` (`1_024..=65_535`).
//!   Decision: admits the unprivileged loopback TCP port into `RedirectLoopbackPort`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectLoopbackPort)` whose `get()` returns `params.port`.
//! - `BRANCH-PASSTHROUGH-COUNT-EXCEEDS-MAXIMUM`: Condition: `params.count > MAX_PASSTHROUGH_SCOPE_COUNT` (`256_u16`).
//!   Decision: rejects preserved passthrough count exceeding `MAX_PASSTHROUGH_SCOPE_COUNT`.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::PassthroughCountExceedsMaximum { actual_count: params.count, max_count: MAX_PASSTHROUGH_SCOPE_COUNT })`.
//! - `BRANCH-PASSTHROUGH-COUNT-VALID`: Condition: `params.count <= MAX_PASSTHROUGH_SCOPE_COUNT`.
//!   Decision: admits bounded passthrough rule count into `RedirectPassthroughCount`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectPassthroughCount)` whose `get()` returns `params.count`.
//! - `BRANCH-PRESENCE-NONCE-LENGTH-OUT-OF-BOUNDS`: Condition: `params.declared_byte_length < MIN_PRESENCE_CONFIRMATION_NONCE_BYTES` (`16`) or `params.declared_byte_length > MAX_PRESENCE_CONFIRMATION_NONCE_BYTES` (`128`).
//!   Decision: rejects under-sized or oversized presence-confirmation nonce byte length.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds { declared_byte_length: params.declared_byte_length, min_bytes: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES, max_bytes: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES })`.
//! - `BRANCH-PRESENCE-NONCE-LENGTH-VALID`: Condition: `params.declared_byte_length` lies within `MIN_PRESENCE_CONFIRMATION_NONCE_BYTES..=MAX_PRESENCE_CONFIRMATION_NONCE_BYTES`.
//!   Decision: admits bounded nonce width into `RedirectPresenceNonceLength`, projecting infallibly via `into_single_use_form_descriptor` to `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectPresenceNonceLength)`.
//! - `BRANCH-PRESENCE-NONCE-FROM-SINGLE-USE-INVALID-KIND`: Condition: `form` is `SingleUseFormDescriptor::Unscoped`, `AssetScoped`, `EntitlementScoped`, or `PublicUnscoped` with `material_kind != PublicSingleUseMaterialKind::PresenceConfirmationNonce`.
//!   Decision: exhaustive `match` over `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` refuses secret-backed or non-presence single-use descriptors.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor { actual_descriptor: form })`.
//! - `BRANCH-PRESENCE-NONCE-FROM-SINGLE-USE-DELEGATES-BOUNDS`: Condition: `form` equals `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }`.
//!   Decision: delegates `declared_byte_length` bound validation to `RedirectPresenceNonceLength::try_new`.
//!   Dependency: `RedirectPresenceNonceLength::try_new`.
//!   Outcome: returns `Ok(RedirectPresenceNonceLength)` when `declared_byte_length` lies in `16..=128`, or `Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds { .. })` outside those bounds.
//!
//! Branches (`RedirectPresentRootForm`, `RedirectScopedBindingForm`, `RedirectConsentSlotForm`, and `RedirectOutputSlotForms`):
//! - `BRANCH-PRESENT-ROOT-FORM-ADMIT-AND-PROJECT`: Condition: `MerkleRootForm` from [`protocol_products::merkle_commitment`] is `PlaintextPublic { codec_kind }` or `PlaintextKeyed { scheme_id, codec_kind }`.
//!   Decision: exhaustive `match` narrows to `RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind }` (`scheme_id == CommitmentSchemeId::CtMerkle512_4kV1`) or `RedirectPresentRootForm::PlaintextKeyed { scheme_id, codec_kind }`, projecting infallibly back to `MerkleRootForm` and to `MerkleRootForm::PlaintextAbsent { codec_kind }` via `absent_merkle_root_form`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectPresentRootForm)` and exact projected `MerkleRootForm`, `CommitmentSchemeId`, and `MerkleCodecKind`.
//! - `BRANCH-PRESENT-ROOT-FORM-REFUSE-NON-PRESENT`: Condition: `MerkleRootForm` is `PlaintextAbsent`, `Ciphertext`, `Sidecar`, or `ClaimSet`.
//!   Decision: exhaustive `match` refuses non-present or non-host-configuration Merkle root forms.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::InvalidPresentMerkleRootForm { actual_form: root_form })`.
//! - `BRANCH-SCOPED-BINDING-FORM-USER-WITH-DIRECTORY-REFUSED`: Condition: `params.scope == RedirectScope::User` and `params.directory_root_form.is_some()`.
//!   Decision: refuses attaching a project or workspace directory root to a user-scoped redirect.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot { scope: RedirectScope::User })`.
//! - `BRANCH-SCOPED-BINDING-FORM-DIRECTORY-SCOPE-MISSING-ROOT`: Condition: `params.scope` is `RedirectScope::Project` or `RedirectScope::Workspace` and `params.directory_root_form.is_none()`.
//!   Decision: refuses project or workspace redirect lacking a directory-root commitment form.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot { scope: params.scope })`.
//! - `BRANCH-SCOPED-BINDING-FORM-ADMITTED`: Condition: `(params.scope, params.directory_root_form)` is `(User, None)`, `(Project, Some(root_form))`, `(Workspace, Some(root_form))`, `(Proxy, None | Some(root_form))`, or `(CustomRegistry, None | Some(root_form))`.
//!   Decision: exhaustive `match` constructs the corresponding `RedirectScopedBindingForm` variant whose `scope()`, `target_binding_kind()`, and `directory_root_form()` project back identically.
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectScopedBindingForm)`.
//! - `BRANCH-CONSENT-SLOT-FORM-OPERATION-ADMITTED`: Condition: `(self, operation)` is `(PresenceConfirmed { .. }, BackupAndApply | CompensateRestore)` or `(SagaGoverned, CompensateRestore | FinalizeRedirect)`.
//!   Decision: exhaustive `match` admits presence-confirmed consent on forward apply and explicit restore, and admits saga-governed execution on unattended rollback and saga finalization.
//!   Dependency: none.
//!   Outcome: returns `Ok(self)`.
//! - `BRANCH-CONSENT-SLOT-FORM-OPERATION-REFUSED`: Condition: `(self, operation)` is `(SagaGoverned, BackupAndApply)` or `(PresenceConfirmed { .. }, FinalizeRedirect)`.
//!   Decision: exhaustive `match` refuses unconsented forward package-manager redirect apply and unexpected single-use presence tokens on saga finalization.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::ConsentFormDisallowedForOperation { operation, consent_form: self })`.
//! - `BRANCH-OUTPUT-FORMS-INHERITANCE`: Condition: `RedirectOutputSlotForms::from_validated_slots(params)` is called for `BackupAndApply` versus `CompensateRestore` or `FinalizeRedirect`.
//!   Decision: maps `backup_snapshot_form.lifecycle_state` via `params.operation.emitted_lifecycle_state()` and populates `snapshot_inheritance` across all `RedirectSnapshotInheritedField::ALL` entries with `RedirectInputSlot::ScopeTarget` on `BackupAndApply` and `RedirectInputSlot::PriorSnapshot` on `CompensateRestore` and `FinalizeRedirect`.
//!   Dependency: `RedirectOperationKind::emitted_lifecycle_state`.
//!   Outcome: returns `RedirectOutputSlotForms` carrying deterministic output descriptors and complete input-slot field-inheritance mappings.
//!
//! Branches (`RedirectMemberDeclaration::try_new`):
//! - `BRANCH-MEMBER-DECLARATION-NON-IRREVERSIBLE-REFUSED`: Condition: `!params.performs_irreversible_effect`.
//!   Decision: refuses declaring a package-manager host-configuration redirect member without irreversible side-effect custody.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::NonIrreversibleDeclaration)`.
//! - `BRANCH-MEMBER-DECLARATION-UNSUPPORTED-FINALITY`: Condition: `params.performs_irreversible_effect` is `true` and `params.finality_mode != RedirectFinalityMode::Compensable`.
//!   Decision: enforces `RedirectFinalityMode::Compensable` across all `redirect-port` members so every applied redirect provides both an idempotent compensating restore and an idempotent finalizer.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::UnsupportedFinalityMode { finality_mode: params.finality_mode })`.
//! - `BRANCH-MEMBER-DECLARATION-EMPTY-ACCEPTED-SET`: Condition: any of `params.accepted_scopes`, `params.accepted_target_bindings`, `params.accepted_backup_policies`, `params.accepted_principal_forms`, `params.accepted_commitment_schemes`, or `params.accepted_merkle_codecs` is empty.
//!   Decision: rejects empty accepted-form sets naming the offending empty `RedirectDeclarationDomain`.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(RedirectDeclarationError::EmptyAcceptedSet { domain })`.
//! - `BRANCH-MEMBER-DECLARATION-INCOMPLETE-OPERATIONS`: Condition: any `RedirectOperationKind` in `RedirectOperationKind::ALL` is absent from `params.accepted_operations`.
//!   Decision: enforces cohesive port coverage across `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect`.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectDeclarationError::IncompleteCohesiveOperationSet { missing_operation })`.
//! - `BRANCH-MEMBER-DECLARATION-INCOMPLETE-RELATIONS`: Condition: any `RedirectCrossSlotRelation` in `RedirectCrossSlotRelation::ALL` is absent from `params.required_relations`.
//!   Decision: refuses member declarations omitting any mandatory cross-slot relation.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectDeclarationError::IncompleteRequiredRelationSet { missing_relation })`.
//! - `BRANCH-MEMBER-DECLARATION-INCOMPATIBLE-SCOPE-BINDINGS`: Condition: at least one `scope` in `params.accepted_scopes` admits none of the `RedirectTargetBindingKind` variants in `params.accepted_target_bindings`.
//!   Decision: checks `scope.admits_target_binding_kind(kind)` across `params.accepted_target_bindings` so no declared scope is unreachable under the member's accepted target bindings.
//!   Dependency: `RedirectScope::admits_target_binding_kind`.
//!   Outcome: returns `Err(RedirectDeclarationError::IncompatibleAcceptedTargetBindings { scope })`.
//! - `BRANCH-MEMBER-DECLARATION-INVERTED-NONCE-BOUNDS`: Condition: `params.min_presence_nonce_bytes.get() > params.max_presence_nonce_bytes.get()`.
//!   Decision: rejects inverted presence-confirmation nonce byte-length range.
//!   Dependency: `RedirectPresenceNonceLength::get`.
//!   Outcome: returns `Err(RedirectDeclarationError::InvertedPresenceNonceBounds { min_bytes: params.min_presence_nonce_bytes.get(), max_bytes: params.max_presence_nonce_bytes.get() })`.
//! - `BRANCH-MEMBER-DECLARATION-POST-ADMISSION-REFUSAL-REQUIRED`: Condition: `!params.can_raise_post_admission_refusal`.
//!   Decision: refuses suppressing post-admission refusal capability on an OS host-configuration boundary subject to configuration drift and permission failures.
//!   Dependency: none.
//!   Outcome: returns `Err(RedirectDeclarationError::PostAdmissionRefusalRequired)`.
//! - `BRANCH-MEMBER-DECLARATION-VALID`: Condition: all irreversible, `Compensable` finality, non-empty set, cohesive operation, cross-slot relation, scope-binding compatibility, nonce-bound, and post-admission refusal checks succeed.
//!   Decision: stores the validated sets and flags inside private `RedirectMemberDeclaration` fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(RedirectMemberDeclaration)`.
//!
//! Branches (`RedirectScopedBinding`, `RedirectConsentInput`, `RedirectPriorConfigBaseline`, and `RedirectBackupSnapshot`):
//! - `BRANCH-SCOPED-BINDING-INVALID-ROOT-FORM`: Condition: `RedirectScopedBinding` is `Project`, `Workspace`, `ProxyDirectory`, or `CustomRegistryDirectory` carrying a `MerkleRootProduct` whose `form()` is not `PlaintextPublic` or `PlaintextKeyed`.
//!   Decision: delegates root-form narrowing to `RedirectPresentRootForm::try_from_merkle_root_form`.
//!   Dependency: `MerkleRootProduct::form` ([`protocol_products::merkle_commitment`]) and `RedirectPresentRootForm::try_from_merkle_root_form`.
//!   Outcome: returns `Err(RedirectDeclarationError::InvalidPresentMerkleRootForm { actual_form })`.
//! - `BRANCH-SCOPED-BINDING-FORM-MISMATCH`: Condition: `self.scoped_binding_form()?` differs from `expected_form` in `RedirectScopedBinding::verify_receipt`.
//!   Decision: rejects mismatched scoped-binding form ahead of Merkle receipt decoding.
//!   Dependency: `RedirectScopedBinding::scoped_binding_form`.
//!   Outcome: returns `Err(RedirectDeclarationError::ScopedBindingFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-SCOPED-BINDING-MERKLE-REFUSAL-OR-VALID`: Condition: `self.scoped_binding_form()? == expected_form` in `RedirectScopedBinding::verify_receipt`.
//!   Decision: returns `Ok(None)` on `User`, `ProxyUser`, and `CustomRegistryUser`; on directory-rooted variants, calls `MerkleRootProduct::decode_receipt` under `directory_root_form.into_merkle_root_form()`, propagating `MerkleCommitmentError` unchanged or extracting the validated `MerkleRoot`.
//!   Dependency: `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(None)`, `Ok(Some(MerkleRoot))`, or `Err(RedirectDeclarationError::MerkleCommitment(error))`.
//! - `BRANCH-CONSENT-INPUT-INSPECT-AND-RECOVERY`: Condition: `RedirectConsentInput` is `SagaGoverned` or `PresenceConfirmed { presence_nonce }` across `slot_form`, `inspect_for_receipt`, `into_unconsumed_single_use`, and `std::fmt::Debug`.
//!   Decision: borrows `presence_nonce` without consuming it to derive `RedirectConsentSlotForm` via `RedirectPresenceNonceLength::from_single_use_form`, rejects form mismatches with `ConsentSlotFormMismatch { expected_form, actual_form }`, delegates borrowed byte verification to `SingleUseWrapper::inspect_for_receipt` ([`boundary_wrappers::single_use_wrapper`]), renders form-descriptor metadata alone in `Debug`, and extracts `Some(presence_nonce)` on `PresenceConfirmed` or `None` on `SagaGoverned` via `into_unconsumed_single_use`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseWrapper::inspect_for_receipt`, and `RedirectPresenceNonceLength::from_single_use_form`.
//!   Outcome: returns `Ok(Option<&[u8]>)` or `Err(RedirectDeclarationError)` (`InvalidPresenceNonceDescriptor`, `PresenceNonceLengthOutOfBounds`, `ConsentSlotFormMismatch`, or `SingleUseWrapper(error)`) while leaving `presence_nonce` unconsumed for pre-effect move recovery.
//! - `BRANCH-PRIOR-BASELINE-VERIFY-RECEIPT`: Condition: `RedirectPriorConfigBaseline` is `PriorAbsent { absent_root }` or `PriorPresent { prior_root, preserved_passthrough_count }` evaluated under `config_root_form: RedirectPresentRootForm`.
//!   Decision: validates `absent_root` via `MerkleRootProduct::decode_receipt` under `config_root_form.absent_merkle_root_form()` (yielding `Ok(None)`) and validates `prior_root` under `config_root_form.into_merkle_root_form()` (yielding `Ok(Some(MerkleRoot))`), propagating any `MerkleCommitmentError` unchanged.
//!   Dependency: `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(None)` on valid `PriorAbsent`, `Ok(Some(MerkleRoot))` on valid `PriorPresent`, or `Err(RedirectDeclarationError::MerkleCommitment(error))`.
//! - `BRANCH-BACKUP-SNAPSHOT-TRY-NEW-AND-VERIFY-RECEIPT`: Condition: `RedirectBackupSnapshot::try_new(params)` or `RedirectBackupSnapshot::verify_receipt(&self, expected_form)` is invoked.
//!   Decision: checks `self.form == expected_form` on `verify_receipt` (refusing mismatches with `BackupSnapshotFormMismatch`), decodes `authorizing_principal` against `form.principal_form` via `PrincipalId::decode_receipt` ([`protocol_products::deployment_identity`]), verifies `scoped_binding` against `form.scoped_binding`, verifies `prior_baseline` against `form.config_root_form`, and decodes `applied_config_root` against `form.config_root_form.into_merkle_root_form()`.
//!   Dependency: `PrincipalId::decode_receipt`, `RedirectScopedBinding::verify_receipt`, `RedirectPriorConfigBaseline::verify_receipt`, and `MerkleRootProduct::decode_receipt`.
//!   Outcome: returns `Ok(RedirectBackupSnapshot)` / `Ok(RedirectBackupSnapshotReceiptView)`, or propagates `BackupSnapshotFormMismatch`, `DeploymentIdentity(error)`, `ScopedBindingFormMismatch`, `InvalidPresentMerkleRootForm`, or `MerkleCommitment(error)` unchanged.
//!
//! Branches (`RedirectInput`, `RedirectExecutionPayload`, `RedirectOutput`, and `RedirectDeclarationError`):
//! - `BRANCH-INPUT-SLOT-FORMS-VALID`: Condition: `RedirectInput::input_slot_forms(&self)` inspects a `RedirectInput` whose `consent` carries a valid `RedirectConsentSlotForm`.
//!   Decision: derives `consent_nonce` via `self.consent.slot_form()?` and pairs it with `self.scope_form` and `self.prior_snapshot.as_ref().map(RedirectBackupSnapshot::form)` without consuming `self.consent`.
//!   Dependency: `RedirectConsentInput::slot_form` and `RedirectBackupSnapshot::form`.
//!   Outcome: returns `Ok(RedirectInputSlotForms)`.
//! - `BRANCH-INPUT-SLOT-FORMS-AND-PRE-COMMIT-RECEIPT-REFUSAL`: Condition: `RedirectInput::input_slot_forms(&self)` or `RedirectInput::decode_receipt(&self, params)` encounters an invalid `consent` descriptor or nonce length, mismatched `scope_form`, invalid `scoped_binding` Merkle root form, mismatched `scoped_binding` or `consent` slot form, disallowed `consent_nonce` form for `params.operation`, mismatched `loopback_port`, unexpected `Some(prior_snapshot)` on `BackupAndApply`, missing `prior_snapshot` on `CompensateRestore` or `FinalizeRedirect`, disallowed `prior_snapshot` lifecycle state (`CompensatedRestored` on `CompensateRestore`; `CompensatedRestored` or `FinalizedActive` on `FinalizeRedirect`), mismatched `prior_snapshot` form, or inner `PrincipalId`, `SingleUseWrapper`, or `MerkleRootProduct` receipt failure.
//!   Decision: validates every slot form, cross-slot equality, transition precondition, and inner product receipt by shared reference ahead of any single-use wrapper consumption, leaving `self.consent` intact on refusal.
//!   Dependency: `RedirectConsentInput::slot_form`, `RedirectConsentSlotForm::validate_for_operation`, `PrincipalId::decode_receipt`, `RedirectScopedBinding::verify_receipt`, `RedirectConsentInput::inspect_for_receipt`, and `RedirectBackupSnapshot::verify_receipt`.
//!   Outcome: returns the specific `Err(RedirectDeclarationError)` (`InvalidPresenceNonceDescriptor`, `PresenceNonceLengthOutOfBounds`, `ScopeFormMismatch`, `InvalidPresentMerkleRootForm`, `ScopedBindingFormMismatch`, `ConsentSlotFormMismatch`, `ConsentFormDisallowedForOperation`, `LoopbackPortMismatch`, `UnexpectedPriorSnapshotForApply`, `MissingPriorSnapshotForTransition`, `InvalidPriorSnapshotLifecycleForOperation`, `BackupSnapshotFormMismatch`, `DeploymentIdentity`, `SingleUseWrapper`, or `MerkleCommitment`) without consuming `self.consent`.
//! - `BRANCH-INPUT-RECEIPT-VALID`: Condition: `RedirectInput::decode_receipt(&self, params)` passes all slot-form, operation, loopback-port, prior-snapshot transition, and inner product receipt checks.
//!   Decision: projects the validated principal view, optional directory root, optional borrowed presence-nonce bytes, and optional validated prior-snapshot view into `RedirectValidatedInputView<'_>` without consuming `self.consent`.
//!   Dependency: `RedirectConsentSlotForm::validate_for_operation`, `PrincipalId::decode_receipt`, `RedirectScopedBinding::verify_receipt`, `RedirectConsentInput::inspect_for_receipt`, and `RedirectBackupSnapshot::verify_receipt`.
//!   Outcome: returns `Ok(RedirectValidatedInputView<'_>)`.
//! - `BRANCH-INPUT-FINGERPRINT-COMPUTATION`: Condition: `RedirectInput::compute_input_fingerprint(&self, params)` runs over `SagaGoverned` or `PresenceConfirmed` input.
//!   Decision: on `PresenceConfirmed`, computes a non-consuming `KeyedDigest` via `SingleUseWrapper::keyed_digest` with `KeyedDigestParams` (`REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION`) from [`boundary_wrappers::secret_wrapper`]; frames an injective public transcript over `scope_form`, `loopback_port`, `authorizing_principal`, `scoped_binding`, `prior_snapshot`, and `params.context` using checked integer arithmetic (`TranscriptLengthOverflow` on overflow); and delegates composite digesting to `InputFingerprint::from_components` (`REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION`) from [`boundary_wrappers::idempotency_primitives`].
//!   Dependency: `SingleUseWrapper::keyed_digest`, `PrincipalId::decode_receipt`, `RedirectScopedBinding::verify_receipt`, `RedirectBackupSnapshot::verify_receipt`, and `InputFingerprint::from_components`.
//!   Outcome: returns `Ok(InputFingerprint)`, or `Err(RedirectDeclarationError)` (`SingleUseWrapper`, `DeploymentIdentity`, `InvalidPresentMerkleRootForm`, `ScopedBindingFormMismatch`, `MerkleCommitment`, `IdempotencyPrimitive`, or `TranscriptLengthOverflow`) without exposing raw nonce bytes or consuming `self.consent`.
//! - `BRANCH-EXECUTION-PAYLOAD-SCOPE-AND-SINGLE-USE-RECOVERY`: Condition: `RedirectExecutionPayload::validate_scope_for_operation(&self, operation)` or `into_unconsumed_single_use(self)` (on `RedirectInput`, `RedirectInvocationEnvelope`, or `RedirectExecutionPayload`) is invoked.
//!   Decision: checks `operation.admits_execution_scope(self.idempotency_key.execution_scope_kind())` (returning `Ok(scope_kind)` or `Err(RedirectDeclarationError::ExecutionScopeDisallowedForOperation { operation, scope_kind })`), and moves out `Some(SingleUseWrapper)` on `Fresh` `PresenceConfirmed` payloads or `None` on `SagaGoverned` and `ResumeByKey`.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` ([`boundary_wrappers::idempotency_primitives`]), `RedirectOperationKind::admits_execution_scope`, and `RedirectConsentInput::into_unconsumed_single_use`.
//!   Outcome: returns `Ok(ExecutionIdempotencyScopeKind)` or `Err(ExecutionScopeDisallowedForOperation)`, and recovers any unconsumed `SingleUseWrapper` by move.
//! - `BRANCH-OUTPUT-VERIFY-RECEIPT`: Condition: `RedirectOutput::verify_receipt(&self, expected_forms)` inspects `operation`, `active_scope_form`, and `backup_snapshot`.
//!   Decision: refuses mismatched `operation` with `OutputOperationMismatch { expected_operation, actual_operation }`, refuses mismatched `active_scope_form` with `ScopeFormMismatch { expected_form, actual_form }`, and delegates snapshot conformance to `self.backup_snapshot.verify_receipt(expected_forms.backup_snapshot_form)`.
//!   Dependency: `RedirectBackupSnapshot::verify_receipt`.
//!   Outcome: returns `Ok(RedirectValidatedOutputView)` or propagates `Err(RedirectDeclarationError)` unchanged.
//! - `BRANCH-ERROR-DISPLAY-AND-OPAQUE-SOURCE`: Condition: any `RedirectDeclarationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message from typed identifiers and non-secret bounds, and returns `Some(inner)` for `SecretWrapper`, `SingleUseWrapper`, `IdempotencyPrimitive`, `DeploymentIdentity`, and `MerkleCommitment` variants and `None` for local declaration variants.
//!   Dependency: `<Identifier>::name` and upstream error `Display` and `Error` implementations.
//!   Outcome: writes a secret-free `Display` message and preserves typed `Error::source` chains unchanged.

mod error_fmt;
mod forms_and_declaration;
mod identifiers;
mod input_output_and_fingerprint;
mod interface;
mod interface_forms;
mod interface_runtime;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_io;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_runtime;
mod runtime_objects;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_forms;
#[cfg(test)]
mod test_input_output_error;
#[cfg(test)]
mod test_member_declaration;
#[cfg(test)]
mod test_output_and_error;
#[cfg(test)]
mod test_runtime;

pub use self::interface::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MAX_REDIRECT_LOOPBACK_PORT,
    MIN_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_REDIRECT_LOOPBACK_PORT,
    REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION, REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION,
    RedirectBackupBaselineState, RedirectBackupBaselineStateReturn, RedirectBackupPolicy,
    RedirectBackupPolicyReturn, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectBackupSnapshotReceiptView,
    RedirectBackupSnapshotReceiptViewReturn, RedirectBackupSnapshotReturn, RedirectConsentInput,
    RedirectConsentReceiptReturn, RedirectConsentSlotForm, RedirectConsentSlotFormCheckReturn,
    RedirectConsentSlotFormReturn, RedirectCrashRepetitionMode, RedirectCrashRepetitionModeReturn,
    RedirectCrossSlotRelation, RedirectCrossSlotRelationReturn, RedirectDeclarationDomain,
    RedirectDeclarationDomainReturn, RedirectDeclarationError, RedirectExecutionPayload,
    RedirectExecutionScopeCheckReturn, RedirectFinalityMode, RedirectFinalityModeReturn,
    RedirectIdentifier, RedirectIdentifierReturn, RedirectInnerSelectionPosture,
    RedirectInnerSelectionPostureReturn, RedirectInput, RedirectInputFingerprintParams,
    RedirectInputFingerprintReturn, RedirectInputReceiptParams, RedirectInputReceiptReturn,
    RedirectInputSlot, RedirectInputSlotForms, RedirectInputSlotFormsReturn,
    RedirectInputSlotReturn, RedirectInvocationEnvelope, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectLoopbackPortReturn, RedirectMemberDeclaration,
    RedirectMemberDeclarationParams, RedirectMemberDeclarationReturn, RedirectOperationKind,
    RedirectOperationKindReturn, RedirectOutput, RedirectOutputReceiptReturn,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPassthroughCountReturn,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams,
    RedirectPresenceNonceLengthReturn, RedirectPresentRootForm, RedirectPresentRootFormReturn,
    RedirectPriorBaselineReceiptReturn, RedirectPriorConfigBaseline, RedirectScope,
    RedirectScopeForm, RedirectScopeReturn, RedirectScopedBinding, RedirectScopedBindingForm,
    RedirectScopedBindingFormParams, RedirectScopedBindingFormReturn,
    RedirectScopedBindingReceiptReturn, RedirectSnapshotInheritedField,
    RedirectSnapshotInheritedFieldReturn, RedirectSnapshotLifecycleState,
    RedirectSnapshotLifecycleStateReturn, RedirectStagePlanParams, RedirectTargetBindingKind,
    RedirectTargetBindingKindReturn, RedirectValidatedInputView, RedirectValidatedOutputView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RedirectBackupSnapshotFormOverrides, RedirectInputSlotFormsOverrides,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectMemberDeclarationParamsOverrides,
    RedirectOutputSlotFormsOverrides, RedirectOutputSlotFormsParamsOverrides,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresenceNonceLengthParamsOverrides,
    RedirectScopeFormOverrides, RedirectScopedBindingFormParamsOverrides,
    RedirectStagePlanParamsOverrides, build_redirect_backup_snapshot_form,
    build_redirect_input_slot_forms, build_redirect_loopback_port,
    build_redirect_loopback_port_constructor_params, build_redirect_member_declaration,
    build_redirect_member_declaration_params, build_redirect_output_slot_forms,
    build_redirect_output_slot_forms_params, build_redirect_passthrough_count,
    build_redirect_passthrough_count_constructor_params, build_redirect_presence_nonce_length,
    build_redirect_presence_nonce_length_params, build_redirect_scope_form,
    build_redirect_scoped_binding_form_params, build_redirect_stage_plan_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_io::{
    RedirectExecutionPayloadOverrides, RedirectInputFingerprintParamsOverrides,
    RedirectInputOverrides, RedirectInputReceiptParamsOverrides, RedirectOutputOverrides,
    RedirectValidatedInputViewOverrides, RedirectValidatedOutputViewOverrides,
    build_redirect_execution_payload, build_redirect_input,
    build_redirect_input_fingerprint_params, build_redirect_input_receipt_params,
    build_redirect_output, build_redirect_validated_input_view,
    build_redirect_validated_output_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_redirect_backup_snapshot_for_form, arb_redirect_backup_snapshot_form,
    arb_redirect_output_for_forms, arb_redirect_scope_form, arb_redirect_stage_plan_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_runtime::{
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotReceiptViewOverrides,
    build_redirect_backup_snapshot, build_redirect_backup_snapshot_constructor_params,
    build_redirect_backup_snapshot_receipt_view,
};
