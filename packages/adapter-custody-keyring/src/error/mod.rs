//! Uniquely owned thread-safe `KeyringCustodyError` preserving inner `CredentialStoreError`, `FilesystemError`, `IdempotencyStoreError`, `AtRestCipherError`, `EntropyError`, `KdfError`, `SignatureError`, `ChainError`, and `CustodyDeclarationError` causes unchanged, recovering unconsumed secret and single-use custody wrappers by move on pre-custody refusal, and converting infallibly into `CustodyError`.
//!
//! Cross-references:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`entropy_port::error`]
//! - [`filesystem_port::error`]
//! - [`idempotency_store_port::error`]
//! - [`at_rest_cipher_port::error`]
//! - [`kdf_port::error`]
//! - [`signature_port::error`]
//! - [`chain_port::error`]
//! - [`credential_store_port::error`]
//! - [`custody_port::declaration`]
//! - [`custody_port::error`]
//!
//! This adapter error folder sits directly above [`crate::declaration`] and the eight declared inner family-port error folders inside `adapter-custody-keyring` with zero `tracing` or `telemetry-capture` dependency (telemetry reporting belongs exclusively to `adapter-custody-keyring/adapter`), zero leaked OS keystore, filesystem, or vendor handles on its public surface, and zero production edges to sibling concretes or adapters.
//! It owns the uniquely owned, thread-safe, move-only member error `KeyringCustodyError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, pointer-sized via private boxed storage) returned internally by `adapter-custody-keyring` and boxed unchanged as `OpaqueMemberError` inside `CustodyError` from [`custody_port::error`] so callers naming `adapter-custody-keyring` can recover `&KeyringCustodyError` via `CustodyError::downcast_member_source` and inspect preserved inner family errors unchanged.
//! Raw secret bytes, private keys, and raw custody blob payloads never enter diagnostics: every `Debug` and `Display` implementation renders closed identifier `name()` spellings, closed form descriptors, configured deadline ceilings (zero measured elapsed durations), and delegated secret-free inner error messages alone per [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], never suggesting insecure bypasses (`XA-04`), while unconsumed move-only `CustodyUnconsumedInputs` (`SecretWrapper`, `EnvelopeSecretKeyProduct`, `IssuanceSecretProduct`, and `SingleUseWrapper`) are carried by move strictly on `ValueRefusal` and `PreEffectFailure` outcomes and never on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!
//! Requirements:
//! - `IW-02`
//! - `IW-04`
//! - `IW-05`
//! - `CR-07`
//! - `XA-04`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero `Arc` or `Rc`, zero `unsafe`, zero vendor handles, and zero shared word prefix or suffix across any closed enum's variants):
//! - Closed error-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused so zero-initialized or scrubbed buffers never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str` (delegated by `Display::fmt` without relying on `Debug` text), distinct nonzero `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<Self, KeyringCustodyErrorIdentifierRefusal>`):
//!   - `KeyringCustodyErrorDomain` (`KeyringCustodyErrorDomainAdmissionReturn`; `Domain`, `FailureCategory`, `InnerPortFamily`, `BlobFraming`, `UpgradeVerification`, `BackupExportPresence`, `RecoveryVerification`, `DeadlineTarget`; spellings `"domain"`, `"failure_category"`, `"inner_port_family"`, `"blob_framing"`, `"upgrade_verification"`, `"backup_export_presence"`, `"recovery_verification"`, `"deadline_target"`, wire codes `1_u8..=8_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `KeyringCustodyFailureCategory` (`KeyringCustodyFailureCategoryAdmissionReturn`; `DeclarationInvariant`, `BlobFramingIntegrity`, `UpgradeVerification`, `BackupExportPresence`, `RecoveryVerification`, `CallDeadlineExpired`, `InnerPortFailure`; spellings `"declaration_invariant"`, `"blob_framing_integrity"`, `"upgrade_verification"`, `"backup_export_presence"`, `"recovery_verification"`, `"call_deadline_expired"`, `"inner_port_failure"`, wire codes `1_u8..=7_u8`) providing a copyable closed classification for diagnostics without cloning error payloads.
//!   - `KeyringCustodyInnerPortFamily` (`KeyringCustodyInnerPortFamilyAdmissionReturn`; `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, `Chain`; spellings `"credential_store"`, `"filesystem"`, `"idempotency_store"`, `"at_rest_cipher"`, `"entropy"`, `"kdf"`, `"signature"`, `"chain"`, wire codes `1_u8..=8_u8`) identifying which declared inner family port raised a preserved inner family error.
//!   - `KeyringBlobFramingReason` (`KeyringBlobFramingReasonAdmissionReturn`; `TruncatedFrame`, `OversizedPayload`, `VersionHeaderMismatch`, `CiphertextLengthInvalid`, `AuthenticatedDataConflict`, `CorruptPayloadEncoding`; spellings `"truncated_frame"`, `"oversized_payload"`, `"version_header_mismatch"`, `"ciphertext_length_invalid"`, `"authenticated_data_conflict"`, `"corrupt_payload_encoding"`, wire codes `1_u8..=6_u8`) classifying untrusted on-disk custody blob framing and authenticated-data rejections without echoing raw blob bytes (`IW-02`, `CR-07`).
//!   - `KeyringUpgradeVerificationReason` (`KeyringUpgradeVerificationReasonAdmissionReturn`; `RederivedIdentityMismatch`, `HeldEnvelopeDecryptionFailed`, `StagedBlobUnverified`, `SuiteCeilingExceeded`, `EnvelopeCeilingExceeded`; spellings `"rederived_identity_mismatch"`, `"held_envelope_decryption_failed"`, `"staged_blob_unverified"`, `"suite_ceiling_exceeded"`, `"envelope_ceiling_exceeded"`, wire codes `1_u8..=5_u8`) classifying `IW-02` and `IW-04` re-derived public-key and held-envelope transient decryption verification failures before retiring old blobs and wrapping keys.
//!   - `KeyringBackupExportPresenceReason` (`KeyringBackupExportPresenceReasonAdmissionReturn`; `RootRoleRequired`, `ApprovalMissing`, `ApprovalDenied`, `NonceExpired`, `PromptTimedOut`; spellings `"root_role_required"`, `"approval_missing"`, `"approval_denied"`, `"nonce_expired"`, `"prompt_timed_out"`, wire codes `1_u8..=5_u8`) classifying `E-UX-05` `DeviceRole::Root` and `XA-02` local-presence enforcement on `ReadCustodiedMaterial` (`9_u8`) for backup export without suggesting presence bypasses (`IW-05`, `XA-04`).
//!   - `KeyringRecoveryVerificationReason` (`KeyringRecoveryVerificationReasonAdmissionReturn`; `PrincipalMismatch`, `HandshakeCommitmentMismatch`, `PqAnchorCommitmentMismatch`, `ExplicitRotationRequiresMlDsa87`, `EnvelopeLimitExceeded`, `PopulatedProfileConflict`; spellings `"principal_mismatch"`, `"handshake_commitment_mismatch"`, `"pq_anchor_commitment_mismatch"`, `"explicit_rotation_requires_ml_dsa_87"`, `"envelope_limit_exceeded"`, `"populated_profile_conflict"`, wire codes `1_u8..=6_u8`) classifying `IW-05` `RecoverRootFromHolderSeed` binding, rotation-guard, ceiling, and populated-profile refusals.
//!   - `KeyringDeadlineTarget` (`KeyringDeadlineTargetAdmissionReturn`; `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `ChainRead`, `UserPresencePrompt`; spellings `"credential_store"`, `"filesystem"`, `"idempotency_store"`, `"at_rest_cipher"`, `"chain_read"`, `"user_presence_prompt"`, wire codes `1_u8..=6_u8`) identifying which configured operational call-deadline ceiling expired.
//! - Secret-free uniquely owned boundary identifier refusal `KeyringCustodyErrorIdentifierRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` and returning `None` from `std::error::Error::source`):
//!   - `UnrecognizedName { domain: KeyringCustodyErrorDomain, unrecognized_name: String }`
//!   - `InvalidWireCode { domain: KeyringCustodyErrorDomain, wire_code: u8 }`
//! - Closed member cause sum `KeyringCustodyCause` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero vendor types):
//!   - Local declaration, blob-framing, upgrade-verification, backup-export presence, recovery-verification, and operational-deadline causes:
//!     - `Declaration(CustodyDeclarationError)` (preserving `CustodyDeclarationError` from [`custody_port::declaration`] unchanged).
//!     - `BlobFraming { reason: KeyringBlobFramingReason, blob_version: Option<CustodyBlobVersion>, record_kind: Option<CustodyRecordKind> }` (`IW-02`, `CR-07` over [`custody_port::declaration`]).
//!     - `UpgradeVerification { reason: KeyringUpgradeVerificationReason, source_blob_version: CustodyBlobVersion, target_blob_version: CustodyBlobVersion, credential_form: Option<CredentialForm> }` (`IW-02`, `IW-04` over [`custody_port::declaration`] and [`protocol_products::credential_forms`]).
//!     - `BackupExportPresence { device_role: DeviceRole, user_presence_mode: CustodyUserPresenceMode, reason: KeyringBackupExportPresenceReason }` (`IW-05`, `XA-04` over [`custody_port::declaration`]).
//!     - `RecoveryVerification { recovery_mode: CustodyRecoveryMode, principal_id_form: PrincipalIdFormDescriptor, signing_scheme: SignatureSchemeId, pq_anchor_form: PqKeyCommitmentFormDescriptor, reason: KeyringRecoveryVerificationReason }` (`IW-05` over [`custody_port::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`]).
//!     - `CallDeadlineExpired { target: KeyringDeadlineTarget, deadline_millis: u64 }` (recording the configured operational deadline ceiling with zero measured elapsed duration).
//!   - Preserved inner family-port error causes (boxed to keep `KeyringCustodyCause` uniform and pointer-sized per inner arm, preserving every inner family error unchanged with zero lossy string conversion):
//!     - `CredentialStore(Box<CredentialStoreError>)` over [`credential_store_port::error`].
//!     - `Filesystem(Box<FilesystemError>)` over [`filesystem_port::error`].
//!     - `IdempotencyStore(Box<IdempotencyStoreError>)` over [`idempotency_store_port::error`].
//!     - `AtRestCipher(Box<AtRestCipherError>)` over [`at_rest_cipher_port::error`].
//!     - `Entropy(Box<EntropyError>)` over [`entropy_port::error`].
//!     - `Kdf(Box<KdfError>)` over [`kdf_port::error`].
//!     - `Signature(Box<SignatureError>)` over [`signature_port::error`].
//!     - `Chain(Box<ChainError>)` over [`chain_port::error`].
//!   - Methods on `KeyringCustodyCause`:
//!     - `const fn category(&self) -> KeyringCustodyFailureCategory` (total classification mapping each variant to its `KeyringCustodyFailureCategory`).
//!     - `const fn inner_port_family(&self) -> Option<KeyringCustodyInnerPortFamily>` (mapping the eight inner-port arms to `Some(KeyringCustodyInnerPortFamily)` and all local arms to `None`).
//! - Compile-time-valid outcome classification, constructor parameters, and consuming recovery split (all move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` rendering `unconsumed_inputs` solely via closed wrapper form descriptors, unconditional `PartialEq` and `Eq`):
//!   - `KeyringCustodyErrorOutcome` enforcing pre-custody wrapper recovery eligibility by construction via the narrowed disposition subsets from [`custody_port::error`]:
//!     - `Recoverable { disposition: PreCustodyDisposition, unconsumed_inputs: CustodyUnconsumedInputs }` (admitting `ValueRefusal` and `PreEffectFailure` with move-only `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], `EnvelopeSecretKeyProduct` from [`protocol_products::envelope_and_pop_forms`], `IssuanceSecretProduct` from [`protocol_products::credential_forms`], and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] inside `CustodyUnconsumedInputs`).
//!     - `SettledOrAmbiguous { disposition: PostCustodyDisposition }` (admitting `SettledPostEffect` and `AmbiguousInFlight` with zero unconsumed wrappers by type).
//!   - `KeyringCustodyErrorParams { pub operation_kind: Option<CustodyOperationKind>, pub failed_capability: CustodyFailedCapability, pub recovery_action: CustodyRecoveryAction, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub cause: KeyringCustodyCause, pub outcome: KeyringCustodyErrorOutcome }` over [`custody_port::declaration`], [`custody_port::error`], and [`boundary_wrappers::idempotency_primitives`].
//!   - `KeyringCustodyErrorRecoverySplit { pub error_without_inputs: KeyringCustodyError, pub unconsumed_inputs: CustodyUnconsumedInputs }`.
//! - Uniquely owned thread-safe member error `KeyringCustodyError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, `XA-04` secret-free `Display`, `std::error::Error`):
//!   - Boxes its private payload inside `Box<KeyringCustodyErrorInner>` (`std::mem::size_of::<KeyringCustodyError>() == std::mem::size_of::<usize>()`), keeping `Result<T, KeyringCustodyError>` pointer-sized under `-D clippy::result-large-err`.
//!   - Stores private narrowed disposition tag (`CustodyDispositionNarrowing` from [`custody_port::error`]) alongside `operation_kind`, `failed_capability`, `recovery_action`, `stage_idempotency_key`, `cause`, and `unconsumed_inputs: CustodyUnconsumedInputs`.
//!     Rationale: storing `CustodyDispositionNarrowing` privately inside `KeyringCustodyErrorInner` makes `KeyringCustodyError::new` and `KeyringCustodyError::into_custody_error` single exhaustive matches with zero runtime re-checking, zero `unwrap`/`expect`/`panic!`, and zero illegal `(disposition, unconsumed_inputs)` combinations.
//!   - Total infallible constructor `KeyringCustodyError::new(params: KeyringCustodyErrorParams) -> KeyringCustodyError`.
//!   - Non-consuming metadata and cause inspectors:
//!     - `const fn member_identifier(&self) -> CustodyIdentifier` (always `KEYRING_CUSTODY_IDENTIFIER` from [`crate::declaration`]).
//!     - `const fn operation_kind(&self) -> Option<CustodyOperationKind>`
//!     - `const fn disposition(&self) -> CustodyDisposition`
//!     - `const fn failed_capability(&self) -> CustodyFailedCapability`
//!     - `const fn recovery_action(&self) -> CustodyRecoveryAction`
//!     - `const fn category(&self) -> KeyringCustodyFailureCategory`
//!     - `const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey>`
//!     - `const fn cause(&self) -> &KeyringCustodyCause`
//!     - `const fn inner_port_family(&self) -> Option<KeyringCustodyInnerPortFamily>`
//!     - Typed preserved-cause reference accessors: `fn declaration_error(&self) -> Option<&CustodyDeclarationError>`, `fn credential_store_error(&self) -> Option<&CredentialStoreError>`, `fn filesystem_error(&self) -> Option<&FilesystemError>`, `fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `fn at_rest_cipher_error(&self) -> Option<&AtRestCipherError>`, `fn entropy_error(&self) -> Option<&EntropyError>`, `fn kdf_error(&self) -> Option<&KdfError>`, `fn signature_error(&self) -> Option<&SignatureError>`, and `fn chain_error(&self) -> Option<&ChainError>`.
//!     - Form-descriptor-only unconsumed-input inspectors: `fn unconsumed_inputs(&self) -> &CustodyUnconsumedInputs`, `fn has_unconsumed_inputs(&self) -> bool`, `fn has_unconsumed_single_use_material(&self) -> bool`, `fn unconsumed_secret_forms(&self) -> Vec<SecretFormDescriptor>`, `fn unconsumed_recipient_envelope_secret_forms(&self) -> Vec<EnvelopeSecretKeyFormDescriptor>`, `fn unconsumed_issuance_secret_form(&self) -> Option<IssuanceSecretFormDescriptor>`, and `fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor>` (preserving positional order without reading secret bytes).
//!   - Consuming by-value recovery extractors and family-error conversion:
//!     - `fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs`
//!     - `fn into_recovery_split(self) -> KeyringCustodyErrorRecoverySplit`
//!     - `fn into_custody_error(self) -> CustodyError` (splits any unconsumed `CustodyUnconsumedInputs` by move, boxes `error_without_inputs` unchanged as `OpaqueMemberError`, and constructs `CustodyError` infallibly via `CustodyError::new` with `CustodyErrorSpec::PreCustodyMemberSource` on `CustodyDispositionNarrowing::BeforeInFlightCustody` or `CustodyErrorSpec::PostCustodyMemberSource` on `CustodyDispositionNarrowing::InFlightOrSettled`, attributed to `Some(KEYRING_CUSTODY_IDENTIFIER)`).
//!   - Trait implementations:
//!     - `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` returning `Some(error)` for `Declaration`, `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, and `Chain`, and `None` for local `BlobFraming`, `UpgradeVerification`, `BackupExportPresence`, `RecoveryVerification`, and `CallDeadlineExpired` causes.
//!     - Unconditional `PartialEq` and `Eq` across all build configurations comparing `operation_kind`, `failed_capability`, `recovery_action`, `stage_idempotency_key`, `disposition`, and `cause` (delegating `CustodyDeclarationError`, `FilesystemError`, `IdempotencyStoreError`, `AtRestCipherError`, `EntropyError`, `KdfError`, `SignatureError`, and `ChainError` to `PartialEq`, and comparing `CredentialStoreError` via `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` or via `(disposition, operation_kind, member_identifier, refusal_detail, unconsumed_single_use_form, unconsumed_secret_form)` in non-test builds).
//!       Compares `unconsumed_inputs` via constant-time `CustodyUnconsumedInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` or via its four form-descriptor projections (`unconsumed_secret_forms`, `unconsumed_recipient_envelope_secret_forms`, `unconsumed_issuance_secret_form`, `unconsumed_single_use_forms`) under `#[cfg(not(any(test, feature = "test-support")))]` so production builds never compare raw secret bytes.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `KeyringCustodyErrorParams` (`KeyringCustodyErrorParamsOverrides`, `build_keyring_custody_error_params`), `KeyringCustodyError` (`build_keyring_custody_error`), and `KeyringCustodyErrorRecoverySplit` (`KeyringCustodyErrorRecoverySplitOverrides`, `build_keyring_custody_error_recovery_split`), with zero enum builders on closed-set or sum enums.
//!
//! Branches (`KeyringCustodyErrorDomain`, `KeyringCustodyFailureCategory`, `KeyringCustodyInnerPortFamily`, `KeyringBlobFramingReason`, `KeyringUpgradeVerificationReason`, `KeyringBackupExportPresenceReason`, `KeyringRecoveryVerificationReason`, and `KeyringDeadlineTarget` `ALL`, `Ord`, `name`, `wire_code`, `Display::fmt`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-KEYRING-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE`: Condition: `ALL`, `Ord::cmp`, `name(self)`, `wire_code(self)`, or `Display::fmt` is evaluated on any of the eight closed unit-variant error identifiers.
//!   Decision: derived `Ord` matches strictly ascending `ALL` and nonzero `u8` `wire_code` order (`1_u8..=N_u8`, `0_u8` reserved), exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the canonical `&'static str`, nonzero `u8`, ascending ordering, or `std::fmt::Result`.
//! - `BRANCH-KEYRING-ERROR-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name: &str` or `wire_code: u8` matches a declared variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the unique variant owning `name` or `wire_code`.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-KEYRING-ERROR-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name: &str` or `wire_code: u8` (including reserved `0_u8`, empty, uppercase, or whitespace-padded text) matches no variant in `ALL`.
//!   Decision: fails closed under the target identifier's `KeyringCustodyErrorDomain` tag.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Err(KeyringCustodyErrorIdentifierRefusal::UnrecognizedName { domain, unrecognized_name })` or `Err(KeyringCustodyErrorIdentifierRefusal::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`KeyringCustodyCause::category` and `inner_port_family`):
//! - `BRANCH-KEYRING-CAUSE-CLASSIFICATION`: Condition: `category(&self)` or `inner_port_family(&self)` is evaluated on any closed `KeyringCustodyCause` variant.
//!   Decision: exhaustive `match` maps `Declaration` to `DeclarationInvariant`, `BlobFraming` to `BlobFramingIntegrity`, `UpgradeVerification` to `UpgradeVerification`, `BackupExportPresence` to `BackupExportPresence`, `RecoveryVerification` to `RecoveryVerification`, `CallDeadlineExpired` to `CallDeadlineExpired`, and all eight inner-port variants (`CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, `Chain`) to `InnerPortFailure`; `inner_port_family` returns `Some(KeyringCustodyInnerPortFamily)` solely on the matching inner-port variant and `None` on all six local variants.
//!   Dependency: none.
//!   Outcome: returns the exact `KeyringCustodyFailureCategory` or `Option<KeyringCustodyInnerPortFamily>`.
//!
//! Branches (`KeyringCustodyError::new`):
//! - `BRANCH-KEYRING-ERROR-NEW-RECOVERABLE`: Condition: `params.outcome` is `KeyringCustodyErrorOutcome::Recoverable { disposition, unconsumed_inputs }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores `CustodyDispositionNarrowing::BeforeInFlightCustody(disposition)`, moves `params.operation_kind`, `params.failed_capability`, `params.recovery_action`, `params.stage_idempotency_key`, `params.cause`, and `unconsumed_inputs` into `Box<KeyringCustodyErrorInner>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns uniquely owned pointer-sized `KeyringCustodyError` preserving all moved `CustodyUnconsumedInputs` (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
//! - `BRANCH-KEYRING-ERROR-NEW-SETTLED-OR-AMBIGUOUS`: Condition: `params.outcome` is `KeyringCustodyErrorOutcome::SettledOrAmbiguous { disposition }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores `CustodyDispositionNarrowing::InFlightOrSettled(disposition)`, moves `params.operation_kind`, `params.failed_capability`, `params.recovery_action`, `params.stage_idempotency_key`, and `params.cause`, and initializes empty `CustodyUnconsumedInputs` inside `Box<KeyringCustodyErrorInner>`.
//!   Dependency: `Box::new` and `CustodyUnconsumedInputs::new` from [`custody_port::error`].
//!   Outcome: returns uniquely owned pointer-sized `KeyringCustodyError` with `has_unconsumed_inputs() == false`.
//!
//! Branches (`KeyringCustodyError` metadata, preserved-cause, and unconsumed-wrapper inspectors):
//! - `BRANCH-KEYRING-ERROR-METADATA-ACCESSORS`: Condition: `member_identifier`, `operation_kind`, `disposition`, `failed_capability`, `recovery_action`, `category`, `stage_idempotency_key`, `cause`, or `inner_port_family` is called on `&KeyringCustodyError`.
//!   Decision: returns `KEYRING_CUSTODY_IDENTIFIER` on `member_identifier`, widens the private `CustodyDispositionNarrowing` tag via `PreCustodyDisposition::into_disposition` or `PostCustodyDisposition::into_disposition` on `disposition`, and reads stored fields or `KeyringCustodyCause` projections without cloning.
//!   Dependency: `KEYRING_CUSTODY_IDENTIFIER` from [`crate::declaration`], `PreCustodyDisposition::into_disposition` and `PostCustodyDisposition::into_disposition` from [`custody_port::error`], and `KeyringCustodyCause::{category, inner_port_family}`.
//!   Outcome: returns the exact metadata value or borrow.
//! - `BRANCH-KEYRING-ERROR-PRESERVED-INNER-ACCESSORS`: Condition: `declaration_error`, `credential_store_error`, `filesystem_error`, `idempotency_store_error`, `at_rest_cipher_error`, `entropy_error`, `kdf_error`, `signature_error`, or `chain_error` is called on `&KeyringCustodyError`.
//!   Decision: matches `self.inner.cause` against the corresponding variant (`Declaration`, `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, or `Chain`) and borrows the preserved inner error unchanged; all other causes yield `None`.
//!   Dependency: none.
//!   Outcome: returns `Some(&InnerError)` on a matching cause or `None` otherwise.
//! - `BRANCH-KEYRING-ERROR-UNCONSUMED-INPUT-INSPECTION`: Condition: `unconsumed_inputs`, `has_unconsumed_inputs`, `has_unconsumed_single_use_material`, `unconsumed_secret_forms`, `unconsumed_recipient_envelope_secret_forms`, `unconsumed_issuance_secret_form`, or `unconsumed_single_use_forms` is called on `&KeyringCustodyError`.
//!   Decision: inspects `self.inner.unconsumed_inputs` without consuming or exposing raw secret bytes, projecting each held wrapper strictly through its closed form descriptor in positional order (`CR-07`).
//!   Dependency: `CustodyUnconsumedInputs` accessors from [`custody_port::error`], `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`], `EnvelopeSecretKeyProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`], `IssuanceSecretProduct::form_descriptor` from [`protocol_products::credential_forms`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the exact borrow, boolean flag, or positional form-descriptor projection.
//!
//! Branches (`KeyringCustodyError::into_unconsumed_inputs`, `into_recovery_split`, and `into_custody_error`):
//! - `BRANCH-KEYRING-ERROR-UNCONSUMED-EXTRACTION`: Condition: `into_unconsumed_inputs(self)` or `into_recovery_split(self)` is called by value on `KeyringCustodyError`.
//!   Decision: moves `self.inner.unconsumed_inputs` out without cloning; `into_unconsumed_inputs` returns the moved `CustodyUnconsumedInputs`, while `into_recovery_split` returns `KeyringCustodyErrorRecoverySplit { error_without_inputs, unconsumed_inputs }` preserving `operation_kind`, `failed_capability`, `recovery_action`, `stage_idempotency_key`, disposition, and `cause` on `error_without_inputs` with empty `CustodyUnconsumedInputs`.
//!   Dependency: `CustodyUnconsumedInputs::new` from [`custody_port::error`].
//!   Outcome: returns `CustodyUnconsumedInputs` or `KeyringCustodyErrorRecoverySplit` with move-only secret and single-use custody intact (`CR-07`, `XA-04`).
//! - `BRANCH-KEYRING-ERROR-INTO-CUSTODY-ERROR-RECOVERABLE`: Condition: `into_custody_error(self)` is called when the private disposition tag is `CustodyDispositionNarrowing::BeforeInFlightCustody(disposition)`.
//!   Decision: splits `unconsumed_inputs` from `self` via `into_recovery_split`, boxes `error_without_inputs` unchanged as `OpaqueMemberError`, and invokes `CustodyError::new` with `CustodyErrorSpec::PreCustodyMemberSource` carrying `Some(KEYRING_CUSTODY_IDENTIFIER)`, `operation_kind`, `disposition`, `failed_capability`, `recovery_action`, `source`, and `unconsumed_inputs` with zero runtime checks.
//!   Dependency: `KEYRING_CUSTODY_IDENTIFIER` from [`crate::declaration`], `CustodyError::new` from [`custody_port::error`], and `Box::new`.
//!   Outcome: returns `CustodyError` infallibly with `downcast_member_source::<KeyringCustodyError>()` returning `Some(&error_without_inputs)` and all pre-custody wrappers preserved by move (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
//! - `BRANCH-KEYRING-ERROR-INTO-CUSTODY-ERROR-SETTLED-OR-AMBIGUOUS`: Condition: `into_custody_error(self)` is called when the private disposition tag is `CustodyDispositionNarrowing::InFlightOrSettled(disposition)`.
//!   Decision: boxes `self` unchanged as `OpaqueMemberError` (guaranteed empty `unconsumed_inputs` by invariant) and invokes `CustodyError::new` with `CustodyErrorSpec::PostCustodyMemberSource` carrying `Some(KEYRING_CUSTODY_IDENTIFIER)`, `operation_kind`, `disposition`, `failed_capability`, `recovery_action`, and `source` with zero runtime checks.
//!   Dependency: `KEYRING_CUSTODY_IDENTIFIER` from [`crate::declaration`], `CustodyError::new` from [`custody_port::error`], and `Box::new`.
//!   Outcome: returns `CustodyError` infallibly with `downcast_member_source::<KeyringCustodyError>()` returning `Some(&self)` and `has_unconsumed_inputs() == false`.
//!
//! Branches (`KeyringCustodyError`, `KeyringCustodyCause`, `KeyringCustodyErrorOutcome`, `KeyringCustodyErrorParams`, `KeyringCustodyErrorRecoverySplit`, and `KeyringCustodyErrorIdentifierRefusal` trait implementations):
//! - `BRANCH-KEYRING-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `Debug::fmt` or `Display::fmt` is evaluated on `KeyringCustodyError`, `KeyringCustodyCause`, `KeyringCustodyErrorOutcome`, `KeyringCustodyErrorParams`, `KeyringCustodyErrorRecoverySplit`, or `KeyringCustodyErrorIdentifierRefusal`.
//!   Decision: renders only closed identifier `name()` spellings, configured `deadline_millis` ceilings (zero measured elapsed durations), preserved inner error `Debug`/`Display`, and form-descriptor-only `CustodyUnconsumedInputs` (never reading raw secret, key, blob, or single-use payload bytes, and never suggesting insecure bypasses per `CR-07` and `XA-04`).
//!   Dependency: closed identifier `name()` accessors, `CustodyUnconsumedInputs::{fmt, Debug}` from [`custody_port::error`], and inner error `Debug`/`Display` implementations.
//!   Outcome: writes secret-free diagnostic text to the formatter.
//! - `BRANCH-KEYRING-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is evaluated on `KeyringCustodyError` or `KeyringCustodyErrorIdentifierRefusal`.
//!   Decision: on `KeyringCustodyError`, returns `Some(error)` for `Declaration`, `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, and `Chain`, and `None` for local `BlobFraming`, `UpgradeVerification`, `BackupExportPresence`, `RecoveryVerification`, and `CallDeadlineExpired` causes; on `KeyringCustodyErrorIdentifierRefusal`, always returns `None`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>` preserving the exact inner error chain unchanged.
//! - `BRANCH-KEYRING-ERROR-EQUALITY`: Condition: `PartialEq::eq` is evaluated on `KeyringCustodyError`, `KeyringCustodyCause`, `KeyringCustodyErrorOutcome`, `KeyringCustodyErrorParams`, or `KeyringCustodyErrorRecoverySplit`.
//!   Decision: compares `operation_kind`, `failed_capability`, `recovery_action`, `stage_idempotency_key`, disposition, and `cause` structurally (comparing `CredentialStoreError` by `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and by `(disposition, operation_kind, member_identifier, refusal_detail, unconsumed_single_use_form, unconsumed_secret_form)` in non-test builds), and compares `unconsumed_inputs` by constant-time `CustodyUnconsumedInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` or by its four form-descriptor projections in non-test builds so production code never compares raw secret bytes.
//!   Dependency: `CustodyUnconsumedInputs` form-descriptor projections (or `CustodyUnconsumedInputs::eq` under `test-support`) and inner error equality/inspectors.
//!   Outcome: returns `true` when all compared fields match and `false` otherwise.

mod accessors;
mod error_traits;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_construction_and_conversion;
#[cfg(test)]
mod test_error_traits;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use custody_port::declaration::{CustodyIdentifier, CustodyOperationKind};
use custody_port::error::{
    CustodyDisposition, CustodyDispositionNarrowing, CustodyError, CustodyErrorInfallibleParams,
    CustodyErrorSpec, CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};

use crate::declaration::KEYRING_CUSTODY_IDENTIFIER;

use self::interface::KeyringCustodyErrorInner;

pub use self::interface::{
    KeyringBackupExportPresenceReason, KeyringBackupExportPresenceReasonAdmissionReturn,
    KeyringBlobFramingReason, KeyringBlobFramingReasonAdmissionReturn, KeyringCustodyCause,
    KeyringCustodyError, KeyringCustodyErrorDomain, KeyringCustodyErrorDomainAdmissionReturn,
    KeyringCustodyErrorIdentifierRefusal, KeyringCustodyErrorOutcome, KeyringCustodyErrorParams,
    KeyringCustodyErrorRecoverySplit, KeyringCustodyFailureCategory,
    KeyringCustodyFailureCategoryAdmissionReturn, KeyringCustodyInnerPortFamily,
    KeyringCustodyInnerPortFamilyAdmissionReturn, KeyringDeadlineTarget,
    KeyringDeadlineTargetAdmissionReturn, KeyringRecoveryVerificationReason,
    KeyringRecoveryVerificationReasonAdmissionReturn, KeyringUpgradeVerificationReason,
    KeyringUpgradeVerificationReasonAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KeyringCustodyErrorParamsOverrides, KeyringCustodyErrorRecoverySplitOverrides,
    build_keyring_custody_error, build_keyring_custody_error_params,
    build_keyring_custody_error_recovery_split,
};

fn empty_unconsumed_inputs() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

impl KeyringCustodyCause {
    /// Returns the closed copyable [`KeyringCustodyFailureCategory`] classifying `self`.
    #[must_use]
    pub const fn category(&self) -> KeyringCustodyFailureCategory {
        match self {
            Self::Declaration(_) => KeyringCustodyFailureCategory::DeclarationInvariant,
            Self::BlobFraming { .. } => KeyringCustodyFailureCategory::BlobFramingIntegrity,
            Self::UpgradeVerification { .. } => KeyringCustodyFailureCategory::UpgradeVerification,
            Self::BackupExportPresence { .. } => {
                KeyringCustodyFailureCategory::BackupExportPresence
            }
            Self::RecoveryVerification { .. } => {
                KeyringCustodyFailureCategory::RecoveryVerification
            }
            Self::CallDeadlineExpired { .. } => KeyringCustodyFailureCategory::CallDeadlineExpired,
            Self::CredentialStore(_)
            | Self::Filesystem(_)
            | Self::IdempotencyStore(_)
            | Self::AtRestCipher(_)
            | Self::Entropy(_)
            | Self::Kdf(_)
            | Self::Signature(_)
            | Self::Chain(_) => KeyringCustodyFailureCategory::InnerPortFailure,
        }
    }

    /// Returns the declared [`KeyringCustodyInnerPortFamily`] when `self` wraps an inner family-port error, or `None` for local causes.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<KeyringCustodyInnerPortFamily> {
        match self {
            Self::CredentialStore(_) => Some(KeyringCustodyInnerPortFamily::CredentialStore),
            Self::Filesystem(_) => Some(KeyringCustodyInnerPortFamily::Filesystem),
            Self::IdempotencyStore(_) => Some(KeyringCustodyInnerPortFamily::IdempotencyStore),
            Self::AtRestCipher(_) => Some(KeyringCustodyInnerPortFamily::AtRestCipher),
            Self::Entropy(_) => Some(KeyringCustodyInnerPortFamily::Entropy),
            Self::Kdf(_) => Some(KeyringCustodyInnerPortFamily::Kdf),
            Self::Signature(_) => Some(KeyringCustodyInnerPortFamily::Signature),
            Self::Chain(_) => Some(KeyringCustodyInnerPortFamily::Chain),
            Self::Declaration(_)
            | Self::BlobFraming { .. }
            | Self::UpgradeVerification { .. }
            | Self::BackupExportPresence { .. }
            | Self::RecoveryVerification { .. }
            | Self::CallDeadlineExpired { .. } => None,
        }
    }
}

impl KeyringCustodyError {
    /// Constructs a uniquely owned pointer-sized [`KeyringCustodyError`] infallibly from compile-time-valid [`KeyringCustodyErrorParams`].
    #[must_use]
    pub fn new(params: KeyringCustodyErrorParams) -> Self {
        let (disposition, unconsumed_inputs) = match params.outcome {
            KeyringCustodyErrorOutcome::Recoverable {
                disposition,
                unconsumed_inputs,
            } => (
                CustodyDispositionNarrowing::BeforeInFlightCustody(disposition),
                unconsumed_inputs,
            ),
            KeyringCustodyErrorOutcome::SettledOrAmbiguous { disposition } => (
                CustodyDispositionNarrowing::InFlightOrSettled(disposition),
                empty_unconsumed_inputs(),
            ),
        };
        Self {
            inner: Box::new(KeyringCustodyErrorInner {
                operation_kind: params.operation_kind,
                disposition,
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                stage_idempotency_key: params.stage_idempotency_key,
                cause: params.cause,
                unconsumed_inputs,
            }),
        }
    }

    /// Returns the fixed persistent keyring custody member identifier ([`KEYRING_CUSTODY_IDENTIFIER`]).
    #[must_use]
    pub const fn member_identifier(&self) -> CustodyIdentifier {
        KEYRING_CUSTODY_IDENTIFIER
    }

    /// Returns the optional [`CustodyOperationKind`] during which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<CustodyOperationKind> {
        self.inner.operation_kind
    }

    /// Returns the widened [`CustodyDisposition`] of `self`.
    #[must_use]
    pub const fn disposition(&self) -> CustodyDisposition {
        match self.inner.disposition {
            CustodyDispositionNarrowing::BeforeInFlightCustody(pre) => pre.into_disposition(),
            CustodyDispositionNarrowing::InFlightOrSettled(post) => post.into_disposition(),
        }
    }

    /// Returns the closed [`CustodyFailedCapability`] that failed.
    #[must_use]
    pub const fn failed_capability(&self) -> CustodyFailedCapability {
        self.inner.failed_capability
    }

    /// Returns the closed bypass-free [`CustodyRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> CustodyRecoveryAction {
        self.inner.recovery_action
    }

    /// Returns the closed copyable [`KeyringCustodyFailureCategory`] classifying this error's cause.
    #[must_use]
    pub const fn category(&self) -> KeyringCustodyFailureCategory {
        self.inner.cause.category()
    }

    /// Borrows the optional [`StageIdempotencyKey`] associated with this error.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        match &self.inner.stage_idempotency_key {
            Some(key) => Some(key),
            None => None,
        }
    }

    /// Borrows the preserved [`KeyringCustodyCause`] without cloning.
    #[must_use]
    pub const fn cause(&self) -> &KeyringCustodyCause {
        &self.inner.cause
    }

    /// Returns the declared [`KeyringCustodyInnerPortFamily`] when this error wraps an inner family-port error.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<KeyringCustodyInnerPortFamily> {
        self.inner.cause.inner_port_family()
    }

    /// Consumes `self` by value and returns the moved [`CustodyUnconsumedInputs`] intact.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        self.inner.unconsumed_inputs
    }

    /// Consumes `self` by value and splits moved [`CustodyUnconsumedInputs`] from an input-free [`KeyringCustodyError`] retaining all metadata and cause.
    #[must_use]
    pub fn into_recovery_split(self) -> KeyringCustodyErrorRecoverySplit {
        let mut inner = self.inner;
        let unconsumed_inputs =
            std::mem::replace(&mut inner.unconsumed_inputs, empty_unconsumed_inputs());
        KeyringCustodyErrorRecoverySplit {
            error_without_inputs: Self { inner },
            unconsumed_inputs,
        }
    }

    /// Converts `self` infallibly into [`CustodyError`] attributed to [`KEYRING_CUSTODY_IDENTIFIER`], boxing the input-free [`KeyringCustodyError`] unchanged as `OpaqueMemberError` and moving any pre-custody wrappers out intact.
    #[must_use]
    pub fn into_custody_error(self) -> CustodyError {
        let operation_kind = self.inner.operation_kind;
        let failed_capability = self.inner.failed_capability;
        let recovery_action = self.inner.recovery_action;
        match self.inner.disposition {
            CustodyDispositionNarrowing::BeforeInFlightCustody(disposition) => {
                let KeyringCustodyErrorRecoverySplit {
                    error_without_inputs,
                    unconsumed_inputs,
                } = self.into_recovery_split();
                CustodyError::new(CustodyErrorInfallibleParams {
                    member_identifier: Some(KEYRING_CUSTODY_IDENTIFIER),
                    operation_kind,
                    spec: CustodyErrorSpec::PreCustodyMemberSource {
                        disposition,
                        failed_capability,
                        recovery_action,
                        source: Box::new(error_without_inputs),
                        unconsumed_inputs,
                    },
                })
            }
            CustodyDispositionNarrowing::InFlightOrSettled(disposition) => {
                CustodyError::new(CustodyErrorInfallibleParams {
                    member_identifier: Some(KEYRING_CUSTODY_IDENTIFIER),
                    operation_kind,
                    spec: CustodyErrorSpec::PostCustodyMemberSource {
                        disposition,
                        failed_capability,
                        recovery_action,
                        source: Box::new(self),
                    },
                })
            }
        }
    }
}
