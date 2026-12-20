//! Custody device-role, additive blob-version, upgrade-verification, and `compensable` and `resumable` finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!
//! This folder owns the single pure, deterministic family acceptance function (`accept_custody`) for `custody-port`, sitting directly above [`crate::declaration`] with zero process-boundary dependencies, zero concrete, adapter, or vendor types, and zero dependence on runtime family error or port folders.
//! Rationale: separating pre-run and pre-decode composition acceptance into its own distinct `CustodyCompositionRefusal` error type keeps pre-fold DAG admission (`plan-orchestrator`) type-distinct from runtime `CustodyError` dispositions while allowing `custody-port` call, reconciliation, substitute, and keyring-adapter entrypoints to invoke the identical form check on receipt before decoding any boundary product or consuming any move-only single-use input.
//! Every acceptance check operates strictly over closed identifiers, stage plan parameters, member declarations, and closed bounded form descriptors — never inspecting payload bytes or exposing raw secrets — and enforces `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`], confining `holder_seed`, root authority keys, publisher derivation seeds, and `R_Z`-erased single-use `IssuanceSecret` material to `DeviceRole::Root` while refusing `SecretCustodyClass::MemoryOnly` secrets (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` `TrapdoorSetupIntermediate` setup `R_Z`, and `Q17g` pairwise `EphemeralPairingSecret` `dk_pair` and coin `m`), OS keystore `WrappingKey` material, and `Q17g` pairwise sync envelopes fail-closed.
//!
//! Requirements:
//! - `IC-05`
//! - `IW-02`
//! - `IW-04`
//! - `IW-05`
//! - `CR-07`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Four-slot standalone acceptance signature types and primary function (returning `CustodyOutputFormDescriptor` or `CustodyCompositionRefusal` directly with zero per-function return wrapper):
//!   - `CustodyAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless unit struct `pub struct CustodyAcceptanceDeps;` omitting `Default` in production code because `accept_custody` invokes zero external or inner-family ports).
//!   - `CustodyAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub declaration: CustodyMemberDeclaration` and `pub plan_params: CustodyStagePlanParams` from [`crate::declaration`].
//!   - `CustodyAcceptancePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding:
//!     - `pub input_form: CustodyInputFormDescriptor` from [`crate::declaration`];
//!     - `pub observed_key_scope: Option<IdempotencyScopeKind>` from [`boundary_wrappers::idempotency_primitives`];
//!     - `pub secret_slot_forms: BTreeSet<SecretFormDescriptor>` from [`boundary_wrappers::secret_wrapper`];
//!     - `pub single_use_issuance_form: Option<SingleUseFormDescriptor>` from [`boundary_wrappers::single_use_wrapper`]; and
//!     - `pub envelope_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>` from [`protocol_products::envelope_and_pop_forms`].
//!     - Rationale: carrying optional pre-decode wrapper and idempotency-key descriptors alongside `CustodyInputFormDescriptor` allows `plan-orchestrator` to fold pure stage declarations with empty observation sets while allowing runtime receipt callers to validate inspected `SecretWrapper`, `SingleUseWrapper`, `EnvelopeSecretKeyProduct`, and `StageIdempotencyKey` descriptors through the same pure function before calling `decode_receipt` or committing single-use custody.
//!   - `CustodyAcceptanceReturn` (`pub type CustodyAcceptanceReturn = Result<CustodyOutputFormDescriptor, CustodyCompositionRefusal>;`) and `CustodyAcceptanceFn` (`pub type CustodyAcceptanceFn = fn(&CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload) -> CustodyAcceptanceReturn;`).
//!   - `pub fn accept_custody(deps: &CustodyAcceptanceDeps, params: CustodyAcceptanceParams, payload: CustodyAcceptancePayload) -> CustodyAcceptanceReturn`.
//! - Uniquely owned secret-free thread-safe composition refusal `CustodyCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero closed-set text strings, and zero raw secret bytes):
//!   - Callee-declaration, operation, role, protection, KDF, and presence variants:
//!     - `Declaration(CustodyDeclarationError)` carrying [`crate::declaration`] slot-relation, secret-custody, single-use issuance, and pairwise-algebra errors intact and surfaced via `std::error::Error::source`;
//!     - `UnsupportedOperation { identifier: CustodyIdentifier, operation: CustodyOperationKind }` and `OperationKindMismatch { planned_operation: CustodyOperationKind, input_operation: CustodyOperationKind }`;
//!     - `UnsupportedDeviceRole { identifier: CustodyIdentifier, device_role: DeviceRole }` and `DeviceRoleMismatch { planned_role: DeviceRole, input_role: DeviceRole }`;
//!     - `UnsupportedWrappingProtection { identifier: CustodyIdentifier, wrapping_key_protection: WrappingKeyProtectionKind }` and `WrappingProtectionMismatch { planned_protection: WrappingKeyProtectionKind, input_protection: WrappingKeyProtectionKind }`;
//!     - `UnsupportedKdfProfile { identifier: CustodyIdentifier, kdf_profile: CustodyKdfProfile }`, `KdfProfileMismatch { planned_kdf_profile: CustodyKdfProfile, input_kdf_profile: CustodyKdfProfile }`, and `UnsupportedUserPresenceMode { identifier: CustodyIdentifier, user_presence_mode: CustodyUserPresenceMode }`.
//!   - Finality, crash-repetition, idempotency-scope, and wrapper-bound variants:
//!     `ReadOnlyForbidsCrashRepetitionAdmission { operation: CustodyOperationKind }`, `UnadmittedCrashRepetition { identifier: CustodyIdentifier, operation: CustodyOperationKind, behavior: CustodyCrashRepetitionBehavior }`, `IdempotencyScopeMismatch { expected_scope: Option<ExecutionIdempotencyScopeKind>, actual_scope: IdempotencyScopeKind }`, `UnexpectedSlotDescriptor { operation: CustodyOperationKind, slot: CustodyInputSlot }`, `SecretByteLengthOutOfBounds { secret_form: SecretFormDescriptor, min_bytes: usize, max_bytes: usize }`, and `SingleUseByteLengthOutOfBounds { single_use_form: SingleUseFormDescriptor, min_bytes: usize, max_bytes: usize }`.
//!   - Cryptographic, issuance, upgrade-suite, recovery, and publisher-seed capability variants:
//!     - `UnsupportedPrincipalIdForm { identifier: CustodyIdentifier, principal_id_form: PrincipalIdFormDescriptor }` over [`protocol_products::deployment_identity`];
//!     - `UnsupportedSigningScheme { identifier: CustodyIdentifier, signing_scheme: SignatureSchemeId }`, `UnsupportedHandshakeCommitmentForm { identifier: CustodyIdentifier, handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor }`, and `UnsupportedPqAnchorForm { identifier: CustodyIdentifier, pq_anchor_form: PqKeyCommitmentFormDescriptor }` over [`protocol_products::key_commitment`];
//!     - `UnsupportedRecipientEnvelopeAlgebra { identifier: CustodyIdentifier, recipient_algebra: RecipientEnvelopeAlgebra }`, `UnsupportedRecoveryMode { identifier: CustodyIdentifier, recovery_mode: CustodyRecoveryMode }`, and `PublisherSeedUnsupported { identifier: CustodyIdentifier }`;
//!     - `UnsupportedIssuanceSecretForm { identifier: CustodyIdentifier, issuance_secret_form: IssuanceSecretFormDescriptor }` and `UnsupportedUpgradeVerificationSuite { identifier: CustodyIdentifier, credential_form: CredentialForm }` over [`protocol_products::credential_forms`].
//!   - Rationale: while `CustodyIdentifier` (`Keyring`), `CustodyBlobVersion` (`V1`), and `SettlementOutcomeRecordVersion` (`V1`) each carry one closed variant and `CustodyMemberDeclaration` enforces non-empty version sets containing `emitted_blob_version`, `accept_custody` projects additive `CustodyBlobVersion` progression (`CustodyBlobVersion::supports_upgrade_to` and `emitted_blob_version`) and `SettlementOutcomeRecordVersion` readiness across accepted operations without declaring unreachable single-variant mismatch arms.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders: `CustodyAcceptanceDepsOverrides` and `build_custody_acceptance_deps`, `CustodyAcceptanceParamsOverrides` and `build_custody_acceptance_params` (composing `build_custody_member_declaration` and `build_custody_stage_plan_params` from [`crate::declaration`]), and `CustodyAcceptancePayloadOverrides` and `build_custody_acceptance_payload` (composing a matching valid `CustodyInputFormDescriptor` with empty optional observation sets).
//!   - Standalone function mock `mock_accept_custody` implementing `CustodyAcceptanceFn` with identical signature and zero extra parameters, returning `Ok(CustodyOutputFormDescriptor)` built from [`crate::declaration`] defaults.
//!
//! Branches (`CustodyAcceptanceDeps`, `CustodyAcceptanceParams`, and `CustodyAcceptancePayload` canonical `Ord` ordering):
//! - `BRANCH-ACCEPTANCE-RECORDS-ORDER`: Condition: `CustodyAcceptanceDeps`, `CustodyAcceptanceParams`, and `CustodyAcceptancePayload` values are compared across single-field differences and `BTreeSet` insertion. Decision: derived `Ord` orders `CustodyAcceptanceDeps` trivially and orders `CustodyAcceptanceParams` and `CustodyAcceptancePayload` deterministically by their fields in declared order without `HashSet` or `HashMap`. Dependency: `Ord::cmp`. Outcome: `Ord` comparisons and `BTreeSet` iteration order match deterministically across runs.
//!
//! Branches (`accept_custody`):
//! - `BRANCH-REFUSE-UNSUPPORTED-OPERATION`: Condition: `params.plan_params`'s `CustodyOperationKind` is absent from `params.declaration`'s `supported_operations`. Decision: refuses planning or executing a custody operation the member declaration does not support (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over [`crate::declaration`] accessors. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedOperation { identifier, operation })`.
//! - `BRANCH-REFUSE-OPERATION-KIND-MISMATCH`: Condition: `params.declaration` supports the planned operation, and `payload.input_form.operation_kind()` differs from `params.plan_params`'s `CustodyOperationKind`. Decision: refuses an input form descriptor targeting a different custody operation than the stage's admitted plan (`IC-05`). Dependency: `CustodyInputFormDescriptor::operation_kind` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::OperationKindMismatch { planned_operation, input_operation })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-DEVICE-ROLE`: Condition: operation kind matches, and `params.plan_params`'s `DeviceRole` is absent from `params.declaration`'s `supported_device_roles`. Decision: refuses staging or running a `Root` or `Reader` custody operation on a member declaration that does not admit that role (`IC-05`, `IW-02`, `IW-05`). Dependency: `BTreeSet::contains` over [`crate::declaration`] accessors. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedDeviceRole { identifier, device_role })`.
//! - `BRANCH-REFUSE-DEVICE-ROLE-MISMATCH`: Condition: `params.declaration` supports the planned `DeviceRole`, and `payload.input_form.required_device_role()` differs from `params.plan_params`'s `DeviceRole`. Decision: refuses cross-role mismatches between the stage plan and the input form descriptor, keeping `Root`-confined operations and role-tagged shared forms bound to the planned `DeviceRole` (`IC-05`, `IW-05`). Dependency: `CustodyInputFormDescriptor::required_device_role` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::DeviceRoleMismatch { planned_role, input_role })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-WRAPPING-PROTECTION`: Condition: operation and device role match, and `params.plan_params`'s `WrappingKeyProtectionKind` is absent from `params.declaration`'s `supported_wrapping_protections`. Decision: refuses external wrapping-key protection modes (`OsNativeKeystore` or `HardwareSecurityModule`) unsupported by the selected custody member (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over [`crate::declaration`] accessors. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedWrappingProtection { identifier, wrapping_key_protection })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-KDF-PROFILE`: Condition: wrapping-key protection is supported, and `params.plan_params`'s `CustodyKdfProfile` is absent from `params.declaration`'s `supported_kdf_profiles`. Decision: refuses KDF derivation profiles (`Kmac256Sp800_185` or `Blake3Keyed`) unsupported by the selected custody member (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over [`crate::declaration`] accessors. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedKdfProfile { identifier, kdf_profile })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-USER-PRESENCE-MODE`: Condition: KDF profile is supported, and `params.plan_params`'s `CustodyUserPresenceMode` is absent from `params.declaration`'s `supported_user_presence_modes`. Decision: refuses user-presence confirmation modes unsupported by the selected custody member (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over [`crate::declaration`] accessors. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedUserPresenceMode { identifier, user_presence_mode })`.
//! - `BRANCH-REFUSE-READ-ONLY-CRASH-REPETITION`: Condition: `operation_kind.effect_profile()` equals `CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect` (`ReadCustodiedMaterial`) and `params.plan_params` sets `admits_crash_repetition` to `true`. Decision: refuses irreversible crash-repetition admission on non-irreversible read-only custody calls (`IC-05`). Dependency: `CustodyOperationKind::effect_profile` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission { operation })`.
//! - `BRANCH-REFUSE-UNADMITTED-CRASH-REPETITION`: Condition: `operation_kind.effect_profile()` is `IrreversibleCompensable { .. }` or `IrreversibleResumable`, `params.declaration`'s `crash_repetition_behavior.requires_explicit_plan_repetition_admission()` is `true` (`MayRepeatRequiresPlanAdmission`), and `params.plan_params` sets `admits_crash_repetition` to `false`. Decision: refuses an irreversible custody stage whose member may repeat after a crash when the stage plan has not explicitly admitted repetition (`IC-05`, `IW-02`). Dependency: `CustodyOperationKind::effect_profile` and `CustodyCrashRepetitionBehavior::requires_explicit_plan_repetition_admission` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::UnadmittedCrashRepetition { identifier, operation, behavior })`.
//! - `BRANCH-REFUSE-IDEMPOTENCY-SCOPE-MISMATCH`: Condition: `payload.observed_key_scope` is `Some(actual_scope)` and `Some(actual_scope)` differs from `params.plan_params`'s `Option<ExecutionIdempotencyScopeKind>` widened via `ExecutionIdempotencyScopeKind::into_scope_kind` (including `IdempotencyScopeKind::SagaRun` on any stage or any execution key scope on `ReadCustodiedMaterial`). Decision: refuses runtime idempotency keys whose `IdempotencyScopeKind` disagrees with the stage's planned execution scope ahead of product decode (`IC-05`, `CR-07`). Dependency: `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`]. Outcome: returns `Err(CustodyCompositionRefusal::IdempotencyScopeMismatch { expected_scope, actual_scope })`.
//! - `BRANCH-REFUSE-INPUT-SLOT-RELATIONS`: Condition: plan-level operation, role, protection, KDF, presence, crash-repetition, and key-scope checks pass, and `payload.input_form.validate_slot_relations()` returns `Err(err)` (disallowed signing scheme for `HandshakeKeyCommitmentFormDescriptor`, `ExplicitRotation` `Root` recovery lacking `SignatureSchemeId::MlDsa87` or `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`, `PersistEntitlementEnvelope` carrying `Q17g` pairwise sync `EnvelopeProductFormDescriptor`, or `Reader` `ReadCustodiedMaterial` targeting a `Root`-only `CustodyRecordKind`). Decision: propagates the intra-form slot-relation refusal intact without re-encoding (`IC-05`, `IW-02`, `IW-04`, `IW-05`). Dependency: `CustodyInputFormDescriptor::validate_slot_relations` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::Declaration(err))`.
//! - `BRANCH-REFUSE-UNEXPECTED-SLOT-DESCRIPTOR`: Condition: `payload.secret_slot_forms` is non-empty when `operation_kind.accepted_input_slots()` contains neither `CustodyInputSlot::HolderSeedMaterial` nor `CustodyInputSlot::SigningSecretMaterial`, `payload.single_use_issuance_form` is `Some(_)` when `accepted_input_slots()` excludes `CustodyInputSlot::ErasedRzIssuanceSecret`, or `payload.envelope_secret_key_forms` is non-empty when `accepted_input_slots()` excludes `CustodyInputSlot::RecipientEnvelopeSecret`. Decision: refuses extraneous secret, single-use issuance, or recipient envelope secret-key descriptors supplied to an operation that accepts no corresponding input slot (`IC-05`, `CR-07`). Dependency: `CustodyOperationKind::accepted_input_slots` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor { operation, slot })`.
//! - `BRANCH-REFUSE-SECRET-CUSTODY-CLASS-OR-ROLE`: Condition: an accepted secret slot carries a `SecretFormDescriptor` (in `payload.input_form` or `payload.secret_slot_forms`) for which `device_role.admit_secret_form(secret_form)` fails (`SecretCustodyClass::MemoryOnly` material such as `DecryptedCredential`, `PieceGroupKey`, `TrapdoorSetupIntermediate`, or `EphemeralPairingSecret`, OS keystore `SecretMaterialKind::WrappingKey`, or `Root`-confined secret material on `DeviceRole::Reader`). Decision: refuses persisting memory-only secrets, OS wrapping keys, or `Root`-only secrets on `Reader` devices ahead of decode (`IW-04`, `IW-05`, `CR-07`). Dependency: `DeviceRole::admit_secret_form` from [`crate::declaration`] and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Err(CustodyCompositionRefusal::Declaration(err))`.
//! - `BRANCH-REFUSE-SECRET-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: an accepted `SecretFormDescriptor` passes `device_role.admit_secret_form` and `secret_form.declared_byte_length()` is `< MIN_SECRET_BYTE_LENGTH` (`0`) or `> MAX_SECRET_BYTE_LENGTH` (`8_388_608`). Decision: refuses out-of-bounds secret byte-length descriptors before wrapper allocation or decode (`IC-05`, `CR-07`). Dependency: `SecretFormDescriptor::declared_byte_length`, `MIN_SECRET_BYTE_LENGTH`, and `MAX_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Err(CustodyCompositionRefusal::SecretByteLengthOutOfBounds { secret_form, min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: MAX_SECRET_BYTE_LENGTH })`.
//! - `BRANCH-REFUSE-SINGLE-USE-ISSUANCE-CUSTODY-OR-SCOPE`: Condition: on `StoreErasedRzIssuanceSecret`, a `SingleUseFormDescriptor` (in `payload.input_form` or `payload.single_use_issuance_form`) fails `CustodyRecordKind::admit_erased_rz_single_use_issuance(device_role, single_use_form, issuance_secret_form)` (`PublicUnscoped` payload, `SingleUseScope` mismatch against `issuance_secret_form.identity_scope()`, or non-`IssuanceSecret` material including un-erased `C12-MP` `TrapdoorSetupIntermediate` setup `R_Z` and `MemoryOnly` secrets). Decision: confines issuance custody strictly to scoped `R_Z`-erased `[MP12]` `T_0` and Boneh-Boyen `α` `IssuanceSecret` descriptors (`IW-04`, `IW-05`, `CR-07`). Dependency: `CustodyRecordKind::admit_erased_rz_single_use_issuance` from [`crate::declaration`] and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Err(CustodyCompositionRefusal::Declaration(err))`.
//! - `BRANCH-REFUSE-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: on `StoreErasedRzIssuanceSecret`, an accepted `SingleUseFormDescriptor` passes `admit_erased_rz_single_use_issuance` and `single_use_form.declared_byte_length()` is `< MIN_SINGLE_USE_BYTE_LENGTH` (`0`) or `> MAX_SINGLE_USE_BYTE_LENGTH` (`8_388_608`). Decision: refuses zero-length or oversized single-use issuance descriptors before custody transfer (`IC-05`, `CR-07`). Dependency: `SingleUseFormDescriptor::declared_byte_length`, `MIN_SINGLE_USE_BYTE_LENGTH`, and `MAX_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Err(CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds { single_use_form, min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-REFUSE-PAIRWISE-ENVELOPE-SECRET-KEY-FORM`: Condition: an accepted recipient-envelope slot carries an `EnvelopeSecretKeyFormDescriptor` (in `payload.input_form` or `payload.envelope_secret_key_forms`) for which `RecipientEnvelopeAlgebra::try_from_secret_key_form` fails (`MlKem1024PairwiseEphemeral` or `MlKem1024P384PairwiseEphemeral`). Decision: refuses persisting `Q17g` pairwise `dk_pair` decapsulation keys in custody (`IW-04`, `IW-05`, `CR-07`). Dependency: `RecipientEnvelopeAlgebra::try_from_secret_key_form` from [`crate::declaration`] and `EnvelopeSecretKeyFormDescriptor` from [`protocol_products::envelope_and_pop_forms`]. Outcome: returns `Err(CustodyCompositionRefusal::Declaration(err))`.
//! - `BRANCH-REFUSE-WRAPPING-PROTECTION-OR-KDF-MISMATCH`: Condition: `payload.input_form` carries an explicit `WrappingKeyProtectionKind` (such as on `VerifyAndStageInPlaceUpgrade` or a `CustodyBlobHeader` slot) differing from `params.plan_params`'s `wrapping_key_protection`, or carries an explicit `CustodyKdfProfile` differing from `params.plan_params`'s `kdf_profile`. Decision: refuses cross-parameter disagreements between the stage plan's protection or KDF profile and the input form descriptor (`IC-05`, `IW-02`). Dependency: [`crate::declaration`] form and plan-parameter accessors. Outcome: returns `Err(CustodyCompositionRefusal::WrappingProtectionMismatch { planned_protection, input_protection })` or `Err(CustodyCompositionRefusal::KdfProfileMismatch { planned_kdf_profile, input_kdf_profile })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-PRINCIPAL-ID-FORM`: Condition: any `PrincipalIdFormDescriptor` required by `payload.input_form` is absent from `params.declaration`'s `supported_principal_id_forms`. Decision: refuses `EvmBytes20` or `ProtocolBytes64` principal identity forms unsupported by the selected custody member (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedPrincipalIdForm { identifier, principal_id_form })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-SIGNING-SCHEME`: Condition: any `SignatureSchemeId` required by `payload.input_form` (including `SignatureSchemeId::MlDsa87` required for per-device `DeviceMlDsa87SignerKey` provisioning and `Reader` upgrade verification) is absent from `params.declaration`'s `supported_signing_schemes`. Decision: refuses signature schemes unsupported by the selected custody member (`IC-05`, `IW-02`, `IW-05`). Dependency: `BTreeSet::contains` over `SignatureSchemeId` from [`protocol_products::key_commitment`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedSigningScheme { identifier, signing_scheme })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-HANDSHAKE-COMMITMENT-FORM`: Condition: any `HandshakeKeyCommitmentFormDescriptor` required by `payload.input_form` is absent from `params.declaration`'s `supported_handshake_commitment_forms`. Decision: refuses handshake key-commitment forms unsupported by the selected custody member (`IC-05`, `IW-02`). Dependency: `BTreeSet::contains` over `HandshakeKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm { identifier, handshake_commitment_form })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-PQ-ANCHOR-FORM`: Condition: any `PqKeyCommitmentFormDescriptor` required by `payload.input_form` (on `ProvisionRootAuthority`, `Root` `VerifyAndStageInPlaceUpgrade`, or `RecoverRootFromHolderSeed`) is absent from `params.declaration`'s `supported_pq_anchor_forms`. Decision: refuses Day-1 `InitialMlDsa87Anchor` or `RotationGuardedMlDsa87` post-quantum anchor commitment forms unsupported by the selected custody member (`IC-05`, `IW-02`, `IW-05`). Dependency: `BTreeSet::contains` over `PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedPqAnchorForm { identifier, pq_anchor_form })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-RECIPIENT-ENVELOPE-ALGEBRA`: Condition: any `RecipientEnvelopeAlgebra` required by `payload.input_form` (across `ProvisionDeviceAndEnvelopeSecrets`, `VerifyAndStageInPlaceUpgrade`, `PersistEntitlementEnvelope`, or `ReadCustodiedMaterial`) or narrowed from `payload.envelope_secret_key_forms` is absent from `params.declaration`'s `supported_recipient_envelope_algebras`. Decision: refuses recipient delivery envelope algebras unsupported by the selected custody member (`IC-05`, `IW-02`, `IW-04`). Dependency: `RecipientEnvelopeAlgebra::for_credential_form` and `BTreeSet::contains` over [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra { identifier, recipient_algebra })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-ISSUANCE-SECRET-FORM`: Condition: any `IssuanceSecretFormDescriptor` required by `payload.input_form` (`StoreErasedRzIssuanceSecret`, or an issuance-scoped `ReadCustodiedMaterial` form) is absent from `params.declaration`'s `supported_erased_rz_issuance_forms`. Decision: refuses credential-KEM `IssuanceSecretFormDescriptor` suites unsupported by the selected custody member (`IC-05`, `IW-02`, `IW-04`). Dependency: `BTreeSet::contains` over `IssuanceSecretFormDescriptor` from [`protocol_products::credential_forms`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedIssuanceSecretForm { identifier, issuance_secret_form })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-PUBLISHER-SEED`: Condition: `payload.input_form` requires `Root` publisher-seed capability (`IssuanceCustodyOrigin::PublisherSeedDerived` on `StoreErasedRzIssuanceSecret`, `CustodyRecordKind::PublisherDerivationSeed` on `ReadCustodiedMaterial`, or publisher-seed provisioning or recovery when requested on `ProvisionRootAuthority` or `RecoverRootFromHolderSeed`) while `params.declaration`'s `supports_root_publisher_seed` is `false`. Decision: refuses publisher derivation seed custody or seed-derived issuance when the member declares no publisher-seed capability (`IC-05`, `IW-02`, `IW-04`). Dependency: [`crate::declaration`] declaration and input-form accessors. Outcome: returns `Err(CustodyCompositionRefusal::PublisherSeedUnsupported { identifier })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-UPGRADE-VERIFICATION-SUITE`: Condition: any `CredentialForm` in `VerifyAndStageInPlaceUpgrade`'s `held_envelope_suites` (or narrowed from `PersistEntitlementEnvelope`'s `EnvelopeProductFormDescriptor` via `RecipientEnvelopeAlgebra::admit_entitlement_envelope_form`) is absent from `params.declaration`'s `supported_upgrade_verification_suites`. Decision: refuses staging an upgrade or persisting an entitlement envelope for a `CredentialForm` suite whose held-envelope transient decryption check the custody member cannot verify (`IC-05`, `IW-02`, `IW-04`). Dependency: `RecipientEnvelopeAlgebra::admit_entitlement_envelope_form` from [`crate::declaration`] and `BTreeSet::contains` over `CredentialForm` from [`protocol_products::credential_forms`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite { identifier, credential_form })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-RECOVERY-MODE`: Condition: on `RecoverRootFromHolderSeed`, `recovery_mode` is absent from `params.declaration`'s `supported_recovery_modes`. Decision: refuses `PreserveBindings` or `ExplicitRotation` `Root` recovery modes unsupported by the selected custody member (`IC-05`, `IW-02`, `IW-05`). Dependency: `BTreeSet::contains` over `CustodyRecoveryMode` from [`crate::declaration`]. Outcome: returns `Err(CustodyCompositionRefusal::UnsupportedRecoveryMode { identifier, recovery_mode })`.
//! - `BRANCH-ACCEPT-PROVISION-ROOT-AUTHORITY`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::ProvisionRootAuthority` on `DeviceRole::Root` under `CustodyFinalityMode::Compensable` (`has_wired_finalizer && has_wired_compensation`), and all declaration capability, crash-repetition, key-scope, slot-relation, and secret-slot checks pass. Decision: projects the `Root` authority output form inheriting `DeviceRole::Root`, `params.declaration`'s `emitted_blob_version`, `PrincipalIdFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, and `PqKeyCommitmentFormDescriptor` according to `CustodyOperationKind::ProvisionRootAuthority.output_inheritance_rules()` (`IC-05`, `IW-02`, `IW-04`, `IW-05`). Dependency: `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority { .. })`.
//! - `BRANCH-ACCEPT-PROVISION-DEVICE-AND-ENVELOPE-SECRETS`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyFinalityMode::Compensable`, and all `SignatureSchemeId::MlDsa87` signer, commitment-form, non-pairwise `RecipientEnvelopeAlgebra`, and secret-slot checks pass. Decision: maps each accepted `RecipientEnvelopeAlgebra` via `RecipientEnvelopeAlgebra::public_key_form` onto `EnvelopePublicKeyFormDescriptor` from [`protocol_products::envelope_and_pop_forms`] and inherits `DeviceRole`, `emitted_blob_version`, `PrincipalIdFormDescriptor`, and `HandshakeKeyCommitmentFormDescriptor` (`IC-05`, `IW-02`, `IW-04`, `IW-05`). Dependency: `RecipientEnvelopeAlgebra::public_key_form` and `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets { .. })`.
//! - `BRANCH-ACCEPT-STORE-ERASED-RZ-ISSUANCE-SECRET`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret` on `DeviceRole::Root` under `CustodyFinalityMode::Compensable`, and all `IssuanceCustodyOrigin`, `ParameterSetDigestFormDescriptor`, `IssuanceSecretFormDescriptor`, and scoped `R_Z`-erased `SingleUseFormDescriptor` checks pass. Decision: projects the `Root`-confined issuance-custody output form inheriting `DeviceRole::Root`, `emitted_blob_version`, and `IssuanceSecretFormDescriptor::credential_form` (`CredentialSuite`) without admitting un-erased `TrapdoorSetupIntermediate` `R_Z` (`IC-05`, `IW-02`, `IW-04`, `IW-05`, `CR-07`). Dependency: `IssuanceSecretFormDescriptor::credential_form` from [`protocol_products::credential_forms`] and `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret { .. })`.
//! - `BRANCH-ACCEPT-PERSIST-ENTITLEMENT-ENVELOPE`:
//!   Condition: `payload.input_form` is `CustodyInputFormDescriptor::PersistEntitlementEnvelope` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyFinalityMode::Compensable`, and `RecipientEnvelopeAlgebra::admit_entitlement_envelope_form` narrows `EnvelopeProductFormDescriptor` to a supported recipient `CredentialForm` covered by `supported_recipient_envelope_algebras` and `supported_upgrade_verification_suites`.
//!   Decision: projects the per-entitlement custody output form inheriting `DeviceRole`, `emitted_blob_version`, `EntitlementIdFormDescriptor`, `IntervalIndexFormDescriptor`, and narrowed recipient `CredentialForm` while keeping `DecryptedCredential` and `PieceGroupKey` strictly unpersisted (`IC-05`, `IW-04`, `CR-07`).
//!   Dependency: `RecipientEnvelopeAlgebra::admit_entitlement_envelope_form` and `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::PersistEntitlementEnvelope { .. })`.
//! - `BRANCH-ACCEPT-VERIFY-AND-STAGE-IN-PLACE-UPGRADE`:
//!   Condition: `payload.input_form` is `CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(upgrade_form)` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyFinalityMode::Compensable`, `source_blob_version.supports_upgrade_to(target_blob_version)` holds over `readable_blob_versions` and `emitted_blob_version`, and all protection, KDF, commitment, recipient-algebra, and `held_envelope_suites` capability checks pass.
//!   Decision: projects `upgrade_form.held_suite_verification_forms()` (pairing each held suite's `EnvelopeProductFormDescriptor` with its transient memory-only `CredentialProductFormDescriptor` verification target) into `CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade` with `emitted_blob_version` so old blobs remain unretired until re-derived commitments and held-envelope decryption checks succeed (`IC-05`, `IW-02`, `IW-04`, `CR-07`).
//!   Dependency: `CustodyBlobVersion::supports_upgrade_to` and `UpgradeVerificationFormDescriptor::held_suite_verification_forms` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade { .. })`.
//! - `BRANCH-ACCEPT-FINALIZE-VERIFIED-UPGRADE`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::FinalizeVerifiedUpgrade` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyFinalityMode::Resumable` (`Some(ExecutionIdempotencyScopeKind)`, zero finalizer or compensation wiring), and all declaration capability, crash-repetition, and key-scope checks pass. Decision: projects the resumable upgrade-finalization output form retiring old custody blobs after verified staging (`IC-05`, `IW-02`, `IW-04`). Dependency: `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade { .. })`.
//! - `BRANCH-ACCEPT-RECOVER-ROOT-FROM-HOLDER-SEED`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::RecoverRootFromHolderSeed` on `DeviceRole::Root` under `CustodyFinalityMode::Compensable`, and `CustodyRecoveryMode` (`PreserveBindings`, or `ExplicitRotation` with `SignatureSchemeId::MlDsa87` and `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`), principal, commitment, publisher-seed, and secret-slot checks pass. Decision: projects the `Root` fresh-profile recovery output form inheriting `DeviceRole::Root`, `emitted_blob_version`, `PrincipalIdFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, and `PqKeyCommitmentFormDescriptor` without silently creating an unguarded principal (`IC-05`, `IW-02`, `IW-05`). Dependency: `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed { .. })`.
//! - `BRANCH-ACCEPT-PURGE-REVOKED-DEVICE-CUSTODY`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::PurgeRevokedDeviceCustody` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyFinalityMode::Resumable` (`Some(ExecutionIdempotencyScopeKind)`, zero finalizer or compensation wiring), and all declaration capability, crash-repetition, and key-scope checks pass. Decision: projects the resumable revoked-device local-purge output form with `emitted_blob_version() == None` (`IC-05`, `IW-05`, `CR-07`). Dependency: `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody { .. })`.
//! - `BRANCH-ACCEPT-READ-CUSTODIED-MATERIAL`: Condition: `payload.input_form` is `CustodyInputFormDescriptor::ReadCustodiedMaterial` on `DeviceRole::Root` or `DeviceRole::Reader` under `CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect` (`execution_scope == None`, zero finalizer or compensation wiring, `!admits_crash_repetition`), and role-record confinement, publisher-seed support, and capability checks pass. Decision: projects the non-irreversible read output form inheriting `DeviceRole` and record/suite properties with `emitted_blob_version() == None` (`IC-05`, `IW-02`, `IW-04`, `IW-05`). Dependency: `CustodyOperationKind::output_inheritance_rules` from [`crate::declaration`]. Outcome: returns `Ok(CustodyOutputFormDescriptor::ReadCustodiedMaterial { .. })`.
//!
//! Branches (`CustodyCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `CustodyCompositionRefusal` variant is formatted through `std::fmt::Display`. Decision: exhaustive `match` formats non-secret closed identifier spellings (`name()`), form-descriptor summaries, byte-length bounds, or `CustodyDeclarationError`'s secret-free `Display` text without reading or emitting any secret byte (`CR-07`). Dependency: `<Identifier>::name` from [`crate::declaration`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free composition-refusal summary and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-DELEGATION`: Condition: `std::error::Error::source(&self)` is called on any `CustodyCompositionRefusal` variant. Decision: exhaustive `match` returns `Some(err)` on `CustodyCompositionRefusal::Declaration(err)` preserving typed error-trait downcasting to `CustodyDeclarationError`, and returns `None` on every local composition-refusal variant. Dependency: none. Outcome: returns `Some(&dyn std::error::Error)` on `Declaration` and `None` on all other variants.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_accept_operations;
#[cfg(test)]
mod test_capability_refusals;
#[cfg(test)]
mod test_plan_and_slot_refusals;
#[cfg(test)]
mod test_plan_refusals;
#[cfg(test)]
mod test_slot_refusals;
#[cfg(test)]
mod test_suite_and_recovery_refusals;
mod validation;

use self::validation::{
    accept_operation_form, validate_plan_and_declaration, validate_slot_observations,
};

pub use self::interface::{
    CustodyAcceptanceDeps, CustodyAcceptanceFn, CustodyAcceptanceParams, CustodyAcceptancePayload,
    CustodyAcceptanceReturn, CustodyCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, build_custody_acceptance_deps,
    build_custody_acceptance_params, build_custody_acceptance_payload, mock_accept_custody,
};

/// Evaluates `custody-port` device-role confinement, additive blob-version progression, upgrade-verification suite readiness, finality and crash-repetition wiring, and pre-decode secret/single-use/envelope slot descriptors without reading payload bytes (`IC-05`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-02, IW-04, IW-05, CR-07, BRANCH-ACCEPT-PROVISION-ROOT-AUTHORITY, BRANCH-REFUSE-SECRET-CUSTODY-CLASS-OR-ROLE
/// // Contract: accept_custody projects ProvisionRootAuthority output forms from validated member declarations and stage plan parameters while refusing MemoryOnly DecryptedCredential persistence fail-closed.
/// // Arrange: a RootSingleDevice Keyring declaration, Root ProvisionRootAuthority stage plan params, one pure DAG payload, and one payload carrying a MemoryOnly DecryptedCredential secret slot.
/// // Act: call accept_custody on both payloads.
/// // Assert: the valid payload yields Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority) and the MemoryOnly payload yields Err(CustodyCompositionRefusal::Declaration(MemoryOnlySecretPersistenceForbidden)).
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use custody_port::acceptance::{
///     CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload,
///     CustodyCompositionRefusal, accept_custody,
/// };
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyDeclarationError,
///     CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
///     CustodyMemberDeclaration, CustodyMemberDeclarationInfallibleParams, CustodyOperationKind,
///     CustodyOutputFormDescriptor, CustodyRecoveryMode, CustodyRoleTopologySpec,
///     CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
///     DeviceAdmissionCapability, RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan,
///     RootOnlyCompensableOperation, WrappingKeyProtectionKind,
/// };
/// use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// // Arrange
/// let declaration = CustodyMemberDeclaration::new(CustodyMemberDeclarationInfallibleParams {
///     identifier: CustodyIdentifier::Keyring,
///     emitted_blob_version: CustodyBlobVersion::V1,
///     additional_readable_blob_versions: BTreeSet::new(),
///     primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     additional_outcome_record_versions: BTreeSet::new(),
///     role_topology: CustodyRoleTopologySpec::RootSingleDevice {
///         device_admission: DeviceAdmissionCapability::Disabled,
///         primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///         additional_issuance_forms: BTreeSet::new(),
///         primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         additional_pq_anchor_forms: BTreeSet::new(),
///         primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
///         additional_recovery_modes: BTreeSet::new(),
///         supports_root_publisher_seed: true,
///         primary_operation: CustodyOperationKind::ProvisionRootAuthority,
///         additional_operations: BTreeSet::new(),
///     },
///     primary_wrapping_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     additional_wrapping_protections: BTreeSet::new(),
///     primary_kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     additional_kdf_profiles: BTreeSet::new(),
///     primary_user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     additional_user_presence_modes: BTreeSet::new(),
///     primary_signing_scheme: SignatureSchemeId::MlDsa87,
///     additional_signing_schemes: BTreeSet::new(),
///     primary_principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     additional_principal_id_forms: BTreeSet::new(),
///     primary_handshake_commitment_form:
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     additional_handshake_commitment_forms: BTreeSet::new(),
///     primary_recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
///     additional_recipient_envelope_algebras: BTreeSet::new(),
///     primary_upgrade_verification_suite: CredentialForm::C12MpCat5Asset,
///     additional_upgrade_verification_suites: BTreeSet::new(),
///     crash_repetition_behavior: CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity,
/// });
/// let plan_params = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
///         operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let params = CustodyAcceptanceParams {
///     declaration,
///     plan_params,
/// };
/// let input_form = CustodyInputFormDescriptor::ProvisionRootAuthority {
///     blob_version: CustodyBlobVersion::V1,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     handshake_commitment_form:
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     signing_scheme: SignatureSchemeId::MlDsa87,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
/// };
/// let valid_payload = CustodyAcceptancePayload {
///     input_form: input_form.clone(),
///     observed_key_scope: None,
///     secret_slot_forms: BTreeSet::new(),
///     single_use_issuance_form: None,
///     envelope_secret_key_forms: BTreeSet::new(),
/// };
/// let memory_only_payload = CustodyAcceptancePayload {
///     input_form,
///     observed_key_scope: None,
///     secret_slot_forms: BTreeSet::from([SecretFormDescriptor::DecryptedCredential {
///         declared_byte_length: 64,
///     }]),
///     single_use_issuance_form: None,
///     envelope_secret_key_forms: BTreeSet::new(),
/// };
///
/// // Act
/// let accepted = accept_custody(&CustodyAcceptanceDeps, params.clone(), valid_payload);
/// let refused = accept_custody(&CustodyAcceptanceDeps, params, memory_only_payload);
///
/// // Assert
/// assert_eq!(
///     accepted,
///     Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority {
///         blob_version: CustodyBlobVersion::V1,
///         principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///         handshake_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     })
/// );
/// assert_eq!(
///     refused,
///     Err(CustodyCompositionRefusal::Declaration(
///         CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
///             material_kind: SecretMaterialKind::DecryptedCredential,
///         }
///     ))
/// );
/// ```
pub fn accept_custody(
    deps: &CustodyAcceptanceDeps,
    params: CustodyAcceptanceParams,
    payload: CustodyAcceptancePayload,
) -> CustodyAcceptanceReturn {
    let &CustodyAcceptanceDeps = deps;
    validate_plan_and_declaration(&params, &payload)?;
    let observations = validate_slot_observations(&params.plan_params, &payload)?;
    accept_operation_form(&params, payload.input_form, &observations)
}
