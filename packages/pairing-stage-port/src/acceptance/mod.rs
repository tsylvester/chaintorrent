//! Pairing-stage cipher-suite, local-presence confirmation, and single-use form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder owns the sole pure, deterministic form-acceptance entrypoint for `pairing-stage-port`, invoked both during pre-run DAG fold composition admission (`IC-05`) and on receipt inside `Q17g` reader-pairing stage members ahead of any boundary-product `decode_receipt` call, single-use wrapper consumption, cryptographic computation, or secret unwrapping (`IW-05`, `XA-02`, `X33`).
//! It has zero process-boundary dependencies, zero untrusted byte-frame parsing, zero `idempotency-store-port` dependency, and zero dependency on sibling error or port modules (rationale: keeping pre-run and pre-decode composition refusal distinct from runtime `PairingStageError` value refusal preserves strict acyclicity upstream of the family call entrypoint and lets the DAG fold reject incompatible plans before constructing non-service-reading collaborators or performing any side effect).
//! Every acceptance decision is computed strictly from `PairingStageDeclaration`, `PairingStagePlanParams`, release and cryptographic suite identifiers, execution-scope and single-use consumption descriptors, and closed per-slot form descriptors alone — never by reading runtime payload or secret bytes.
//!
//! Requirements:
//! - `IC-05`
//! - `IW-05`
//! - `XA-02`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero per-function return wrapper):
//! - Standalone four-slot acceptance signature, dependency, parameter, and payload types:
//!   - `PairingStageAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`): fieldless unit struct (`pub struct PairingStageAcceptanceDeps;`) occupying the standalone `deps` slot while holding zero collaborator handles per least authority.
//!   - `PairingStageAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production defaults):
//!     - `pub declaration: PairingStageDeclaration` and `pub plan_params: PairingStagePlanParams` from [`crate::declaration`];
//!     - `pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`];
//!     - `pub wired_collaborators: BTreeSet<PairingInnerCollaborator>` from [`crate::declaration`] verifying `IC-05` inner collaborator completeness (`PairingInnerCollaborator::ALL`);
//!     - `pub device_signer_scheme: SignatureSchemeId` and `pub replay_keying_mode: ReplayKeyingModeIdentifier` from [`protocol_products::key_commitment`] enforcing `ML-DSA-87` device authentication and explicit-counter replay keying (`X33`);
//!     - `pub session_kdf: SuiteKdfIdentifier` from [`protocol_products::compatibility_suite`] enforcing post-quantum `NIST SP 800-185` `KMAC256` session derivation (`X33`); and
//!     - `pub required_credential_forms: BTreeSet<CredentialForm>` from [`protocol_products::credential_forms`] declaring any deployment credential forms the synced reader `envelope_secrets` bundle must cover (empty when unconstrained by a downstream deployment stage).
//!   - `PairingStageAcceptancePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production defaults):
//!     - `pub execution_scope: IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (rationale: checking `IdempotencyScopeKind` against `PairingEffectPosture::NonIrreversibleInProcess` and `ExecutionIdempotencyScopeKind` refuses root `SagaRun` correlation keys and irreversible-only `SagaCompensation` or `SagaFinalizer` stage wiring before decode);
//!     - `pub single_use_commit_mode: SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`] (rationale: confining single-use pairing consumption to `SingleUseCommitMode::OutputEmission` prevents `MemoryOnly` `dk_pair` or hedged coin `m` persistence under `DurableStoreCustody` and refuses `HolderAssistedGrantEmission` on `SingleUseScope::Unscoped` pairing artifacts);
//!     - `pub admission_settlement_tier: SettlementTierIdentifier` from [`protocol_products::deployment_identity`] (rationale: checking the declared or receipt-observed chain finality tier against `VerifiedAdmissionSettlementTier` refuses unconfirmed `Included` device-admission transactions and sub-floor finality before syncing `envelope_secrets`); and
//!     - `pub input_forms: PairingStageInputForms` from [`crate::declaration`] carrying the declared upstream output form descriptors in the DAG fold or the received boundary wrappers' pre-decode form descriptors on receipt.
//!   - `pub type PairingStageAcceptanceReturn = Result<PairingStageOutputForms, PairingStageCompositionRefusal>;` and `pub type PairingStageAcceptanceFn = fn(&PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload) -> PairingStageAcceptanceReturn;`, implemented by primary function `pub fn admit_pairing_stage_composition(deps: &PairingStageAcceptanceDeps, params: PairingStageAcceptanceParams, payload: PairingStageAcceptancePayload) -> PairingStageAcceptanceReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` (`#[derive(Default)]`), `build_*` builders (`PairingStageAcceptanceDepsOverrides`, `build_pairing_stage_acceptance_deps`, `PairingStageAcceptanceParamsOverrides`, `build_pairing_stage_acceptance_params`, `PairingStageAcceptancePayloadOverrides`, `build_pairing_stage_acceptance_payload`), and standalone function mock `mock_admit_pairing_stage_composition` composing `build_pairing_stage_declaration`, `build_pairing_stage_plan_params`, and `build_prepared_bootstrap_output_forms` from [`crate::declaration`] into a valid default acceptance invocation.
//! - Uniquely owned secret-free composition-refusal error `PairingStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Collaborator and cryptographic-policy variants:
//!     `MissingWiredInnerCollaborator { missing_collaborator: PairingInnerCollaborator }`, `NonMlDsa87DeviceSignerScheme { required_scheme: SignatureSchemeId, actual_scheme: SignatureSchemeId }`, `NonPostQuantumSessionKdf { required_kdf: SuiteKdfIdentifier, actual_kdf: SuiteKdfIdentifier }`, and `UnsupportedReplayKeyingMode { required_mode: ReplayKeyingModeIdentifier, actual_mode: ReplayKeyingModeIdentifier }`.
//!   - Member-declaration accepted-set variants:
//!     `KemSuiteNotAcceptedByDeclaration { requested_suite: PairingKemSuite }`, `CommitRevealFormNotAcceptedByDeclaration { requested_form: PairingCommitRevealFormDescriptor }`, `SasConfirmationFormNotAcceptedByDeclaration { requested_form: PairingSasConfirmationFormDescriptor }`, `SessionFormNotAcceptedByDeclaration { requested_form: PairingSessionFormDescriptor }`, `ChainFormsNotAcceptedByDeclaration { requested_chain_forms: SuiteChainFormsIdentifier }`, `PqAnchorFormNotAcceptedByDeclaration { requested_form: PqKeyCommitmentFormDescriptor }`, and `RecipientSecretFormNotAcceptedByDeclaration { requested_form: RecipientDeliverySecretForm }`.
//!   - Release compatibility-set, credential-coverage, and declaration finality-floor variants:
//!     `ChainFormsExcludedByReleaseSet { release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, requested_chain_forms: SuiteChainFormsIdentifier }`, `RecipientSecretFormExcludedByReleaseSet { release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, secret_form: RecipientDeliverySecretForm, statement_form: CompatibilityStatementFormDescriptor }`, `UncoveredCredentialForm { credential_form: CredentialForm }`, and `PlanAdmissionTierBelowDeclarationMinimum { declaration_minimum: VerifiedAdmissionSettlementTier, plan_minimum: VerifiedAdmissionSettlementTier }`.
//!   - Non-irreversible execution-scope, single-use commit-mode, and observed settlement-tier variants:
//!     `SagaRunScopeForbiddenOnStageExecution`, `CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage { actual_scope: IdempotencyScopeKind }`, `ForbiddenSingleUseCommitMode { actual_mode: SingleUseCommitMode }`, `UnverifiedIncludedAdmissionTierRefused`, and `AdmissionTierBelowPlanMinimum { required_minimum: VerifiedAdmissionSettlementTier, actual_tier: SettlementTierIdentifier }`.
//!   - Session-arm, identity, and device-commitment slot variants:
//!     `InputFormsSessionArmMismatch { expected_session_form: PairingSessionFormDescriptor, actual_session_form: PairingSessionFormDescriptor }`, `WrapBootstrapArmMismatch { expected_commit_reveal_form: PairingCommitRevealFormDescriptor, actual_commit_reveal_form: PairingCommitRevealFormDescriptor }`, `PrincipalSlotFormMismatch { slot: PairingInputSlot, expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `PqAnchorSlotFormMismatch { slot: PairingInputSlot, expected_form: PqKeyCommitmentFormDescriptor, actual_form: PqKeyCommitmentFormDescriptor }`, and `DeviceCommitmentFormRefused { slot: PairingInputSlot, expected_form: HandshakeKeyCommitmentFormDescriptor, actual_form: HandshakeKeyCommitmentFormDescriptor }`.
//!   - Pairwise `Q17g` KEM cipher-suite slot variants:
//!     `EphemeralPublicKeySlotFormMismatch { slot: PairingInputSlot, expected_form: EnvelopePublicKeyFormDescriptor, actual_form: EnvelopePublicKeyFormDescriptor }`, `DeviceBindingPopSlotFormMismatch { slot: PairingInputSlot, expected_form: PopStatementFormDescriptor, actual_form: PopStatementFormDescriptor }`, `HedgedWrapCoinsSlotFormMismatch { slot: PairingInputSlot, expected_form: WrapCoinsFormDescriptor, actual_form: WrapCoinsFormDescriptor }`, `EphemeralDecapsulationKeySlotFormMismatch { slot: PairingInputSlot, expected_form: EnvelopeSecretKeyFormDescriptor, actual_form: EnvelopeSecretKeyFormDescriptor }`, and `PairwiseEnvelopeSlotFormMismatch { slot: PairingInputSlot, expected_form: EnvelopeProductFormDescriptor, actual_form: EnvelopeProductFormDescriptor }`.
//!   - Root `holder_seed` non-export, ephemeral secret/single-use, `XA-02` local-presence nonce, and synced recipient-secrets bundle variants:
//!     `HolderSeedExportForbidden { slot: PairingInputSlot, actual_form: SecretFormDescriptor }`, `SecretSlotFormRefused { slot: PairingInputSlot, expected_form: SecretFormDescriptor, actual_form: SecretFormDescriptor }`, `SingleUseSlotFormRefused { slot: PairingInputSlot, expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }`, `PairwiseKeyForbiddenInRecipientSecretsBundle { offending_form: EnvelopeSecretKeyFormDescriptor }`, and `RecipientSecretsBundleMismatch { expected_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>, actual_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor> }`.
//!
//! Branches (`admit_pairing_stage_composition`):
//! - `BRANCH-MISSING-WIRED-COLLABORATOR`:
//!   Condition: `params.wired_collaborators` omits any member of `params.declaration`'s `declared_inner_collaborators` (`PairingInnerCollaborator::ALL`: `PairwiseMlKemEnvelopePort`, `CsprngEntropyPort`, `TranscriptBoundAtRestCipher`, inspected in ascending `BTreeSet` `Ord` order).
//!   Decision: refuses composition ahead of activation whenever the stage's wired collaborator set omits a declared inner collaborator (`IC-05`).
//!   Dependency: `PairingStageDeclaration` and `PairingInnerCollaborator` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(PairingStageCompositionRefusal::MissingWiredInnerCollaborator { missing_collaborator })` naming the lowest-ordered missing `PairingInnerCollaborator`.
//! - `BRANCH-CRYPTOGRAPHIC-OR-REPLAY-POLICY-REFUSED`:
//!   Condition: collaborator wiring passes, and `params.device_signer_scheme` differs from `params.declaration`'s `required_signer_scheme` (`SignatureSchemeId::MlDsa87`), `params.session_kdf` differs from `params.declaration`'s `required_kdf` (`SuiteKdfIdentifier::Kmac256`), or `params.replay_keying_mode` differs from `params.declaration`'s `required_replay_keying_mode` (`ReplayKeyingModeIdentifier::IntentCounter`), evaluated in that order.
//!   Decision: checks `SignatureSchemeId::has_pq_rotation_and_migration_authority`, `SuiteKdfIdentifier::is_option_h1_post_quantum_capable`, and declaration equality to refuse non-`ML-DSA-87` device signers, classical `Blake3Keyed` session KDFs, and non-counter replay modes (`IW-05`, `X33`).
//!   Dependency: `SignatureSchemeId` and `ReplayKeyingModeIdentifier` from [`protocol_products::key_commitment`], `SuiteKdfIdentifier` from [`protocol_products::compatibility_suite`], and `PairingStageDeclaration` from [`crate::declaration`].
//!   Outcome: returns `Err(NonMlDsa87DeviceSignerScheme { required_scheme, actual_scheme })`, `Err(NonPostQuantumSessionKdf { required_kdf, actual_kdf })`, or `Err(UnsupportedReplayKeyingMode { required_mode, actual_mode })`.
//! - `BRANCH-PLAN-FORM-UNACCEPTED-BY-DECLARATION`:
//!   Condition: collaborator and cryptographic-policy checks pass, and `params.plan_params` requests a `kem_suite` (`0x0042` `PureMlKem1024` or `0x0051` `HybridMlKem1024P384`), `commit_reveal_form`, `sas_confirmation_form`, `session_form`, `chain_forms`, `pq_anchor_form`, or member of `synced_recipient_secret_forms` (in ascending `BTreeSet` `Ord` order) absent from the corresponding `accepted_*` `BTreeSet` on `params.declaration`, evaluated in that order.
//!   Decision: rejects plan parameters falling outside the member declaration's admitted form sets before constructing runtime state or touching secrets (`IC-05`, `IW-05`, `XA-02`, `X33`).
//!   Dependency: `PairingStageDeclaration` and `PairingStagePlanParams` from [`crate::declaration`], `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`], `PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`], and `BTreeSet::contains`.
//!   Outcome: returns `Err` with `KemSuiteNotAcceptedByDeclaration`, `CommitRevealFormNotAcceptedByDeclaration`, `SasConfirmationFormNotAcceptedByDeclaration`, `SessionFormNotAcceptedByDeclaration`, `ChainFormsNotAcceptedByDeclaration`, `PqAnchorFormNotAcceptedByDeclaration`, or `RecipientSecretFormNotAcceptedByDeclaration`.
//! - `BRANCH-RELEASE-SET-OR-CREDENTIAL-COVERAGE-REFUSED`:
//!   Condition: collaborator, cryptographic-policy, and declaration accepted-set checks pass, and either a `secret_form` in `params.plan_params`'s `synced_recipient_secret_forms` (in ascending `Ord` order) yields `statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(secret_form.capability_choice())` rejected by `params.release_compatibility_form.admits_statement_form(statement_form)`, or `params.release_compatibility_form` is `ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly` while `params.plan_params` selects `SuiteChainFormsIdentifier::Evm`, or a `credential_form` in `params.required_credential_forms` (in ascending `Ord` order) is unadmitted by `params.release_compatibility_form`, unadmitted by `SuiteChainFormsIdentifier::admits_capability_choice`, or uncovered by every `secret_form.admits_credential_form(credential_form)` in `synced_recipient_secret_forms`, evaluated in that order.
//!   Decision: exhaustive `match` on `ReleaseCompatibilitySetFormDescriptor` (`DualStage`, `PostQuantumOnly`) and `BTreeSet` verification prevent `ClassicalPairingLaunch` recipient-secret or classical `Evm` chain-forms admission under `PostQuantumOnly` releases and reject reader sync bundles lacking a required deployment `CredentialForm` (`IC-05`, `IW-05`; rationale: evaluating `synced_recipient_secret_forms` ahead of `SuiteChainFormsIdentifier::Evm` keeps `RecipientSecretFormExcludedByReleaseSet` reachable because `PairingStagePlanParams` already confines classical `ElGamal*` secrets to `Evm`, leaving `ChainFormsExcludedByReleaseSet` for `(PostQuantumOnly, Evm)` plans carrying post-quantum `ModuleLwe*` or `AlternativeDDual` secrets).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor`, `CompatibilityStatementFormDescriptor`, and `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`], `CredentialForm` and `AlgebraicCapabilityChoice` from [`protocol_products::credential_forms`], and `RecipientDeliverySecretForm` from [`crate::declaration`].
//!   Outcome: returns `Err(RecipientSecretFormExcludedByReleaseSet { .. })`, `Err(ChainFormsExcludedByReleaseSet { .. })`, or `Err(UncoveredCredentialForm { credential_form })`.
//! - `BRANCH-EXECUTION-SCOPE-OR-COMMIT-MODE-REFUSED`:
//!   Condition: collaborator, policy, declaration, release-set, and credential-coverage checks pass, and either `payload.execution_scope` is `IdempotencyScopeKind::SagaRun`, `SagaCompensation`, or `SagaFinalizer`, or `payload.single_use_commit_mode` is `SingleUseCommitMode::DurableStoreCustody` or `HolderAssistedGrantEmission`, evaluated in that order.
//!   Decision: exhaustive `match` over all `5` `IdempotencyScopeKind` variants (checked against `PairingEffectPosture::NonIrreversibleInProcess` and `ExecutionIdempotencyScopeKind`) refuses root `SagaRun` correlation keys and irreversible-only compensation/finalizer wiring, and exhaustive `match` over all `3` `SingleUseCommitMode` variants confines single-use consumption strictly to `SingleUseCommitMode::OutputEmission` (`IC-05`, `IW-05`).
//!   Dependency: `IdempotencyScopeKind` and `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], `SingleUseCommitMode` and `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`], and `PairingEffectPosture` from [`crate::declaration`].
//!   Outcome: returns `Err(SagaRunScopeForbiddenOnStageExecution)`, `Err(CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage { actual_scope })`, or `Err(ForbiddenSingleUseCommitMode { actual_mode })`.
//! - `BRANCH-ADMISSION-SETTLEMENT-TIER-REFUSED`:
//!   Condition: collaborator, policy, declaration, release-set, credential-coverage, execution-scope, and single-use commit-mode checks pass, and either `params.plan_params`'s `minimum_admission_tier` lies below `params.declaration`'s `minimum_admission_tier`, `VerifiedAdmissionSettlementTier::try_from_settlement_tier(payload.admission_settlement_tier)` fails (`SettlementTierIdentifier::Included`), or `!payload.admission_settlement_tier.satisfies_minimum(plan_minimum.into_settlement_tier())`, evaluated in that order.
//!   Decision: enforces monotonic settlement-finality floors across declaration, plan parameters, and declared/observed admission finality so unconfirmed `Included` or under-finalized device-admission transactions never authorize `envelope_secrets` synchronization (`IC-05`, `IW-05`).
//!   Dependency: `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`] and `VerifiedAdmissionSettlementTier` from [`crate::declaration`].
//!   Outcome: returns `Err(PlanAdmissionTierBelowDeclarationMinimum { declaration_minimum, plan_minimum })`, `Err(UnverifiedIncludedAdmissionTierRefused)`, or `Err(AdmissionTierBelowPlanMinimum { required_minimum, actual_tier })`.
//! - `BRANCH-INPUT-FORMS-ARM-MISMATCH`:
//!   Condition: collaborator, policy, declaration, release-set, credential-coverage, execution-scope, commit-mode, and settlement-tier checks pass, and `payload.input_forms` selects a different `PairingStageInputForms` variant than `params.plan_params.expected_input_forms()` (`BootstrapPrepare`, `ChallengeEncapsulate`, `ConfirmAndWrap`, `VerifyAndUnwrap`), or within `ConfirmAndWrap` selects a different `RootWrapBootstrapInputForms` variant (`Qr512Direct` vs `CommitRevealSession`) than `params.plan_params`'s `commit_reveal_form`.
//!   Decision: exhaustive `match` over all `4` `PairingStageInputForms` variants and both `RootWrapBootstrapInputForms` variants refuses mismatched session-transform or anti-grinding bootstrap bundles ahead of per-slot inspection (`IC-05`, `IW-05`).
//!   Dependency: `PairingStagePlanParams::expected_input_forms`, `PairingStageInputForms`, `RootWrapBootstrapInputForms`, `PairingSessionFormDescriptor`, and `PairingCommitRevealFormDescriptor` from [`crate::declaration`].
//!   Outcome: returns `Err(InputFormsSessionArmMismatch { expected_session_form, actual_session_form })` or `Err(WrapBootstrapArmMismatch { expected_commit_reveal_form, actual_commit_reveal_form })`.
//! - `BRANCH-IDENTITY-OR-DEVICE-COMMITMENT-SLOT-REFUSED`:
//!   Condition: the `PairingStageInputForms` (and `RootWrapBootstrapInputForms`) arm matches `params.plan_params.expected_input_forms()`, and an identity or device-commitment slot present on that arm (`PairingInputSlot::PrincipalIdentity`, `IdentityPqAnchor`, `ReaderDeviceCommitment`, or `RootDeviceCommitment`, inspected in `PairingInputSlot` declaration order) differs from the expected descriptor (including `LaunchStageHandshake` or `AnySchemeSigner` in place of `HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake`).
//!   Decision: refuses wrong-chain `PrincipalIdFormDescriptor`s, mismatched `PqKeyCommitmentFormDescriptor`s, and classical-admitting device handshake commitment descriptors before payload decode (`IC-05`, `IW-05`, `X33`).
//!   Dependency: `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], `PqKeyCommitmentFormDescriptor` and `HandshakeKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`], and `PairingInputSlot` from [`crate::declaration`].
//!   Outcome: returns `Err(PrincipalSlotFormMismatch { .. })`, `Err(PqAnchorSlotFormMismatch { .. })`, or `Err(DeviceCommitmentFormRefused { .. })`.
//! - `BRANCH-PAIRWISE-KEM-SUITE-SLOT-MISMATCH`:
//!   Condition: arm and identity/device-commitment slot checks pass, and a pairwise `Q17g` KEM slot present on the matched arm (`PairingInputSlot::ReaderEphemeralPublicKey`, `DeviceBindingPop`, `HedgedWrapCoins`, `EphemeralDecapsulationKey`'s `EnvelopeSecretKeyFormDescriptor`, or `PairwiseSyncEnvelope`, inspected in `PairingInputSlot` declaration order) carries a recipient-delivery algebra (`!form.envelope_algebra().is_pairwise_device_pairing_algebra()` or non-`MemoryOnly` `CustodyProtected` secret key) or disagrees with `params.plan_params`'s `PairingKemSuite` (`0x0042` vs `0x0051`) projections.
//!   Decision: enforces pairwise cipher-suite coherence and `MemoryOnly` `EphemeralPairingSecret` `dk_pair` classification across all `ML-KEM-1024` / `MLKEM1024-P384` slots ahead of decode (`IC-05`, `IW-05`, `X33`).
//!   Dependency: `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, `PopStatementFormDescriptor`, `WrapCoinsFormDescriptor`, `EnvelopeSecretKeyFormDescriptor`, and `EnvelopeProductFormDescriptor` from [`protocol_products::envelope_and_pop_forms`], `SecretCustodyClass` and `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`], and `PairingKemSuite` / `PairingInputSlot` from [`crate::declaration`].
//!   Outcome: returns `Err` with `EphemeralPublicKeySlotFormMismatch`, `DeviceBindingPopSlotFormMismatch`, `HedgedWrapCoinsSlotFormMismatch`, `EphemeralDecapsulationKeySlotFormMismatch`, or `PairwiseEnvelopeSlotFormMismatch`.
//! - `BRANCH-HOLDER-SEED-EXPORT-REFUSED`:
//!   Condition: arm, identity/device-commitment, and pairwise KEM slot checks pass, and any `SecretFormDescriptor` slot (`PairingInputSlot::RootStaticHedgeSalt`) or secret-backed `SingleUseFormDescriptor` slot (`actual_form.secret_form() == Some(secret_form)`) present on the matched arm (inspected in `PairingInputSlot` declaration order) carries `secret_form.material_kind() == SecretMaterialKind::HolderSeed`.
//!   Decision: refuses raw `holder_seed` export across the `pairing-stage-port` boundary so `holder_seed` stays strictly confined inside root keyring custody (`IW-05`).
//!   Dependency: `SecretFormDescriptor` and `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`], and `PairingInputSlot` from [`crate::declaration`].
//!   Outcome: returns `Err(PairingStageCompositionRefusal::HolderSeedExportForbidden { slot, actual_form: secret_form })`.
//! - `BRANCH-EPHEMERAL-SECRET-OR-SINGLE-USE-SLOT-REFUSED`:
//!   Condition: arm, identity/device-commitment, pairwise KEM, and `holder_seed` non-export checks pass, and a non-`LocalPresenceNonce` `SecretFormDescriptor` slot (`PairingInputSlot::RootStaticHedgeSalt`, expected `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: PAIRING_COMMITMENT_BYTES }` of `SecretCustodyClass::MemoryOnly`) or non-`LocalPresenceNonce` `SingleUseFormDescriptor` slot (`PairingInputSlot::PreEstablishedSessionKey`, `CommitRevealToken`, or `EphemeralDecapsulationKey` session guard where carried on the matched arm) differs from `params.plan_params.expected_input_forms()`, inspected in `PairingInputSlot` declaration order.
//!   Decision: refuses wrong-material, `CustodyProtected`, non-`Unscoped`, `Public`-payload, or wrong-byte-length static hedge salts (`RFC 10024` §6 coin hedging) and single-use session, reveal, or decapsulation-guard descriptors before secret exposure (`IC-05`, `IW-05`, `X33`).
//!   Dependency: `SecretFormDescriptor`, `SecretCustodyClass`, and `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor`, `SingleUseScope`, and `SingleUsePayloadKind` from [`boundary_wrappers::single_use_wrapper`], and `PairingStagePlanParams::expected_input_forms` / `PAIRING_COMMITMENT_BYTES` / `PairingInputSlot` from [`crate::declaration`].
//!   Outcome: returns `Err(SecretSlotFormRefused { slot, expected_form, actual_form })` or `Err(SingleUseSlotFormRefused { slot, expected_form, actual_form })`.
//! - `BRANCH-LOCAL-PRESENCE-NONCE-FORM-REFUSED`:
//!   Condition: arm, identity/device-commitment, pairwise KEM, `holder_seed` non-export, and ephemeral secret/single-use checks pass on an arm where `PairingSessionFormDescriptor::requires_local_presence_nonce` is `true` (`ConfirmAndWrap` or `VerifyAndUnwrap`), and `PairingInputSlot::LocalPresenceNonce` differs from `params.plan_params`'s `PairingSasConfirmationFormDescriptor::presence_nonce_form_descriptor` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES }`).
//!   Decision: refuses secret-wrap and reader-unwrap invocations lacking a `32`-byte `PublicUnscoped` daemon-owned `PresenceConfirmationNonce` single-use descriptor (`XA-02`, `IW-05`).
//!   Dependency: `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`], and `PairingSasConfirmationFormDescriptor::presence_nonce_form_descriptor`, `PairingSessionFormDescriptor::requires_local_presence_nonce`, `PAIRING_PRESENCE_NONCE_BYTES`, and `PairingInputSlot` from [`crate::declaration`].
//!   Outcome: returns `Err(PairingStageCompositionRefusal::SingleUseSlotFormRefused { slot: PairingInputSlot::LocalPresenceNonce, expected_form, actual_form })`.
//! - `BRANCH-RECIPIENT-SECRETS-BUNDLE-REFUSED`:
//!   Condition: all preceding checks pass on `ConfirmAndWrap`, and `PairingInputSlot::RecipientSecretsBundle` (`BTreeSet<EnvelopeSecretKeyFormDescriptor>`) either contains a `MemoryOnly` pairwise `dk_pair` form (`MlKem1024PairwiseEphemeral` or `MlKem1024P384PairwiseEphemeral`, rejected by `RecipientDeliverySecretForm::try_from_envelope_secret_key_form` in ascending `Ord` order) or differs from the expected `CustodyProtected` `BTreeSet<EnvelopeSecretKeyFormDescriptor>` projected from `params.plan_params`'s `synced_recipient_secret_forms`.
//!   Decision: prevents ephemeral pairwise `dk_pair` keys from entering persistent reader sync bundles and enforces exact set agreement with the plan's declared `CustodyProtected` `RecipientEnvelopeSecret` forms (`IC-05`, `IW-05`).
//!   Dependency: `EnvelopeSecretKeyFormDescriptor` from [`protocol_products::envelope_and_pop_forms`], `SecretCustodyClass` and `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`], and `RecipientDeliverySecretForm` from [`crate::declaration`].
//!   Outcome: returns `Err(PairwiseKeyForbiddenInRecipientSecretsBundle { offending_form })` or `Err(RecipientSecretsBundleMismatch { expected_forms, actual_forms })`.
//! - `BRANCH-ACCEPT-COMPUTED-OUTPUT-FORMS`:
//!   Condition: collaborator completeness, `ML-DSA-87` / `KMAC256` / `IntentCounter` policy checks, declaration accepted-set checks, release compatibility-set and credential-form coverage checks, non-irreversible execution-scope and `OutputEmission` single-use commit-mode checks, settlement-tier floor checks, and all per-slot `PairingStageInputForms` checks pass across any of the `4` `PairingSessionFormDescriptor` transforms (`ReaderBootstrapPrepare`, `RootChallengeEncapsulate`, `RootConfirmAndWrapSecrets` under `ScannedQr512Commitment` or `PreEncapsulationCommitThenReveal`, and `ReaderVerifyAndUnwrapSecrets`).
//!   Decision: computes the session transform's deterministic `PairingStageOutputForms` arm (`PreparedBootstrap`, `IssuedChallenge`, `WrappedSecrets`, or `SyncedSecrets`) carrying its non-empty `BTreeSet<PairingOutputFormInheritance>` input-slot provenance with zero payload reads (`IC-05`, `IW-05`, `XA-02`, `X33`).
//!   Dependency: `PairingStagePlanParams::computed_output_forms` and `PairingStageOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(PairingStageOutputForms)` directly with zero per-function return wrapper.
//!
//! Branches (`PairingStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any of the `35` `PairingStageCompositionRefusal` variants is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic refusal message from closed-set `name()` spellings and secret-free `SecretFormDescriptor` / `SingleUseFormDescriptor` `Display` representations alone, never reading or rendering raw secret bytes or `Debug` text as an identifier.
//!   Dependency: closed-set `name()` methods, `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-NONE`:
//!   Condition: any `PairingStageCompositionRefusal` variant is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero nested callee error cause because every composition refusal originates directly in `pairing_stage_port::acceptance`.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod evaluate;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
mod slot_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_input_slots_and_accept;
#[cfg(test)]
mod test_policy_and_declaration;
#[cfg(test)]
mod test_refusal_display_and_traits;
#[cfg(test)]
mod test_release_scope_and_tier;
#[cfg(test)]
mod test_secret_slots_and_accept;

pub use interface::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceFn, PairingStageAcceptanceParams,
    PairingStageAcceptancePayload, PairingStageAcceptanceReturn, PairingStageCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayloadOverrides, build_pairing_stage_acceptance_deps,
    build_pairing_stage_acceptance_params, build_pairing_stage_acceptance_payload,
    mock_admit_pairing_stage_composition,
};

/// Evaluates `pairing-stage-port` composition admission strictly from static declarations, plan parameters, release/cryptographic policies, execution-scope/commit-mode posture, settlement-finality floors, and pre-decode input slot form descriptors (`IC-05`, `IW-05`, `XA-02`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-05, XA-02, X33, BRANCH-ACCEPT-COMPUTED-OUTPUT-FORMS
/// // Contract: admit_pairing_stage_composition admits an aligned Q17g plan and returns computed PairingStageOutputForms directly with non-empty input-slot inheritance.
/// // Arrange: default Q17g declaration, PureMlKem1024 ConfirmAndWrap plan over ChainPq, all wired collaborators, ML-DSA-87 / KMAC256 / IntentCounter policy, StageExecution, OutputEmission, Hard tier, and expected_input_forms.
/// // Act: invoke admit_pairing_stage_composition(&deps, params, payload).
/// // Assert: returns Ok(PairingStageOutputForms::WrappedSecrets) matching plan_params.computed_output_forms() with non-empty inheritance.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use pairing_stage_port::acceptance::{
///     PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload,
///     admit_pairing_stage_composition,
/// };
/// use pairing_stage_port::declaration::{
///     PairingCommitRevealFormDescriptor, PairingInnerCollaborator, PairingKemSuite,
///     PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
///     PairingStageDeclaration, PairingStageOutputForms, PairingStagePlanParams,
///     PairingStagePlanParamsConstructorParams, Q17gCommitRevealCoverage, Q17gDeclarationParams,
///     Q17gKemSuiteCoverage, RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
/// };
/// use protocol_products::compatibility_suite::{
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::key_commitment::{
///     PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
///
/// // Arrange
/// let declaration = PairingStageDeclaration::new_q17g(Q17gDeclarationParams {
///     kem_suite_coverage: Q17gKemSuiteCoverage::BothTargetAndHybridFloor,
///     commit_reveal_coverage: Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal,
///     chain_stage_coverage: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Soft,
/// });
/// let plan_params = PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form:
///         PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///     synced_recipient_secret_forms: BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5]),
/// })?;
/// let expected = plan_params.computed_output_forms();
/// let input_forms = plan_params.expected_input_forms();
/// let params = PairingStageAcceptanceParams {
///     declaration,
///     plan_params,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     wired_collaborators: BTreeSet::from(PairingInnerCollaborator::ALL),
///     device_signer_scheme: SignatureSchemeId::MlDsa87,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     session_kdf: SuiteKdfIdentifier::Kmac256,
///     required_credential_forms: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
/// };
/// let payload = PairingStageAcceptancePayload {
///     execution_scope: IdempotencyScopeKind::StageExecution,
///     single_use_commit_mode: SingleUseCommitMode::OutputEmission,
///     admission_settlement_tier: SettlementTierIdentifier::Hard,
///     input_forms,
/// };
///
/// // Act
/// let result = admit_pairing_stage_composition(&PairingStageAcceptanceDeps, params, payload)?;
///
/// // Assert
/// assert_eq!(result, expected);
/// assert!(matches!(
///     result,
///     PairingStageOutputForms::WrappedSecrets(ref wrapped) if !wrapped.inheritance.is_empty()
/// ));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IW-05, BRANCH-HOLDER-SEED-EXPORT-REFUSED, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: admit_pairing_stage_composition refuses raw holder_seed export on RootStaticHedgeSalt with a secret-free Display message and Error::source() == None.
/// // Arrange: RootChallengeEncapsulate plan whose RootStaticHedgeSalt slot carries SecretFormDescriptor::HolderSeed.
/// // Act: invoke admit_pairing_stage_composition and inspect Display and std::error::Error::source on the refusal.
/// // Assert: returns Err(HolderSeedExportForbidden), Display contains "root_static_hedge_salt" and "holder_seed:custody_protected:64B", and Error::source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use pairing_stage_port::acceptance::{
///     PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload,
///     PairingStageCompositionRefusal, admit_pairing_stage_composition,
/// };
/// use pairing_stage_port::declaration::{
///     PAIRING_COMMITMENT_BYTES, PairingCommitRevealFormDescriptor, PairingInnerCollaborator,
///     PairingInputSlot, PairingKemSuite, PairingSasConfirmationFormDescriptor,
///     PairingSessionFormDescriptor, PairingStageDeclaration, PairingStageInputForms,
///     PairingStagePlanParams, PairingStagePlanParamsConstructorParams, Q17gCommitRevealCoverage,
///     Q17gDeclarationParams, Q17gKemSuiteCoverage, RecipientDeliverySecretForm,
///     VerifiedAdmissionSettlementTier,
/// };
/// use protocol_products::compatibility_suite::{
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::key_commitment::{
///     PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
///
/// // Arrange
/// let declaration = PairingStageDeclaration::new_q17g(Q17gDeclarationParams {
///     kem_suite_coverage: Q17gKemSuiteCoverage::BothTargetAndHybridFloor,
///     commit_reveal_coverage: Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal,
///     chain_stage_coverage: ReleaseCompatibilitySetFormDescriptor::DualStage,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Soft,
/// });
/// let plan_params = PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form:
///         PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///     synced_recipient_secret_forms: BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5]),
/// })?;
/// let holder_seed = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: PAIRING_COMMITMENT_BYTES,
/// };
/// let mut input_forms = plan_params.expected_input_forms();
/// if let PairingStageInputForms::ChallengeEncapsulate(ref mut challenge) = input_forms {
///     challenge.root_static_hedge_salt_form = holder_seed;
/// }
/// let params = PairingStageAcceptanceParams {
///     declaration,
///     plan_params,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///     wired_collaborators: BTreeSet::from(PairingInnerCollaborator::ALL),
///     device_signer_scheme: SignatureSchemeId::MlDsa87,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     session_kdf: SuiteKdfIdentifier::Kmac256,
///     required_credential_forms: BTreeSet::new(),
/// };
/// let payload = PairingStageAcceptancePayload {
///     execution_scope: IdempotencyScopeKind::StageExecution,
///     single_use_commit_mode: SingleUseCommitMode::OutputEmission,
///     admission_settlement_tier: SettlementTierIdentifier::Hard,
///     input_forms,
/// };
///
/// // Act
/// let refusal = admit_pairing_stage_composition(&PairingStageAcceptanceDeps, params, payload)
///     .err()
///     .ok_or("expected holder_seed export refusal")?;
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     refusal,
///     PairingStageCompositionRefusal::HolderSeedExportForbidden {
///         slot: PairingInputSlot::RootStaticHedgeSalt,
///         actual_form: holder_seed,
///     }
/// );
/// assert!(rendered.contains("root_static_hedge_salt"));
/// assert!(rendered.contains("holder_seed:custody_protected:64B"));
/// assert!(refusal.source().is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_pairing_stage_composition(
    deps: &PairingStageAcceptanceDeps,
    params: PairingStageAcceptanceParams,
    payload: PairingStageAcceptancePayload,
) -> PairingStageAcceptanceReturn {
    evaluate::evaluate_pairing_stage_composition(deps, params, payload)
}
