# Primary-Source Capture: ChainTorrent `custody-port`, `protocol-products/key_commitment`, and `identity-stage-port` Recovery Contracts

- **Source type:** Committed local repository primary contracts (ChainTorrent workspace)
- **Evidence level:** **reviewed** (all cited source files read directly from disk on 2026-12-26)
- **Purpose:** Grounds `Q-RESTORE-STATE-MACHINE-AND-QUORUM` (Step 5 of `root-custody-recovery-ux`) in exact committed Rust types, invariants, constants, error dispositions, and reconciliation rules.

## 1. `packages/custody-port/src/declaration/mod.rs`

- **Requirements declared:** `IW-02`, `IW-04`, `IW-05`, `CR-07`
- **Role confinement (`DeviceRole`):**
  - `DeviceRole::Root` (wire code `1_u8`, `"root"`) and `DeviceRole::Reader` (wire code `2_u8`, `"reader"`).
  - `admits_holder_seed_and_root_authority(self) -> bool` returns `true` only on `Root`.
  - `CustodyRecordKind`: `HolderSeed` (`1`), `RootIdentitySigningKey` (`2`), `RootPqAnchorKey` (`3`), `PublisherDerivationSeed` (`4`), `ErasedRzIssuanceSecret` (`5`) all have `requires_root_role() == true`. `DeviceMlDsa87SignerKey` (`6`), `RecipientEnvelopeSecret` (`7`), `EntitlementEnvelopeRecord` (`8`) are shared with `Reader`.
  - `CustodyDerivationBranch`: `ControlAuthority` (`1`) and `PublisherIssuance` (`3`) have `requires_root_role() == true`; `EnvelopeSecrets` (`2`) and `DirectWrap` (`4`) are shared.
  - `DeviceRole::admit_secret_form` refuses every `SecretCustodyClass::MemoryOnly` material (`DecryptedCredential`, `PieceGroupKey`, `TrapdoorSetupIntermediate`, `EphemeralPairingSecret`, `ProtocolWitness`, `CipherState`, `VerificationSecret`, `DerivedKeyMaterial`, `EntropyDraw`), refuses `SecretMaterialKind::WrappingKey` in blobs, and refuses `Root`-only materials on `Reader`.
  - `RecipientEnvelopeAlgebra` narrows `EnvelopeAlgebraIdentifier` to `{ModuleLweCat5, ElGamalBls12_381, ElGamalBn254, DualModuleLweBls12_381, ModuleLweCat3}`, refusing `Q17g` pairwise `MlKem1024Pairwise` and `MlKem1024P384Pairwise` (`PairwisePairingAlgebraPersistenceForbidden`, `PairwiseSyncEnvelopeForbiddenInEntitlementRecord`).
- **Recovery modes & `ExplicitRotation` guard:**
  - `CustodyRecoveryMode::{PreserveBindings (1), ExplicitRotation (2)}`.
  - `CustodyRecoveryMode::requires_rotation_guarded_pq_anchor(self) -> bool` returns `true` for `ExplicitRotation` and `false` for `PreserveBindings`.
  - `BRANCH-INPUT-FORM-VALIDATE-EXPLICIT-ROTATION-GUARD`: On `RecoverRootFromHolderSeed` with `recovery_mode == CustodyRecoveryMode::ExplicitRotation`, requires BOTH `signing_scheme.has_pq_rotation_and_migration_authority()` (`SignatureSchemeId::MlDsa87` only) AND `pq_anchor_form == PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`; otherwise returns `CustodyDeclarationError::NonMlDsa87ExplicitRotationScheme` or `ExplicitRotationRecoveryRequiresRotationGuardedAnchor`.
- **Operation effect profiles & finality (`CustodyOperationKind`):**
  - `RecoverRootFromHolderSeed` (`7_u8`): `requires_root_role() == true`, `CustodyFinalityMode::Compensable`, `CompensableRefusalTiming::MayFollowProvisionalEffect` (`can_raise_post_admission_refusal == true`, `refusal_can_follow_own_effect == true`). Requires `ExecutionIdempotencyScopeKind`, wired idempotent finalizer, and wired idempotent compensation.
  - `PersistEntitlementEnvelope` (`4_u8`): shared `Root`/`Reader`, `CustodyFinalityMode::Compensable`, `CompensableRefusalTiming::PreEffectOnly`.
  - `PurgeRevokedDeviceCustody` (`8_u8`): shared `Root`/`Reader`, `CustodyFinalityMode::Resumable` (no finalizer/compensation wiring).
  - `ReadCustodiedMaterial` (`9_u8`): shared `Root`/`Reader`, `ReadOnlyNoIrreversibleEffect` (`execution_scope == None`).
- **Custody blob header (`CustodyBlobHeader`):**
  - Fixed `CUSTODY_BLOB_HEADER_WIRE_BYTES = 152` bytes; `MIN_CUSTODY_KEY_GENERATION = 1_u64` (refuses `0_u64`); carries `wrapping_key_generation: u64`, `derivation_generation: u64`, non-zero 64-byte `wrapping_key_reference_digest`, and non-zero 64-byte `derivation_salt_digest`.

## 2. `packages/custody-port/src/port/{mod.rs, interface_requests.rs, project_input_form.rs}`

- **Collection bounds:**
  - `MAX_CUSTODY_RECOVERY_ENVELOPES = 256_usize` (bounds `chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>` per `RecoverRootFromHolderSeedRequest`).
  - `MAX_CUSTODY_OPERATION_BLOB_HEADERS = 256_usize`; `MAX_CUSTODY_UPGRADE_HELD_ENVELOPES = 256_usize`; `MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS = 4_usize` (`1 + 4 = 5` matching `RecipientEnvelopeAlgebra::ALL`).
- **`RecoverRootFromHolderSeedRequest` (`interface_requests.rs:146-168`):**
  - `recovery_mode: CustodyRecoveryMode`
  - `holder_seed: SecretWrapper` (`SecretMaterialKind::HolderSeed`)
  - `publisher_derivation_seed: Option<SecretWrapper>` (`SecretMaterialKind::PublisherDerivationSeed`)
  - `expected_principal: PrincipalId`
  - `signing_scheme: SignatureSchemeId`
  - `expected_handshake_commitment: HandshakeKeyCommitment`
  - `expected_pq_anchor_commitment: PqKeyCommitment`
  - `target_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>` (must be non-empty and must cover `RecipientEnvelopeAlgebra::for_credential_form(suite)` for every item in `chain_recovered_envelopes`)
  - `chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>` (`len() <= 256`, each item carrying `entitlement_id`, `interval_index`, `parameter_set_digest`, `envelope: EnvelopeProduct`)
- **`RecoverRootFromHolderSeedResponse` (`port/mod.rs:116`):**
  - Returns `recovery_mode`, `recovered_principal`, `signing_scheme`, `handshake_commitment`, `pq_anchor_commitment`, `recovered_envelope_keys: BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>`, `holder_seed_header`, `identity_signing_header`, `pq_anchor_header`, `publisher_seed_header: Option<CustodyBlobHeader>`, and `restored_entitlement_headers: BTreeSet<CustodyBlobHeader>`.
- **Input projection checks (`project_input_form.rs:422-486`):**
  1. `role == DeviceRole::Reader` -> `Err(RoleConfinementViolation { actual_role: Reader, operation_kind: RecoverRootFromHolderSeed, record_kind: Some(HolderSeed), derivation_branch: Some(ControlAuthority) })`.
  2. Memory-only secret check on `holder_seed` and optional `publisher_derivation_seed`.
  3. `chain_recovered_envelopes.len() > MAX_CUSTODY_RECOVERY_ENVELOPES` (`256`) -> `Err(ReceiptFormRefusal { refused_slot: Input(OnChainBindingExpectation), operation_kind: RecoverRootFromHolderSeed })`.
  4. Rejects `Q17g` pairwise sync envelopes in `chain_recovered_envelopes` (`PairwisePairingMaterialForbidden`).
  5. `target_envelope_algebras.is_empty()` or missing algebra for any envelope suite -> `Err(ReceiptFormRefusal)`.
  6. `validate_slot_relations()` enforces `HandshakeKeyCommitmentFormDescriptor::admits_scheme` and `ExplicitRotation` `ML-DSA-87` + `RotationGuardedMlDsa87` guard.
- **Unconsumed wrapper move recovery (`port/mod.rs:146`, `error/mod.rs`):**
  - On `CustodyDisposition::ValueRefusal` or `PreEffectFailure`, `CustodyError::into_unconsumed_inputs(self)` returns `holder_seed` and optional `publisher_derivation_seed` by move without copying secret bytes; on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, `unconsumed_inputs` is empty.

## 3. `packages/custody-port/src/reconcile/mod.rs` and `port_substitute/invoke_recovery_purge.rs`

- **Active-profile conflict refusal (`invoke_recovery_purge.rs:84-119`):**
  - Under `CustodyRecoveryMode::PreserveBindings`, if an active `DeviceRole::Root` custody bucket already holds a `PrincipalId != expected_principal` or a `holder_seed_fingerprint != presented_seed_fingerprint`, `ICustodyPort` fails closed with `CustodyRefusalDetail::RootRecoveryBindingMismatch` (`ValueRefusal`, returning unconsumed `holder_seed` and `publisher_derivation_seed` by move) without mutating active custody.
- **Lapsed-lease crash reconciliation (`reconcile/mod.rs`):**
  - `reconcile_custody` reclaims lapsed stage leases via `call_idempotency_store(ResumeStageByKey)` with monotonic `FencingToken` advancement, invokes `ICustodyPort::invoke` with `CustodyInvocationEnvelope::ResumeByKey`, and verifies `CustodyReconcileVerificationExpectation::RootRecovery(Box<RootRecoveryReconcileExpectation>)` (`expected_recovery_mode`, `expected_principal`, `expected_handshake_commitment`, `expected_pq_anchor_commitment`, `expected_envelope_algebras`) prior to settling `OutputProducts`.
  - Mismatch halts as `CustodyReconcileError::UnresolvableInFlight` (`CustodyEscalationReason::RecoveryPrincipalOrAnchorMismatch`), leaving durable store custody intact for operator escalation (`XA-03`).
  - `AmbiguousInFlightFailure` leaves durable store custody persisted (`CustodyEscalationReason::AmbiguousPortFailure`).
  - `SettledPostEffectFailure` settles data-only `ObservedSettlementFactKind::RevertedOnServiceState`.

## 4. `packages/protocol-products/src/key_commitment/mod.rs`

- **`SignatureSchemeId::has_pq_rotation_and_migration_authority(self) -> bool`:**
  - Returns `true` **solely** for `SignatureSchemeId::MlDsa87` (`0x0001_u16`); returns `false` for `MlDsa65`, `CompositeMlDsa87EcdsaP384Sha512`, `CompositeMlDsa65EcdsaP384Sha512`, `Ed25519`, `Secp256k1`, `EcdsaP256`, and `EcdsaP384` (`X33@v2`).
- **Commitment preimage (`S42@v2`):**
  - `SignatureSchemeId::frame_commitment_preimage` frames `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk` for `cSHAKE256-512` 64-byte commitments.
- **`PqKeyCommitmentFormDescriptor` & `RotationGuardedPqKeyCommitmentView`:**
  - `InitialMlDsa87Anchor` (`97` B encoded): `(scheme_id: MlDsa87, commitment: [u8; 64])` (non-zero).
  - `RotationGuardedMlDsa87` (`7_553` B encoded): `(scheme_id: MlDsa87, previous_commitment: [u8; 64], new_commitment: [u8; 64], explicit_rotation_nonce: u64, authorizing_mldsa87_public_key: 2_592 B, mldsa87_self_signature: 4_627 B)`.
  - Enforces `scheme_id == MlDsa87`, non-zero commitments, `previous_commitment != new_commitment`, `explicit_rotation_nonce >= 1` (`ReplayKeyingModeIdentifier::RotationCounter`, refusing `0`), and non-zero exact-width `FIPS 204` `ML-DSA-87` public key and self-signature calldata.

## 5. `packages/identity-stage-port/src/{declaration,port,error}/mod.rs`

- **`IdentityStageOperationKind`:** `BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`, `RotateAuthority`.
- **`IdentityRecoveryMode`:**
  - `PreservePrincipalFromRootSeed` (`requires_root_device_role() == true`)
  - `ExplicitBindingRotation` (`requires_root_device_role() == true`)
  - `ChainHistoryEnvelopeRecovery` (`requires_root_device_role() == false`, any device role lacking local envelopes without `holder_seed`)
- **Device permissions & `LC-13` control-branch confinement:**
  - `IdentityDeviceRole::Root` permits `holder_seed` custody, `ControlBranch` mutations, and all `IdentityDevicePermission` variants.
  - `IdentityDeviceRole::Reader` refuses `holder_seed` and `ControlBranch`; admits `OperationalIntent`, `EnvelopeKeyRegistration`, `GrantAndDelivery`, `ReadAuthorizationAssertion`.
  - `RevokeDevice` requires `IdentityDeviceRole::Root`, `SignedIntentProduct` keyed by explicit `IntentCounter` (`X33`), and executes across `PaymasterSponsored`, `RelayerSubmitted`, or `SelfFunded` (`LC-13`).
  - `PurgeRevokedDeviceLocalState` (`EC-04`) enforces `minimum_revocation_tier` and `revocation_view_age_seconds <= MAX_REVOCATION_VIEW_AGE_SECONDS` (`86_400` s), purging both `PersistedEnvelopes` and `RecipientEnvelopeSecrets`.
