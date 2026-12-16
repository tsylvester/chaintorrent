# Closed-Set Ordering Audit Manifest

Owner-directed repository-wide audit and execution manifest for
`docs/agents/standards/code/types/closed-set-ordering.md`, prepared under Step 4.2 of
`.agent/owner-directed/closed-set-ordering/handoff.md` prior to any package code or module-doc edit.

---

## 0. Topological Package Order (All 32 Workspace Packages)

Ordered bottom-up by `[dependencies]` and `[dev-dependencies]` across `packages/*/Cargo.toml`:

| # | Layer | Package | Build state | Action in this pass |
| --- | --- | --- | --- | --- |
| 1 | 0 | `boundary-wrappers` | 3/3 built | Code + tests + module docs (`PartialOrd, Ord`, missing `ALL`, `BRANCH-CLOSED-SET-ORDER`) |
| 2 | 0 | `canonical-codec` | 2/2 built | Code + tests + module docs (`PartialOrd, Ord` on closed sets + `ByteLengthBounds`, `BRANCH-CLOSED-SET-ORDER`, ordered-sequence doc rule) |
| 3 | 1 | `protocol-products` | 11/11 built | Code + tests + module docs (`PartialOrd, Ord` across all 11 folders + `MerkleVerificationSecretForm`, reorder `TlsKeyExchangeGroupIdentifier` variants & `ALL` to ascending `0x11EC, 0x11ED`, `BRANCH-CLOSED-SET-ORDER`) |
| 4 | 1 | `hash-to-scalar-capability` | 3/3 built | Code + tests + module docs (`PartialOrd, Ord` on 4 closed sets in `scalar_hash_trait`, `BRANCH-CLOSED-SET-ORDER`) |
| 5 | 1 | `pairing-capability` | 5/5 built | Code + tests + module docs (`PartialOrd, Ord` + missing `ALL` on 8 identifiers + `Ord` on `PairingConformanceCheck` in `pairing_trait`, `BRANCH-CLOSED-SET-ORDER`) |
| 6 | 1 | `clock-port` | 6/6 built | Code + tests + module docs (`ALL` on 10 parameterless closed sets, `ClockDeclaration::accepted_request_forms` `Vec` -> `BTreeSet`, remove `NonAscendingOrDuplicateAcceptedForms` + tag `@v2`, `BRANCH-CLOSED-SET-ORDER`, `queued_faults` sequence rule) |
| 7 | 1 | `entropy-port` | 6/6 built | Code + tests + module docs (`PartialOrd, Ord` + missing `ALL` across `declaration`, `error`, `port_substitute`, `PartialOrd, Ord` on `EntropyDrawBounds`/`EntropyHandleScope`/form bundles, `BRANCH-CLOSED-SET-ORDER`) |
| 8 | 2 | `lattice-capability` | 1 built (`ntt_ring`), 7 plan-only | Built `ntt_ring` code + tests + module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`); plan-only `discrete_gaussian`, `mp12_trapdoor`, `abdlop_commitment` module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`) |
| 9 | 2 | `pairing-protocol-capability` | 4 plan-only (3 generated, 1 stub) | Plan-only `bb1_kem`, `elgamal_envelope`, `schnorr_prover` module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`) |
| 10 | 2 | `adapter-entropy-os` | 4/4 built | Code + tests + module docs (`PartialOrd, Ord` on `OsEntropySettings`, `OsEntropyDeclarationScope`, `OsEntropyErrorKind`, `BRANCH-CLOSED-SET-ORDER`) |
| 11 | 2 | `at-rest-cipher-port` | 6 plan-only (3 generated, 3 stubs) | Plan-only `declaration`, `error`, `acceptance` module docs (`PartialOrd, Ord`, `BTreeSet` capability sets removing 3 `Duplicate*` errors, `BRANCH-CLOSED-SET-ORDER`) |
| 12 | 2 | `chain-forms-port` | 5 plan-only (4 generated, 1 stub) | Plan-only `declaration`, `error`, `port`, `acceptance` module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`, ordered-sequence rules) |
| 13 | 2 | `cipher-port` | 5 plan-only (4 generated, 1 stub) | Plan-only `declaration`, `error`, `port`, `acceptance` module docs (`PartialOrd, Ord`, `BTreeSet` member-declaration sets, `BRANCH-CLOSED-SET-ORDER`) |
| 14 | 2 | `discovery-port` | 8 plan-only (1 generated, 7 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord`, 6 capability `Vec`s -> `BTreeSet` removing 6 `Duplicate*` errors, `BRANCH-CLOSED-SET-ORDER`) |
| 15 | 2 | `envelope-port` | 1 built (`declaration`), 4 plan-only | Built `declaration` code + tests + module docs (`PartialOrd, Ord` on 17 enums + 26 structs, 8 `Vec` sets -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`); plan-only `error` module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`) |
| 16 | 2 | `hashing-port` | 5 plan-only (1 generated, 4 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord`, `HashingMemberDeclaration` & `inherited_properties` -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`) |
| 17 | 2 | `idempotency-store-port` | 6 plan-only (4 generated, 2 stubs) | Plan-only `declaration`, `error`, `port`, `acceptance` module docs (`PartialOrd, Ord`, 5 capability `Vec`s -> `BTreeSet` removing `NonCanonicalIdentifierOrdering`, `BRANCH-CLOSED-SET-ORDER`, positional slot-order rules) |
| 18 | 2 | `kdf-port` | 5 plan-only (2 generated, 3 stubs) | Plan-only `declaration`, `error` module docs (`PartialOrd, Ord`, 6 capability `Vec`s -> `BTreeSet` removing `DuplicateDeclarationEntry`, `BRANCH-CLOSED-SET-ORDER`) |
| 19 | 2 | `kem-port` | 1 built (`declaration`), 4 plan-only | Built `declaration` code + tests + module docs (`PartialOrd, Ord` on 18 enums + 2 structs, `admitted_credential_forms` `Vec` -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`); plan-only `error`, `acceptance` module docs (`PartialOrd, Ord`, `BRANCH-CLOSED-SET-ORDER`) |
| 20 | 2 | `proof-port` | 5 plan-only (1 generated, 4 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord`, `DeliveryProofMemberDeclaration` & `DeliveryProofSlotProfile` sets -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`) |
| 21 | 2 | `signature-port` | 5 plan-only (2 generated, 3 stubs) | Plan-only `declaration`, `error` module docs (`PartialOrd, Ord`, `SignatureMemberDeclaration` slot-form sets -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`) |
| 22 | 2 | `storage-port` | 6 plan-only (3 generated, 3 stubs) | Plan-only `declaration`, `error`, `acceptance` module docs (`PartialOrd, Ord`, `StorageDeclaration` & `StorageCheckpointRequestView::table_schemas` sets -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`, ordered transaction/snapshot sequence rules) |
| 23 | 2 | `transport-port` | 6 plan-only (1 generated, 5 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord`, `TransportHolderScope` & `TransportDeclaration` sets -> `BTreeSet` removing `DuplicateDeclaredCapabilityEntry`, `BRANCH-CLOSED-SET-ORDER`) |
| 24 | 3 | `chain-port` | 7 plan-only (1 generated, 6 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord`, `ChainAccessScope::allowed_operations`, `BaseServiceCapabilities`, `ChainPqServiceCapabilities`, & `ChainMemberDeclaration` form sets -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`) |
| 25 | 3 | `filesystem-port` | 7 plan-only (3 generated, 4 stubs) | Plan-only `declaration`, `error`, `acceptance` module docs (`PartialOrd, Ord`, `FilesystemDeclaration` 6 sets -> `BTreeSet` removing 6 `Duplicate*` errors, `BRANCH-CLOSED-SET-ORDER`) |
| 26 | 3 | `operator-escalation-port` | 7 plan-only (4 generated, 3 stubs) | Plan-only `declaration`, `error`, `port`, `acceptance` module docs (`PartialOrd, Ord`, `accepted_incident_alert_forms` -> `BTreeSet` removing `DuplicateAcceptedAlertForm`, `BRANCH-CLOSED-SET-ORDER`, compensation-trail sequence rule) |
| 27 | 3 | `seed-host-port` | 7 plan-only (1 generated, 6 stubs) | Plan-only `declaration` module docs (`PartialOrd, Ord` on `SeedHostInputForm`, `SeedHostPlanParams`, `SeedHostSlotInheritance`, `inherited_slots` -> `BTreeSet`, `BRANCH-CLOSED-SET-ORDER`; sets already use `BTreeSet` — P15 verified) |
| 28 | 3 | `sidecar-stage-port` | 6 plan-only (`plan`-stage stubs) | None needed (1–4 line `plan`-stage cross-reference stubs; zero types, derive lists, or collections declared) |
| 29 | 3 | `concrete-hashing-ct-merkle` | 5 plan-only (`plan`-stage stubs) | None needed (1–4 line `plan`-stage cross-reference stubs) |
| 30 | 3 | `concrete-kdf-kmac256` | 4 plan-only (`plan`-stage stubs) | None needed (1–4 line `plan`-stage cross-reference stubs) |
| 31 | 3 | `concrete-signature-ml-dsa-87` | 4 plan-only (`plan`-stage stubs) | None needed (1–4 line `plan`-stage cross-reference stubs) |
| 32 | 4 | `concrete-kem-c12-mp-cat5` | 4 plan-only (`plan`-stage stubs) | None needed (1–4 line `plan`-stage cross-reference stubs) |

---

## 1. Closed-Set Types & Exclusions (4.2.1)

### 1.A Built-Code Closed-Set Types Requiring `PartialOrd, Ord` (or Already Deriving `Ord`)

1. **`boundary-wrappers`**
   - `secret_wrapper`:
     - `SecretCustodyClass` (parameterless, 2 variants) — add `PartialOrd, Ord`.
     - `SecretMaterialKind` (parameterless, 16 variants) — add `PartialOrd, Ord`.
     - `SecretFormDescriptor` (parameterized closed form descriptor, 2 variants carrying `declared_byte_length: usize`) — add `PartialOrd, Ord`.
   - `single_use_wrapper`:
     - `SingleUseScope` (parameterless, 3 variants) — add `PartialOrd, Ord`.
     - `SingleUsePayloadKind` (parameterless, 2 variants) — add `PartialOrd, Ord`.
     - `PublicSingleUseMaterialKind` (parameterless, 5 variants) — add `PartialOrd, Ord`.
     - `SingleUseCommitMode` (parameterless, 3 variants) — add `PartialOrd, Ord`.
     - `SingleUseFormDescriptor` (parameterized closed form descriptor, 3 variants) — add `PartialOrd, Ord`.
   - `idempotency_primitives`:
     - `IdempotencyScopeKind` (5), `FencingTokenComparison` (3), `SettlementOutcomeRecordVersion` (1), `SettlementOutcomeKind` (2), `OutputSlotCustodyMode` (4), `ObservedSettlementFactKind` (4) — **already derive `PartialOrd, Ord`**.
2. **`canonical-codec`**
   - `field_frame`:
     - `FieldKind` (parameterless, 8 variants) — add `PartialOrd, Ord`.
     - `FieldDescriptor` (parameterized closed form descriptor, 8 variants carrying `ByteLengthBounds`) — add `PartialOrd, Ord`.
     - `CodecConformanceRefusalCheck` (`#[cfg(any(test, feature = "test-support"))]`, parameterless, 4 variants) — add `PartialOrd, Ord`.
   - `evm_abi`:
     - `EvmAbiConformanceCheck` (`#[cfg(any(test, feature = "test-support"))]`, parameterless, 6 variants) — add `PartialOrd, Ord`.
3. **`protocol-products`**
   - `deployment_identity`:
     - `DeploymentIdentityDomain` (8), `DeploymentIdentityEncodingVersion` (1), `DeploymentIdFormDescriptor` (1), `CompatibilitySuiteIdFormDescriptor` (1), `ParameterSetDigestFormDescriptor` (1), `PrincipalIdFormDescriptor` (2), `EntitlementIdFormDescriptor` (2), `IntervalIndexFormDescriptor` (2), `SettlementTierIdentifier` (4), `PaymentAssetKindIdentifier` (2), `PaymentAssetIdFormDescriptor` (2), `ContentTermsFormDescriptor` (1), `DeploymentIdentityConformanceCheck` (`test-support`, 10) — add `PartialOrd, Ord` to all 13.
   - `piece_geometry`:
     - `PieceGeometryDomain` (3), `PieceGeometryEncodingVersion` (1), `CounterLayout` (2), `GroupIndexForm` (2), `PieceGeometryForm` (4), `PieceGeometryConformanceCheck` (`test-support`, 6) — add `PartialOrd, Ord` to all 6.
   - `merkle_commitment`:
     - `MerkleCommitmentDomain` (5), `CommitmentSchemeId` (2), `PlaintextRootDisclosureMode` (3), `MerkleObjectRole` (4), `MerkleCodecKind` (2), `MerkleEncodingVersion` (1), `MerkleRootForm` (9), `MerkleOutboardForm` (4), `MerkleVerifiedSliceForm` (4), `MerkleCustodyChallengeForm` (4), `MerkleVerificationSecretForm` (`pub struct` closed form descriptor with `ALL: [Self; 4]`), `MerkleConformanceCheck` (`test-support`, 14) — add `PartialOrd, Ord` to all 12.
   - `key_commitment`:
     - `KeyCommitmentDomain` (11), `KeyCommitmentEncodingVersion` (1), `SignatureSchemeId` (8), `KeyCommitmentTargetKind` (3), `HandshakeKeyCommitmentFormDescriptor` (8), `PqKeyCommitmentFormDescriptor` (2), `DidVerificationMethodRepresentation` (3), `DidEnvelopeDiscoveryMethodKind` (1), `DidDocumentAnchorFormDescriptor` (3), `TlsKeyExchangeGroupIdentifier` (2), `TlsCipherSuiteIdentifier` (1), `TlsZeroRttPolicy` (1), `TlsLegacyDisablementProfile` (1), `TlsEkValidationPolicy` (1), `TlsPeerAuthenticationMode` (2), `TlsProfileDescriptorFormDescriptor` (2), `KeyCommitmentConformanceCheck` (`test-support`, 12) — add `PartialOrd, Ord` to all 17.
   - `swarm_locators`:
     - `SwarmLocatorDomain` (8), `SwarmLocatorEncodingVersion` (1), `SwarmCodecKind` (2), `SwarmLocatorKind` (2), `SwarmLocatorScope` (2), `CandidatePeerSourceKind` (5), `PeerTransportProtocol` (2), `PeerAddressFamily` (2), `SwarmLocatorForm` (8), `CandidatePeerForm` (8), `SwarmLocatorConformanceCheck` (`test-support`, 6) — add `PartialOrd, Ord` to all 11.
   - `credential_forms`:
     - `CredentialFormsDomain` (9), `CredentialFormsEncodingVersion` (1), `IdentityScope` (2), `AlgebraicCapabilityChoice` (5), `PairingCurveChoice` (2), `WitnessOrigin` (2), `CredentialForm` (6), `ParameterSetFormDescriptor` (6), `IssuanceSecretFormDescriptor` (6), `MintWitnessFormDescriptor` (6), `TransferWitnessFormDescriptor` (6), `CredentialFormsConformanceCheck` (`test-support`, 10) — add `PartialOrd, Ord` to all 12.
   - `capsule_and_key_forms`:
     - `CapsuleAndKeyFormsDomain` (6), `CapsuleAndKeyFormsEncodingVersion` (1), `CapsuleFormDescriptor` (6), `EncapsulatedKeyFormDescriptor` (6), `PieceGroupKeyFormDescriptor` (2), `SidecarKeyDerivationIdentifier` (2), `SidecarEntryFormDescriptor` (12), `CapsuleAndKeyConformanceCheck` (`test-support`, 12) — add `PartialOrd, Ord` to all 8.
   - `envelope_and_pop_forms`:
     - `EnvelopeAndPopDomain` (7), `EnvelopeAndPopEncodingVersion` (1), `EnvelopeAlgebraIdentifier` (6), `EnvelopePublicKeyFormDescriptor` (6), `EnvelopeSecretKeyFormDescriptor` (6), `PopStatementFormDescriptor` (4), `EnvelopeProductFormDescriptor` (8), `WrapCoinsFormDescriptor` (6), `EnvelopeAndPopConformanceCheck` (`test-support`, 12) — add `PartialOrd, Ord` to all 9.
   - `delivery_statements`:
     - `DeliveryStatementsDomain` (6), `DeliveryStatementsEncodingVersion` (1), `DeliveryStatementVersion` (3), `DeliveryPurpose` (4), `VerifierForm` (6), `DeliveryStatementFormDescriptor` (14), `DeliveryProofFormDescriptor` (14), `DeliveryStatementsConformanceCheck` (`test-support`, 6) — add `PartialOrd, Ord` to all 8.
   - `intent_and_voucher_forms`:
     - `IntentAndVoucherDomain` (8), `IntentAndVoucherEncodingVersion` (1), `Caip2ChainNamespace` (2), `ReplayKeyingModeIdentifier` (3), `IntentActionKind` (14), `ClaimProofClassIdentifier` (2), `VerifierKeyStatusIdentifier` (3), `IntentNonceFormDescriptor` (1), `VoucherNonceFormDescriptor` (1), `SignedIntentFormDescriptor` (2), `ClaimVoucherFormDescriptor` (2), `IntentAndVoucherConformanceCheck` (`test-support`, 10) — add `PartialOrd, Ord` to all 12.
   - `compatibility_suite`:
     - `CompatibilitySuiteDomain` (19), `CompatibilitySuiteEncodingVersion` (1), `SuitePayloadCipherIdentifier` (1), `SuiteKdfIdentifier` (2), `SuiteCanonicalCodecIdentifier` (2), `SuiteChainFormsIdentifier` (2), `SuiteKemConstructionIdentifier` (3), `SuiteEnvelopeConstructionIdentifier` (3), `SuiteProofConstructionIdentifier` (3), `SuiteHashToScalarIdentifier` (2), `SuiteTargetGroupEncodingIdentifier` (2), `SuiteExtentWireWidthIdentifier` (2), `HashCardPublicationPathIdentifier` (3), `HashCardPricingPostureIdentifier` (2), `HashCardAttestationPresenceIdentifier` (2), `CompatibilityStatementFormDescriptor` (5), `DeploymentHashCardFormDescriptor` (8), `CompatibilitySuiteConformanceCheck` (`test-support`, 6) — add `PartialOrd, Ord` to all 18.
4. **`hash-to-scalar-capability`**
   - `scalar_hash_trait`:
     - `ScalarFieldModulusIdentifier` (parameterless, 2 variants) — add `PartialOrd, Ord`.
     - `ScalarHashAlgorithmIdentifier` (parameterless, 2 variants) — add `PartialOrd, Ord`.
     - `ScalarHashDomainTag` (parameterless, 6 variants) — add `PartialOrd, Ord`.
     - `ScalarHashConformanceCheck` (`test-support`, parameterless, 5 variants) — add `PartialOrd, Ord`.
5. **`pairing-capability`**
   - `pairing_trait`:
     - `PairingIdentifierDomain` (7), `PairingCurveIdentifier` (2), `PairingVerifierFormIdentifier` (2), `TargetGroupEncodingIdentifier` (2), `SourceGroupEncodingFormat` (2), `PairingGroupIdentifier` (2), `ScalarZeroPolicy` (2), `IdentityPointPolicy` (2), `PairingConformanceCheck` (`test-support`, 9) — add `PartialOrd, Ord` to all 9.
6. **`clock-port`**
   - `declaration`: `ClockIdentifier` (1), `ClockOperationKind` (4), `ClockAuthorityScope` (5), `ClockEncodingVersion` (1), `ClockRequestForm` (4, parameterized), `ClockTimestampForm` (3, parameterized), `ClockFreshnessVerdict` (3) — **already derive `PartialOrd, Ord`**.
   - `error`: `ClockDisposition` (4), `ClockProductSlot` (2), `ClockRefusalKind` (6) — **already derive `PartialOrd, Ord`**.
   - `port_substitute`: `ClockSubstituteServiceState` (2, parameterized), `ClockSubstituteFault` (4), `ClockFaultProbeMode` (2) — **already derive `PartialOrd, Ord`**.
7. **`entropy-port`**
   - `declaration`:
     - `EntropyIdentifier` (1) — **already derives `PartialOrd, Ord`**.
     - `EntropyRequestFormDescriptor` (parameterized, 1 variant), `EntropyDrawFormDescriptor` (parameterized, 1 variant), `EntropySlotRelation` (1), `EntropyOutputInheritance` (1), `EntropyInnerSelections` (1), `EntropyEffectProfile` (1), `EntropyPostAdmissionFailureCapability` (1), `EntropyDeclarationOrigin` (1) — add `PartialOrd, Ord` to all 8.
   - `error`:
     - `EntropyDisposition` (4), `EntropySlot` (2), `EntropyCauseKind` (2) — **already derive `PartialOrd, Ord`**.
   - `port_substitute`:
     - `EntropySubstituteFaultKind` (3) — **already derives `PartialOrd, Ord`**.
     - `EntropySubstituteInitialState` (2, parameterized), `EntropySubstituteFaultDirective` (2, parameterized), `EntropyPortDeterminismMode` (2), `EntropyPortFaultContractMode` (2), `EntropySubstituteActiveMode` (2, parameterized) — add `PartialOrd, Ord` to all 5.
8. **`lattice-capability`** (built `ntt_ring`)
   - `ntt_ring`:
     - `CyclotomicDegree` (2), `ModulusSplittingKind` (2), `SignedRingOperation` (3), `LatticeRingConformanceCheck` (`test-support`, 6) — add `PartialOrd, Ord` to all 4.
9. **`adapter-entropy-os`**
   - `declaration`:
     - `OsEntropyDeclarationScope` (parameterized, 2 variants carrying `OsEntropySettings`) — add `PartialOrd, Ord`.
   - `error`:
     - `OsEntropyErrorKind` (parameterless, 2 variants) — add `PartialOrd, Ord`.
10. **`envelope-port`** (built `declaration`)
    - `declaration`:
      - `EnvelopeDeclarationDomain` (16), `EnvelopeIdentifier` (11), `EnvelopeChannelRole` (2), `EnvelopeCollaboratorSet` (5), `EnvelopeOperationKind` (4), `EnvelopeInputSlot` (7), `EnvelopeOutputSlot` (4), `EnvelopeSlotRelation` (10), `EnvelopeInheritedProperty` (5), `EnvelopeFinalityPosture` (1), `EnvelopeCrashRepetitionPolicy` (2), `RecipientGenerateKeysMode` (2), `PairwiseGenerateKeysMode` (1), `RecipientVerifyPopMode` (2), `RecipientWrapMode` (3), `PairwiseWrapMode` (2), `EnvelopeUnwrapMode` (3) — add `PartialOrd, Ord` to all 17.
11. **`kem-port`** (built `declaration`)
    - `declaration`:
      - `KemDeclarationDomain` (17), `KemIdentifier` (7), `KemOperationKind` (5), `KemCollaboratorSet` (3), `KemCapsuleGeometry` (1), `KemReissueHopBound` (1), `KemFinalityPosture` (1), `KemCrashRepetitionPolicy` (2), `KemInputSlot` (9), `KemOutputSlot` (6), `KemCrossSlotRelation` (7), `KemInheritedProperty` (4), `KemSetupInputForm` (6), `KemSetupOutputForm` (6), `KemIssueInputForm` (6), `KemReissueInputForm` (6), `KemEncapsulateInputForm` (6), `KemDecapsulateInputForm` (6) — add `PartialOrd, Ord` to all 18.

### 1.B Plan-Only `mod.rs` Closed-Set Types Requiring `PartialOrd, Ord` in Module Documentation

Every closed-set identifier, form descriptor, policy enum, and conformance-check enum across the 47 generated plan-only `mod.rs` specs whose documented derive list currently omits `PartialOrd, Ord`:

- `lattice-capability`:
  - `discrete_gaussian/mod.rs`: `DiscreteGaussianDomain`, `SamplerAlgorithmKind`, `CosetCenterModulus`.
  - `mp12_trapdoor/mod.rs`: `Mp12TrapdoorDomain`, `Mp12TrapdoorCategory`, `Mp12HintColumnMode`, `Mp12PerturbationTarget`, `Mp12TrapdoorDistribution`.
  - `abdlop_commitment/mod.rs`: `AbdlopCommitmentDomain`, `AbdlopSecurityCategory`, `AbdlopRingRegime`, `NormDecompositionBase`, `QromFiatShamirRound`.
- `pairing-protocol-capability`:
  - `bb1_kem/mod.rs`: `Bb1KemDomain`, `Bb1IdentityEncodingKind`.
  - `elgamal_envelope/mod.rs`: `ElGamalEnvelopeDomain`, `ElGamalPopRole`.
  - `schnorr_prover/mod.rs`: `SchnorrProverDomain`, `SchnorrTranscriptPhase`, `SchnorrProofEquationForm`.
- `at-rest-cipher-port`:
  - `declaration/mod.rs`: `AtRestCipherDomain`, `AtRestCipherEncodingVersion`, `AtRestCipherIdentifier`, `AtRestCipherOperationKind`, `AtRestCipherInputSlot`, `AtRestCipherOutputSlot`, `AtRestCipherSlotRelation`, `AtRestCipherInheritedProperty`, `AtRestCipherInnerDependency`, `AtRestCipherFinalityPosture`, `AtRestCipherCrashRepetition`, `AtRestPlaintextTargetKind`, `AtRestContextBindingKind`, `AtRestPlaintextTargetForm`, `AtRestContextFormDescriptor`, `AtRestCiphertextFormDescriptor`, `AtRestErasureReceiptFormDescriptor`, `AtRestCipherInputForm`, `AtRestCipherOutputForm`, `AtRestCipherConformanceCheck`.
  - `error/mod.rs`: `AtRestCipherDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, `AtRestRecoverableInputDescriptors`.
  - `acceptance/mod.rs`: `AtRestCipherAcceptanceDeps`, `AtRestCipherAcceptancePayload`.
- `chain-forms-port`:
  - `declaration/mod.rs`: `ChainFormsDeclarationDomain`, `ChainFormsEncodingVersion`, `ChainFormsIdentifier`, `ChainWordLayout`, `ChainFormsOperationKind`, `ChainFormsInputSlot`, `ChainFormsOutputSlot`, `ChainFormsSlotRelation`, `ChainFormsInheritedProperty`, `ChainFormsEffectProfile`, `ChainIdentityFormDescriptor`, `ChainStatementTranscriptFormDescriptor`, `ChainIntentTranscriptFormDescriptor`, `ChainFormsConformanceCheck`.
  - `error/mod.rs`: `ChainFormsDisposition`, `ChainFormsPreEffectDisposition`, `ChainFormsCauseKind`, `ChainFormsRefusalKind`, `ChainFormsSingleUseSlotKind`.
  - `port/mod.rs`: `ExtractSignedIntentTranscriptParams`.
  - `acceptance/mod.rs`: `ChainFormsInputSlotForms`, `ChainFormsOutputSlotForm`, `ChainFormsOutputFieldInheritance`.
- `cipher-port`:
  - `declaration/mod.rs`: `CipherDeclarationDomain`, `CipherEncodingVersion`, `CipherIdentifier`, `CipherOperation`, `CipherKeyCustodyMode`, `CipherSlicePayloadKind`, `CipherInputSlot`, `CipherOutputSlot`, `CipherCrossSlotRelation`, `CipherInheritedProperty`, `CipherInnerSelectionPolicy`, `CipherEffectPosture`, `CipherCrashRepetitionBehavior`, `CipherDeclarationInvariantViolation`, `CipherIvFormDescriptor`, `CipherKeySlotFormDescriptor`, `CipherSliceFormDescriptor`, `CipherDeclarationConformanceCheck`.
  - `error/mod.rs`: `CipherErrorDomain`, `CipherDisposition`, `CipherCauseKind`, `CipherRefusalKind`, `CipherRecoveredInputKind`.
  - `acceptance/mod.rs`: `CipherSuiteExpectations`, `AcceptCipherFormsDeps`, `AcceptCipherFormsPayload`, `CipherAcceptedOutputForms`, `CipherRefusalReasonKind`.
- `discovery-port`:
  - `declaration/mod.rs`: `DiscoveryLocatorQueryFormDescriptor`, `DiscoveryCandidateBatchFormDescriptor`, `DiscoveryStagePlanParams`, `DiscoveryOutputInheritanceRule`, `DiscoveryFormConformanceCheck` (owned parameterless identifiers in `discovery-port/declaration` already document `PartialOrd, Ord`).
- `envelope-port`:
  - `error/mod.rs`: `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, `EnvelopeSlotFormKind`, `EnvelopeSlotFormDescriptor`.
- `hashing-port`:
  - `declaration/mod.rs`: `HashingIdentifier`, `HashingEncodingVersion`, `HashingSecurityTier`, `HashingCustomizationMode`, `HashingByteInputRole`, `HashingOperationKind`, `HashingInputSlot`, `HashingOutputSlot`, `HashingCrossSlotRelation`, `HashingInheritedProperty`, `HashingEffectProfile`, `HashingCrashRepetition`, `HashingPostAdmissionRefusalBehavior`, `HashingIdentifierCategory`, `HashingBoundedField`, `HashingDeclarationSetField` (renamed from `HashingDeclarationSliceField`), `HashingInnerSelection`, `HashingByteInputForm`, `HashingSecretInputForm`, `HashingSingleUseInputForm`, `HashingSliceRangeForm`, `HashingVerifiedBytesForm`, `HashingCustodyAuditOutcomeForm`, `HashingBytes64DigestForm`, `HashingXofOutputForm`, `HashingSecretXofOutputForm`, `HashingXofOutputTarget`, `HashingDigestSourceForm`, `HashingInputForm`, `HashingDigestOutputForm`, `HashingXofOutputEnvelopeForm`, `HashingFormInheritanceRule`, `HashingOutputForm`, `HashingFormConformanceCheck`.
- `idempotency-store-port`:
  - `declaration/mod.rs`: `IdempotencyStoreInputForm`, `IdempotencyStoreOutputForm` (parameterless identifiers in `idempotency-store-port/declaration` already document `PartialOrd, Ord`).
  - `error/mod.rs`: `IdempotencyStoreDisposition`, `IdempotencyStoreCauseKind`, `IdempotencyStoreRefusalKind`, `IdempotencyStoreInputSlot`.
  - `acceptance/mod.rs`: `IdempotencyStoreAcceptanceDeps`, `IdempotencyStoreStageContext`, `IdempotencyStoreOutputInheritanceBinding`.
- `kdf-port`:
  - `declaration/mod.rs`: `KdfDeclarationDomain`, `KdfEncodingVersion`, `KdfIdentifier`, `KdfSecurityCategory`, `KdfOperationKind`, `KdfInputMaterialKind`, `KdfPrimaryCustodyMode`, `KdfSecondaryCombinerCustodyMode`, `KdfOutputMaterialKind`, `KdfInputSlot`, `KdfOutputSlot`, `KdfSlotRelation`, `KdfInheritedProperty`, `KdfEffectPosture`, `KdfCrashRepetition`, `KdfPostAdmissionCapability`, `KdfInnerSelection`, `KdfContextFormDescriptor`, `KdfPrimaryInputFormDescriptor`, `KdfCombinerSecondaryFormDescriptor`, `KdfDerivedKeyFormDescriptor`, `KdfConformanceCheck`.
  - `error/mod.rs`: `KdfErrorDomain`, `KdfDisposition`, `KdfCauseKind`, `KdfRefusalKind`, `KdfRecoveredInputKind`, `KdfReceiptFormMismatch`.
- `kem-port`:
  - `error/mod.rs`: `KemDisposition`, `KemRefusalKind`, `KemErrorCauseKind`, `KemSingleUseProductKind`.
  - `acceptance/mod.rs`: `KemSuiteExpectations`, `KemAcceptancePayload`.
- `proof-port`:
  - `declaration/mod.rs`: `DeliveryProofDeclarationDomain`, `DeliveryProofIdentifier`, `DeliveryProofOperationKind`, `DeliveryProofChainingMode`, `DeliveryProofSoundnessMode`, `DeliveryProofFinalityPosture`, `DeliveryProofCrashRepetitionPolicy`, `DeliveryProofInputSlot`, `DeliveryProofCrossSlotRelation`, `DeliveryProofInheritedProperty`, `DeliveryProofCollaboratorRole`, `DeliveryProofOutputForm`.
- `signature-port`:
  - `declaration/mod.rs`: `SignatureDeclarationDomain`, `SignatureEncodingVersion`, `SignatureIdentifier`, `SignatureCollaboratorSet`, `SignatureKeyUsageIsolation`, `SignatureOperationKind`, `SignatureInputSlot`, `SignatureLayerRole`, `SignatureContextPolicy`, `SignatureReplayBindingKind`, `SignatureEffectProfile`, `SignatureSlotRelation`, `SignatureInheritedProperty`, `SigningKeyFormDescriptor`, `VerifyingKeyFormDescriptor`, `SignatureMessageFormDescriptor`, `DigitalSignatureFormDescriptor`, `SignatureVerificationFormDescriptor`, `SignatureDeclarationConformanceCheck`.
  - `error/mod.rs`: `SignatureDisposition`, `SignatureCauseKind`, `SignatureRefusalKind`, `SignatureProductSlot`.
- `storage-port`:
  - `declaration/mod.rs`: `StorageDeclarationDomain`, `StorageIdentifier`, `StorageEncodingVersion`, `StorageSchemaVersion`, `StorageRootIdentifier`, `StorageBudgetDomain`, `StorageHoldingKind`, `StorageTableId`, `StorageTransactionMode`, `StorageIsolationLevel`, `StorageRecordOperationKind`, `StorageCheckpointOperationKind`, `StorageInputSlot`, `StorageInheritedProperty`, `StorageFinalityMode`, `StorageCrashRepetitionBehavior`, `StorageInnerBackingKind`, `StorageCrossSlotRelation`, `StorageProductKind`, `StorageTableSchemaForm`, `StorageTransactionForm`, `StorageTransactionResultForm`, `StorageCheckpointForm`, `StorageCheckpointResultForm`, `StorageFormInheritanceRule`, `StorageStageOperationPlan`, `StoragePlanParams`, `StorageFormConformanceCheck`.
  - `error/mod.rs`: `StorageDisposition`, `StorageCauseKind`, `StorageRefusalKind`, `StorageBoundarySlot`.
  - `acceptance/mod.rs`: `StorageAcceptanceDeps`, `StorageStageContext`, `StorageAcceptancePayload`.
- `transport-port`:
  - `declaration/mod.rs`: `TransportPieceVerifyFormDescriptor`, `TransportObjectSessionFormDescriptor`, `TransportVerifiedPieceFormDescriptor`, `TransportSessionSummaryFormDescriptor`, `TransportInputFormDescriptor`, `TransportOutputFormDescriptor`, `TransportOutputInheritanceRule`, `TransportStagePlanParams`, `TransportFormConformanceCheck` (owned parameterless identifiers in `transport-port/declaration` already document `PartialOrd, Ord`).
- `chain-port`:
  - `declaration/mod.rs`: `ChainDeclarationDomain`, `ChainIdentifier`, `ChainOperation`, `ChainInputSlot`, `ChainOutputSlot`, `ChainCrossSlotRelation`, `ChainEffectPosture`, `ChainFinalityMode`, `ChainCrashRepetitionPolicy`, `BaseCatalogPricingPolicy`, `PqPairingPrecompileMode`, `PqUtilityPrecompilePosture`, `PqStarkVerifierPosture`, `BFreezeContinuityPosture`, `AuthorizationDecision`, `AuthorizationDenialReason`, `ParameterSetLifecycleState`, `EntitlementTransitionKind`, `PaymentLockStatus`, `GrantRequestStatus`, `SponsorshipQuotaStatus`, `ArchiveEnvelopeSourceKind`, `ChainDeclaredEffect`.
- `filesystem-port`:
  - `declaration/mod.rs`: `FilesystemDeclarationDomain`, `FilesystemIdentifier`, `FilesystemHolderScope`, `FilesystemOperationKind`, `FilesystemPathFormKind`, `ContentShardingLayout`, `PrincipalPermissionFormDescriptor`, `PayloadPersistenceKind`, `AtomicTargetReplacementPolicy`, `FilesystemFinalityMode`, `FilesystemCrashRepetitionPolicy`, `CompensableActionKind`, `FilesystemInputSlot`, `FilesystemPathFormDescriptor`, `PayloadPersistenceClass`, `FilesystemEffectDeclaration`, `FilesystemOutputFormDescriptor`.
  - `error/mod.rs`: `FilesystemDisposition`, `FilesystemCauseKind`, `FilesystemRefusalKind`, `FilesystemErrorConstructionReason`.
  - `acceptance/mod.rs`: `FilesystemDagOrderPosture`, `FilesystemAcceptanceDeps`, `FilesystemAcceptancePayload`.
- `operator-escalation-port`:
  - `declaration/mod.rs`: `OperatorEscalationDomain`, `OperatorEscalationEncodingVersion`, `OperatorEscalationIdentifier`, `OperatorEscalationInputSlot`, `OperatorEscalationFinalityMode`, `EscalationCrashRepetition`, `OperatorEscalationIncidentKind`, `EscalationProtocolProfile`, `EscalationInheritedProperty`, `EscalatedCapabilityKind`, `DegradedDependencyKind`, `EscalationCompatibilityStatus`, `EscalatedDurableJobState`, `OperatorRecoveryAction`, `EscalationRecordDisposition`, `OperatorEscalationAlertFormDescriptor`, `OperatorEscalationReceiptFormDescriptor`.
  - `error/mod.rs`: `OperatorEscalationDisposition`, `OperatorEscalationCauseKind`, `OperatorEscalationRefusalKind`.
  - `acceptance/mod.rs`: `EscalationStageRepetitionPolicy`, `EscalationFinalityOrderContext`, `OperatorEscalationAcceptanceDeps`, `EscalationUpstreamDescriptorBindings`, `OperatorEscalationAcceptancePayload`, `OperatorEscalationAcceptedForms`.
- `seed-host-port`:
  - `declaration/mod.rs`: `SeedHostInputForm`, `SeedHostPlanParams`, `SeedHostSlotInheritance` (all 16 owned parameterless identifiers in `seed-host-port/declaration` already document `PartialOrd, Ord`).

### 1.C Verified Exclusions in Built Code — All 96 `pub enum`s Returned by Search S1 (Every Built `pub enum` Not Deriving `Ord` and Why)

- **Error, refusal, and contract-violation types (47 `pub enum`s)** — carry runtime failure payloads, boxed opaque trait objects, or unconsumed move-only single-use wrappers; never set members or map keys:
  - `boundary-wrappers`: `SecretWrapperError`, `SingleUseWrapperError`, `IdempotencyPrimitiveError`.
  - `canonical-codec`: `CanonicalCodecError`, `EndianBoundaryError`, `CodecConformanceError`.
  - `protocol-products`: `DeploymentIdentityError`, `DeploymentIdentityConformanceError`, `PieceGeometryError`, `MerkleCommitmentError`, `KeyCommitmentError`, `KeyCommitmentConformanceError`, `SwarmLocatorsError`, `CredentialFormsError`, `CredentialFormsConformanceError`, `CapsuleAndKeyFormsError`, `CapsuleAndKeyFormsConformanceError`, `EnvelopeFormsError`, `EnvelopeFormsConformanceError`, `DeliveryStatementsError`, `DeliveryStatementsConformanceError`, `IntentAndVoucherFormsError`, `IntentVoucherConformanceError`, `CompatibilitySuiteError`, `CompatibilitySuiteConformanceError`.
  - `hash-to-scalar-capability`: `ScalarHashError`.
  - `pairing-capability`: `PairingCapabilityError`, `PairingConformanceError`.
  - `lattice-capability/ntt_ring`: `LatticeRingError`, `LatticeRingConformanceError`.
  - `clock-port`: `ClockDeclarationError`, `ClockRefusalDetail` (carries `SettlementOutcomeEnvelope` open payload bytes), `ClockErrorCause` (carries `Box<dyn Error + Send + Sync>`), `ClockCompositionRefusal`, `ClockContractViolation`, `ClockSubstituteError`, `ClockPortContractViolation`.
  - `entropy-port`: `EntropyDeclarationError`, `EntropyRefusalDetail` (carries `SettlementOutcomeEnvelope`), `EntropyErrorCause` (carries `Box<dyn Error + Send + Sync>`), `EntropyCompositionRefusal`, `EntropyProducerContractErrorReturn`, `EntropyConsumerContractErrorReturn`, `EntropyPortContractErrorReturn`, `EntropySubstituteError`, `EntropySubstituteMemberError`.
  - `adapter-entropy-os`: `OsEntropyConfigurationRefusal`, `OsEntropyDeclarationError`, `OsEntropyError`.
  - `envelope-port/declaration`: `EnvelopeDeclarationError`.
  - `kem-port/declaration`: `KemDeclarationError`.
- **Runtime payload, invocation, decoded view, and regression-sample carriers (49 `pub enum`s)** — open data sums carrying runtime byte buffers, secret/single-use wrappers, timestamps, borrowed references, or error snapshots rather than closed sets:
  - `boundary-wrappers`: `SettlementOutcomePayload` (carries `Vec<SettledOutputSlot>` open output bytes; `SingleUseMaterial` is `SingleUseMaterial` carrying `Vec<u8>` or `SecretWrapper`).
  - `canonical-codec`: `FieldValue` (carries `Vec<u8>`, `[u8; 20]`, `[u8; 32]`, `[u8; 64]`, `U256`).
  - `protocol-products`:
    - `deployment_identity`: `PrincipalIdView`, `EntitlementIdView`, `PaymentAssetIdView`, `DeploymentIdentityProductSample`.
    - `merkle_commitment`: `MerkleRootView`, `MerkleCustodyChallengeView`, `MerkleFormConformanceCaseSubject`.
    - `key_commitment`: `PqKeyCommitmentView`, `DidDocumentAnchorView`, `TlsProfileDescriptorView`, `KeyCommitmentProductSample`.
    - `swarm_locators`: `SwarmLocatorTargetView`, `SwarmLocatorPayloadView`, `SwarmLocatorsConformanceCaseSubject`.
    - `credential_forms`: `ParameterSetView`, `IssuanceSecretView`, `CredentialView`, `ReissueWitnessView`, `CredentialFormsProductSample`.
    - `capsule_and_key_forms`: `CapsuleView`, `CapsuleAndKeyFormsProductSample`.
    - `envelope_and_pop_forms`: `EnvelopePublicKeyView`, `EnvelopeSecretKeyView`, `PopStatementView`, `EnvelopeView`, `WrapCoinsView`, `EnvelopeFormsProductSample`.
    - `delivery_statements`: `DeliveryStatementView`, `DeliveryProofView`, `DeliveryStatementsProductSample`.
    - `intent_and_voucher_forms`: `SignedIntentView`, `ClaimVoucherView`, `IntentVoucherProductSample`.
    - `compatibility_suite`: `HashCardUpstreamAttestationView`, `HashCardAdvisoryBacklinkView`, `CompatibilityStatementView`, `CompatibilitySuiteProductSample`.
  - `hash-to-scalar-capability`: `EncodeDomainTaggedPayload<'a>` (borrowed runtime view over `&'a FieldFrameSchema` and `&'a FieldFrame`).
  - `clock-port`: `ClockRequestView`, `ClockTimestampView`, `ClockInvocationEnvelope` (fresh/resume runtime call payload).
  - `entropy-port`: `EntropyInvocationEnvelope` (fresh/resume runtime call payload), `EntropySubstituteRecordedOutcome` (per-call recorded snapshot carrying `EntropyDeclarationError` and `draw_sequence: u64`).

*(Note: All 22 `Copy` `pub enum`s returned by Search S2 are a strict subset of the 96 Search S1 exclusions above: 13 errors/refusals (`OsEntropyDeclarationError`, `OsEntropyError`, `SingleUseWrapperError`, `SecretWrapperError`, `ClockSubstituteError`, `IdempotencyPrimitiveError`, `ClockDeclarationError`, `EntropySubstituteError`, `EntropySubstituteMemberError`, `ClockCompositionRefusal`, `EntropyDeclarationError`, `PairingCapabilityError`, `EntropyCompositionRefusal`), 7 views (`ClockRequestView`, `ClockTimestampView`, `PrincipalIdView`, `EntitlementIdView`, `MerkleRootView`, `TlsProfileDescriptorView`, `HashCardAdvisoryBacklinkView`), 1 borrowed runtime payload (`EncodeDomainTaggedPayload<'a>`), and 1 error-bearing call snapshot (`EntropySubstituteRecordedOutcome`).)*

### 1.D Verified Exclusions in Module Documentation — All 40 Search S4 Matches (`mod.rs` Lines Reading `` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash` ``)

Every remaining match of Search S4 in `packages/**/mod.rs` names an excluded error/refusal type, runtime value/view/receipt/context/filter struct, or four-slot function parameter/payload/return struct (never a closed-set enum, form descriptor, or `BTreeSet`/`BTreeMap` element/key):

1. `boundary-wrappers/src/single_use_wrapper/mod.rs` (1): `SingleUseCommitReceipt` (runtime single-use commit outcome receipt struct).
2. `protocol-products/src/merkle_commitment/mod.rs` (1): `PlaintextRootCommitment` (runtime `[u8; 64]` root commitment value object).
3. `pairing-capability/src/pairing_trait/mod.rs` (1): `PairingCapabilityDeclaration` (validated capability declaration value struct; never a set member or map key).
4. `lattice-capability/src/mp12_trapdoor/mod.rs` (1): `SpectralRatioBound` (`gcd`-canonicalized rational numeric ceiling `(numerator: u64, denominator: u64)` value object).
5. `pairing-protocol-capability/src/elgamal_envelope/mod.rs` (3): `ElGamalPopContext` (runtime `[u8; 64]` registration transcript context), `ElGamalEnvelopeSuiteDeclaration` (validated capability declaration value struct), `SchnorrPopVerifiedOutput` (runtime `[u8; 32]` verified challenge output struct).
6. `pairing-protocol-capability/src/schnorr_prover/mod.rs` (2): `SchnorrStatementContext` (runtime `[u8; 64]` statement transcript context), `SchnorrProverSuiteDeclaration` (validated capability declaration value struct).
7. `entropy-port/src/acceptance/mod.rs` (3): `EntropyAcceptanceDeps`, `EntropyAcceptanceParams`, `EntropyAcceptancePayload` (four-slot acceptance signature structs), and `EntropyCompositionRefusal` (pre-run composition refusal error).
8. `entropy-port/src/call/mod.rs` (3): `EntropyContractParams`, `EntropyContractPayload`, `EntropyProducerContractSuccessReturn`, `EntropyConsumerContractSuccessReturn` (contract-runner parameter, payload, and summary return structs carrying runtime `u64` seeds, `usize` counts, and `StageIdempotencyKey`).
9. `entropy-port/src/port_substitute/mod.rs` (3): `EntropyPortSubstituteConstructorParams`, `EntropyPortContractParams`, `EntropyPortContractPayload`, `EntropyPortContractSuccessReturn` (substitute constructor and contract-runner parameter, payload, and summary return structs).
10. `at-rest-cipher-port/src/error/mod.rs` (1): `SampleAtRestMemberError` (test-support opaque member error struct).
11. `cipher-port/src/error/mod.rs` (2): `CipherErrorInvariantError` and `SampleCipherMemberError` (error types).
12. `cipher-port/src/acceptance/mod.rs` (1): `CipherCompositionRefusal` (composition refusal error).
13. `envelope-port/src/acceptance/mod.rs` (1): `EnvelopeCompositionRefusal` (composition refusal error).
14. `idempotency-store-port/src/declaration/mod.rs` (2): `InputFingerprintSlot` (runtime `(slot_index: u16, slot_form, KeyedDigest)` record entry) and `SagaStageProgressEntry` (runtime `(topological_index: u16, StageIdempotencyKey, ...)` progress record entry).
15. `idempotency-store-port/src/port/mod.rs` (4): `CustodyCommitConfirmation`, `RenewStageLeaseRequest`, `LapsedRecordFilter`, `PurgeExpiredRecordsRequest` (runtime port request, filter, and confirmation structs carrying `StageIdempotencyKey`, `FencingToken`, `KeyedDigest`, `MerkleRoot`, `u16`).
16. `signature-port/src/declaration/mod.rs` (1): `CompositeComponentKeyCommitments` (runtime `[u8; 64]` public-key commitment pair carried inside `VerifyingKeyView`).
17. `storage-port/src/acceptance/mod.rs` (1): `StorageCompositionRefusalReason` / `StorageCompositionRefusal` (composition refusal error types).
18. `transport-port/src/declaration/mod.rs` (1): `TransportExecutionContext` (runtime execution context carrying `StageIdempotencyKey`).
19. `chain-port/src/declaration/mod.rs` (1): `ChainBlockHash`, `ChainPqHeaderRoots`, `ChainHeaderCommitment`, `SettlementReference`, `ReferenceTierInspectionView` (runtime ledger block-hash, timestamp, and settlement-reference view structs).
20. `operator-escalation-port/src/declaration/mod.rs` (5): `ContentCommitmentAnchor`, `CustodiedMaterialSummary`, `EscalationReplayWitness`, `EscalationDiagnosticContext`, `CompensationStepSummary`, `OperatorEscalationReceiptView` (runtime diagnostic, protocol-anchor, replay-witness, and decoded receipt view structs carrying `MerkleRoot`, `StageIdempotencyKey`, `FencingToken`, `InputFingerprint`, `IntentNonce`, `VoucherNonce`, and `u64` timestamps).
21. `operator-escalation-port/src/acceptance/mod.rs` (1): `OperatorEscalationCompositionRefusal` (composition refusal error).
22. `seed-host-port/src/declaration/mod.rs` (1): `SeedHostCapacitySnapshot` (runtime byte and object-count capacity snapshot struct).

---

## 2. `ALL` Constants & `wire_code` Ordering Audit (4.2.2)

### 2.A `wire_code` / `tag` Ordering Mismatch Found & Resolution

- **`packages/protocol-products/src/key_commitment/interface.rs` & `identifiers_did_and_tls.rs` — `TlsKeyExchangeGroupIdentifier`**:
  - **Current state**: Variants and `ALL` are declared in descending `u16` IANA `NamedGroup` wire-code order: `[Self::SecP384r1MlKem1024, Self::X25519MlKem768]` where `SecP384r1MlKem1024.wire_code() == 0x11ED` (`4589`) and `X25519MlKem768.wire_code() == 0x11EC` (`4588`), so `ALL[0].wire_code() > ALL[1].wire_code()` and derived `Ord` would rank `0x11ED < 0x11EC`.
  - **Resolution**: Keep `wire_code` values (`0x11EC` and `0x11ED`) and `name` spellings unchanged (`closed-set-ordering.md`: wire codes are protocol-fixed and never renumbered). Reorder enum variant declarations on `TlsKeyExchangeGroupIdentifier` and `TlsKeyExchangeGroupIdentifier::ALL` to `[Self::X25519MlKem768, Self::SecP384r1MlKem1024]` (`0x11EC < 0x11ED`), and update `key_commitment/mod.rs` and `test_tls_profile.rs` accordingly.
- **All other `wire_code` / `tag` methods across the entire workspace**:
  - Verified strictly ascending in declaration and `ALL` order (`boundary-wrappers` `1..=N` `tag`s; `canonical-codec` `FieldKind` `1..=8`; all other `protocol-products` identifiers and `SignatureSchemeId` `0x0101, 0x0102, 0x0201, 0x0202, 0x0301, 0x0302, 0x0303, 0x0304`; `hash-to-scalar-capability` `1..=N`; `pairing-capability` `1..=N`; `lattice-capability/ntt_ring` `1..=N`; `clock-port` `1..=N`; `entropy-port` `1..=N`; `envelope-port/declaration` `1..=N`; `kem-port/declaration` `1..=N`; and all plan-only `mod.rs` specs `1..=N`).

### 2.B Parameterless Closed-Set Types Missing `pub const ALL: [Self; N]` in Built Code (Added in This Pass)

1. **`boundary-wrappers`**:
   - `secret_wrapper`: `SecretCustodyClass::ALL` (`[MemoryOnly, CustodyProtected]`, tags `1, 2`), `SecretMaterialKind::ALL` (16 variants in ascending tag order `1..=16`).
   - `single_use_wrapper`: `SingleUseScope::ALL` (3 variants, tags `1..=3`), `SingleUsePayloadKind::ALL` (2 variants, tags `1..=2`), `PublicSingleUseMaterialKind::ALL` (5 variants, tags `1..=5`), `SingleUseCommitMode::ALL` (3 variants, tags `1..=3`).
   - `idempotency_primitives`: `IdempotencyScopeKind::ALL` (5 variants, tags `1..=5`), `FencingTokenComparison::ALL` (3 variants, no wire code), `SettlementOutcomeRecordVersion::ALL` (1 variant, tag `1`), `SettlementOutcomeKind::ALL` (2 variants, tags `1..=2`), `OutputSlotCustodyMode::ALL` (4 variants, tags `1..=4`), `ObservedSettlementFactKind::ALL` (4 variants, tags `1..=4`).
2. **`pairing-capability`**:
   - `pairing_trait`: `PairingIdentifierDomain::ALL` (7, wire codes `1..=7`), `PairingCurveIdentifier::ALL` (2, wire codes `1..=2`), `PairingVerifierFormIdentifier::ALL` (2, wire codes `1..=2`), `TargetGroupEncodingIdentifier::ALL` (2, wire codes `1..=2`), `SourceGroupEncodingFormat::ALL` (2, wire codes `1..=2`), `PairingGroupIdentifier::ALL` (2, wire codes `1..=2`), `ScalarZeroPolicy::ALL` (2, wire codes `1..=2`), `IdentityPointPolicy::ALL` (2, wire codes `1..=2`). (`PairingConformanceCheck::ALL` already exists.)
3. **`clock-port`**:
   - `declaration`: `ClockIdentifier::ALL` (1, wire code `1`), `ClockOperationKind::ALL` (4, wire codes `1..=4`), `ClockAuthorityScope::ALL` (5, wire codes `1..=5`), `ClockEncodingVersion::ALL` (1, wire code `1`), `ClockFreshnessVerdict::ALL` (3, wire codes `1..=3`).
   - `error`: `ClockDisposition::ALL` (4), `ClockProductSlot::ALL` (2), `ClockRefusalKind::ALL` (6).
   - `port_substitute`: `ClockSubstituteFault::ALL` (4), `ClockFaultProbeMode::ALL` (2).
4. **`entropy-port`**:
   - `declaration`: `EntropySlotRelation::ALL` (1), `EntropyOutputInheritance::ALL` (1), `EntropyInnerSelections::ALL` (1), `EntropyEffectProfile::ALL` (1), `EntropyPostAdmissionFailureCapability::ALL` (1), `EntropyDeclarationOrigin::ALL` (1). (`EntropyIdentifier::ALL` already exists.)
   - `error`: `EntropyDisposition::ALL` (4), `EntropySlot::ALL` (2), `EntropyCauseKind::ALL` (2).
   - `port_substitute`: `EntropySubstituteFaultKind::ALL` (3), `EntropyPortDeterminismMode::ALL` (2), `EntropyPortFaultContractMode::ALL` (2).

*(All parameterless closed-set enums in `canonical-codec`, `protocol-products`, `hash-to-scalar-capability`, `lattice-capability/ntt_ring`, `adapter-entropy-os`, `envelope-port/declaration`, and `kem-port/declaration` already expose `pub const ALL: [Self; N]`.)*

### 2.C Plan-Only `mod.rs` Parameterless Closed-Set Types Missing `ALL` in Module Documentation

- `chain-forms-port/src/error/mod.rs`: document `ALL` on `ChainFormsPreEffectDisposition`.
- `idempotency-store-port/src/acceptance/mod.rs`: document `ALL` on `IdempotencyStoreStageContext`.
- `storage-port/src/acceptance/mod.rs`: document `ALL` on `StorageStageContext`.
- `filesystem-port/src/error/mod.rs`: document `ALL` on `FilesystemErrorConstructionReason`.
- `filesystem-port/src/acceptance/mod.rs`: document `ALL` on `FilesystemDagOrderPosture`.

---

## 3. Struct & Field Types Requiring `PartialOrd, Ord` (4.2.3)

### 3.A Built Code

- `canonical-codec/src/field_frame/interface.rs`:
  - `ByteLengthBounds` (`pub struct` carried inside `FieldDescriptor::Bytes(ByteLengthBounds)`) — add `PartialOrd, Ord`.
- `protocol-products/src/merkle_commitment/interface.rs`:
  - `MerkleVerificationSecretForm` (`pub struct` closed form descriptor with `pub const ALL: [Self; 4]`) — add `PartialOrd, Ord`.
- `entropy-port/src/declaration/interface.rs`:
  - `EntropyDrawBounds` (`pub struct` carried inside `EntropyRequestFormDescriptor`, `EntropyDrawFormDescriptor`, and `OsEntropySettings`) — add `PartialOrd, Ord`.
  - `EntropyHandleScope` (`pub struct` carried inside `OsEntropySettings`) — add `PartialOrd, Ord`.
  - `EntropyInputForms`, `EntropyOutputForms`, `EntropyPlanParams` (closed form/plan descriptor bundles over `EntropyRequestFormDescriptor` / `EntropyDrawFormDescriptor`) — add `PartialOrd, Ord`.
- `adapter-entropy-os/src/settings/interface.rs`:
  - `OsEntropySettings` (`pub struct` carried inside `OsEntropyDeclarationScope::AdmittedSettings { settings: OsEntropySettings }`) — add `PartialOrd, Ord`.
- `envelope-port/src/declaration/interface_bundles.rs` & `interface_declaration_and_error.rs`:
  - All 24 per-operation plan/input/output form bundle structs (`RecipientGenerateKeysPlanParams` through `PairwiseUnwrapOutputForms`) plus `EnvelopeStagePlanParams`, `EnvelopeInputForms`, `EnvelopeOutputForms` (enums wrapping them), `EnvelopeOutputSlotInheritance`, and `EnvelopeOperationSlotDeclaration` — add `PartialOrd, Ord`.
- `kem-port/src/declaration/interface.rs`:
  - `KemStagePlanParams` (enum of per-operation form descriptors) and `KemSlotInheritanceRule` (`pub struct` of closed slot/property identifiers) — add `PartialOrd, Ord`.

### 3.B Plan-Only `mod.rs` Specs

- `lattice-capability/src/discrete_gaussian/mod.rs`: `GaussianWidth` (carried inside `Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: GaussianWidth }`).
- `at-rest-cipher-port/src/declaration/mod.rs`: `AtRestCipherPlanParams`, `AtRestOutputInheritanceBinding`.
- `chain-forms-port/src/declaration/mod.rs`: `ChainFormsPlanParams`, `ChainFormsOutputInheritanceRule`, `ChainFormsOperationProfile`, `ChainFormsMemberDeclaration`.
- `cipher-port/src/declaration/mod.rs`: `CipherPlanParams`, `CipherOutputInheritanceRule`.
- `idempotency-store-port/src/declaration/mod.rs`: `LeaseDurationBounds`, `RetentionBounds`, `RetentionAndLeasePolicy`, `InputFingerprintSlotForm`, `SingleUseCustodySlotForm`, `ServiceDeduplicationForm`, `OutcomeOutputSlotDeclaration`, `IdempotencyOutcomeArmForm`, `IdempotencyOutcomeRecordForm` (all carried inside `IdempotencyStoreInputForm` / `IdempotencyStoreOutputForm`).
- `kdf-port/src/declaration/mod.rs`: `KdfStagePlanParams`, `KdfOutputInheritanceRule`.
- `proof-port/src/declaration/mod.rs`: `Lnp22QromSoundnessProfile`, `DeliveryProofIntervalSlotForms`, `DeliveryProofWitnessSlotExpectation`, `DeliveryProofWrapCoinsSlotExpectation`, `DeliveryProofAuthorSecretSlotExpectation`, `DeliveryProofCrossSlotConstraint`, `DeliveryProofCollaboratorExpectation`, `DeliveryProofStagePlanParams`, `DeliveryProofInputFormSet`, `DeliveryProofOutputInheritance`.
- `signature-port/src/declaration/mod.rs`: `SignatureByteWidthBounds`, `SignatureSlotInheritance`, `SignatureOutputFormInheritance`.
- `filesystem-port/src/declaration/mod.rs`: `AtomicWriteFormDescriptor`, `CompensableWiringDescriptor`, `FilesystemFinalityDeclaration`, `FilesystemInputSlotForms`, `FilesystemStagePlanParams`.
- `operator-escalation-port/src/declaration/mod.rs`: `EscalationOutputFieldInheritance`, `OperatorEscalationPlanParams`.

---

## 4. Collections of Closed-Set Members — Set vs Ordered Sequence Rulings (4.2.4)

### 4.A Built Code

1. **`canonical-codec/src/field_frame`**:
   - `FieldFrameSchema::descriptors: Vec<FieldDescriptor>` (`&[FieldDescriptor]`): **Ordered sequence**. Positional field-slot schema indexed `0..field_count` defining the wire layout of a `FieldFrame`; identical `FieldDescriptor` values **may repeat** across distinct positional field slots. State explicitly in `field_frame/mod.rs`.
2. **`protocol-products`**:
   - No unordered `Vec<ClosedSet>` fields exist on any struct in `protocol-products` (`DeploymentHashCardView` collections hold multi-field runtime product views such as `ParameterSetDigest` `[u8; 64]` digests and `SwarmLocatorProduct` runtime locator wrappers, not closed-set descriptors).
   - `CompatibilityStatementFormDescriptor::admitted_hash_to_scalars`, `admitted_target_group_encodings`, and `admitted_statement_versions` (`const fn -> &'static [...]` static lookup slices): **Ordered static constant slices** in strictly ascending closed-set order with **zero repeated elements** (`BTreeSet` cannot be returned from `const fn`).
3. **`clock-port`**:
   - `ClockDeclaration::accepted_request_forms` (plus `ClockDeclarationConstructorParams::accepted_request_forms` and `ClockDeclarationOverrides::accepted_request_forms`): **Unordered set** -> convert from `Vec<ClockRequestForm>` (`&[ClockRequestForm]`) to `BTreeSet<ClockRequestForm>` (`&BTreeSet<ClockRequestForm>`).
   - `ClockPortSubstituteConstructorParams::queued_faults: Vec<ClockSubstituteFault>` (and `VecDeque<ClockSubstituteFault>` in `ClockPortSubstitute`): **Ordered sequence**. FIFO one-shot fault-injection schedule consumed from front to back across successive `IClockPort::invoke` calls; identical `ClockSubstituteFault` variants **may repeat** at multiple positions. State order meaning and repeat rule explicitly in `clock-port/src/port_substitute/mod.rs`.
4. **`envelope-port/src/declaration`**:
   - `EnvelopeMemberDeclaration` (plus `EnvelopeMemberDeclarationConstructorParams` and `EnvelopeMemberDeclarationOverrides`) 8 unordered capability/form fields:
     - `accepted_seed_material_kinds`: **Unordered set** -> `BTreeSet<SecretMaterialKind>` (`&BTreeSet<SecretMaterialKind>`).
     - `accepted_credential_forms`: **Unordered set** -> `BTreeSet<CredentialForm>` (`&BTreeSet<CredentialForm>`).
     - `accepted_envelope_forms`: **Unordered set** -> `BTreeSet<EnvelopeProductFormDescriptor>` (`&BTreeSet<EnvelopeProductFormDescriptor>`).
     - `accepted_wrap_coins_forms`: **Unordered set** -> `BTreeSet<WrapCoinsFormDescriptor>` (`&BTreeSet<WrapCoinsFormDescriptor>`).
     - `accepted_wrap_commit_modes`: **Unordered set** -> `BTreeSet<SingleUseCommitMode>` (`&BTreeSet<SingleUseCommitMode>`).
     - `admitted_chain_forms`: **Unordered set** -> `BTreeSet<SuiteChainFormsIdentifier>` (`&BTreeSet<SuiteChainFormsIdentifier>`).
     - `admitted_suite_kdfs`: **Unordered set** -> `BTreeSet<SuiteKdfIdentifier>` (`&BTreeSet<SuiteKdfIdentifier>`).
     - `admitted_hash_to_scalars`: **Unordered set** -> `BTreeSet<SuiteHashToScalarIdentifier>` (`&BTreeSet<SuiteHashToScalarIdentifier>`).
   - `EnvelopeMemberDeclaration::operation_declarations: [EnvelopeOperationSlotDeclaration; 4]` (and `EnvelopeMemberDeclarationConstructorParams::operation_declarations: Vec<EnvelopeOperationSlotDeclaration>`): **Ordered sequence**. Fixed 4-slot per-operation table indexed in canonical `EnvelopeOperationKind::ALL` order (`[GenerateKeys, VerifyPop, Wrap, Unwrap]`) where each `EnvelopeOperationKind` appears once (**elements do not repeat**). State explicitly in `envelope-port/src/declaration/mod.rs`.
   - `EnvelopeIdentifier` `const fn` static tables (`&'static [...]`) and `EnvelopeOperationSlotDeclaration` `&'static [...]` slot/relation/inheritance tables: **Ordered static constant slices** in canonical ascending `Ord` order with **zero repeated elements** (required for `const fn` projection). State explicitly in `envelope-port/src/declaration/mod.rs`.
5. **`kem-port/src/declaration`**:
   - `KemMemberDeclaration::admitted_credential_forms` (plus `KemMemberDeclarationConstructorParams`, `KemMemberDeclarationOverrides`, and `KemDeclarationError::AdmittedCredentialFormsMismatch { expected, actual }`): **Unordered set** -> convert from `Vec<CredentialForm>` (`&[CredentialForm]`) to `BTreeSet<CredentialForm>` (`&BTreeSet<CredentialForm>`).
   - `KemIdentifier` and `KemOperationKind` `const fn -> &'static [...]` static tables (`supported_scopes`, `admitted_credential_forms`, `required_input_slots`, `single_use_consumed_slots`, `emitted_output_slots`, `single_use_emitted_output_slots`, `cross_slot_relations`, `output_inheritance_rules`): **Ordered static constant slices** in strictly ascending closed-set order with **zero repeated elements** (`const fn` tables). State explicitly in `kem-port/src/declaration/mod.rs`.

### 4.B Plan-Only `mod.rs` Specs

- **`at-rest-cipher-port/src/declaration/mod.rs`**:
  - `AtRestCipherDeclaration`: convert `accepted_context_forms`, `accepted_plaintext_targets`, and `declared_inner_dependencies` (and constructor params) from deduplicated `Vec`s to `BTreeSet<AtRestContextFormDescriptor>`, `BTreeSet<AtRestPlaintextTargetForm>`, and `BTreeSet<AtRestCipherInnerDependency>`.
- **`chain-forms-port/src/declaration/mod.rs` & `error/mod.rs`**:
  - `ChainFormsOperationProfile` & `ChainFormsMemberDeclaration`: static `&'static [...]` tables on `Copy` `const` profiles — document strictly ascending closed-set order with zero repeats (or `BTreeSet` on non-`const` sets).
  - `ChainFormsFailureClassification::PreEffectRecovered::unconsumed_inputs: Vec<ChainFormsSingleUseInput>`: runtime move-only `!Ord` single-use wrapper recovery list (not a closed-set collection; preserves slot extraction order without duplicates).
- **`cipher-port/src/declaration/mod.rs`**:
  - `CipherMemberDeclaration` (and constructor params): convert accepted slot-form, cross-slot relation, and output-inheritance collections (`accepted_piece_geometry_forms`, `accepted_iv_forms`, `accepted_key_slot_forms`, `accepted_encrypt_slice_forms`, `accepted_decrypt_slice_forms`, `cross_slot_relations`, `output_inheritance_rules`) to `BTreeSet<...>` on `Clone` `CipherMemberDeclaration` returned by `CipherIdentifier::declaration(self) -> CipherMemberDeclaration`.
- **`discovery-port/src/declaration/mod.rs`**:
  - `DiscoveryDeclaration` (and `DiscoveryDeclarationParams`): convert all 6 capability `Vec`s (`accepted_locator_codecs`, `accepted_locator_kinds`, `accepted_locator_scopes`, `emitted_source_kinds`, `emitted_transport_protocols`, `emitted_address_families`) to `BTreeSet<...>`.
- **`hashing-port/src/declaration/mod.rs`**:
  - `HashingMemberDeclaration` (and constructor params): convert `accepted_object_roles`, `accepted_disclosure_modes`, `accepted_codec_kinds`, `accepted_byte_input_roles`, `accepted_customization_modes`, `cross_slot_relations`, and `inner_selections` to `BTreeSet<...>`, and convert `HashingOutputForm::inherited_properties(&self)` from `Vec<HashingFormInheritanceRule>` to `BTreeSet<HashingFormInheritanceRule>`.
- **`idempotency-store-port/src/declaration/mod.rs` & `acceptance/mod.rs`**:
  - `IdempotencyStorePlanParams`: convert `admitted_tables` and `admitted_operations` from `Vec` to `BTreeSet<IdempotencyRecordTableKind>` and `BTreeSet<IdempotencyStoreOperationKind>`.
  - `IdempotencyStoreDeclaration`: convert `supported_tables`, `supported_operations`, and `supported_record_versions` from `Vec` to `BTreeSet<IdempotencyRecordTableKind>`, `BTreeSet<IdempotencyStoreOperationKind>`, and `BTreeSet<SettlementOutcomeRecordVersion>`.
  - `IdempotencyOutcomeArmForm::OutputProducts { output_slots: Vec<OutcomeOutputSlotDeclaration> }`: **Ordered sequence** indexed by strictly ascending `slot_index` (unique per slot index; descriptors may repeat across distinct `slot_index` positions). State explicitly in `declaration/mod.rs`.
  - `IdempotencyStoreOperationSlotForms` (`fingerprint_slot_forms: Vec<InputFingerprintSlotForm>`, `single_use_custody_slot_forms: Vec<SingleUseCustodySlotForm>` in `acceptance/mod.rs`): **Ordered sequences** indexed positionally by `0..slot_count` input/custody slot position where identical slot-form descriptors **may repeat** across distinct positional slots; convert `IdempotencyStoreAcceptedForms::inherited_output_bindings` to `BTreeSet<IdempotencyStoreOutputInheritanceBinding>`. State explicitly in `acceptance/mod.rs`.
- **`kdf-port/src/declaration/mod.rs`**:
  - `KdfMemberDeclaration` (and constructor params): convert all 6 capability collections (`supported_operations`, `accepted_context_forms`, `accepted_primary_input_forms`, `accepted_secondary_combiner_forms`, `emitted_derived_key_forms`, `slot_relations`, plus empty `inner_selections: BTreeSet<KdfInnerSelection>`) to `BTreeSet<...>`, and `KdfOutputInheritanceRule` set to `BTreeSet<KdfOutputInheritanceRule>`.
- **`proof-port/src/declaration/mod.rs`**:
  - `DeliveryProofMemberDeclaration` (and params): convert all admitted form sets (`admitted_verifier_forms`, `admitted_credential_forms`, `admitted_parameter_set_forms`, `admitted_statement_forms`, `admitted_proof_forms`, `admitted_mint_witness_forms`, `admitted_transfer_witness_forms`, `admitted_wrap_coins_forms`, `admitted_chain_forms`, `admitted_principal_forms`, `admitted_entitlement_forms`) to `BTreeSet<...>`.
  - `DeliveryProofSlotProfile`: convert `cross_slot_constraints`, `collaborator_expectations`, and `output_inheritance` from `Vec<...>` to `BTreeSet<...>`.
- **`signature-port/src/declaration/mod.rs`**:
  - `SignatureMemberDeclaration` (and params): convert `accepted_signing_key_forms`, `accepted_verifying_key_forms`, `accepted_message_forms`, `accepted_signature_forms`, and `slot_relations` to `BTreeSet<...>`.
  - `SignatureOutputFormInheritance`: convert `inherited_Bindings` / slot-inheritance collection to `BTreeSet<SignatureSlotInheritance>` (or fixed `&'static [SignatureSlotInheritance]` in ascending `Ord` order with zero repeats).
- **`storage-port/src/declaration/mod.rs`**:
  - `StorageDeclaration` (and params): convert `scoped_store_roots`, `accepted_table_schemas`, `accepted_transaction_forms`, `accepted_checkpoint_forms`, and `cross_slot_relations` from `Vec<...>` to `BTreeSet<...>`.
  - `StorageCheckpointRequestView::table_schemas`: convert from `Vec<StorageTableSchemaForm>` to `BTreeSet<StorageTableSchemaForm>`.
  - `StorageTransactionRequestView::operations: Vec<StorageTableOperationView>` (runtime transaction execution sequence where operations execute in positional order and operation kinds may repeat) and `StorageTransactionResponseView::SnapshotRecords { records: Vec<StorageKeyedRecordEntryView> }` (ordered by ascending `canonical_sort_bytes()`, keys do not repeat): runtime payload views, documented explicitly.
- **`transport-port/src/declaration/mod.rs`**:
  - `TransportHolderScope` (and params): convert `admitted_operations`, `admitted_object_roles`, `admitted_locator_forms`, and `admitted_commitment_schemes` to `BTreeSet<...>`.
  - `TransportDeclaration` (and params): convert `accepted_locator_forms`, `accepted_commitment_schemes`, `accepted_piece_geometry_forms`, and `declared_inner_families` to `BTreeSet<...>`.
- **`chain-port/src/declaration/mod.rs`**:
  - `ChainAccessScope`: convert `allowed_operations` from `Vec<ChainOperation>` to `BTreeSet<ChainOperation>`.
  - `BaseServiceCapabilities` & `ChainPqServiceCapabilities`: convert `admitted_content_terms_forms`, `admitted_verifier_forms`, and `admitted_payment_asset_forms` from `Vec<...>` to `BTreeSet<...>`.
  - `ChainMemberDeclaration`: convert `admitted_archive_envelope_forms` from `Vec<EnvelopeProductFormDescriptor>` to `BTreeSet<EnvelopeProductFormDescriptor>`. (Keep `operation_declarations: &'static [ChainOperationSlotDeclaration]` as a fixed 13-element table ordered by `ChainOperation::ALL` with zero repeats, stated explicitly.)
- **`filesystem-port/src/declaration/mod.rs`**:
  - `FilesystemDeclaration` (and `FilesystemDeclarationParams`): convert `admitted_operations`, `admitted_path_forms`, `admitted_permission_forms`, `admitted_atomic_write_forms`, `admitted_single_use_forms`, and `admitted_finality_declarations` to `BTreeSet<...>`.
- **`operator-escalation-port/src/declaration/mod.rs`**:
  - `OperatorEscalationMemberDeclaration` (and `OperatorEscalationMemberDeclarationParams`): convert `accepted_incident_alert_forms` from `Vec<OperatorEscalationAlertFormDescriptor>` to `BTreeSet<OperatorEscalationAlertFormDescriptor>`.
  - `HostCompensationAlertView::compensation_steps` & `ProtocolCompensationAlertView::compensation_steps` (`Vec<CompensationStepSummary>`): runtime reverse-topological compensation trail where steps are ordered chronologically in reverse-topological execution order (unique per compensation `step_key`). State explicitly in `declaration/mod.rs`.
- **`seed-host-port/src/declaration/mod.rs`**:
  - `SeedHostAuthorityScope`, `SeedHostFinalityDeclaration`, and `SeedHostDeclaration` capability sets **already use `BTreeSet<...>`** (triggering case for P15!). Convert `SeedHostOutputForm::inherited_slots` from `Vec<SeedHostSlotInheritance>` to `BTreeSet<SeedHostSlotInheritance>`.

---

## 5. Unreachable Duplicate/Order-Refusal Branches, Errors, Tags, Tests, and Mocks Removed (4.2.5)

### 5.A Built Code

1. **`clock-port/src/declaration`**:
   - Remove `ClockDeclarationError::NonAscendingOrDuplicateAcceptedForms` from `interface_error.rs` and `error_impl.rs`.
   - Remove duplicate/non-ascending check in `ClockDeclaration::try_new` (`bounds_and_declaration.rs`).
   - Remove `BRANCH-DECLARATION-NON-ASCENDING-OR-DUPLICATE-FORMS` from `clock-port/src/declaration/mod.rs`, version `BRANCH-DECLARATION-VALID` -> `BRANCH-DECLARATION-VALID@v2` (and `XA-06@v2`, `XA-10@v2` if requirement obligation wording changes; `BRANCH-DECLARATION-VALID@v2` now admits any non-empty `BTreeSet<ClockRequestForm>` whose forms are permitted by `granted_authority_scope` and whose bounds validate), update `Covers:` header in `test_forms_and_declaration.rs`, and delete the unreachable non-ascending/duplicate unit test and error-display assertion in `test_forms_and_declaration.rs` & `test_generators_and_errors.rs`.
2. **`kem-port/src/declaration`**:
   - In `test_member_declaration.rs` (`kem_member_declaration_try_new_refuses_mismatched_admitted_credential_forms`), remove the `"reversed-order"` `Vec` fixture (unrepresentable once `admitted_credential_forms` is `BTreeSet<CredentialForm>`) while retaining empty and wrong-member `BTreeSet` mismatch assertions, and update `kem-port/src/declaration/mod.rs` wording from `"ordered admitted_credential_forms"` to `"admitted_credential_forms set"`.

### 5.B Plan-Only `mod.rs` Specs

1. **`at-rest-cipher-port/src/declaration/mod.rs`**:
   - Remove `DuplicateAcceptedContextForm`, `DuplicateAcceptedPlaintextTarget`, and `DuplicateDeclaredInnerDependency` from `AtRestCipherDeclarationError` and their duplicate-refusal branch conditions.
2. **`discovery-port/src/declaration/mod.rs`**:
   - Remove `DuplicateAcceptedCodec`, `DuplicateAcceptedLocatorKind`, `DuplicateAcceptedLocatorScope`, `DuplicateEmittedSourceKind`, `DuplicateEmittedTransportProtocol`, and `DuplicateEmittedAddressFamily` from `DiscoveryDeclarationError` and `BRANCH-DECLARATION-DUPLICATE-CAPABILITY-ENTRY`.
3. **`hashing-port/src/declaration/mod.rs`**:
   - Replace `InvalidMemberDeclarationSlice { field: HashingDeclarationSliceField }` / `BRANCH-MEMBER-DECLARATION-INVALID-SLICE` (empty-or-duplicate check) with `EmptyMemberDeclarationSet { field: HashingDeclarationSetField }` / `BRANCH-MEMBER-DECLARATION-EMPTY-SET` (empty-set check alone; duplicates unrepresentable).
4. **`idempotency-store-port/src/declaration/mod.rs`**:
   - Remove `IdempotencyStoreDeclarationError::NonCanonicalIdentifierOrdering` and update `BRANCH-PLAN-PARAMS-EMPTY-OR-UNORDERED-SETS` -> `BRANCH-PLAN-PARAMS-EMPTY-ADMITTED-SET` and `BRANCH-DECLARATION-EMPTY-OR-UNORDERED-CAPABILITY-SETS` -> `BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS`.
5. **`kdf-port/src/declaration/mod.rs`**:
   - Remove `KdfDeclarationError::DuplicateDeclarationEntry` and `BRANCH-DECLARATION-DUPLICATE-CAPABILITY`.
6. **`storage-port/src/declaration/mod.rs`**:
   - Remove duplicate/non-ascending `wire_code()` ordering conditions on `StorageDeclaration` sets and `StorageCheckpointRequestView::table_schemas` (retaining non-empty, count-ceiling, and version/root consistency checks).
7. **`transport-port/src/declaration/mod.rs`**:
   - Remove `TransportDeclarationError::DuplicateDeclaredCapabilityEntry` and duplicate-entry conditions in `TransportHolderScope::try_new` and `TransportDeclaration::try_new`.
8. **`chain-port/src/declaration/mod.rs`**:
   - Remove duplicate-entry conditions on `ChainAccessScope::allowed_operations`, `BaseServiceCapabilities` / `ChainPqServiceCapabilities` (`admitted_content_terms_forms`, `admitted_verifier_forms`, `admitted_payment_asset_forms`), and `ChainMemberDeclaration::admitted_archive_envelope_forms`.
9. **`filesystem-port/src/declaration/mod.rs` & `acceptance/mod.rs`**:
   - Remove `DuplicateAdmittedOperation`, `DuplicateAdmittedPathForm`, `DuplicateAdmittedPermissionForm`, `DuplicateAdmittedAtomicWriteForm`, `DuplicateAdmittedSingleUseForm`, and `DuplicateAdmittedFinalityDeclaration` from `FilesystemDeclarationError` and their duplicate conditions in `FilesystemDeclaration::try_new`; update `"slice"` wording to `"set"` in `filesystem-port/src/acceptance/mod.rs`.
10. **`operator-escalation-port/src/declaration/mod.rs`**:
    - Remove `OperatorEscalationDeclarationError::DuplicateAcceptedAlertForm` and `BRANCH-DECLARATION-TRY-NEW-DUPLICATE-ACCEPTED-FORM`; update `OperatorEscalationAlertFormDescriptor::ALL.to_vec()` to `BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)` in `BRANCH-CANONICAL-DECLARATION-PARAMS-IPC`.

---

## 6. Dependents & Cross-Package Impact (4.2.6)

- **`boundary-wrappers`** (`PartialOrd, Ord` + `ALL` added):
  - Consumed by `protocol-products`, `lattice-capability`, `pairing-capability`, `clock-port`, `entropy-port`, `adapter-entropy-os`, `envelope-port`, `kem-port`, and plan-only ports (`seed-host-port/declaration` uses `BTreeSet<SingleUseFormDescriptor>` — P15). Purely additive trait implementations and constants; zero breaking signature changes.
- **`canonical-codec`** (`PartialOrd, Ord` added on `ByteLengthBounds`, `FieldKind`, `FieldDescriptor`, conformance checks):
  - Consumed by `protocol-products`, `hash-to-scalar-capability`, `pairing-capability`, `lattice-capability`. Purely additive; zero breaking signature changes.
- **`protocol-products`**:
  - `PartialOrd, Ord` added across all 11 folders: unblocks `BTreeSet<CommitmentSchemeId>`, `BTreeSet<MerkleCodecKind>`, `BTreeSet<SwarmCodecKind>`, `BTreeSet<SwarmLocatorKind>` (`seed-host-port/declaration` P15), `BTreeSet<CredentialForm>` (`kem-port/declaration`, `envelope-port/declaration`), `BTreeSet<EnvelopeProductFormDescriptor>`, `BTreeSet<WrapCoinsFormDescriptor>`, `BTreeSet<SuiteChainFormsIdentifier>`, `BTreeSet<SuiteKdfIdentifier>`, `BTreeSet<SuiteHashToScalarIdentifier>` (`envelope-port/declaration`), and all plan-only port declarations.
  - `TlsKeyExchangeGroupIdentifier` variant & `ALL` reorder (`[X25519MlKem768, SecP384r1MlKem1024]`):
    - In-package callers inspected across all 14 files in `protocol-products/src/key_commitment/`: `interface.rs`, `identifiers_did_and_tls.rs`, `products_tls.rs`, `mock_did_and_tls.rs`, `mock_proptest.rs`, `mock_conformance_fixtures.rs`, `mock_malformed_did_and_tls.rs`, `test_tls_profile.rs`, `mod.rs`. No external built package indexes `TlsKeyExchangeGroupIdentifier::ALL` by position.
- **`clock-port`** (`ClockDeclaration::accepted_request_forms` `Vec<ClockRequestForm>` -> `BTreeSet<ClockRequestForm>`, `&BTreeSet<ClockRequestForm>`):
  - Zero external workspace packages currently depend on `clock-port` in built code (`chain-port` is plan-only).
  - Internal callers across `clock-port/src/{declaration,acceptance,port,call,port_substitute}/` (30 files):
    - `.accepted_request_forms().contains(...)` and `for form in declaration.accepted_request_forms()` continue to work unchanged on `&BTreeSet<ClockRequestForm>`.
    - `clock-port/src/port_substitute/port_contract.rs:247`: change `.accepted_request_forms().to_vec()` to `.accepted_request_forms().iter().copied().collect::<Vec<_>>()`.
    - `ClockDeclarationOverrides { accepted_request_forms: Some(vec![...]) }` in `clock-port/src/{declaration,acceptance,port,call,port_substitute}/`: update `vec![...]` to `BTreeSet::from([...])`.
- **`entropy-port`** -> **`adapter-entropy-os`**:
  - Adding `PartialOrd, Ord` to `EntropyDrawBounds` and `EntropyHandleScope` in `entropy-port/declaration` directly enables `#[derive(..., PartialOrd, Ord)]` on `OsEntropySettings` in `adapter-entropy-os/settings` and `OsEntropyDeclarationScope` in `adapter-entropy-os/declaration`. Zero breaking signature changes.
- **`envelope-port/src/declaration`** (8 `Vec` fields -> `BTreeSet`, accessors `&BTreeSet<...>`):
  - `chain-port` depends on `envelope-port`, and `chain-port` is 100% plan-only (`src/*/mod.rs` comments only).
  - Within `envelope-port`: `acceptance`, `error`, `port`, `call` are plan-only (`acceptance/mod.rs` calls `.contains(...)`, which works identically on `&BTreeSet<T>`). Update all builders and unit tests inside `envelope-port/src/declaration/` (`interface_declaration_and_error.rs`, `declaration_validation.rs`, `member_projections.rs`, `mock_declarations.rs`, `test_member_and_declaration.rs`, `test_declaration_slot_and_effect_errors.rs`, `mod.rs`).
- **`kem-port/src/declaration`** (`admitted_credential_forms` `Vec<CredentialForm>` -> `BTreeSet<CredentialForm>`, `&BTreeSet<CredentialForm>`):
  - `concrete-kem-c12-mp-cat5` depends on `kem-port` and is 100% plan-only stubs.
  - Within `kem-port`: `acceptance`, `error`, `port`, `call` are plan-only (`acceptance/mod.rs` calls `admits_credential_form` / `.contains(...)`). Update `interface.rs`, `member_declaration.rs`, `mock.rs`, `test_member_identifier.rs`, `test_member_declaration.rs`, and `mod.rs`.

---

## 7. Planning & Research Document Audit (4.2.7 & 4.6)

Reviewed in full across `docs/planning/` (`concept.md`, preserved `business-case*.md`, `feature-spec.md`, `features/private-projects.md`, `success-metrics.md`, `technical-approach.md`, `non-functional-requirements.md`, `risk-register.md`, `technical-feasibility.md`, `product-requirements.md`, `system-architecture.md`, `tech-stack.md`, `technical-requirements.md`, `master-plan.md`, `milestones.md`, `dependency-map.md`, `dependency-map/README.md`, and all 10 `dependency-map/*.md` subgroup files) and cited `docs/research/` files (`cryptography.md`, `post-quantum-transition.md`, `PQ Rederivation Summary Conclusion.md`, `blockchain.md`, `license_model.md`, `MVP Scope.md`, `MVP Application Requirements.md`, `MVP Execution Trace.md`, `network-deferred-requirements.md`, `application-deferred-requirements.md`):

### 7.A Planning Documents Requiring Alignment Edits (`planning-document: closed-set ordering consistency`)

1. **`docs/planning/tech-stack.md`**:
   - **Line 15 (`Frontend Stack`)**: Currently states `They enforce zero any/as/as const/inline unions...`, contradicting `closed-set-ordering.md` and `strict-typing.md` (which require `export const MY_IDENTIFIERS = [...] as const` ordered closed-set member tuples in TypeScript). Update to qualify `as const` as permitted solely on ordered closed-set member tuples (`[closed-set-ordering.md](../agents/standards/code/types/closed-set-ordering.md)`).
   - **Line 125 (`Security Tooling` table, row `TypeScript strict typing & intact two-arm errors`)**: Currently states `TypeScript forbids any, as, as const, inline unions...`. Update with the same `closed-set-ordering.md` ordered closed-set member tuple qualification.
2. **`docs/planning/technical-approach.md`**:
   - **Line 58 (`Adapter composition` -> `Cohesive ports, boundary products, and concrete-independent errors`)**: Currently summarizes family member identifiers as `(fn name(self) -> &'static str in Rust; string-literal union in TypeScript; [identifiers.md](...))`. Expand concisely to reflect canonical closed-set ordering (`Ord` + ascending-`wire_code` `ALL` in Rust; `as const` ordered member tuple deriving the string-literal union in TypeScript; `BTreeSet`/`BTreeMap` ordered sets and maps; `[closed-set-ordering.md](../agents/standards/code/types/closed-set-ordering.md)`).
3. **`docs/planning/non-functional-requirements.md`**:
   - **Line 129 (`*(NF-M07 cont.)*` — `Strict typing, closed-set totality, & explicit integer overflow`)**: Add canonical closed-set total ordering (`PartialOrd`/`Ord` with ascending-`wire_code` `ALL` in Rust; `as const` ordered member tuple in TypeScript) and ordered `BTreeSet`/`BTreeMap` set/map representation, linking `[closed-set-ordering.md](../agents/standards/code/types/closed-set-ordering.md)`.

### 7.B Confirmed-Consistent Passages (Zero Edits Needed)

- `docs/planning/dependency-map/cryptographic-and-process-concretes.md` line 110 (`adapter-operator-escalation-ipc`: `"key-deduplicated resumable incident records"`): refers to `StageIdempotencyKey` deduplication of persisted incident records across retries (`EscalationCrashRepetition::KeyDeduplicated`), not a `Vec` of closed-set members.
- `docs/planning/dependency-map/ledger-and-swarm-ports.md` line 65 (`discovery-port/admit_peers`: `"first-arrival deduplication helper"`): refers to streaming deduplication of open runtime network socket endpoints (`CandidatePeerProduct`) where first-arrival priority is part of the runtime behavior, not a closed-set collection.
- `docs/planning/feature-spec.md` line 287 (`"union and deduplicate through the family's aggregation"`): refers to `discovery-port/aggregate` unioning runtime candidate peers across concurrent discovery adapters.
- Prose mentions of `` `0x11ED`/`0x11EC` `` across `docs/planning/*` and `docs/research/*`: state primary Category 5 hybrid group (`SecP384r1MLKEM1024`, `0x11ED`) versus Category 3 TLS compatibility floor (`X25519MLKEM768`, `0x11EC`), never enum variant declaration order.

---

## 8. Proof Outputs (P1–P15)

### Search Outputs (S1–S4)

- **S1** (`#\[derive\((?:[^)O]|O[^r]|Or[^d])*\)\]\s*\n\s*pub enum \w+` across `packages/**/*.rs`):
  - Returned `96` `pub enum`s (`192` two-line matches across `56` files). Every single hit is an excluded error/refusal/contract-violation enum (`47`) or an excluded runtime payload/view/invocation/regression-sample carrier (`49`), each named with its reason in Section 1.C above. Zero closed-set types remain in S1.
- **S2** (`#\[derive\((?:[^)O]|O[^r]|Or[^d])*\bCopy\b(?:[^)O]|O[^r]|Or[^d])*\)\]\s*\n\s*pub enum \w+` across `packages/**/*.rs`):
  - Reduced from the pre-pass baseline of `207` down to `22` (`44` two-line matches across `18` files): `13` `Copy` errors/refusals, `7` `Copy` decoded views, `1` borrowed runtime payload (`EncodeDomainTaggedPayload<'a>`), and `1` error-bearing runtime call snapshot (`EntropySubstituteRecordedOutcome`). All `185` in-scope `Copy` closed-set enums (plus `37` pre-existing `Ord` closed-set enums = `222` total `Copy` closed-set enums in built code, plus non-`Copy` closed-set/set-member types) now derive `PartialOrd, Ord`.
- **S3** (`Vec<[A-Z]\w*(Form|Kind|Identifier|Mode|Id|FormDescriptor)>` across `packages/**/*.rs`):
  - Reduced from the pre-pass baseline of `67 in 25 files` down to `25` matches across `16` files:
    - `idempotency-store-port/src/acceptance/mod.rs` (`4` matches): positional `0..slot_count` `Vec<InputFingerprintSlotForm>` and `Vec<SingleUseCustodySlotForm>` sequences with explicit positional order and repeat rule stated in `acceptance/mod.rs`.
    - `filesystem-port/src/error/mod.rs` (`1` match): `Vec<SingleUseDeploymentId>` move-only `!Clone` runtime single-use token recovery vector (not a closed set).
    - `entropy-port/src/call/mod.rs` (`1` match): illustrative doctest snippet collecting `BTreeMap` keys (`self.members.keys().copied().collect()`).
    - `19` local transient test/generator helper bindings in `test*.rs`, `mock_*.rs`, and `port_contract*.rs` (asserting `BTreeSet` iteration order, `FieldFrame` positional `FieldKind` projections, `proptest` candidate pools, or `CompatibilitySuiteId` `[u8; 64]` product samples). Zero struct fields or unordered sets of closed-set members remain as `Vec` anywhere in production code or module documentation.
- **S4** (`` \(`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash` `` across `packages/**/*mod.rs`):
  - Reduced from the pre-pass baseline of `182 in 68 files` down to `40` matches across `22` files, every one of which is an excluded error/refusal, runtime receipt/view/context/filter struct, or four-slot parameter/payload/return struct listed in Section 1.D above.

### Proofs P1–P15

- **P1 — The rule is linked: PASS.**
  - `docs/agents/standards/code/types.md` links `types/closed-set-ordering.md` in `Members` and enforces derived total order and ordered sets in `Precedence`.
  - `docs/agents/index.md` `Standards topics` `types` entry states `exhaustive matches over closed sets, closed-set ordering and ordered sets, explicit integer overflow`.
  - `docs/agents/standards/best-practices/correctness/illegal-states-are-unrepresentable.md` links `[types](../../code/types/closed-set-ordering.md)` under `Realized by`.
  - `docs/agents/standards/code/types/identifiers.md`, `docs/agents/standards/code/types/strict-typing.md`, `docs/agents/standards/families/construction-and-wiring.md`, and `docs/agents/standards/code/errors-and-returns/family-errors.md` are aligned (`63f27800`); zero files under `docs/agents/`, `docs/templates/`, or harness entry folders contradict `closed-set-ordering.md`.
- **P2 — Every closed-set enum in code derives `Ord`: PASS.**
  - Search S1 returns only the `96` excluded error/refusal/view/payload/sample enums catalogued in Section 1.C; Search S2 returns only the `22` excluded `Copy` enums.
- **P3 — Every set member and map key derives `Ord`: PASS.**
  - Every `BTreeSet<T>` and `BTreeMap<K, V>` element/key type across all `228` `BTreeSet`/`BTreeMap` occurrences in `78` workspace `.rs` files (built code and plan-only `mod.rs` specifications) derives `PartialOrd, Ord`, and every package compiles cleanly.
- **P4 — Module documentation states the derive set: PASS.**
  - Search S4 returns only the `40` excluded types across `22` `mod.rs` files catalogued in Section 1.D.
- **P5 — `ALL` exists and agrees with `wire_code`: PASS.**
  - Added `36` missing `pub const ALL: [Self; N]` constants across `boundary-wrappers` (`12`), `pairing-capability` (`8`), `clock-port` (`10`), and `entropy-port` (`6`), documented `5` missing `ALL` arrays in plan-only `mod.rs` files, and reordered `TlsKeyExchangeGroupIdentifier` variants and `ALL` in `protocol-products/src/key_commitment` to `[X25519MlKem768 (0x11EC), SecP384r1MlKem1024 (0x11ED)]` without altering wire codes. Every parameterless closed-set type's `ALL` slice is strictly ascending under both `Ord` and `wire_code`/`tag`.
- **P6 — Ordering is tested: PASS.**
  - All `28` built folders owning closed-set types declare `BRANCH-CLOSED-SET-ORDER` in `mod.rs` and prove it via passing `Covers: ..., BRANCH-CLOSED-SET-ORDER` unit tests with full five-field contract headers (`Covers`, `Contract`, `Arrange`, `Act`, `Assert`) and inline markers; all `36` plan-only folders owning closed-set types declare `BRANCH-CLOSED-SET-ORDER` in `mod.rs` (`92` `.rs` files total).
- **P7 — No hash collection of members: PASS.**
  - `grep` for `Hash(Set|Map)<` across `packages/**/*.rs` returns **0 matches** (even test-only `HashSet` usages in `protocol-products`, `entropy-port`, `adapter-entropy-os`, and `kem-port` were converted to `BTreeSet`).
- **P8 — Every `Vec` of members is an ordered list: PASS.**
  - Every `Vec<T>`, slice, or array of closed-set members retained in built code or module documentation (`FieldFrameSchema::descriptors`, `ClockPortSubstituteConstructorParams::queued_faults`, `EnvelopeMemberDeclaration::operation_declarations`, `const fn -> &'static [...]` static projection tables, `IdempotencyOutcomeArmForm::OutputProducts::output_slots`, `IdempotencyStoreOperationSlotForms` positional slot vectors, `ChainMemberDeclaration::operation_declarations`) states its positional/chronological order meaning and whether elements may repeat, as recorded in Section 4.
- **P9 — Each package checks clean: PASS.**
  - For all `27` edited packages in topological order, `cargo fmt --check -p <pkg>`, `cargo check -p <pkg> --all-targets --all-features 2>&1 | Tee-Object check.log`, `cargo clippy -p <pkg> --all-targets --all-features -- -D warnings` (adding `-A dead_code` CLI flag solely on packages still holding plan-only folders, never on fully built packages and never via source attributes) `2>&1 | Tee-Object lint.log`, `cargo doc -p <pkg> --no-deps --document-private-items`, and `cargo test -p <pkg> --all-features 2>&1 | Tee-Object test.log` all passed with exit code `0`, zero warnings, zero files `>= 600` lines, and zero lines `>= 1,000` characters.
- **P10 — The workspace builds and tests: PASS.**
  - `cargo check --workspace --all-targets --all-features` exited `0` (`12.18s`).
  - `cargo test --workspace --all-features` exited `0` across all `64` unit-test and doctest suites (`1,045 passed; 0 failed; 1 ignored`).
- **P11 — Tags match tests: PASS.**
  - Every requirement tag and branch tag (including `28` new `BRANCH-CLOSED-SET-ORDER` tags and `9` `@v2`-versioned tags across `clock-port/declaration`, `envelope-port/declaration`, and `kem-port/declaration`) in every touched built folder's `mod.rs` has a matching `Covers:` line in its `test*.rs` unit tests or `///` executable documentation examples, with zero stale or unmatched `Covers:` tags.
- **P12 — Nothing orphaned: PASS.**
  - Repository-wide search across `packages/**/*.rs` for all `33` removed branch tags, duplicate/order error variants, and obsolete fixed-cardinality ceiling constants (plus removed `reversed_forms` fixture) returns **0 matches**.
- **P13 — Planning documents are consistent: PASS.**
  - All `3` planning documents identified in Section 7.A (`docs/planning/tech-stack.md`, `docs/planning/technical-approach.md`, `docs/planning/non-functional-requirements.md`) were updated in `1ea95c67` (`planning-document: closed-set ordering consistency`) and verified `< 1,000` chars per line and consistent with `closed-set-ordering.md` and module documentation. Zero items required deferral to an owner decision.
- **P14 — Commits are clean: PASS.**
  - `git log --name-only 889cf9f6..HEAD` shows `29` clean commits in strict dependency order: `1` `standards:` commit (`63f27800`), `27` `owner-directed: <package> closed-set ordering` commits (`1a04a012` through `69da089d`), each touching solely its package and `check.log`/`lint.log`/`test.log`, and `1` `planning-document:` commit (`1ea95c67`) touching solely the three planning documents. `git status --porcelain --untracked-files=all` shows only `?? .agent/owner-directed/closed-set-ordering/handoff.md` and `?? .agent/owner-directed/closed-set-ordering/manifest.md`.
- **P15 — The triggering case is fixed: PASS.**
  - Every `BTreeSet<T>` element type in `packages/seed-host-port/src/declaration/mod.rs` now derives `PartialOrd, Ord`:
    - Upstream built types: `CommitmentSchemeId` and `MerkleCodecKind` (`packages/protocol-products/src/merkle_commitment/interface.rs`, `28bab814`), `SwarmCodecKind` and `SwarmLocatorKind` (`packages/protocol-products/src/swarm_locators/interface.rs`, `28bab814`), `PieceGeometryForm` (`packages/protocol-products/src/piece_geometry/interface.rs`, `28bab814`), and `SingleUseFormDescriptor` (`packages/boundary-wrappers/src/single_use_wrapper/interface_identifiers.rs`, `1a04a012`).
    - Owned plan-only types in `packages/seed-host-port/src/declaration/mod.rs` (`69da089d`): `SeedHostOperationKind`, `SeedHostObjectRole`, `SeedHostHoldingKind`, `SeedHostFinalityMode`, `SeedHostInnerFamilyKind`, and `SeedHostSlotInheritance`.
