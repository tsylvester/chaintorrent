# Handoff: closed-set ordering repair

Owner-directed, one-pass repair. It runs as a root session with no role, outside the orchestration process, on the owner's explicit instruction. You make the edits, run the checks, and commit, one commit per package. Do not dispatch roles and do not write owner-queue items or orchestrator handoffs.

The goal is a complete, correct repair: every instance fixed, every statement that contradicts the rule corrected, and every proof below passing. Do not narrow scope, sample, or defer an instance. Where a proof fails, fix the cause and re-run it; do not explain it away.

## 1. What is wrong

Closed-set types (identifiers and form descriptors) are inconsistently ordered across the repo, and sets of them are held three different ways.

- Of 244 public `Copy` enums in built code, 37 derive `PartialOrd, Ord` and 207 do not. The split runs inside packages: `protocol-products/piece_geometry` derives `Ord`, while `merkle_commitment` and `swarm_locators` do not.
- Module documentation follows no single derive set. `seed-host-port/declaration` specifies `BTreeSet` fields over upstream types that lack `Ord`, so it cannot compile as specified. That was the triggering discovery.
- Sets of closed-set members are held as `BTreeSet<T>` in some specs, as "non-empty deduplicated `Vec<T>`" in others (`discovery-port`, `envelope-port`, `clock-port`, `kem-port`, `chain-port`, and more), with duplicates refused at runtime instead of made unrepresentable.
- `boundary-wrappers` closed sets declare no `ALL` array.

## 2. The rule

The rule is written and is the authority for this pass:

- [`docs/agents/standards/code/types/closed-set-ordering.md`](../../../docs/agents/standards/code/types/closed-set-ordering.md), linked from [`docs/agents/standards/code/types.md`](../../../docs/agents/standards/code/types.md) (Members list and Precedence paragraph). Both are edited in the working tree and **not yet committed**.

Read it in full before anything else. In short:

1. Every closed-set type derives `Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash`. Closed-set types are: identifiers, form descriptors (parameterized ones included), per-slot form bundles of closed-set types or bounded integers, and test-support closed sets (conformance checks, substitute modes and faults). Error types and views are not. Any other type used as a set member or map key, structs included, derives `PartialEq, Eq, PartialOrd, Ord, Hash`.
2. The order is derived, never hand-written. A closed-set type whose variants carry no parameters declares `ALL` in declaration order, which is ascending `wire_code` order where the type has one.
3. The owning folder's tests prove the order: `ALL` strictly ascending under `Ord` and `wire_code` strictly ascending over `ALL`; for parameterized variants, one value per variant ascends in declared order, and two values of one variant differing in one field order by that field.
4. An unordered set of members is a `BTreeSet<T>`; a map keyed by members is a `BTreeMap<K, V>`. A `Vec<T>` is allowed only where the module documentation states what its order means and whether a member may repeat. `HashSet` and `HashMap` over members are not used. TypeScript has its own clause (ordered `as const` tuple, `ReadonlySet`/`ReadonlyMap`, iteration through the tuple); no TypeScript package exists yet, so it governs specs and future work only.
5. An `Ord` bound failing on another folder's type is a discovery against that folder, never a reason to switch to `Vec`, `HashSet`, or a newtype.

## 3. Read before editing

- The rule file and `types.md` above, then `identifiers.md`, `closed-set-matches.md`, and `no-production-defaults.md` in the same folder.
- `docs/agents/standards/families/secret-and-single-use-products.md` (closed form descriptors).
- `docs/agents/standards/structure/workplan-structure/executable-spec.md`, `edges.md`, `wording.md`, `tag-matching.md`, `commits.md`.
- `docs/agents/standards/testing/tests/contract-headers.md` and `docs/agents/standards/testing/scopes/unit.md`.
- `docs/agents/standards/testing/mocks/builders.md` (builders of converted set fields).
- `docs/agents/process/proof/linting-proof/` (all members) and `docs/agents/process/terminal-policy.md`.
- `docs/agents/standards/planning/planning-documents.md` and its templates, for the planning-document review.

## 4. The work

### 4.1 Finish the rule's links

- `docs/agents/index.md`: the `types` line in Standards topics gains the rule ("…exhaustive matches over closed sets, closed-set ordering and ordered sets, explicit integer overflow").
- `docs/agents/standards/best-practices/correctness/illegal-states-are-unrepresentable.md`: add `[types](../../code/types/closed-set-ordering.md)` to "Realized by".
- Search all of `docs/agents/` and the harness entry files (`CLAUDE.md`, `AGENTS.md`, `.github/`, `.cursor/`, `.windsurf/`, `.codex/`, `.claude/agents/`) for any statement, template, or example that contradicts the rule (derive lists without `Ord` on closed-set types, sets held as `Vec`, "deduplicated", `HashSet`, `HashMap`, ordering by insertion). Correct each. Exclude `.agent/worktrees/`.

### 4.2 Build the manifest first

Before changing code, write `.agent/owner-directed/closed-set-ordering/manifest.md`: every edit this pass makes, by package, folder, file, and type. It is your work list and the evidence the proofs check against. It holds:

1. **Closed-set types lacking the derive set**, in built code and in module documentation (plan-only folders included), each classified by the rule as in scope, error, or view, with the reason for every exclusion. Search all enums (not only `Copy` ones) and every struct used as a set member or map key.
2. **`ALL` and `wire_code` order** for every closed-set type: whether `ALL` exists, whether declaration order equals `ALL` order, whether `wire_code` ascends over `ALL`. List every mismatch and its resolution (reorder variants to `wire_code` order; never renumber wire codes, which are an encoding).
3. **Field types** of every in-scope type and set member that lack `Ord`, with each field type's owning folder. This fixes the edit order.
4. **Every collection of closed-set members**, in code and module documentation: `Vec`, slice, array field, `HashSet`, `HashMap`, `BTreeSet`, `BTreeMap`. Rule each one a set or an ordered list. For each ordered list, quote or write the module-documentation sentence that states what the order means and whether members may repeat.
5. **What each set conversion makes unreachable**: duplicate-refusal branches, their branch tags, error variants, tests, builder and mock fields. Each is removed, not left orphaned; a built folder's changed obligations are tracked by tag per `edges.md`.
6. **Dependents** of every changed public signature (constructor params, accessors, builders), across packages.
7. **Planning-document findings** (4.6).

Baseline counts for cross-checking the manifest (built code, before the pass):

| Count | Value |
|---|---|
| public `Copy` enums | 244 |
| … deriving `Ord` | 37 |
| … not deriving `Ord` | 207 |
| module-documentation derive lists reading `` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash` `` | 182 in 68 files |
| search S3 (below) | 67 in 25 files |

Classification of the 207 (verify each; this is a starting point, not a substitute for the manifest):

- **Identifiers and form descriptors (160):**
  - `boundary-wrappers/secret_wrapper`: `SecretCustodyClass`, `SecretMaterialKind`, `SecretFormDescriptor`.
  - `boundary-wrappers/single_use_wrapper`: `SingleUseScope`, `SingleUsePayloadKind`, `PublicSingleUseMaterialKind`, `SingleUseCommitMode`, `SingleUseFormDescriptor`.
  - `canonical-codec/field_frame`: `FieldDescriptor` (check its fields).
  - `protocol-products/capsule_and_key_forms`: `CapsuleAndKeyFormsDomain`, `CapsuleAndKeyFormsEncodingVersion`, `SidecarWrapSuiteIdentifier`, `CapsuleFormDescriptor`, `EncapsulatedKeyFormDescriptor`, `PieceGroupKeyFormDescriptor`, `WrappedPieceGroupKeyFormDescriptor`, `SidecarEntryFormDescriptor`.
  - `protocol-products/compatibility_suite`: `CompatibilitySuiteDomain`, `CompatibilitySuiteEncodingVersion`, `SuiteKemConstructionIdentifier`, `SuiteEnvelopeConstructionIdentifier`, `SuiteProofConstructionIdentifier`, `SuitePayloadCipherIdentifier`, `SuiteKdfIdentifier`, `SuiteCanonicalCodecIdentifier`, `SuiteExtentWireWidthIdentifier`, `SuiteChainFormsIdentifier`, `SuiteHashToScalarIdentifier`, `SuiteTargetGroupEncodingIdentifier`, `DeploymentAuthorityPosture`, `UpstreamAttestationPresence`, `AdvisoryBacklinkPresence`, `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, `DeploymentHashCardFormDescriptor`.
  - `protocol-products/credential_forms`: `CredentialFormsDomain`, `CredentialFormsEncodingVersion`, `IdentityScope`, `AlgebraicCapabilityChoice`, `CredentialForm`, `WitnessOrigin`, `ParameterSetFormDescriptor`, `IssuanceSecretFormDescriptor`, `CredentialProductFormDescriptor`, `ReissueWitnessFormDescriptor`.
  - `protocol-products/delivery_statements`: `DeliveryStatementsDomain`, `DeliveryStatementsEncodingVersion`, `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose`, `DeliveryStatementFormDescriptor`, `DeliveryProofFormDescriptor`.
  - `protocol-products/deployment_identity`: `DeploymentIdentityDomain`, `DeploymentIdentityEncodingVersion`, `PaymentAssetKindIdentifier`, `ContentTermsPolicyIdentifier`, `DeploymentIdFormDescriptor`, `CompatibilitySuiteIdFormDescriptor`, `ParameterSetDigestFormDescriptor`, `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, `IntervalIndexFormDescriptor`, `PaymentAssetIdFormDescriptor`, `ContentTermsFormDescriptor`.
  - `protocol-products/envelope_and_pop_forms`: `EnvelopeFormsDomain`, `EnvelopeFormsEncodingVersion`, `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, `EnvelopeSecretKeyFormDescriptor`, `PopStatementFormDescriptor`, `EnvelopeProductFormDescriptor`, `WrapCoinsFormDescriptor`.
  - `protocol-products/intent_and_voucher_forms`: `IntentAndVoucherDomain`, `IntentAndVoucherEncodingVersion`, `Caip2ChainNamespace`, `IntentActionKind`, `ClaimProofClassIdentifier`, `SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`.
  - `protocol-products/key_commitment`: `KeyCommitmentDomain`, `KeyCommitmentEncodingVersion`, `SignatureSchemeId`, `ReplayKeyingModeIdentifier`, `DidVerificationMethodEncoding`, `DidKeyAgreementSuiteIdentifier`, `TlsKeyExchangeGroupIdentifier`, `TlsCipherSuiteIdentifier`, `TlsPeerAuthenticationMode`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `DidDocumentAnchorFormDescriptor`, `TlsProfileDescriptorFormDescriptor`.
  - `protocol-products/merkle_commitment`: `CommitmentSchemeId`, `PlaintextRootDisclosureMode`, `MerkleCodecKind`, `MerkleObjectRole`, `MerkleCommitmentEncodingVersion`, `MerkleCustodyChallengeForm`, `MerkleRootForm`, `MerkleOutboardForm`, `MerkleVerifiedSliceForm`.
  - `protocol-products/swarm_locators`: `SwarmLocatorDomain`, `SwarmLocatorEncodingVersion`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`, `SwarmLocatorForm`, `CandidatePeerForm`.
  - `lattice-capability/ntt_ring`: `CyclotomicDegree`, `ModulusSplittingKind`, `SignedRingOperation`.
  - `pairing-capability/pairing_trait`: `PairingIdentifierDomain`, `PairingCurveIdentifier`, `PairingVerifierFormIdentifier`, `TargetGroupEncodingIdentifier`, `SourceGroupEncodingFormat`, `PairingGroupIdentifier`, `ScalarZeroPolicy`, `IdentityPointPolicy`.
  - `entropy-port/declaration`: `EntropyRequestFormDescriptor`, `EntropyDrawFormDescriptor`, `EntropySlotRelation`, `EntropyOutputInheritance`, `EntropyEffectProfile`, `EntropyPostAdmissionFailureCapability`, `EntropyDeclarationOrigin`.
  - `envelope-port/declaration`: `EnvelopeDeclarationDomain`, `EnvelopeIdentifier`, `EnvelopeChannelRole`, `PairwiseHpkeKemId`, `EnvelopeOperation`, `EnvelopeInputSlot`, `EnvelopeOutputSlot`, `EnvelopeCrossSlotRelation`, `EnvelopeEffectPosture`, `EnvelopeFinalityMode`, `EnvelopeCrashRepetitionPolicy`, `VerifiedPopFormDescriptor`, `PairwiseSyncedSecretsFormDescriptor`.
  - `kem-port/declaration`: `KemIdentityBindingForm`, `KemDeclarationDomain`, `KemIdentifier`, `KemOperation`, `KemCapsuleGeometry`, `KemReissueHopBound`, `KemSupportedScopes`, `KemCollaboratorSet`, `KemCollaboratorProfile`, `KemEffectPosture`, `KemCrashRepetition`, `KemRuntimeFailurePosture`, `KemCrossSlotRelation`, `KemInputSlot`, `KemOutputSlot`, `KemInheritedProperty`.
  - `adapter-entropy-os/declaration`: `OsEntropyDeclarationScope`.
- **Per-slot bundles (7), in scope where their fields qualify:** `EnvelopeStagePlanParams`, `EnvelopeInputForms`, `EnvelopeOutputForms`, `EnvelopeDeclaredEffect`, `KemInputSlotForms`, `KemOutputSlotForms`, `EntropyInnerSelections`.
- **Test-support closed sets (19), in scope:** the 13 `*ConformanceCheck` enums (`CodecConformanceRefusalCheck`, `LatticeRingConformanceCheck`, `PairingConformanceCheck`, `CapsuleAndKeyFormsConformanceCheck`, `CompatibilitySuiteConformanceCheck`, `CredentialFormsConformanceCheck`, `DeliveryStatementsConformanceCheck`, `DeploymentIdentityConformanceCheck`, `EnvelopeFormsConformanceCheck`, `IntentVoucherConformanceCheck`, `KeyCommitmentConformanceCheck`, `MerkleFormConformanceCheck`, `SwarmLocatorsConformanceCheck`) and `entropy-port/port_substitute`'s `EntropySubstituteInitialState`, `EntropySubstituteFaultDirective`, `EntropySubstituteActiveMode`, `EntropySubstituteRecordedOutcome`, `EntropyPortDeterminismMode`, `EntropyPortFaultContractMode`.
- **Excluded (21), confirm each:**
  - 13 errors and refusals: `OsEntropyDeclarationError`, `OsEntropyError`, `IdempotencyPrimitiveError`, `SecretWrapperError`, `SingleUseWrapperError`, `ClockCompositionRefusal`, `ClockDeclarationError`, `ClockSubstituteError`, `EntropyCompositionRefusal`, `EntropyDeclarationError`, `EntropySubstituteError`, `EntropySubstituteMemberError`, `PairingCapabilityError`.
  - 7 views: `ClockRequestView`, `ClockTimestampView`, `PrincipalIdView`, `EntitlementIdView`, `MerkleRootView`, `TlsProfileDescriptorView`, `HashCardAdvisoryBacklinkView`.
  - `EncodeDomainTaggedPayload` (classify by its fields).

The 37 enums that already derive `Ord` are in scope for the `ALL` and order checks and for the ordering tests.

### 4.3 Code, bottom-up, one package at a time

Derive the package order from the build manifests (`packages/*/Cargo.toml`). Expect, at least: `boundary-wrappers`, `canonical-codec`, `protocol-products`, the capability packages, the port packages, the concrete packages, the adapter packages. A package is edited only after every package it depends on is committed.

For each package:

1. Add the derive set to each in-scope type. Declare `ALL` where it is missing on a parameterless closed set. Reorder variants where the manifest records a mismatch.
2. Convert each set ruled unordered to `BTreeSet<T>` or `BTreeMap<K, V>`, with its constructor params, accessors, builders and overrides, mocks, and tests. Keep non-empty and size-bound checks in the admitting constructor. Remove the branches, error variants, tags, and tests that 4.2 item 5 lists.
3. Add the ordering tests (4.4).
4. Update the package's module documentation (4.5).
5. Fix every dependent the manifest lists that is in this package; dependents in later packages are fixed in their own package's turn, and must still compile at the end of this package's checks (run `cargo check` over them).
6. Run the package proofs (P9), then commit (section 6).

### 4.4 Ordering tests

- Each folder that owns closed-set types gains one branch in its module documentation's branch contract, in the folder's existing style:
  - `BRANCH-CLOSED-SET-ORDER`: Condition: two values of a closed-set type the folder owns are compared through `PartialOrd` or `Ord`. Decision: the derived order follows declaration order, which is `ALL` order and ascending `wire_code` order; parameterized variants order by variant, then by fields in declared order. Dependency: none. Outcome: returns `std::cmp::Ordering`.
  - The branch's heading names every type it covers.
- Tests cover it with the full contract header (`Covers`, `Contract`, `Arrange`, `Act`, `Assert`, plus inline markers). `Covers` names `BRANCH-CLOSED-SET-ORDER` and the requirement tag the folder's existing identifier or descriptor tests cite.
- One test per type, or one per type group where the `Assert` line names every type it checks. Follow the folder's test-file layout and the file-length rule.
- Folders whose module documentation is plan-only get the branch in their contract now, so their implementation writes the tests.

### 4.5 Module documentation

In every folder touched, and in every plan-only folder whose documentation states a derive set or a set representation:

- Derive lists of closed-set types read `` `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` ``.
- Set fields read `BTreeSet<T>` / `BTreeMap<K, V>`, with non-empty and size bounds stated. Ordered `Vec<T>` fields state what the order means and whether members may repeat.
- Branches, error variants, and tags made unreachable are removed. Changed obligations on built folders follow `edges.md` (`@vN` where an existing tag's obligation changes).
- Write per `wording.md`: state the specification as it is, with no change narration.
- `seed-host-port/declaration` already specifies `BTreeSet` over the upstream types; confirm it conforms in full (its own identifiers' derive lists, its ordering branch) once upstream derives `Ord`.

### 4.6 Planning documents

The planning documents must not state anything the rule makes false, and must not contradict each other or the module documentation after this pass.

Review in full, not by keyword alone:

- `docs/planning/technical-approach.md`, `system-architecture.md`, `technical-requirements.md`, `non-functional-requirements.md`, `tech-stack.md`, `technical-feasibility.md`, `master-plan.md`, `milestones.md`, `feature-spec.md`, `product-requirements.md`, `features/`.
- `docs/planning/dependency-map.md`, `dependency-map/README.md`, and every subgroup file in `docs/planning/dependency-map/`.
- Research conclusions and deferred-requirement files under `docs/research/` that planning cites.

Look for any statement that:

- describes a set of closed-set members as a list, array, vector, or sequence, or as "deduplicated" by a runtime check where the rule makes duplicates unrepresentable;
- states or implies a derive set, ordering, or comparison for identifiers or form descriptors that contradicts the rule;
- ties an encoding, fingerprint, report, or record to insertion order or hash-collection iteration;
- states a `Vec`, `HashSet`, or `HashMap` representation for closed-set members;
- describes a branch, error, or refusal this pass removes.

Keyword aid (expect false positives; each hit is read in context): `list`, `array`, `vector`, `sequence`, `ordered`, `sorted`, `canonical order`, `insertion order`, `iteration order`, `set of`, `deduplicat`, `Vec`, `HashSet`, `HashMap`, `BTreeSet`, `Ord`. Before the pass, `docs/planning/` held 179 hits of the first ten terms across 25 files; `deduplicated` appears once, in `dependency-map/cryptographic-and-process-concretes.md` (`adapter-operator-escalation-ipc`, "key-deduplicated `resumable` incident records" — an idempotency-key property, likely consistent; confirm).

Record every finding in the manifest with its file, line, the statement, and the correction. Edit per the document's template in `planning-documents.md` and per `wording.md`. A finding that needs an owner decision rather than a correction is listed in your final report, not edited.

## 5. Proofs

Run each, record its output in the manifest, and do not commit a package whose proofs fail. Commands that take a receipt carry the receipt suffix (`2>&1 | Tee-Object check.log`, `lint.log`, `test.log`) per `docs/agents/process/terminal-policy/receipts.md`. The root session's allowlist admits `cargo check`, `cargo clippy`, `cargo fmt --check`, `cargo doc`, `cargo test`, `git diff`, `git log`, `git status --porcelain --untracked-files=all`, `git add --`, `git rm --`, and `git commit -m`. It does not admit `cargo fmt -p`: fix formatting by hand from the `cargo fmt --check` diff, or ask the owner to run `cargo fmt -p <package>`.

Search patterns (ripgrep syntax, run with the Grep tool over `packages/`, excluding `.agent/worktrees/`):

- **S1**, enums whose derive list lacks `Ord` (multiline, `*.rs`):
  `#\[derive\((?:[^)O]|O[^r]|Or[^d])*\)\]\s*\n\s*pub enum \w+`
- **S2**, `Copy` enums lacking `Ord` (multiline, `*.rs`; the baseline 207):
  `#\[derive\((?:[^)O]|O[^r]|Or[^d])*\bCopy\b(?:[^)O]|O[^r]|Or[^d])*\)\]\s*\n\s*pub enum \w+`
- **S3**, lists of likely closed-set members (`*.rs`):
  `Vec<[A-Z]\w*(Form|Kind|Identifier|Mode|Id|FormDescriptor)>`
- **S4**, module-documentation derive lists without `Ord` (`mod.rs`):
  ``\(`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash` ``

S1 to S4 find candidates; the manifest decides each one by the rule. S3 matches by name, so also review every `Vec`, slice, and array field whose element type the manifest lists as a closed-set type.

| # | Proof | Passes when |
|---|---|---|
| P1 | The rule is linked | `types.md` (Members and Precedence), `docs/agents/index.md`, and `illegal-states-are-unrepresentable.md` each link `closed-set-ordering.md`; no file under `docs/agents/` or the harness entry files contradicts it. |
| P2 | Every closed-set enum in code derives `Ord` | Search S1 (below) returns only types the manifest excludes, each with its reason. |
| P3 | Every set member and map key derives `Ord` | Every `BTreeSet<T>` and `BTreeMap<K, _>` element or key type in code and module documentation is in the manifest as deriving `PartialOrd, Ord`, and the package builds. |
| P4 | Module documentation states the derive set | Search S4 returns only excluded types, each named in the manifest. |
| P5 | `ALL` exists and agrees with `wire_code` | Every parameterless closed-set type declares `ALL`; for each, declaration order equals `ALL` order and `wire_code` ascends over `ALL` (proven by P6's tests). |
| P6 | Ordering is tested | Every folder owning a closed-set type declares `BRANCH-CLOSED-SET-ORDER` (plan-only folders included), and every built one has a test whose `Covers:` names it; the tests pass. |
| P7 | No hash collection of members | `HashSet<` and `HashMap<` in production code and module documentation hold no closed-set member or key; each remaining hit is listed with its element type. |
| P8 | Every `Vec` of members is an ordered list | Each `Vec<T>`, slice, or array of closed-set members in code and module documentation has its order meaning and repeat rule stated in the module documentation, quoted in the manifest. |
| P9 | Each package checks clean | For each package edited: `cargo fmt --check -p <pkg>`, `cargo check -p <pkg> --all-targets --all-features`, `cargo clippy -p <pkg> --all-targets --all-features -- -D warnings` (adding only `-A dead_code` while the package still holds a plan-only folder, never a source attribute), `cargo doc -p <pkg> --no-deps --document-private-items` with zero warnings, `cargo test -p <pkg> --all-features`, all green. |
| P10 | The workspace builds and tests | After the last package: `cargo check --workspace --all-targets --all-features` and `cargo test --workspace --all-features`, all green. |
| P11 | Tags match tests | For every built folder touched, every requirement and branch tag in its module documentation has a matching `Covers:` line in its tests or executable documentation examples, and no `Covers:` line names a tag absent from it. |
| P12 | Nothing orphaned | Every branch, error variant, tag, test, builder field, and mock that 4.2 item 5 lists is gone, and a search for each name returns no hits. |
| P13 | Planning documents are consistent | Every finding from 4.6 is corrected or reported, and a re-read of each corrected passage agrees with the rule and with the module documentation. |
| P14 | Commits are clean | `git log --name-only` shows one commit per package in dependency order, each touching only that package and its receipts (the rule, planning, and agent-doc commits excepted); `git status --porcelain --untracked-files=all` is clean afterwards apart from this handoff folder. |
| P15 | The triggering case is fixed | `seed-host-port/declaration`'s `BTreeSet<CommitmentSchemeId>`, `BTreeSet<MerkleCodecKind>`, `BTreeSet<SwarmCodecKind>`, `BTreeSet<SwarmLocatorKind>`, and `BTreeSet<SingleUseFormDescriptor>` all name types that now derive `Ord`. |

## 6. Commits

One commit per package, in dependency order, each building and checking clean on its own. Order:

1. `standards: closed-set ordering rule`: the rule file, `types.md`, `index.md`, `illegal-states-are-unrepresentable.md`, and any other `docs/agents/` or harness corrections from 4.1.
2. One commit per package: `owner-directed: <package> closed-set ordering`. It holds that package's code, module documentation, and the receipts of its P9 checks.
3. `planning-document: closed-set ordering consistency`: the planning-document corrections from 4.6.

Each message body states that this is an owner-directed pass outside orchestration under `closed-set-ordering.md`, and lists the types and folders it changes.

## 7. Report

When every proof passes, report to the owner:

- the commit list;
- the manifest's totals (types derived, `ALL` arrays added, variants reordered, sets converted, ordered lists kept with their stated meaning, branches and errors removed, tests added);
- each planning-document finding and its correction;
- anything that needed an owner decision and was not edited;
- every proof's result.
