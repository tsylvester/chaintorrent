### Findings

#### `packages/proof-port/src/declaration/error_fmt.rs`

1. **Aliased Rust `use` import (Error — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/error_fmt.rs` lines 4 and 9 (`use std::fmt::{Display, Formatter, Result as FmtResult};` and `fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {`).
   - **Fails:** `docs/agents/standards/code/types/imports.md` line 7: `"Never alias imports (import { a as b } in TypeScript; use path::Item as Other in Rust)."`
   - **Evidence & proposed solution:** Static import-rule violation quoted above; remove `Result as FmtResult` from the `use` declaration and write `std::fmt::Result` directly on `Display::fmt`.

#### `packages/proof-port/src/declaration/identifiers.rs`

2. **File exceeds 600-line symptom threshold due to repeated closed-identifier boilerplate (Error — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/identifiers.rs` lines 1–671 (671 lines total), specifically the hand-expanded `ALL`, `name`, `wire_code`, and `impl_closed_u8_identifier_admissions!` blocks on `DeliveryProofDeclarationDomain` (lines 92–151), `DeliveryProofIdentifier` (lines 153–190 and 409–413), and `DeliveryProofOperationKind` (lines 416–444 and 496–500) duplicating `macro_rules! impl_closed_u8_identifier` defined at lines 502–526.
   - **Fails:** `docs/agents/process/proof/file-length.md` lines 9–12: `"A file past 600 lines is a symptom, not a target. It means the file holds repeated logic, more than one responsibility, or deep nesting. Find which before writing past the limit, and apply its remedy: - **Repeated logic** — the same steps appear more than once with different values. Collapse them in the same file: one body over a table of cases, or one private function the repeats call."`
   - **Evidence & proposed solution:** Static file-length and repeated-logic audit (671 lines > 600 lines); move `macro_rules! impl_closed_u8_identifier` ahead of `DeliveryProofDeclarationDomain` and invoke it for `DeliveryProofDeclarationDomain`, `DeliveryProofIdentifier`, and `DeliveryProofOperationKind` while keeping all projection methods on `DeliveryProofIdentifier` and `DeliveryProofOperationKind` unchanged, reducing `identifiers.rs` below 600 lines with identical behavior.

#### `packages/proof-port/src/declaration/interface.rs`

3. **Contract–assertion mismatches in `DeliveryProofIdentifier` and `DeliveryProofOperationKind` executable documentation examples (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/interface.rs` lines 77 and 92–107 (`DeliveryProofIdentifier` doctest) and lines 136 and 160–170 (`DeliveryProofOperationKind` doctest).
   - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` lines 25 and 81 (`"- **Assert** names every property the body checks — no more, no fewer."` and `"**Contract canary.** A test block or executable doc example missing its required contract header or Covers: tag, or whose Assert line names a property the body does not check, is discarded (see traceability)."`) and `docs/agents/standards/testing/tests/derangements.md` lines 48–50 (`"The header claims a property or Covers: tag the body does not check, or the body checks a property the header does not claim."`).
   - **Derangement probe & proposed solution:**
     - In `interface.rs` line 77, `// Assert:` claims `"Lnp22VeCat5 omits pairing collaborators and transfer author secret"` and `"SchnorrBn254Arkworks binds Keccak256 and Bn254Eip197"`, while lines 93–94 check `round_trip` and `ModuleLweCat5` (omitted from `// Assert:`) and lines 95–106 never assert `lnp_cat5.target_group_encoding() == None` or `bn254.hash_to_scalar() == Some(SuiteHashToScalarIdentifier::Keccak256)` (probe: returning `Some(CShake256Wide)` from `SchnorrBn254Arkworks.hash_to_scalar()` leaves this doctest passing). Align `// Assert:` and add both missing collaborator assertions.
     - In `interface.rs` line 136, `// Assert:` claims `"ProveMint admits Mint and requires fresh single-use inputs after crash"`, while line 163 asserts `prove_mint.consumes_single_use_inputs()` (omitted from `// Assert:`) and never asserts `prove_mint.crash_repetition_policy() == DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash` (probe: returning `SafeStatelessReplay` from `ProveMint.crash_repetition_policy()` leaves this doctest passing). Align `// Assert:` and assert `prove_mint.crash_repetition_policy()`.

#### `packages/proof-port/src/declaration/interface_error.rs`

4. **Unchecked `X31` tag in `DeliveryProofDeclarationError` executable documentation example `Covers:` header (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/interface_error.rs` lines 22–45.
   - **Fails:** `docs/agents/standards/testing/tests/derangements.md` line 48: `"The header claims a property or Covers: tag the body does not check, or the body checks a property the header does not claim."`
   - **Derangement probe & proposed solution:** Line 22 claims `Covers: S32, X31, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`, while lines 29–44 exercise only `HolderAssistedGrantRefusedForEntitlementScope` (`S32`) and test nothing for `X31` (probe: breaking `OuterParallelRepetitionForbidden` leaves this doctest passing; `X31` is already proven on the public surface by the doctests in `interface_records.rs` lines 71 and 385). Remove `X31` from line 22.

#### `packages/proof-port/src/declaration/interface_records.rs`

5. **Contract–assertion and `Covers:` mismatch in `DeliveryProofMemberDeclaration` executable documentation example (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/interface_records.rs` lines 385–389 and 414–422.
   - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` lines 25 and 81 (`"- **Assert** names every property the body checks — no more, no fewer."` and `"whose Assert line names a property the body does not check, is discarded"`) and `docs/agents/standards/testing/tests/derangements.md` line 48 (`"The header claims a property or Covers: tag the body does not check, or the body checks a property the header does not claim."`).
   - **Derangement probe & proposed solution:** Line 385 claims `S32` although the example arranges and asserts only `Lnp22VeCat5` (`S32` is already covered on the public surface in `interface.rs` lines 73 and 132 and `interface_error.rs` line 22), line 389 (`// Assert:`) omits `profile.witness_slot.is_some()` checked on line 418, and line 386 (`// Contract:`) claims `"enforcing memory-only single-use witness and wrap-coins slots"` without asserting `profile.wrap_coins_slot.is_some()` (probe: breaking `S32` or returning `wrap_coins_slot: None` on `Lnp22VeCat5` leaves this doctest passing). Remove `S32` from line 385, assert `profile.wrap_coins_slot.is_some()`, and align line 389 (`// Assert:`) 1-to-1 with the body assertions.

#### `packages/proof-port/src/declaration/test.rs`

6. **Collapsed `// Act & Assert` inline section marker in unit test (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/test.rs` line 383 (`delivery_proof_identifier_projects_algebra_suite_constructions_collaborators_and_transfer_secrets`).
   - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` lines 16–18 (`"In full form (unit, contract, plan, and integration tests), every test block carries: ... - **inline section markers** — // Arrange, // Act, // Assert — at the body's section boundaries."`) and `docs/agents/standards/testing/scopes/unit.md` line 38 (`"Unit test blocks take the **full five-field header (Covers, Contract, Arrange, Act, Assert) and the inline // Arrange / // Act / // Assert markers**"`).
   - **Evidence & proposed solution:** Line 383 merges `// Act` and `// Assert` into `// Act & Assert`; evaluate the projections under `// Act` and assert equality under `// Assert`.

#### `packages/proof-port/src/declaration/test_declarations.rs`

7. **Collapsed `// Act & Assert` inline markers and missing per-row branch tags in table unit test (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/test_declarations.rs` lines 40, 96, 108, and 466 (collapsed `// Act & Assert` and split arrangement markers) and lines 160–464 (23 table rows in `member_declaration_try_new_refuses_soundness_presence_pairwise_algebra_empty_slots_and_mismatches`).
   - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` line 18 (`"**inline section markers** — // Arrange, // Act, // Assert — at the body's section boundaries."`) and `docs/agents/standards/testing/tests/repeated-cases.md` line 9 (`"The test's contract header lists every Covers: tag its rows prove. Each row names the branch tag it proves."`).
   - **Evidence & proposed solution:** Separate `// Arrange`, `// Act`, and `// Assert` across both tests in `test_declarations.rs`, and name the proven `BRANCH-DECLARATION-*` tag in each of the 23 rows of `cases`.

#### `packages/proof-port/src/declaration/test_descriptors_and_errors.rs`

8. **Tautological fixture-echo assertions and contract–assertion mismatch in `interval_and_wrapper_descriptor_projections_map_purposes_and_scoped_and_unscoped_slots` (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/test_descriptors_and_errors.rs` lines 42, 44, 78–92, 108–111, and 176–196.
   - **Fails:** `docs/agents/standards/testing/tests/derangements.md` lines 36–40 (`"**Probe.** Is any expected value produced by, derived from, or identical to the arrangement, rather than stated independently? If yes, it is tautological. **Pass-through form.** The asserted value came from a builder default or a substitute's return and the subject merely relayed it. The test proves the fixture, not the transform. **Remedy.** State expectations as independent literals"`) and line 48 (`"The header claims a property or Covers: tag the body does not check, or the body checks a property the header does not claim."`).
   - **Derangement probe & proposed solution:** Lines 108–111 assert `mint_intervals` against `build_delivery_proof_interval_slot_forms(Default::default())` instead of independent `IntervalIndexFormDescriptor::GenesisZero` literals, and lines 78–92 and 176–196 construct `input_set`, `constraint`, `collaborator`, and `inheritance` via test builders and assert the builders' own defaults/overrides (`author_secret.custody_class`, `author_secret.material_kind`, `input_set.parameter_set_form`, `constraint.relation`, `collaborator.required_for_operation`, `inheritance.source_slot`) with zero production subject call and zero claim in `Assert:` (line 44). State `mint_intervals` expectations as independent literals and remove the unlisted builder-echo fixtures, assertions, and unused imports.

#### `packages/proof-port/src/declaration/test_operations_and_soundness.rs`

9. **Collapsed `// Act & Assert` inline marker and missing per-row branch tags in table unit tests (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
   - **Location:** `packages/proof-port/src/declaration/test_operations_and_soundness.rs` line 196 (`// Act & Assert`), lines 25–194 (24 rows of `cases`), and lines 233–322 (9 rows of `refusal_cases`).
   - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` line 18 (`"**inline section markers** — // Arrange, // Act, // Assert — at the body's section boundaries."`) and `docs/agents/standards/testing/tests/repeated-cases.md` line 9 (`"The test's contract header lists every Covers: tag its rows prove. Each row names the branch tag it proves."`).
   - **Evidence & proposed solution:** Separate `// Act` and `// Assert` in `operation_kind_gates_purposes_across_identity_scopes_and_projects_execution_posture`, and prefix each row label in `cases` (24 rows) and `refusal_cases` (9 rows) with the exact `BRANCH-OPERATION-*` or `BRANCH-LNP22-SOUNDNESS-*` tag that row proves.

#### `packages/proof-port/src/declaration/test_slot_profiles.rs`

10. **Contract–assertion mismatch in `resolve_slot_profile_projects_unchained_lnp22_mint_and_transfer_without_author_secret` (Discrepancy — non-detached — route: `revise` for `proof-port/declaration`)**
    - **Location:** `packages/proof-port/src/declaration/test_slot_profiles.rs` line 195 vs lines 236–339.
    - **Fails:** `docs/agents/standards/testing/tests/contract-headers.md` line 25 (`"- **Assert** names every property the body checks — no more, no fewer."`) and `docs/agents/standards/testing/tests/derangements.md` line 48 (`"or the body checks a property the header does not claim."`).
    - **Derangement probe & proposed solution:** Lines 236–339 assert `parameter_set_form`, `statement_form`, `recipient_public_key_form`, `envelope_form`, `principal_form`, `entitlement_form`, `interval_forms`, `cross_slot_constraints.len() == 3`, and `FreshSingleUseInputsAfterCrash`, none of which line 195 (`/// Assert:`) states. Expand line 195 (`/// Assert:`) to enumerate every property the body checks.

---

### Handoff

- **Route:** `revise` — folder `proof-port/declaration` (`packages/proof-port/src/declaration/` in `.agent/worktrees/impl-proof-port-declaration`):

  1. In `packages/proof-port/src/declaration/error_fmt.rs`, replace `"use std::fmt::{Display, Formatter, Result as FmtResult};"` with `"use std::fmt::{Display, Formatter};"`, and replace `"    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {"` with `"    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {"`.

  2. In `packages/proof-port/src/declaration/identifiers.rs`, replace:
     "impl DeliveryProofDeclarationDomain {
    /// Complete ordered slice of all eleven closed [`DeliveryProofDeclarationDomain`] variants.
    pub const ALL: [Self; 11] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::OperationKind,
        Self::ChainingMode,
        Self::SoundnessMode,
        Self::FinalityPosture,
        Self::CrashRepetitionPolicy,
        Self::InputSlot,
        Self::CrossSlotRelation,
        Self::InheritedProperty,
        Self::CollaboratorRole,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => \"domain\",
            Self::MemberIdentifier => \"delivery_proof_member\",
            Self::OperationKind => \"delivery_proof_operation\",
            Self::ChainingMode => \"delivery_proof_chaining_mode\",
            Self::SoundnessMode => \"delivery_proof_soundness_mode\",
            Self::FinalityPosture => \"delivery_proof_finality_posture\",
            Self::CrashRepetitionPolicy => \"delivery_proof_crash_repetition_policy\",
            Self::InputSlot => \"delivery_proof_input_slot\",
            Self::CrossSlotRelation => \"delivery_proof_cross_slot_relation\",
            Self::InheritedProperty => \"delivery_proof_inherited_property\",
            Self::CollaboratorRole => \"delivery_proof_collaborator_role\",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::MemberIdentifier => 2,
            Self::OperationKind => 3,
            Self::ChainingMode => 4,
            Self::SoundnessMode => 5,
            Self::FinalityPosture => 6,
            Self::CrashRepetitionPolicy => 7,
            Self::InputSlot => 8,
            Self::CrossSlotRelation => 9,
            Self::InheritedProperty => 10,
            Self::CollaboratorRole => 11,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofDeclarationDomain,
    DeliveryProofDeclarationDomainAdmissionReturn,
    DeliveryProofDeclarationDomain::Domain
);"
     with:
     "macro_rules! impl_closed_u8_identifier {
    ($ty:ident, $len:literal, $ret:ty, $domain:expr, [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]) => {
        impl $ty {
            /// Complete ordered slice of all closed variants.
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }
        }

        impl_closed_u8_identifier_admissions!($ty, $ret, $domain);
    };
}

impl_closed_u8_identifier!(
    DeliveryProofDeclarationDomain,
    11,
    DeliveryProofDeclarationDomainAdmissionReturn,
    DeliveryProofDeclarationDomain::Domain,
    [
        (Domain, \"domain\", 1),
        (MemberIdentifier, \"delivery_proof_member\", 2),
        (OperationKind, \"delivery_proof_operation\", 3),
        (ChainingMode, \"delivery_proof_chaining_mode\", 4),
        (SoundnessMode, \"delivery_proof_soundness_mode\", 5),
        (FinalityPosture, \"delivery_proof_finality_posture\", 6),
        (CrashRepetitionPolicy, \"delivery_proof_crash_repetition_policy\", 7),
        (InputSlot, \"delivery_proof_input_slot\", 8),
        (CrossSlotRelation, \"delivery_proof_cross_slot_relation\", 9),
        (InheritedProperty, \"delivery_proof_inherited_property\", 10),
        (CollaboratorRole, \"delivery_proof_collaborator_role\", 11),
    ]
);".

  3. In `packages/proof-port/src/declaration/identifiers.rs`, replace:
     "impl DeliveryProofIdentifier {
    /// Complete ordered slice of all seven closed [`DeliveryProofIdentifier`] members.
    pub const ALL: [Self; 7] = [
        Self::Lnp22VeCat5,
        Self::Lnp22VeCat3,
        Self::DualLnp22SchnorrBls12_381,
        Self::SchnorrBls12_381Arkworks,
        Self::SchnorrBls12_381Halo2curves,
        Self::SchnorrBn254Arkworks,
        Self::SchnorrBn254Halo2curves,
    ];

    /// Total canonical lowercase snake-case spelling for this selectable proof member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lnp22VeCat5 => \"lnp22_ve_cat5\",
            Self::Lnp22VeCat3 => \"lnp22_ve_cat3\",
            Self::DualLnp22SchnorrBls12_381 => \"dual_lnp22_schnorr_bls12_381\",
            Self::SchnorrBls12_381Arkworks => \"schnorr_bls12_381_arkworks\",
            Self::SchnorrBls12_381Halo2curves => \"schnorr_bls12_381_halo2curves\",
            Self::SchnorrBn254Arkworks => \"schnorr_bn254_arkworks\",
            Self::SchnorrBn254Halo2curves => \"schnorr_bn254_halo2curves\",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Lnp22VeCat5 => 1,
            Self::Lnp22VeCat3 => 2,
            Self::DualLnp22SchnorrBls12_381 => 3,
            Self::SchnorrBls12_381Arkworks => 4,
            Self::SchnorrBls12_381Halo2curves => 5,
            Self::SchnorrBn254Arkworks => 6,
            Self::SchnorrBn254Halo2curves => 7,
        }
    }"
     with:
     "impl_closed_u8_identifier!(
    DeliveryProofIdentifier,
    7,
    DeliveryProofIdentifierAdmissionReturn,
    DeliveryProofDeclarationDomain::MemberIdentifier,
    [
        (Lnp22VeCat5, \"lnp22_ve_cat5\", 1),
        (Lnp22VeCat3, \"lnp22_ve_cat3\", 2),
        (DualLnp22SchnorrBls12_381, \"dual_lnp22_schnorr_bls12_381\", 3),
        (SchnorrBls12_381Arkworks, \"schnorr_bls12_381_arkworks\", 4),
        (SchnorrBls12_381Halo2curves, \"schnorr_bls12_381_halo2curves\", 5),
        (SchnorrBn254Arkworks, \"schnorr_bn254_arkworks\", 6),
        (SchnorrBn254Halo2curves, \"schnorr_bn254_halo2curves\", 7),
    ]
);

impl DeliveryProofIdentifier {".

  4. In `packages/proof-port/src/declaration/identifiers.rs`, replace:
     "impl_closed_u8_identifier_admissions!(
    DeliveryProofIdentifier,
    DeliveryProofIdentifierAdmissionReturn,
    DeliveryProofDeclarationDomain::MemberIdentifier
);

impl DeliveryProofOperationKind {
    /// Complete ordered slice of all three closed [`DeliveryProofOperationKind`] variants.
    pub const ALL: [Self; 3] = [Self::ProveMint, Self::ProveTransfer, Self::Verify];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProveMint => \"prove_mint\",
            Self::ProveTransfer => \"prove_transfer\",
            Self::Verify => \"verify\",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProveMint => 1,
            Self::ProveTransfer => 2,
            Self::Verify => 3,
        }
    }"
     with:
     "impl_closed_u8_identifier!(
    DeliveryProofOperationKind,
    3,
    DeliveryProofOperationKindAdmissionReturn,
    DeliveryProofDeclarationDomain::OperationKind,
    [
        (ProveMint, \"prove_mint\", 1),
        (ProveTransfer, \"prove_transfer\", 2),
        (Verify, \"verify\", 3),
    ]
);

impl DeliveryProofOperationKind {",
     and replace:
     "impl_closed_u8_identifier_admissions!(
    DeliveryProofOperationKind,
    DeliveryProofOperationKindAdmissionReturn,
    DeliveryProofDeclarationDomain::OperationKind
);

macro_rules! impl_closed_u8_identifier {
    ($ty:ident, $len:literal, $ret:ty, $domain:expr, [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]) => {
        impl $ty {
            /// Complete ordered slice of all closed variants.
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }
        }

        impl_closed_u8_identifier_admissions!($ty, $ret, $domain);
    };
}"
     with `""`.

  5. In `packages/proof-port/src/declaration/interface.rs`, replace:
     `"/// // Assert: Lnp22VeCat5 omits pairing collaborators and transfer author secret; DualLnp22SchnorrBls12_381 binds CShake256Wide and requires an author secret; SchnorrBn254Arkworks binds Keccak256 and Bn254Eip197."`
     with:
     `"/// // Assert: Lnp22VeCat5 round-trips by name, projects ModuleLweCat5, and omits pairing collaborators and transfer author secret; DualLnp22SchnorrBls12_381 binds CShake256Wide and requires an author secret; SchnorrBn254Arkworks binds Keccak256 and Bn254Eip197."`,
     and replace:
     "/// assert_eq!(lnp_cat5.hash_to_scalar(), None);
/// assert!(!lnp_cat5.requires_author_envelope_secret_on_transfer());
/// assert_eq!(dual.hash_to_scalar(), Some(SuiteHashToScalarIdentifier::CShake256Wide));
/// assert!(dual.requires_author_envelope_secret_on_transfer());
/// assert_eq!(
///     bn254.target_group_encoding(),
///     Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)
/// );"
     with:
     "/// assert_eq!(lnp_cat5.hash_to_scalar(), None);
/// assert_eq!(lnp_cat5.target_group_encoding(), None);
/// assert!(!lnp_cat5.requires_author_envelope_secret_on_transfer());
/// assert_eq!(dual.hash_to_scalar(), Some(SuiteHashToScalarIdentifier::CShake256Wide));
/// assert!(dual.requires_author_envelope_secret_on_transfer());
/// assert_eq!(bn254.hash_to_scalar(), Some(SuiteHashToScalarIdentifier::Keccak256));
/// assert_eq!(
///     bn254.target_group_encoding(),
///     Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)
/// );".

  6. In `packages/proof-port/src/declaration/interface.rs`, replace:
     `"/// // Assert: ProveMint admits Mint and requires fresh single-use inputs after crash; ProveTransfer admits Asset Grant and refuses Entitlement Grant; Verify is stateless replayable without entropy."`
     with:
     `"/// // Assert: ProveMint admits Mint, consumes single-use inputs, and requires fresh single-use inputs after crash; ProveTransfer admits Asset Grant and refuses Entitlement Grant; Verify is stateless replayable without entropy."`,
     and replace:
     "/// assert!(prove_mint.consumes_single_use_inputs());
/// assert!(!verify.requires_entropy());"
     with:
     "/// assert!(prove_mint.consumes_single_use_inputs());
/// assert_eq!(
///     prove_mint.crash_repetition_policy(),
///     DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
/// );
/// assert!(!verify.requires_entropy());".

  7. In `packages/proof-port/src/declaration/interface_error.rs`, replace:
     `"/// // Covers: S32, X31, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE"`
     with:
     `"/// // Covers: S32, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE"`.

  8. In `packages/proof-port/src/declaration/interface_records.rs`, replace:
     `"/// // Covers: CD-01, CD-02, CR-09, S32, X31, BRANCH-DECLARATION-VALID, BRANCH-IDENTIFIER-CANONICAL-DECLARATION, BRANCH-RESOLVE-SLOT-PROFILE-PROVE-UNCHAINED-LNP22"`
     with:
     `"/// // Covers: CD-01, CD-02, CR-09, X31, BRANCH-DECLARATION-VALID, BRANCH-IDENTIFIER-CANONICAL-DECLARATION, BRANCH-RESOLVE-SLOT-PROFILE-PROVE-UNCHAINED-LNP22"`,
     replace:
     `"/// // Assert: performs_irreversible_effect is false, author_secret_key_slot is None, chains_previous_envelope is false, and output_form produces Lnp22VeCat5RegimeB."`
     with:
     `"/// // Assert: performs_irreversible_effect is false, chains_previous_envelope is false, author_secret_key_slot is None, witness_slot and wrap_coins_slot are populated, and output_form produces Lnp22VeCat5RegimeB."`,
     and replace:
     `"/// assert!(profile.witness_slot.is_some());"`
     with:
     "/// assert!(profile.witness_slot.is_some());
/// assert!(profile.wrap_coins_slot.is_some());".

  9. In `packages/proof-port/src/declaration/test.rs`, replace:
     `"    struct ExpectedMemberProjection {"`
     with:
     "    #[derive(Debug, PartialEq, Eq)]
    struct ExpectedMemberProjection {",
     and replace:
     "    // Act & Assert
    for case in cases {
        let label = case.member.name();
        assert_eq!(case.member.capability_choice(), case.capability, \"{label}\");
        assert_eq!(
            case.member.envelope_algebra(),
            case.envelope_algebra,
            \"{label}\"
        );
        assert_eq!(
            case.member.statement_version(),
            case.statement_version,
            \"{label}\"
        );
        assert_eq!(case.member.kem_construction(), case.kem, \"{label}\");
        assert_eq!(
            case.member.envelope_construction(),
            case.envelope,
            \"{label}\"
        );
        assert_eq!(case.member.proof_construction(), case.proof, \"{label}\");
        assert_eq!(
            case.member.compatibility_statement_form(),
            case.compat_form,
            \"{label}\"
        );
        assert_eq!(case.member.chaining_mode(), case.chaining, \"{label}\");
        assert_eq!(case.member.soundness_mode(), case.soundness, \"{label}\");
        assert_eq!(
            case.member.uses_lattice_prover(),
            case.uses_lattice,
            \"{label}\"
        );
        assert_eq!(
            case.member.uses_pairing_prover(),
            case.uses_pairing,
            \"{label}\"
        );
        assert_eq!(case.member.hash_to_scalar(), case.hash_to_scalar, \"{label}\");
        assert_eq!(
            case.member.target_group_encoding(),
            case.target_group,
            \"{label}\"
        );
        assert_eq!(
            case.member.author_secret_key_form_on_transfer(),
            case.author_secret_form,
            \"{label}\"
        );
        assert_eq!(
            case.member.requires_author_envelope_secret_on_transfer(),
            case.requires_author_secret,
            \"{label}\"
        );
    }"
     with:
     "    // Act
    let actual_projections = cases
        .iter()
        .map(|case| {
            let member = case.member;
            (
                member.name(),
                ExpectedMemberProjection {
                    member,
                    capability: member.capability_choice(),
                    envelope_algebra: member.envelope_algebra(),
                    statement_version: member.statement_version(),
                    kem: member.kem_construction(),
                    envelope: member.envelope_construction(),
                    proof: member.proof_construction(),
                    compat_form: member.compatibility_statement_form(),
                    chaining: member.chaining_mode(),
                    soundness: member.soundness_mode(),
                    uses_lattice: member.uses_lattice_prover(),
                    uses_pairing: member.uses_pairing_prover(),
                    hash_to_scalar: member.hash_to_scalar(),
                    target_group: member.target_group_encoding(),
                    author_secret_form: member.author_secret_key_form_on_transfer(),
                    requires_author_secret: member.requires_author_envelope_secret_on_transfer(),
                },
                case,
            )
        })
        .collect::<Vec<_>>();

    // Assert
    for (label, actual, expected) in actual_projections {
        assert_eq!(&actual, expected, \"{label}\");
    }".

  10. In `packages/proof-port/src/declaration/test_declarations.rs`, replace:
      "    // Arrange
    let members = DeliveryProofIdentifier::ALL;

    // Act & Assert
    for member in members {
        let params = member
            .declaration_params()
            .expect(\"canonical declaration_params must succeed\");
        let decl = DeliveryProofMemberDeclaration::try_new(params)
            .expect(\"canonical declaration must pass try_new\");"
      with:
      "    // Arrange
    let members = DeliveryProofIdentifier::ALL;
    let cat5_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            ..Default::default()
        });
    let bls_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
            ..Default::default()
        });

    // Act
    let declarations = members
        .into_iter()
        .map(|member| {
            let params = member
                .declaration_params()
                .expect(\"canonical declaration_params must succeed\");
            let decl = DeliveryProofMemberDeclaration::try_new(params)
                .expect(\"canonical declaration must pass try_new\");
            (member, decl)
        })
        .collect::<Vec<_>>();

    // Assert
    for (member, decl) in declarations {",
      and replace:
      "    // Arrange specific cross-category and chain-forms membership probes
    let cat5_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            ..Default::default()
        });
    let bls_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
            ..Default::default()
        });

    // Act & Assert"
      with `""`.

  11. In `packages/proof-port/src/declaration/test_declarations.rs`, prefix each of the 23 row label literals in `member_declaration_try_new_refuses_soundness_presence_pairwise_algebra_empty_slots_and_mismatches` with its proven branch tag:
      - replace `"\"missing_soundness_profile_on_lnp22_cat5\","` with `"\"BRANCH-DECLARATION-SOUNDNESS-PROFILE-PRESENCE-MISMATCH: missing_soundness_profile_on_lnp22_cat5\","`;
      - replace `"\"missing_soundness_profile_on_dual_hybrid\","` with `"\"BRANCH-DECLARATION-SOUNDNESS-PROFILE-PRESENCE-MISMATCH: missing_soundness_profile_on_dual_hybrid\","`;
      - replace `"\"unexpected_soundness_profile_on_classical_schnorr\","` with `"\"BRANCH-DECLARATION-SOUNDNESS-PROFILE-PRESENCE-MISMATCH: unexpected_soundness_profile_on_classical_schnorr\","`;
      - replace `"\"pairwise_ml_kem_1024_algebra_refused\","` with `"\"BRANCH-DECLARATION-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: pairwise_ml_kem_1024_algebra_refused\","`;
      - replace `"\"pairwise_ml_kem_1024_p384_algebra_refused\","` with `"\"BRANCH-DECLARATION-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: pairwise_ml_kem_1024_p384_algebra_refused\","`;
      - replace `"\"empty_verifier_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_verifier_forms\","`;
      - replace `"\"empty_credential_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_credential_forms\","`;
      - replace `"\"empty_statement_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_statement_forms\","`;
      - replace `"\"empty_proof_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_proof_forms\","`;
      - replace `"\"empty_mint_witness_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_mint_witness_forms\","`;
      - replace `"\"empty_transfer_witness_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_transfer_witness_forms\","`;
      - replace `"\"empty_wrap_coins_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_wrap_coins_forms\","`;
      - replace `"\"empty_chain_forms\","` with `"\"BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED: empty_chain_forms\","`;
      - replace `"\"capability_choice_mismatch_cat3_on_cat5\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: capability_choice_mismatch_cat3_on_cat5\","`;
      - replace `"\"kem_construction_mismatch\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: kem_construction_mismatch\","`;
      - replace `"\"cross_category_cat3_verifier_on_cat5\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: cross_category_cat3_verifier_on_cat5\","`;
      - replace `"\"cross_category_cat3_credential_on_cat5\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: cross_category_cat3_credential_on_cat5\","`;
      - replace `"\"classical_schnorr_admitting_chain_pq\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: classical_schnorr_admitting_chain_pq\","`;
      - replace `"\"transfer_witness_in_mint_witness_set\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: transfer_witness_in_mint_witness_set\","`;
      - replace `"\"author_secret_key_present_on_unchained_lnp22\","` with `"\"BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH: author_secret_key_present_on_unchained_lnp22\","`;
      - replace `"\"unexpected_hash_to_scalar_on_pure_pq\","` with `"\"BRANCH-DECLARATION-PAIRING-COLLABORATOR-MISMATCH: unexpected_hash_to_scalar_on_pure_pq\","`;
      - replace `"\"keccak256_hash_to_scalar_on_dual_hybrid\","` with `"\"BRANCH-DECLARATION-PAIRING-COLLABORATOR-MISMATCH: keccak256_hash_to_scalar_on_dual_hybrid\","`;
      - replace `"\"wrong_target_group_on_bn254_schnorr\","` with `"\"BRANCH-DECLARATION-PAIRING-COLLABORATOR-MISMATCH: wrong_target_group_on_bn254_schnorr\","`;
      and replace:
      "    // Act & Assert
    for (label, params, expected_err) in cases {
        let actual = DeliveryProofMemberDeclaration::try_new(params);
        assert_eq!(actual, Err(expected_err), \"{label}\");
    }"
      with:
      "    // Act
    let outcomes = cases
        .into_iter()
        .map(|(label, params, expected_err)| {
            (label, DeliveryProofMemberDeclaration::try_new(params), expected_err)
        })
        .collect::<Vec<_>>();

    // Assert
    for (label, actual, expected_err) in outcomes {
        assert_eq!(actual, Err(expected_err), \"{label}\");
    }".

  12. In `packages/proof-port/src/declaration/test_descriptors_and_errors.rs`, replace:
      "use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};"
      with:
      "use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ReissueWitnessFormDescriptor,
};",
      replace:
      "use super::{
    DeliveryProofAuthorSecretSlotExpectationOverrides,
    DeliveryProofCollaboratorExpectationOverrides, DeliveryProofCollaboratorRole,
    DeliveryProofCrossSlotConstraintOverrides, DeliveryProofCrossSlotRelation,
    DeliveryProofDeclarationDomain, DeliveryProofDeclarationError, DeliveryProofIdentifier,
    DeliveryProofInheritedProperty, DeliveryProofInputSlot, DeliveryProofOperationKind,
    DeliveryProofOutputInheritanceOverrides, DeliveryProofWitnessSlotExpectationOverrides,
    DeliveryProofWrapCoinsSlotExpectationOverrides,
    build_delivery_proof_author_secret_slot_expectation,
    build_delivery_proof_collaborator_expectation, build_delivery_proof_cross_slot_constraint,
    build_delivery_proof_input_form_set, build_delivery_proof_interval_slot_forms,
    build_delivery_proof_member_declaration, build_delivery_proof_output_inheritance,
    build_delivery_proof_witness_slot_expectation,
    build_delivery_proof_wrap_coins_slot_expectation,
};"
      with:
      "use super::{
    DeliveryProofAuthorSecretSlotExpectationOverrides, DeliveryProofDeclarationDomain,
    DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind, DeliveryProofWitnessSlotExpectationOverrides,
    DeliveryProofWrapCoinsSlotExpectationOverrides,
    build_delivery_proof_author_secret_slot_expectation, build_delivery_proof_member_declaration,
    build_delivery_proof_witness_slot_expectation,
    build_delivery_proof_wrap_coins_slot_expectation,
};",
      replace:
      `"/// Arrange: canonical Lnp22VeCat5 declaration alongside built witness, wrap-coins (AssetScoped, EntitlementScoped, and pairwise Unscoped), and author-secret slot expectations plus built input-form-set, constraint, collaborator, and inheritance records."`
      with:
      `"/// Arrange: canonical Lnp22VeCat5 declaration alongside built witness, wrap-coins (AssetScoped, EntitlementScoped, and pairwise Unscoped), and author-secret slot expectations."`,
      replace:
      "    let input_set = build_delivery_proof_input_form_set(Default::default());
    let constraint =
        build_delivery_proof_cross_slot_constraint(DeliveryProofCrossSlotConstraintOverrides {
            relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
            primary_slot: Some(DeliveryProofInputSlot::DeliveryStatement),
            secondary_slot: Some(DeliveryProofInputSlot::DeliveryProof),
        });
    let collaborator = build_delivery_proof_collaborator_expectation(
        DeliveryProofCollaboratorExpectationOverrides {
            role: Some(DeliveryProofCollaboratorRole::TranscriptDigestAndXof),
            required_for_operation: Some(true),
        },
    );
    let inheritance =
        build_delivery_proof_output_inheritance(DeliveryProofOutputInheritanceOverrides {
            property: Some(DeliveryProofInheritedProperty::CredentialForm),
            source_slot: Some(DeliveryProofInputSlot::ParameterSet),
        });"
      with `""`,
      replace:
      "    assert_eq!(
        mint_intervals,
        build_delivery_proof_interval_slot_forms(Default::default())
    );"
      with:
      "    assert_eq!(
        mint_intervals.old_interval_form,
        IntervalIndexFormDescriptor::GenesisZero
    );
    assert_eq!(
        mint_intervals.new_interval_form,
        IntervalIndexFormDescriptor::GenesisZero
    );",
      and replace:
      "    assert_eq!(
        author_secret.custody_class,
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        author_secret.material_kind,
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        input_set.parameter_set_form,
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        constraint.relation,
        DeliveryProofCrossSlotRelation::StatementAndProofBinding
    );
    assert!(collaborator.required_for_operation);
    assert_eq!(
        inheritance.source_slot,
        DeliveryProofInputSlot::ParameterSet
    );"
      with `""`.

  13. In `packages/proof-port/src/declaration/test_operations_and_soundness.rs`, prefix each of the 24 row labels in `operation_kind_gates_purposes_across_identity_scopes_and_projects_execution_posture` with its proven branch tag:
      - replace `"\"prove_mint+mint+asset\","` with `"\"BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT: prove_mint+mint+asset\","`;
      - replace `"\"prove_mint+mint+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT: prove_mint+mint+entitlement\","`;
      - replace `"\"prove_mint+replacement+asset\","` with `"\"BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT: prove_mint+replacement+asset\","`;
      - replace `"\"prove_mint+replacement+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT: prove_mint+replacement+entitlement\","`;
      - replace `"\"prove_mint+resale+asset\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_mint+resale+asset\","`;
      - replace `"\"prove_mint+resale+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_mint+resale+entitlement\","`;
      - replace `"\"prove_mint+grant+asset\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_mint+grant+asset\","`;
      - replace `"\"prove_mint+grant+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_mint+grant+entitlement\","`;
      - replace `"\"prove_transfer+resale+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: prove_transfer+resale+asset\","`;
      - replace `"\"prove_transfer+resale+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: prove_transfer+resale+entitlement\","`;
      - replace `"\"prove_transfer+grant+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: prove_transfer+grant+asset\","`;
      - replace `"\"prove_transfer+grant+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_transfer+grant+entitlement\","`;
      - replace `"\"prove_transfer+mint+asset\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_transfer+mint+asset\","`;
      - replace `"\"prove_transfer+mint+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_transfer+mint+entitlement\","`;
      - replace `"\"prove_transfer+replacement+asset\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_transfer+replacement+asset\","`;
      - replace `"\"prove_transfer+replacement+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: prove_transfer+replacement+entitlement\","`;
      - replace `"\"verify+mint+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+mint+asset\","`;
      - replace `"\"verify+mint+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+mint+entitlement\","`;
      - replace `"\"verify+resale+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+resale+asset\","`;
      - replace `"\"verify+resale+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+resale+entitlement\","`;
      - replace `"\"verify+replacement+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+replacement+asset\","`;
      - replace `"\"verify+replacement+entitlement\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+replacement+entitlement\","`;
      - replace `"\"verify+grant+asset\","` with `"\"BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE: verify+grant+asset\","`;
      - replace `"\"verify+grant+entitlement\","` with `"\"BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE: verify+grant+entitlement\","`;
      replace:
      "    // Act & Assert
    for (label, op, purpose, scope, expected) in cases {
        assert_eq!(op.admits_purpose(purpose, scope), expected, \"{label}\");
    }"
      with:
      "    // Act
    let outcomes = cases.map(|(label, op, purpose, scope, expected)| {
        (label, op.admits_purpose(purpose, scope), expected)
    });

    // Assert
    for (label, actual, expected) in outcomes {
        assert_eq!(actual, expected, \"{label}\");
    }";
      and prefix each of the 9 row labels in `lnp22_qrom_soundness_profile_admits_canonical_invariants_and_refuses_every_deviation` with its proven branch tag:
      - replace `"\"zero_c_bar\","` with `"\"BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-RELAXATION-REFUSED: zero_c_bar\","`;
      - replace `"\"c_bar_two\","` with `"\"BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-RELAXATION-REFUSED: c_bar_two\","`;
      - replace `"\"zero_alpha_slack\","` with `"\"BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-SLACK-REFUSED: zero_alpha_slack\","`;
      - replace `"\"alpha_slack_three\","` with `"\"BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-SLACK-REFUSED: alpha_slack_three\","`;
      - replace `"\"three_fiat_shamir_rounds\","` with `"\"BRANCH-LNP22-SOUNDNESS-INVALID-ROUND-COUNT-OR-DIGEST-BITS-REFUSED: three_fiat_shamir_rounds\","`;
      - replace `"\"five_fiat_shamir_rounds\","` with `"\"BRANCH-LNP22-SOUNDNESS-INVALID-ROUND-COUNT-OR-DIGEST-BITS-REFUSED: five_fiat_shamir_rounds\","`;
      - replace `"\"digest_bits_256\","` with `"\"BRANCH-LNP22-SOUNDNESS-INVALID-ROUND-COUNT-OR-DIGEST-BITS-REFUSED: digest_bits_256\","`;
      - replace `"\"outer_parallel_repetition_one\","` with `"\"BRANCH-LNP22-SOUNDNESS-OUTER-PARALLEL-REPETITION-REFUSED: outer_parallel_repetition_one\","`;
      - replace `"\"outer_parallel_repetition_four\","` with `"\"BRANCH-LNP22-SOUNDNESS-OUTER-PARALLEL-REPETITION-REFUSED: outer_parallel_repetition_four\","`.

  14. In `packages/proof-port/src/declaration/test_slot_profiles.rs`, replace:
      `"/// Assert: chains_previous_envelope and carries_shared_t3_context_digest are false, author_secret_key_slot and delivery_proof_input_form are None, witness and wrap-coins ceilings and custody rules match upstream constants, ProverMaskingEntropy is required, and EmittedDeliveryProof plus 7 inheritance entries are returned."`
      with:
      `"/// Assert: resolved parameter-set, statement, recipient-key, envelope, principal, entitlement, and interval forms match each stage plan, chains_previous_envelope and carries_shared_t3_context_digest are false, author_secret_key_slot and delivery_proof_input_form are None, witness and wrap-coins ceilings and custody rules match upstream constants, 3 cross-slot constraints, required ProverMaskingEntropy, and FreshSingleUseInputsAfterCrash are projected, and EmittedDeliveryProof plus 7 inheritance entries are returned."`.

