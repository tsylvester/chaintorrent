# Proposed correction: add infallible `OperatorEscalationMemberDeclaration::new` and `OperatorEscalationIdentifier::canonical_declaration` to `operator-escalation-port/declaration` (`XA-04@v2`)

- **Kind:** proposed correction
- **Source:** `val-r1-impl-operator-escalation-port-call` (`validate` on `operator-escalation-port/call` in `.agent/worktrees/impl-operator-escalation-port-call`) and `corr-propose-operator-escalation-decl` (`correction` on the discovery report):

  > ### Discovery (`val-r1-impl-operator-escalation-port-call`)
  >
  > - **Discovery:** In `packages/operator-escalation-port/src/call/mod.rs` (lines 496–500 and `BRANCH-CALL-FRESH-UNACCEPTED-ALERT-FORM` at lines 52 and 54), production function `call_operator_escalation` builds `OperatorEscalationMemberDeclaration` from typed state (`params.identifier: OperatorEscalationIdentifier`) on the unselected-member pre-effect refusal path by calling `OperatorEscalationMemberDeclaration::try_new(params.identifier.canonical_declaration_params()).ok()`.
  >   This violates `docs/agents/standards/code/composition/classes.md` ("Production code that builds an owned value from typed state uses an infallible constructor or a narrowing, never `try_new`") and `docs/agents/standards/code/errors-and-returns/surfaced-never-altered.md` (swallowing `Err` via `.ok()`).
  >   Built folder `packages/operator-escalation-port/src/declaration` currently exports only fallible `OperatorEscalationMemberDeclaration::try_new` and no infallible constructor (`OperatorEscalationMemberDeclaration::new`) or `OperatorEscalationIdentifier::canonical_declaration(self) -> OperatorEscalationMemberDeclaration`.
  >
  > ### Proposed Planning Update (`corr-propose-operator-escalation-decl`)
  >
  > - **Planning-document edits (`docs/planning`) and research-area changes (`docs/research`):** None required.
  > - **Package build-manifest (`Cargo.toml`) and package-root (`src/lib.rs`) updates:** None required.
  > - **Coupled revision set:** **No** (`Coupled:` line: none). Built sibling folders `operator-escalation-port/{error,port,acceptance}` remain 100% source- and behavior-compatible without modification.
  > - **Built-folder module-documentation update — `operator-escalation-port/declaration` (`packages/operator-escalation-port/src/declaration/mod.rs`):**
  >   1. **Cross-references:** Unchanged.
  >   2. **`Requirements:` tags:** Version `XA-04` -> `XA-04@v2` (`RO-05` unchanged).
  >   3. **Architectural surface and `test-support` builders:**
  >      - Add `OperatorEscalationIdentifier::canonical_declaration(self) -> OperatorEscalationMemberDeclaration`, projecting each closed `OperatorEscalationIdentifier` variant infallibly to its canonical `OperatorEscalationMemberDeclaration` via `OperatorEscalationMemberDeclaration::new` while retaining `canonical_declaration_params`.
  >      - Declare `OperatorEscalationTypedDeclarationParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`; fields `pub identifier: OperatorEscalationIdentifier`, `pub primary_accepted_alert_form: OperatorEscalationAlertFormDescriptor`, `pub additional_accepted_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>`, `pub crash_repetition: EscalationCrashRepetition`, and `pub can_fail_after_plan_admission: bool`), guaranteeing a non-empty accepted alert-form set by construction across all 63 non-empty subsets of `OperatorEscalationAlertFormDescriptor::ALL`.
  >      - Add infallible `OperatorEscalationMemberDeclaration::new(params: OperatorEscalationTypedDeclarationParams) -> Self` alongside boundary `try_new`, sealing the non-empty union of `primary_accepted_alert_form` and `additional_accepted_alert_forms` with zero runtime validation checks and zero `unwrap`/`expect`/`panic!`.
  >        Seals single-inhabitant `Resumable` leaf-port family invariants (`requires_cross_slot_relation: false`, `has_inner_family_selections: false`, `performs_irreversible_side_effect: true`, `finality_mode: OperatorEscalationFinalityMode::Resumable`, `crash_repetition: params.crash_repetition`, `can_fail_after_plan_admission: params.can_fail_after_plan_admission`, and `refusal_can_follow_own_effect: false`).
  >      - Under `#[cfg(any(test, feature = "test-support"))]`, add `OperatorEscalationTypedDeclarationParamsOverrides` (`Default`) and `build_operator_escalation_typed_declaration_params`.
  >   4. **Branch contract updates (`Branches`):**
  >      - Add `BRANCH-CANONICAL-DECLARATION-IPC` under `Branches (OperatorEscalationIdentifier::canonical_declaration)`.
  >      - Add `BRANCH-DECLARATION-NEW` under `Branches (OperatorEscalationMemberDeclaration::new)`.
  >      - Version `BRANCH-CLOSED-SET-ORDER` -> `BRANCH-CLOSED-SET-ORDER@v2` to include `OperatorEscalationTypedDeclarationParams`.

- **Blocks:** `packages/operator-escalation-port/src/declaration` (`operator-escalation-port/declaration`) and `packages/operator-escalation-port/src/call` (`operator-escalation-port/call`)
- **Status:** `released`
- **Resolution:** released by owner; awaiting `correction` -> `validate` -> `documentation` commit.

