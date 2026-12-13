# Scope

Every assignment has a boundary. This topic owns that boundary: how it is **drawn**, how it is **respected**, and how it is **stated**.

The three are not symmetric. Drawing a scope is a planning role's act; respecting one is an implementation role's; stating one is done by every role, every turn. What unites them is that all three fail the same way — a boundary that is wrong, exceeded, or incompletely described loses work that nobody notices is missing.

Applies to every turn, both views. This is a Process topic — it governs all other work.

## What scope is

**Scope is the node folder, package, planning document, or file and work stage you were handed — not a partial subset of the symbols inside it.** It bounds *where* you work: this file, this folder, this package. It does not bound *how completely* you finish the unit you were given.

That distinction is the whole topic. Expanding sideways — another folder, another package, an unrequested refactor — is a scope violation. Doing the assigned file or folder partially is not staying in scope; it is leaving the work unfinished.

## Drawing a scope

A scope is drawn deliberately, before implementation starts, around **one node folder** (or one package/milestone in planning roles) — and planning roles resolve what belongs inside it rather than leaving the implementer to decide.

The node folder is this repo's unit of implementation, and its anatomy is owned by [workplan-structure](../../standards/structure/workplan-structure.md): flat child folders beneath a package's library root, explicit module-documentation cross-references, `Requirements:` tags, and branch contracts, with no `"check if"` or `"determine whether"` deferred to implementation.

What belongs here is the principle those rules serve: **a boundary drawn loosely is a boundary the implementer must guess at**, and an implementer who guesses will guess small.

<a id="respecting-a-scope"></a>
## Respecting a scope

Stay in the exact scope you were given. Do not expand it, and do not edit outside it. Work needed outside scope is a discovery, not a liberty — report it and halt (see [discovery-halt](discovery-halt.md)). In interactive work, the one-file-per-turn rule is owned by [loop](loop.md); in orchestrated runs, the role's permitted files are owned by [orchestration](../orchestration.md) and [roles](../roles.md).

<a id="context-the-user-hands-you"></a>
### Context the user hands you

Ambient context means nothing **until the user references it** (see [precedence](precedence.md)). A selection delivered with an instruction is that reference. When the user highlights a range or names a folder and invokes a command against it, that designation carries the same authority as the words of the command itself. It is the user's explicit instruction, first in the authority order.

The distinction is the act, not the appearance. The open file, the cursor position, and the terminal output are merely *present*; a selection passed with an instruction was *given*.

Two consequences:

- The selection is the scope. Do not read above or below a selected range to find extra work, and do not substitute a region you judge more relevant.
- If the selection cannot support the instruction — it is a fragment, or it spans more than the instruction addresses — report that and halt (see [discovery-halt](discovery-halt.md)). Do not read outward to repair it.

<a id="node-silence-is-not-exclusion"></a>
### Summary silence is not exclusion

A folder's module documentation declares `Requirements:` tags and branch contracts; it does not enumerate every auxiliary type, builder, or TypeScript guard symbol the folder's exported interface requires. The symbols come from the interface's export surface on disk.

So where an interface exports seven types, every step in that folder is completed to the standard that governs it — in TypeScript, every owned type guarded ([guards](../../standards/code/guards.md)) and proven in the interface and guard tests ([tests](../../standards/testing/tests.md)); in both Rust and TypeScript, every owned object type built (and invalidated where untrusted, or multi-sample form-built for product types; [mocks](../../standards/testing/mocks.md)), and every requirement tag and branch tag proven with a matching `Covers:` header ([tests](../../standards/testing/tests.md)).

<a id="infill-and-report--never-ask-permission-to-comply"></a>
### Infill and report — never ask permission to comply

When module documentation is silent on an auxiliary symbol that a governing standard requires for the folder's declared contract, supply it inside the folder and **report any unstated module-documentation addition in your final response** so `fix` can record it if needed.

**Do not halt to ask whether to follow a rule.** A topic that already answers the question has already given you permission; asking again defers compliance to the user. Halting is for crossing a boundary — another folder, another package, a missing producer you cannot supply here ([discovery-halt](discovery-halt.md)) — never for obeying a standard inside the folder or file you were handed.

## Stating a scope

### Always the whole scope, never the delta

When a scope changes in an interactive turn — something is added, finished, dropped, or corrected — **restate the entire scope**. Never state only the change. An orchestrated run's scope is its selection and is not restated.

The restatement is **complete and dispositioned**: every item, with its current state. Finished items are listed as finished, not omitted for brevity.

Forbidden forms, all of which are deltas wearing a restatement's clothes:

```
plus the two we discussed
as before, but with X added
same as above, with Y dropped
the rest unchanged
(and the remaining items from earlier)
```

**Scope canary.** A restatement that references prior state instead of enumerating it, or that omits items on the grounds they are already done, is discarded (see [traceability](traceability.md)).

<a id="coverage-canary"></a>
### Coverage canary

In an interactive turn, a file or step that owns symbols reports its enumeration: every symbol the folder's interface exports, and each one's disposition for this step ("no mock required" for a string-literal alias or enum is stated, never omitted). A response with no enumeration, or naming fewer symbols than the interface exports, is discarded (see [traceability](traceability.md)).

A folder's test and doctest steps enumerate the same way over the obligations declared in the folder's module documentation: every `Requirements:` tag (`REQ-ID` / `REQ-ID@vN`) and every branch tag (`BRANCH-ID` / `BRANCH-ID@vN`), paired with the `Covers:` test block or executable documentation example that proves it. A response leaving any tag unmatched is discarded (see [traceability](traceability.md)).

In an orchestrated run, the files' `Covers:` headers and dispositions are the enumeration: the run does not report it, and [validate](../roles/planning/validate.md) checks it against the module documentation.

## Precedence

This topic outranks any individual plan or prompt. Any step that widens a build beyond its assigned node folder, treats a brief summary as a licence to omit required guards/builders/tests for exported types, or asks the implementer to guess what is in scope is defective — comply with this topic and report the discrepancy (see [precedence](precedence.md)).
