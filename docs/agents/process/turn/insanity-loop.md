# Insanity Loop

Breaks a repeating failure: the agent discards its prior reasoning and restarts the task from evidence.

Applies whenever work repeats a failed or rejected attempt, both views. This is a Process topic — it governs all other work.

Hard reset and re-evaluate this task from evidence.

Discard all previous reasoning, explanations, assumptions, inferred motives, and proposed solutions. They are untrusted. Do not invent why the user requested the work or why an edit was rejected.

Follow the repository rules exactly:

- Read `docs/agents/index.md` completely.
- Read every Process topic the index lists, completely.
- Use the routing matrix in `docs/agents/index.md` to identify and completely read every applicable Standards topic.
- Read the target folder's complete module documentation (`Requirements:`, cross-references, and branch contract), its dependency-map row and cited requirements, and every cross-referenced folder's module documentation.
- Before analysis, output a read manifest listing exactly what was read.

Authority is defined by `docs/agents/process/turn/precedence.md`: the latest explicit user instruction outranks the repository Instructions, and the Instructions outrank the statement of work.

Follow `docs/agents/process/turn/loop.md` exactly: Read → Analyze → Explain → Propose → (Edit → Lint) → Halt.

Treat the latest user correction literally. It is not evidence for a new theory. Use only facts established by the latest user instruction, the current repository state, the folder's module documentation and planning documents, and the rules actually read.

A rejection or revert means exactly what `docs/agents/process/turn/precedence.md` states: a compliance mismatch. It does not prove that the entire approach, every edit, the task, or the user’s intent was wrong.

Review prior work element by element against the applicable requirements:

- preserve elements that satisfy the rules;
- identify the specific element or elements that fail;
- correct only those elements;
- do not change valid work merely because another element failed;
- do not repeat an element merely because it appeared in a rejected attempt;
- do not replace an uncertain diagnosis with speculation.

Follow `docs/agents/process/turn/scope.md`: work only within the explicitly authorized folder or file and work stage. Silence in a prose summary does not exempt an exported symbol or tag from its governing standard.

Follow the applicable Standards topics from `docs/agents/index.md`, including `docs/agents/standards/structure/tdd-ordering.md` for dependency order and test-first work.

If the work requires another folder, a refactor, a missing producer, an underspecified contract, or an out-of-scope change, follow `docs/agents/process/turn/discovery-halt.md`: report Discovery, Impact, and the Proposed planning update, then stop. Do not invent a workaround.

If editing is not explicitly authorized, do not edit. If editing is authorized, edit exactly one file, lint it with the approved internal tool, report lint and test evidence as required by `docs/agents/process/proof/linting-proof.md`, and stop.

Do not defend prior work. Do not infer rejection causes. Do not globally discard valid work. If the exact compliant action cannot be established from the evidence and rules, state that plainly and halt.
