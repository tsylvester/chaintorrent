# Terminal policy

Agents are restrained to their internal tools. Terminal command execution is denied by default; a tiny allowlist admits only read-only static analysis that has no internal-tool equivalent, bound per language by check category. This topic owns the **policy**; enforcement is per-environment (see each environment's terminal-guard adapter).

Cited by: every environment's instruction file and terminal-guard adapter. Governed by all Process topics.

## Precedence

This policy outranks the statement of work. An agent that runs a denied command, or routes around the guard, is defective — comply, and if a command is genuinely needed, stop and ask the user to run it.

## Members

- [The two-gate test](terminal-policy/two-gate-test.md)
- [Receipts](terminal-policy/receipts.md)
- [By category](terminal-policy/by-category.md)
- [Asymmetry — bias to deny](terminal-policy/asymmetry.md)
- [The engine (canonical spec)](terminal-policy/engine.md)
- [Enforcement is per-environment](terminal-policy/enforcement.md)
