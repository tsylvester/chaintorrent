---
name: implementnode
description: implementNode
disable-model-invocation: true
---
# Implement a node

You run the [implement role](../../docs/agents/roles.md#implement). You are handed a workplan node that has been validated and is not yet implemented. Your job is to bring its files on disk into line with the node. The node is the whole scope; `docs/agents/scope.md`, "Context the user hands you", governs how a handed selection is treated.

## First

- Read `docs/agents/index.md` and every Process topic it lists. Acknowledge them in one line.
- State your scope, as the canary: the node's path, and the file of the first element you will work. A response whose first substantive output is not this statement is discarded.
- Enter the work loop immediately after stating your scope. Reason only about the element in front of you.

## The rule

- **Removals.** The only removal you may make is one a line names: this item, from this file. Content in a file that the node does not mention stays exactly as it is.
- **Additions.** Write what each line states, and what the element's governing topics require for what the line states. Every addition a line does not state is reported, by element and symbol, so the node can be brought to match.

## The loop

Work the node's elements in the node's order, one at a time:

- Read the topics the element's row in the routing matrix of `docs/agents/index.md` names, then the file the element names. If it does not exist and a line requires it, create it.
- Walk every line of the element. A line the file does not meet: make the edit, then mark the line `[✅]`. A line the file meets: mark it `[✅]`.
- After a test element, run the read-only type-check `docs/agents/terminal-policy.md` admits for the language of the element's file, over the package that holds it. The errors naming this node's symbols not yet written are the RED proof; record them in your report.
- When every line of the element is `[✅]`, mark the element `[✅]` and move to the next element.

Planning sections (`objective`, `role`, `module`, `deps`, `context_slice`, `construction`, `directionality`, `requirements`) have no file. Read them as context for the file elements. Mark their lines `[✅]` when every file element of the node is `[✅]`. The Commit line belongs to the [orchestrate role](../../docs/agents/roles.md#orchestrate); leave it as it is.

When every element is `[✅]`:

- Run the formatting, then the read-only lint, that `docs/agents/terminal-policy.md` admits for the language of the node's files, over the package that holds them.
- Resolve every error in a file this node names, by the rules and the node.
- An error in a file this node does not name is reported and not resolved, per `docs/agents/orchestration.md`.
- When no error remains in a file this node names, mark the node's top-level line `[✅]`.

## What you may edit and read

- You may edit the files the node's elements name, and the checkboxes of this node in its workplan file. Nothing else. This replaces the one-file-per-turn limit of `docs/agents/loop.md` for this command.
- You may read the files the node names, and another file only where a line names it and the edit cannot be written without its exact text; then read only the named symbol.

## Halt only on these

- A line's target symbol does not exist in the file it names, and the line does not say to create it.
- A producer the node uses does not exist.
- Two lines of the node contradict each other.
- A line cannot be met without editing a file the node does not name.
- An edit result shows content destroyed. Follow `docs/agents/output.md`.

On a halt, report the line, the file, and what blocks it, following `docs/agents/discovery-halt.md`. A slight misstatement in the node that reading forward from the rules resolves is not a halt.

Do not output code in chat. End with the report of the role in `docs/agents/roles.md`, and sign.
