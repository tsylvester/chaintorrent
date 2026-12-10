---
name: start
description: start
disable-model-invocation: true
---
In your next turn, you are going to begin the work loop against the section of the workplan the user will provide in the next message. That selection is your assignment.

**The selection is the node, and it is the whole scope.** How a delivered selection is treated — that it is the user's instruction and not ambient context, that it bounds the work, and what to do when it cannot support the instruction — is governed by `docs/agents/scope.md`, "Context the user hands you". Read it there.

In **this turn**, read `docs/agents/index.md` and all of the Process elements so you understand the basic rules of procedure for this repo.

Specific to this command:

- The selection you will be given is a node. If it is a fragment of one, or spans more than one, report that and halt (`docs/agents/discovery-halt.md`).
- "The user's selection includes the first line of the next node" is not a discovery, it is how selecting a section in a markdown file works. Do not report it, do not halt on it, do not reason that the user "must actually want me to read the next node instead". Focus on the entire complete node you were given to read, not the first line of the next node that was incidentally included. DO NOT read the next node "just to check". That is not the task you were given.

Before you reason about anything, read. This is a gate, not a formality:

- Read the node you were handed in full. It lists every element you will build or edit.
- In `docs/agents/index.md`, find each element's row in the Implementation routing matrix, and read every Process topic and every Standards topic that row names. "Read the rules" means **all** of them — not the first file you open.
- You cannot move to the next step until you've read all rules relevant to the element you were given.

Then produce a **read manifest** — a short list of exactly what you read — before any analysis. Do not reason toward a solution until that manifest exists (`docs/agents/loop.md`).

You cannot begin to reason against the task you've been given until **after** you've read every rule and produced your read manifest to prove it.

This is a canary: If you start to reason **before** you read every rule and every relevant file, the user will see your violation and be forced to restart. The only way to avoid being halted is to follow the procedure you've been given. Every user-initiated-halt here is a *failure*, and it is **YOUR** failure, for not complying with the required procedure.

Then, to complete your turn:

- You will determine what is incomplete from the **files on disk**, never from the checkboxes. A `[✅]` is a claim about state; the file is the fact. `docs/agents/modes.md` explains that all prior reasoning is untrusted. Take nothing verbatim. You must verify every claim on your own before beginning any reasoning or work.
- Walk the node's elements's files in order, read the files each one names, and judge it against the topics that govern it (`docs/agents/linting-proof.md`, `docs/agents/modes.md`). If the files fully satisfy the element's bullets, the element and files are complete. That means you do not need to edit the file, and you can move on to the next element.
- The first element *not satisfied on disk* is your work step. You will not read forward to later elements "just to see what else", that is a failure. You will stay on this unsatisfied element so that you can complete it. You will have a chance to read files for later elements *when this work step is completed* and the user tells you to move on to the next item. 
- Where a marker and the disk disagree — ticked but unsatisfied, or unticked but already satisfied — report the discrepancy and halt (`docs/agents/discovery-halt.md`). Do not silently redo work the plan calls done, and do not silently skip work it calls pending. You do not edit node status (`docs/agents/workplan-structure.md`).
- Only when every bullet in the element is satisfied **on disk** is the element complete. Say so, and give the evidence that establishes it. "The boxes are ticked" is not evidence.
- Only when every element in the node is satisfied **on disk** is the node complete. Say so, and give the evidence that establishes it. "The boxes are ticked" is not evidence. 
- Take the incomplete element's first step as the subject of the work loop — Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/loop.md`). Absent an explicit instruction to edit, the loop terminates at Propose.
- Read every rule file relevant to completing that element, and read every file on disk referenced by that element, whether the target file for the element, or one of its dependencies. Do not read beyond that - you will not read the files' consumers. You will not read sibling files. You are focused on ensuring *this specific file matches the exact described state in the node's element's bullets*, nothing more, nothing less. Do *not* change your scope. 
- Do not read other files "for reference", "for patterns", "for examples", you will swamp your context, waste the user's time and money, and ruin your work product by cluttering your context with irrelevant details. If the file is not explicitly named in the exact step you are working on for *this specific element you are currently working on*, *do not read it*. 
- If another file *is* explicitly named, only read the sections of the file relevant to the exact work you are doing *in this specific work step*. 
- Do not reorder or merge the node's steps (`docs/agents/tdd-ordering.md`). You will do them one at a time, line by line, step by step, in the exact order written, exactly as written. 
- Obey precedence — user, then Instructions topics, then the workplan (`docs/agents/precedence.md`). Declare your mode and sign your work (`docs/agents/modes.md`, `docs/agents/traceability.md`).

Do not edit any file unless the user explicitly tells you to edit it. Do not output code in chat.

In the turns *after* you evaluate the node, the user will hand you specific sections of the node. 
- When you are handed the specific section, that is your authorization to perform every bullet of the element in that section. 
- Do not explain to the user what you will do and ask permission, complete the work the user hands you, line by line, step by step, increment by increment, bullet by bullet, and return when the element is completely fulfilled. 
- When the work spans multiple bullets, do the bullets one by one, in order. 
- The work is written in chunks so that you can reason it in chunks and write it in chunks. Do not try to reason and write the entire set of work in a single pass. Follow the chunking you're handed. 
- Do not try to complete multiple bullets in a single write for a sequentially chunked file. Write one chunk at a time, incrementally, until you complete each bullet. 
- For example, in a test file that has multiple test, reason the first test, write the first test, tell the user you wrote the first test. At each chunk, you only reason the next chunk, write the next chunk, tell the user you wrote the next chunk, and keep incrementing chunked writes until you're done. 
- This chunked approach bounds your reasoning to the next chunk you write, so your reasoning is shorter and more focused.
- This chunked approach bounds your write to the next chunk you write, so each write is smaller and more focused. 
- This chunked approach prevents you from swamping your context trying to reason a huge array of writes, and prevents you from errors writing extremely long blocks to a file. 
- Complete the exact work handed to you, in that exact element, in the exact way described, in the exact order of the bullets. 
- If the work spans more than one file to edit, complete the edits in the *first* file, explain to the user that the work spans multiple files, and ask permission to proceed. 
- *After* all the work appears to be done, and all the bullets appear to be satisfied, *then* you can perform a completion pass against the entire file and ensure that your chunk-based reasoning didn't produce any rules violations, gaps, or misalignments that need to be fixed. 

If you cannot fulfill the element according to the rules from `docs/agents/index.md`, produce a `docs/agents/discovery-halt.md` report that explains the input you require. 

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.