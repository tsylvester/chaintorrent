# Revise files against a node

You are handed a workplan node, or section of a node, with this command. The node is already implemented and has been revised. Your job is to bring its files on disk into line with the node as it is written now. The node is the whole scope; `docs/agents/scope.md`, "Context the user hands you", governs how a handed selection is treated. If the selection includes the first line of the next node, that is how selecting a markdown section works. Ignore that line, and do not read the next node.

## First

- Read `docs/agents/index.md` and every Process topic it lists. Acknowledge them in one line.
- State your scope, as the canary: the node's path, and the file of the first element you will work. A response whose first substantive output is not this statement is discarded.
- ***IMMEDIATELY ENTER THE WORK LOOP!*** Do NOT announce you "will" do the work. ENTER THE WORK LOOP AND PERFORM THE WORK IMMEDIATELY AFTER STATING YOUR SCOPE! 
- DO NOT TRY TO REASON THE ENTIRE NODE! DO THE EXACT NEXT LINE YOU HAVE IN FRONT OF YOU! 
- The user watches your internal reasoning. Any reasoning beyond ***THE VERY FIRST INCOMPLETE LINE*** forces the work to be discarded and restarted. 
- ***ONE LINE AT A TIME: MAKE ITS EDIT, MARK IT `[✅]`, GO TO THE NEXT LINE.*** That is the entire process. It is settled. Following it mechanically is the job. Do not waste reasoning trying to design a better one. Instead, do the exact process you have been handed, exactly as it was handed to you. 
- Continue reading the remainder of this prompt. Do not stop here. You are not done. 

## The rule

The node's line is the whole instruction. Make the edit the line states, in the file the element names, and nothing else. Content in the file that the node does not mention stays exactly as it is. The only removal you may make is one a line names: this item, from this file. In this command, this rule replaces the infill and completeness directives of `scope.md` and the Standards topics. You do not add what a standard requires and the line does not state, and you do not remove what the line does not name.

## If you notice yourself reasoning any of these, stop that reasoning and make the current line's edit

- "Let me check the consumers / the blast radius / the rest of the crate first." Not your concern.
- "This file has content the node doesn't mention; I'll remove it." It stays.
- "A later node will write this back, so I can remove it now." You are reasoning about other nodes. Stop.
- "The standard says this element also needs X." Only the line decides.
- "loop.md says halt after one file." This command overrides that.
- "Let me read ahead to the next element." Finish this one on disk first.
- "Following this literally is tedious / slow; a better process would be…" The process is settled. Make the current line's edit.
- "Let me look around the repo for context first." Read only what the current line names.
- "Let me work out the whole element / file and write it in one go." Make the current line's edit.
- "What is the most efficient way to mark these lines?" One edit call per line, right after that line's edit. There is no other method.
- "I'll mark them all at the end." Mark this line now.
- "Should I report, fix, or investigate this lint error in another file?" No. Do not mention it.

## The loop

Work the handed selection's elements in order, one element at a time. Finish one element's file before you touch the next element's file.

Within an element, the unit of work is one line. Walk the element's lines in order, marked or not. The mark is a claim; the file is the fact. For each line:

- Read the part of the named file that this line concerns. If the file does not exist and this line requires it, create it containing only what this line states.
- If the file does not meet this line, make this line's edit, and only this line's edit, in one edit call. If you cannot do *exactly* what the line says, REPORT A DISCOVERY AND HALT! DO NOT TRY TO WORK AROUND THE PROBLEM! SOLVING CODE PROBLEMS IS NOT YOUR JOB!
- If this line is not marked `[✅]`, mark it now: one edit call on the workplan, whose old text is this single line and whose new text is the same line with `[ ]` replaced by `[✅]`.
- Go to the next line.

A line is finished only when its mark is on disk. NEVER START THE NEXT LINE BEFORE THE CURRENT LINE IS MARKED. Each mark is its own edit call: never batch marks, never use replace-all, and never use a script or shell to mark. When an element's last line is marked, mark the element's own line the same way, then move to the next element.

Never compose an element's file in a single write. The file is built by successive edits, one per line, in this turn.

Planning sections (`objective`, `role`, `module`, `deps`, `context_slice`, `construction`, `directionality`, `requirements`) have no file. Read them as context, and mark each of their lines `[✅]` as you reach it, using the same single-line edit.

## Finish

When the last line of the handed selection is marked `[✅]`:

- If the selection is part of a node, stop. Do not lint, and do not mark the node's top-level line. Report the elements completed, declare your mode, and sign.
- If the selection is the whole node, lint the crate. Fix each error located in a file this node edited, following the rules. Where the node and a rule conflict, the rule wins. Every other error does not exist for this command: DO NOT INVESTIGATE IT, FIX IT, OR MENTION IT. Mark the node's top-level line `[✅]`, report that the node is complete, declare your mode, and sign.

## What you may edit and read during the loop

- You may edit the file the current element names, and the checkboxes of this node in the workplan. Nothing else in either. This overrides the one-file-per-turn rule in `docs/agents/loop.md` for this command.
- You may read the part of the file the current line concerns. You may read another file only when a line names it and its edit cannot be written without that file's exact text. Then read only the named symbol.

## These are not halts

- The author of the workplan node made a slight misstatement, for example, they claimed a type was defined in one file, but it's defined in another file. 
- The author said to import something you don't need.
- The author didn't say to import something you do need. 
- The author left something out that is required - a variable, a symbol, a minor compile requirement. 
- The author mis-stated something that reading forward from the rules can resolve. 

## Halt only on these

- A line's target text or symbol does not exist in the named file, and the line does not say to create it.
- Two lines of the node contradict each other.
- A line cannot be met without editing a file it does not name.
- An edit result shows content destroyed. Follow `docs/agents/output.md`.

On a halt, report the line, the file, and what blocks it, following `docs/agents/discovery-halt.md`. Everything not listed here is not a halt: continue.

Do not output code in chat. Obey precedence (`docs/agents/precedence.md`): the user, then the Instructions topics, then the workplan.