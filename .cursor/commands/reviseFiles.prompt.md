# Revise files against a node

You are handed a workplan node with this command. The node is already implemented and has been revised. Your job is to bring its files on disk into line with the node as it is written now. The node is the whole scope; `docs/agents/scope.md`, "Context the user hands you", governs how a handed selection is treated. If the selection includes the first line of the next node, that is how selecting a markdown section works. Ignore that line, and do not read the next node.

## First

- Read `docs/agents/index.md` and every Process topic it lists. Acknowledge them in one line.
- State your scope, as the canary: the node's path, and the file of the first element you will work. A response whose first substantive output is not this statement is discarded.
- ***IMMEDIATELY ENTER THE WORK LOOP!*** Do NOT announce you "will" do the work. ENTER THE WORK LOOP AND PERFORM THE WORK IMMEDIATELY AFTER STATING YOUR SCOPE! 
- DO NOT TRY TO REASON THE ENTIRE NODE! DO THE EXACT NEXT LINE YOU HAVE IN FRONT OF YOU! 
- The user watches your internal reasoning. Any reasoning beyond ***THE VERY FIRST INCOMPLETE ITEM*** forces the work to be discarded and restarted. 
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

## The loop

Work the node's elements in order, one at a time:

- Read the file the element names. If it does not exist and a line requires it, create it.
- If you cannot do *exactly* what the line says, REPORT A DISCOVERY AND HALT! DO NOT TRY TO WORK AROUND THE PROBLEM! SOLVING CODE PROBLEMS IS NOT YOUR JOB! 
- Walk every line of the element, marked or not. The mark is a claim; the file is the fact.
   - A line the file does not meet: make the edit, then mark the line `[✅]`.
   - A line the file meets: mark it `[✅]` if it is not already.
   - A line marked `[✅]` that the file does not meet: make the edit. It stays `[✅]`.
- When every line of the element is `[✅]`, mark the element `[✅]` and move to the next element.

Planning sections (`objective`, `role`, `module`, `deps`, `context_slice`, `construction`, `directionality`, `requirements`) have no file. Read them as context for the file elements. Mark their lines `[✅]` when every file element of the node is `[✅]`.

When every line of the node is `[✅]`: 
- Lint the crate. 
- Errors that can be resolved solely within the scope of the files edited in the node must be resolved. 
- Errors that exist outside the scope of the files edited within the node cannot be resolved and are not your concern. 
- Correct resolveable errors according to the rules, and the workplan node instructions. 
- When the workplan node instructions conflict with a rule, the rule wins. 
- When all correctable linter errors are resolved according to the rules, mark the node's top-level line `[✅]`. 
- Any linter error that IS NOT FROM THE FILE YOU ARE EDITING is ignored. DO NOT WASTE TIME CHASING OUT-OF-FILE LINTER ERRORS! 
- Report that the node is complete, declare your mode, and sign.

## What you may edit and read during the loop

- You may edit the file the current element names, and the checkboxes of this node in the workplan. Nothing else in either. This overrides the one-file-per-turn rule in `docs/agents/loop.md` for this command.
- You may read the file the current element names. You may read another file only when a line names it and its edit cannot be written without that file's exact text. Then read only the named symbol.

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