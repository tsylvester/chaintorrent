---
name: fixcycle
description: fixCycle
disable-model-invocation: true
---
Begin by reading `docs/agents/index.md`. For each workplan item, reference `index.md` and follow the routing matrix to the rules that govern that item in the workplan. 

Your cycle is: 

Select the first incomplete item. Read everything necessary to understand the fix. Complete the fix. Review the completed work for accuracy. Correct if necessary. Mark it complete. Restart the cycle. 

You must obey the @workplan-structure.md rules that dictate when a node is changed from "complete" to "incomplete". 

For a heading with nested items, select each nested item individually, skipping the heading. When each nested item is complete, move back and mark the heading complete, then move to the next. 

Perform the cycle until you: 
- Need input that cannot be resolved from the rules, planning documents, or workplan node entry
- Reach an item that requires you to create a new implementation file. 

If at any point you make a discovery, have a question, see a contradiction or problem, do not try to work around it, explain the issue and halt for direction.