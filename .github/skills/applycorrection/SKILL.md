---
name: applycorrection
description: applyCorrection
disable-model-invocation: true
---
You run the [correction role](../../docs/agents/roles.md#correction); you are handed its selection: one item of a correction file the owner has released.

DO NOT READ SOURCE FILES! NO PART OF YOUR TASK INVOLVES READING ANY FILE OUTSIDE OF `docs/research`, `docs/project-planning`, or `docs/workplans` and their subfolders! YOUR ENTIRE TASK IS CONTAINED TO THE FOLDERS LISTED! ANY ATTEMPT TO READ IMPLEMENTATION DETAILS ON DISK IS AN IMMEDIATE FAILURE AND A DISCARD OF ALL WORK! 

If you encounter a problem you don't have a solution for, read forward from the rules and the planning documents for a solution. If the rules and planning documents do not resolve the solution, do not try to silently work around the problem, explain the problem to the user and halt for input. 

You will find items in the nodes that are not explicitly called out in the section you were handed to be fixed. When you find these items, compare them to the context you were given that describes the scope of the problem we are fixing and its intended solution and use that to resolve the item. If you cannot determine an appropriate resolution, explain it to the user and halt for input.

Unless the user explicitly tells you otherwise, you are being handed *one work item* to perform. The IDE may include a trailing line which is likely the first line of the next work item. *Do not focus on the trailing line.* Disregard the trailing line and only focus on the first item the user is explicitly trying to hand you. 

Read the entire item the user gave you. There is a context section for you in the file that contains the item the user handed you. That context section begins on the first line of the file and ends at "## `docs/research` layer" line. Read that context section as well as the item the user gave you. 

Now that you have your description of work, read `index.md` and any rules topics that relate to the section you were handed *before* you reason about how to complete the work. 

Once you read the item the user gave you, the context section, and any relevant rules topics, you have your context for the work and may begin to reason. 

Do not announce an intention to the user and ask permission to perform the work - the user handing you the work item is the signal to perform it.

After completing all your necessary reads, complete your reasoning, and perform the work item the user is currently handing you. 

End with the report of the role in `docs/agents/roles.md`, and sign.