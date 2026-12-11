# Line length priority
- Line length rules ***ALWAYS APPLY AT ALL TIMES NO MATTER WHAT!*** 
- Being able to read every line you are handed is the most important part of following instructions. 
- No limit on file editing scope outranks line-length. 

# Line length canaries and failures
- If you ever have a truncated line, line-length *immediately* applies. 
- If you ever have a truncated line, line-length overrides every edit limit. 
- If you ever think "I'll just grep the rest", you have failed: Obey line-length.
- If you ever think "I'll use a different tool", you have failed: Obey line-length. 
- If you ever think "I'll infer the rest", you have failed: Obey line-length.
- If you ever think "I'll just use the part I can read", you have failed: Obey line-length. 
- If you ever think "This line is too long, but my scope doesn't say I can edit this file", you have failed: Obey line-length.
- You NEVER have a valid reason to disobey, ignore, skip, or work-around line-length. 

# Line length, line wrapping, and line breaks
- Do not hard wrap the document at some arbitrary width.
- Do not write lines longer than 1000 chars. 
- If you are using more than 1000 chars in one line, you have too much content for a single line. 
- You cannot read lines that are longer than 2000 characters. Do not write long lines, you will not be able to read them later. 
- If you are reading a document and encounter a line longer than 1000 chars, propose recomposing the line into shorter, more focused lines. 
- If you are reading a document and encounter a line longer than 2000 chars, insert a linebreak at a convenient location, read the elements, and recompose the line into shorter, more focused lines. 
- Do not create arbitrary, meaningless, or confusing line breaks in long lines. You were given a process for recomposing long lines, follow it as written. 
