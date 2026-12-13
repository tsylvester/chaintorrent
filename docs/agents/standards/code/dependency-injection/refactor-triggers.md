# Refactor triggers → halt

Part of [Dependency Injection](../dependency-injection.md).

Stop, report the discovery, propose the planning update, and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)) when:

- you are tempted to create a deeply nested function — propose extracting helper folders;
- you are working on a function that reads process-boundary state directly instead of through an injected port, is too long, or is too complex.
