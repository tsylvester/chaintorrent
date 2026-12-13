# TypeScript non-family boundary integration tests

Part of [Contract, Port, Plan, and Boundary Integration Tests](../integration.md).

For TypeScript application layers outside plan-stage transforms (such as UI, client state, or non-family module chains crossing a single external adapter seam):

- Exercise the **real** implementations of every module in the chain; substitute **only** at the outer process boundary.
- **Never mock both an upstream producer and a downstream call in the same integration test**, and never mock a function that is part of the integrated chain.
- Carry the full contract header (`Covers`, `Contract`, `Boundary`, `Mocked`, `Arrange`, `Act`, `Assert`) plus inline `// Arrange` / `// Act` / `// Assert` markers, where `Boundary` names the chain of real functions and `Mocked` names the outer-edge port substitute (and therefore what the test does not prove).
- If any real function in the chain is not built yet, halt and report (see [discovery-halt](../../../../process/turn/discovery-halt.md)).
