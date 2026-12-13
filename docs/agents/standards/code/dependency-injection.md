# Dependency Injection

Collaborators are constructed at the composition root and passed downward as dependencies; never constructed inline inside consumers and never returned upward to callers. This topic owns composition-root construction order, process-boundary dependencies, direct instrumentation, the context object, and why injected `deps` are trusted across Rust and TypeScript.

Cited by: planning view (composition roots, concrete/adapter wiring) and implementation view (interface and implementation steps). Governed by all Process topics.

## Members

- [Inject at the boundary](dependency-injection/inject-at-the-boundary.md)
- [Process-boundary sources](dependency-injection/process-boundary-sources.md)
- [Least authority](dependency-injection/least-authority.md)
- [Composition root lifecycle](dependency-injection/composition-root-lifecycle.md)
- [Deps are trusted — jurisdiction](dependency-injection/trusted-deps.md)
- [Context object (RequestContext / ExecutionContext)](dependency-injection/context-object.md)
- [Refactor triggers → halt](dependency-injection/refactor-triggers.md)

## Precedence

This topic outranks the statement of work. Any plan or edit that reads OS entropy, clock, file system, or remote services without an injected port, injects a logger/metrics adapter or a type guard, constructs non-declaration-reading members or performs side effects before the fold admits the plan, relays another member's inner selection through an unrelated concrete, gives a context factory optional fields or hidden defaults, guards/`unknown`-types injected `deps`, constructs an adapter scoped wider than its holders' declared scope, hands the context object to a function that does not call or hand on every handle it carries, or tears down members other than in reverse construction order after draining is defective — comply with this topic and report the discrepancy.
