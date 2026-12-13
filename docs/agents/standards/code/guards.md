# Guards

A guard takes `unknown` and decides whether a value is a member of a production type, narrowing it for the compiler. The guard file provides one guard for every type the interface **owns**.

Cited by: planning view (TypeScript node folders) and implementation view (TypeScript `guard` step). Governed by all Process topics.

## Members

- [Purpose and uniformity](guards/purpose-and-uniformity.md)
- [The one rule — authorship, not invocation](guards/authorship.md)
- [Finding the imported guard — search the predicate, never a name](guards/finding-guards.md)
- [Guard on entry — validating functions take `unknown`](guards/guard-on-entry.md)
- [Classes — `instanceof` for owned classes, shape for their params](guards/classes.md)
- [Forbidden substitutes](guards/forbidden-substitutes.md)
- [Missing guard → halt](guards/missing-guard.md)

## Precedence

This topic outranks the statement of work. Any folder contract or edit that inlines a foreign type's structure, omits a required check, bypasses a product package's receipt decoder at a family boundary, or writes a guard for a type this folder does not own is defective — comply with this topic and report the discrepancy.
