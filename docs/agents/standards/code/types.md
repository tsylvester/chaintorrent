# Types

Every object and variable owned by the repo is explicitly and strictly typed. This topic owns the typing rules; [composition](composition.md) owns the function signature shape that uses them.

Cited by: planning view (package and folder module documentation) and implementation view (interface step, and every file author, since every file types its values). Governed by all Process topics.

## Members

- [Strict typing](types/strict-typing.md)
- [The one casting exception](types/casting-exception.md)
- [Narrowest type wins](types/narrowest-type.md)
- [`unknown` — forbidden as a dodge, required at a boundary](types/unknown-at-boundaries.md)
- [No inline or renegotiated types](types/no-inline-types.md)
- [Signatures name every type (Rust)](types/named-signatures.md)
- [Nullable and absent states belong in the definition](types/nullable-states.md)
- [No production defaults](types/no-production-defaults.md)
- [Matches over a closed set name every member](types/closed-set-matches.md)
- [Closed-set types are totally ordered; a set of their members is an ordered set](types/closed-set-ordering.md)
- [Integer arithmetic states its overflow behavior](types/integer-arithmetic.md)
- [A name is a typed identifier; text exists only at a boundary](types/identifiers.md)
- [Imports](types/imports.md)

## Precedence

This topic outranks the statement of work. A folder contract or step that casts a repo-owned object, types a value `unknown` to skip finding its real type, redefines a type inline, exposes raw secret bytes or clones a single-use wrapper, carries a member's name as text between boundaries, uses `Debug` or `Display` text as a name, key, or comparison operand, uses a wildcard arm over a closed set, declares a closed-set type without its derived total order, holds an unordered set of closed-set members as a list or a hash collection, uses a bare integer operator in production code, or edits a type without authorization is defective — comply with this topic and report the discrepancy.
