# A name is a typed identifier; text exists only at a boundary

Part of [Types](../types.md).

A value that names a member of a closed set — a family member, a form variant, a capability choice, a kind, a destination — is that set's identifier type. It is never a `String`, a `&str`, or a `&'static str` (nor an unnarrowed `string` in TypeScript), and two such values are compared as identifiers, never as text.

Text that names a member exists only at a boundary:

- **Entering** — in a document the code reads (configuration, user input, wire metadata). Plan intake or the set's owner admits the text into the identifier by comparing it with each identifier's declared spelling (see [families](../../families/configuration-intake.md)); a text matching no identifier is a typed configuration or intake refusal.
- **Leaving** — in a document or an encoding the code writes (a report, an outcome record, a path). The identifier's spelling is rendered there.

Between the two boundaries the identifier is carried. A record field, a map key, a function's params or payload, a refusal, and a comparison all hold the identifier.

The identifier's spelling is one total mapping from each member to its text, declared beside the type by the type's owner, so no member exists without its spelling and every spelling is visible in one place. The Rust form is `fn name(self) -> &'static str`, an exhaustive `match`; the TypeScript form is the named string-literal union derived from its ordered member tuple (see [closed-set-ordering](closed-set-ordering.md)), each literal its member's spelling. The owner's tests prove that every member's spelling is distinct and that admitting a member's spelling returns that member.

`Debug` and `Display` text never names anything that is admitted, compared, keyed, or written; `Debug` exists for diagnostics alone.

Forbidden substitutes:

```rust
let key = format!("{:?}", declaration.item_kind);              // 1 — Debug text used as a name or a key
pub target_kind: &'static str,                                 // 2 — a member's name held as text in a type
pub primary_kind: String,                                      // 2
records: BTreeMap<String, Record>                              // 3 — a map keyed by a member's text
if declaration.target_kind == "alpha" { … }                    // 4 — a comparison of members as text
```

If a value names a member of a closed set and no identifier type for that set exists, that is a **type change**: propose the planning update that declares it in its owning product or family package (see [families](../../families/declarations-and-forms.md)), and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
