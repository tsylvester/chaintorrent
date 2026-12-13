# Boundary products

Part of [Families](../families.md).

- **Product wrapper, encoder, and receipt decoder.** Each product crossing a family boundary is a closed bounded form descriptor plus a canonical encoding, held in a wrapper defined by the owning product package. The encoding is private to that package (private struct fields in Rust; an owned class with private `#encoding` state in TypeScript).
  - A producer builds a product **only** through the owning package's encoder for the emitted form, which takes that form's typed view.
  - A consumer reads a product **only** through the owning package's receipt decoder, which takes the wrapper and an accepted form descriptor, decodes and validates the encoding (serving as the form's conformance check), and returns that form's typed view exposing **exactly** the properties the form declares.
  - On receipt, the concrete or adapter first checks acceptance against its declaration and the received form descriptors (before decoding), then obtains the typed view through the receipt decoder and maps it into its own private concrete types.
- **Concrete boundary.** Behind the family boundary, each concrete or adapter has a specific input object type and a specific output object type, both private to its own package.
