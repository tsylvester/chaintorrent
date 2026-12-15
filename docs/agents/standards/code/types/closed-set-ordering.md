# Closed-set types are totally ordered; a set of their members is an ordered set

Part of [Types](../types.md).

## The derive set

In Rust, every closed-set type derives `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`. A closed-set type is an enum whose values are a finite declared set:

- a closed-set identifier (see [identifiers](identifiers.md));
- a closed form descriptor, including one whose variants carry bounded parameters (see [families](../../families/secret-and-single-use-products.md));
- a per-slot form bundle whose fields are all closed-set types or bounded integers;
- a closed set declared for test support (a conformance check, a port substitute's mode or fault).

An error type and a view are not closed-set types. A closed-set type that holds a value forbidding `Copy` omits `Copy` alone.

Any other type held as a member of a set or as a map key, a struct or record included, derives `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`, and each of its fields is an ordered type.

## The order

The order is derived, never written by hand.

- A closed-set type whose variants carry no parameters declares `ALL`, its complete member array, in the order its variants are declared. Where the type has `wire_code`, that order is ascending wire-code order, so the derived order, `ALL`, and `wire_code` agree.
- A variant carrying parameters orders by variant, in declared order, then by its fields in declared order.

The owner's tests prove the order. For a type with `ALL`, they prove that `ALL` is strictly ascending under `Ord` and, where the type has `wire_code`, that `wire_code` is strictly ascending over `ALL`. For a type whose variants carry parameters, they prove that one value of each variant, taken in declared order, is strictly ascending under `Ord`, and that two values of one variant differing in a single field order by that field.

## A set of members

A field, parameter, or record that holds distinct members of a closed set, where order carries no meaning, is a `BTreeSet<T>`. A map keyed by members of a closed set is a `BTreeMap<K, V>`. A non-empty requirement or a size bound the module documentation states is checked by the constructor that admits the set or map.

- A `Vec<T>` of closed-set members is admitted only where order carries meaning, such as a preference or a sequence, and the module documentation states what the order means and whether a member may repeat.
- A `HashSet<T>` of closed-set members and a `HashMap<K, V>` keyed by them are not used: their iteration order varies between runs, so anything rendered, encoded, or fingerprinted from them is not reproducible.

Forbidden substitutes:

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]           // 1 — a closed-set type without PartialOrd, Ord
pub enum CodecKind { … }
impl Ord for CodecKind { … }                                 // 2 — a hand-written order
pub accepted_codecs: Vec<CodecKind>,                         // 3 — an unordered set held as a list
pub accepted_codecs: HashSet<CodecKind>,                     // 4 — a set whose iteration order varies
pub limits: HashMap<CodecKind, u32>,                         // 4
```

## TypeScript

TypeScript has no derived total order and no ordered set, so the closed set's declared order is carried by a value:

- Beside its named string-literal union (see [identifiers](identifiers.md)), the set's owner declares its members once, in order, as a `readonly` tuple (`export const CODEC_KINDS = ['field_frame', 'evm_abi'] as const;`), and derives the union from it (`export type CodecKind = (typeof CODEC_KINDS)[number];`). The tuple's order is the canonical order and, where the set has wire codes, ascending wire-code order. The owner's tests prove the tuple holds no repeated member and, where the set has wire codes, that they ascend over it.
- A field, parameter, or record that holds distinct members of a closed set, where order carries no meaning, is a `ReadonlySet<T>`; a map keyed by them is a `ReadonlyMap<K, V>`. A non-empty requirement or a size bound the module documentation states is checked where the set or map is admitted.
- Anything rendered, encoded, compared, or fingerprinted from such a set or map iterates the owner's tuple and tests membership (`CODEC_KINDS.filter((kind) => accepted.has(kind))`), never the collection's own insertion order.
- A `readonly T[]` of closed-set members is admitted only where order carries meaning, on the same terms as a Rust `Vec<T>` above.
- A closed-set type whose members are objects (a discriminated union) declares its canonical order as a named comparator beside the type, ordering by discriminant in the tuple's order and then by fields in declared order. A set of such members is a `readonly T[]` kept sorted by that comparator with no two members equal, and the constructor that admits it refuses one that is not. The owner's tests prove the comparator on the same terms as the Rust tests above.

Forbidden substitutes:

```typescript
type CodecKind = 'field_frame' | 'evm_abi';                  // 1 — a union with no ordered tuple beside it
accepted: CodecKind[];                                       // 2 — an unordered set held as a list
for (const kind of accepted) { hash.update(kind); }          // 3 — encoding a set in insertion order
```

## When the bound is missing

Mechanical resolution, applied when a build fails on an unsatisfied `Ord` or `PartialOrd` bound for a closed-set type or a set member, and applied when authoring a closed-set type or a set of its members so the bound never fails:

- Where the folder owns the type, derive the full set, declare `ALL` where its variants carry no parameters, and declare its variants in that order.
- Where another folder owns the type, that is a discovery against the owning folder: report it and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)), naming the type and the derives it lacks.
- Never replace a `BTreeSet<T>` or `BTreeMap<K, V>` with a `Vec<T>`, a `HashSet<T>`, or a `HashMap<K, V>` to avoid the bound, and never wrap the type in a local newtype that orders it.
