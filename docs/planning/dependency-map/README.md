# Dependency Map Partitioning & Growth Protocol

This directory holds the role-named peer subgroup files of the dependency map. Together with the macro hub document (`../dependency-map.md`), these files form a navigable, bounded, acyclic dependency map that scales cleanly as system breadth and mapping resolution grow over time.

Every authoring pass, resolution refinement, and future file split in this directory is governed by the abstract rules below.

---

## 1. Core Partitioning Rules

### Rule A — Cut Only at Public Boundary Surfaces, Never Inside an Encapsulated Family

- An encapsulated module or adapter family exposes itself to external consumers exclusively through its declared public boundary surfaces (for example, declaration lookup, selection admission, composition admission, factory entrypoint, or language-neutral interface description) and never exposes private concrete implementations, concrete-owned settings admissions, or internal helper functions.
- Consequently, **every encapsulated family is atomic within a single subgroup file**: its private concretes, concrete settings modules, internal helper functions, family-owned admissions, and factory entrypoint always reside together in the same subgroup file.
- Adding a new concrete implementation or concrete-owned helper later adds rows and internal edges strictly inside that family's owning subgroup file without altering cross-file dependency links.

### Rule B — Acyclic Condensation Invariant (Subgroup Files Form a Strict DAG)

- Every partition of the dependency graph into subgroup files must induce a **strict directed acyclic graph (DAG) at the subgroup-file level** (the condensation graph).
- If Subgroup A exports a public surface consumed by Subgroup B, Subgroup B must carry **zero** authoring or compile-time dependency edges back into Subgroup A.
- Apparent two-way edges between candidate subgroups indicate an improperly drawn boundary — either splitting a single family across two subgroups (violating Rule A) or grouping a lower-ring provider alongside a higher-ring consumer. Resolve every such knot by placing each unit in the subgroup matching its true producer-to-consumer topological tier.
- Runtime execution sequences (for example, generated test vectors, deployed targets, or benchmark outputs consumed at runtime rather than authoring/compile time) are recorded in a dedicated runtime-sequence section and never create reverse dependency edges in the component DAG.

### Rule C — Hub-and-Peer Topology & Relational Role Naming

- The parent dependency map (`../dependency-map.md`) serves as the **Macro Hub Document**, implementing the full top-level dependency map structure at the inter-subgroup condensation level and linking to each peer subgroup file in this directory.
- Every subgroup file in this directory is named strictly by its **architectural and dependency role** using a descriptive kebab-case filename (`<dependency-role>.md`).
- **Nothing is numbered by ordinal** — neither filenames, section headings, containers, nor graph node identifiers. Relational naming ensures that inserting, refining, or splitting a subgroup never forces ripple renumbering across sibling files.

---

## 2. Bidirectional Peer-to-Peer Linking Convention

Every connection crossing a subgroup boundary is linked in **both directions** through deterministic Markdown heading anchors so readers and agents can traverse upstream to producers, downstream to consumers, or up to the macro hub from any file.

### Anchor Normalization Rule

GitHub-flavored Markdown derives heading anchors by lowercasing the heading text, removing punctuation other than spaces and hyphens (including `/` and `:`), and replacing spaces with `-` (preserving underscores `_`). To keep anchors predictable and collision-free:

- Format every inbound port heading exactly as `### Import: <surface-id>` (producing `#import-<surface-id-without-slashes>`).
- Format every outbound port heading exactly as `### Export: <surface-id>` (producing `#export-<surface-id-without-slashes>`).

### Mandatory Boundary Sections in Every Subgroup File

1. **Hub Back-Link at Top of File:**
   Every subgroup file opens with a pointer back to `[../dependency-map.md](../dependency-map.md)` and states its dependency role and current mapping granularity.
2. **`## Inbound Peer Connections`:**
   - Lists one `### Import: <surface-id>` subsection for each external public surface consumed by any unit in this subgroup.
   - Links directly back to the upstream peer file's outbound anchor: `[<upstream-subgroup>.md — Export: <surface-id>](./<upstream-subgroup>.md#export-<anchor-slug>)`.
   - Lists the local units within this subgroup that depend on that imported surface.
   - Root subgroups with zero upstream subgroup dependencies state `None (root subgroup).`
3. **`## Outbound Peer Connections`:**
   - Lists one `### Export: <surface-id>` subsection for each public boundary surface produced in this subgroup and consumed by at least one downstream subgroup.
   - Identifies the local producing unit and links forward to **every** consuming peer file's inbound anchor: `[<downstream-subgroup>.md — Import: <surface-id>](./<downstream-subgroup>.md#import-<anchor-slug>)`.
   - Terminal sink subgroups with zero downstream subgroup consumers state `None (terminal subgroup).`
4. **Inline Links in Component Tables:**
   - Within a subgroup's `Components` table, intra-subgroup dependencies name the local unit directly, while cross-subgroup dependencies link to the local `[<surface-id>](#import-<anchor-slug>)` port (or directly to `./<upstream-subgroup>.md#export-<anchor-slug>`).

### Line-Length & Table Readability Discipline

- **Hard ceiling:** Every line in the macro hub document and every subgroup file must remain strictly shorter than **`1,000` characters**, without arbitrary fixed-width hard wrapping.
- **Overflow subsection pattern:** Keep table cells concise (`Unit | Owns | Depends on | Proves`). Whenever a unit's ownership specification exceeds two concise clauses, place a local anchor link in the `Owns` cell (`See [<unit> ownership](#<unit-anchor>-ownership) below`) and write the full specification as short, focused bullets under `#### <unit> ownership` immediately beneath the table.

---

## 3. Subdividing Mermaid Diagrams

### Macro Hub Condensation Diagram (`../dependency-map.md`)

- Contains **one node per subgroup file** and directed edges (`producer_subgroup --> consumer_subgroup`) summarizing the public boundary surfaces crossing each cut line.
- Because Rule B guarantees an acyclic condensation graph, the hub diagram renders top-to-bottom with zero cycles and remains compact (~30–60 lines) regardless of how many leaf units exist inside individual subgroups.

### Subgroup Mermaid Diagrams (`./<dependency-role>.md`)

Each subgroup file carries a self-contained `flowchart TB` diagram organized into three clear visual bands:

1. **`subgraph upstream["Upstream Peer Imports"]` (omitted only in root subgroups):**
   Holds stub port nodes solely for the external public surfaces declared under `## Inbound Peer Connections`.
2. **Owned Internal Subgraphs:**
   Groups the subgroup's owned units by encapsulated family or logical cluster, placing private implementations and settings above their public admission and factory exit nodes so internal producer-to-consumer flow reads cleanly downward.
3. **`subgraph downstream["Downstream Peer Consumers"]` (omitted only in terminal sink subgroups):**
   Holds stub nodes representing the downstream peer subgroup files declared under `## Outbound Peer Connections`, with edges from this subgroup's exported exit nodes to each consuming peer stub.

### Ground-Truth Adjacency vs. Diagram Readability

- The `Components` table is the exhaustive adjacency record and lists **every** direct compile-time / authoring dependency of each unit.
- The Mermaid diagram preserves the exact topological partial order while maintaining visual legibility:
  - Cross-subgroup dependencies enter exclusively through `Upstream Peer Imports` stub nodes and exit exclusively to `Downstream Peer Consumers` stub nodes.
  - Redundant transitive chords within the same subgroup (`X --> Z` where `X --> Y --> Z` is already drawn inside the subgroup) may be elided when needed to prevent edge-crossing clutter.
  - Ubiquitous ambient primitives consumed by nearly every unit in a subgroup may connect once to the enclosing internal family subgraph or entry node rather than repeating identical fan-out lines to every internal node, provided the `Components` table and `## Inbound Peer Connections` list every consuming unit explicitly.

---

## 4. Growth & Subdivision Protocol Over Time

As implementation progresses, coarse planning placeholders in downstream subgroups are progressively refined in place into source-unit rows. To keep every file and diagram readable throughout the lifecycle of the system, apply the quantitative triggers and split procedure below whenever a subgroup grows.

### Quantitative Split Triggers

Subdivide a subgroup file into two (or more) role-named peer files whenever an addition or resolution-refinement pass causes the file to exceed **either** threshold:

1. **File length threshold:** **~450 lines** of Markdown in a single subgroup file.
2. **Graph complexity threshold:** **~40 internal nodes** or **~100 directed edges** in the subgroup's Mermaid diagram.

### Deterministic Split Procedure (Localized Blast Radius)

1. **Locate a Legal Cut Seam:**
   Choose an internal cut across the overgrown subgroup that satisfies **Rule A** (no encapsulated family split across files) and **Rule B** (either a strictly one-way upstream → downstream topological cut with zero back-edges between the new files, or an independent parallel cut with zero edges between the new files).
2. **Assign Relational Role Filenames:**
   Name the resulting files by their narrowed dependency roles under **Rule C**, with zero ordinal numbers.
3. **Partition Units & Materialize Cut-Line Ports:**
   Move each unit, its `#### <unit> ownership` bullets, and its internal Mermaid subgraph into its new file. Convert every dependency edge that crossed the cut seam into a paired `### Export: <surface-id>` entry in the upstream half and `### Import: <surface-id>` entry in the downstream half, updating both files' Mermaid boundary port bands to match.
4. **Update Only Adjacent Peer Links:**
   In directly connected upstream and downstream peer files whose `#import-...` or `#export-...` links pointed to the split file, re-point those links to whichever of the new peer files now owns that port. Non-adjacent subgroup files require **zero** edits.
5. **Update the Macro Hub Condensation Graph:**
   Replace the split subgroup's single row and Mermaid node in `../dependency-map.md` with the new role-named subgroup entries and their condensation edges.
6. **Verify Structural Invariants Before Closing:**
   Confirm across the hub and all touched peer files that:
   - `0` lines reach or exceed `1,000` characters;
   - every `### Export:` link resolves to a matching `### Import:` anchor in the target peer file and vice versa;
   - the hub condensation diagram remains strictly acyclic (`Rule B`); and
   - zero encapsulated families straddle two files (`Rule A`).
