# The dependency map

Part of [Planning documents](../planning-documents.md).

The dependency map is `docs/planning/dependency-map.md` and its subgroup files, written from `review/antithesis_dependency_map.md`:

- **Subgroup.** A dependency group of the map. `docs/planning/dependency-map/README.md` declares each subgroup file, `docs/planning/dependency-map/<subgroup>.md`, and the clusters it holds.
- **Cluster.** One row of a subgroup file: a set of work that builds together, with its `Import:` and `Export:` ports, each matched by a peer's port. A subgroup file also holds a Mermaid graph of its clusters and its threshold splits: the size at which a cluster is split in two.
- **Need edges and wiring edges.** In the row of [shared equipment](../../families/further-family.md), each `Import:` port that is a wiring edge is marked `wiring`, and an unmarked one is a need edge. The map states what can be wired, and the story book chooses from it what each story uses.
- **Components and condensation graph.** `dependency-map.md` holds one Components row per subgroup and the condensation graph: the acyclic graph of subgroups, each strongly connected set of clusters condensed to one node. Its Sequencing text orders the subgroups.
- **Source-unit row.** [refine](../../../process/roles/planning/refine.md) refines a cluster in place into source-unit rows, each naming its flat node folder's module path, package ownership, compile-time folder dependencies, ports, and the requirement identifiers it proves. A **refined row** belongs to the build view ([authoring](authoring.md), "Move and link").
- **Adopted packages.** Where the repo holds [adopted code](../../structure/workplan-structure/adopted.md), the subgroup `adopted` holds one cluster per adopted package that a planned cluster depends on, with its `Export:` ports taken from its [as-built entries](as-built.md). Each is matched by the `Import:` port of the adapter that reaches it. These clusters are never refined into source-unit rows, and a cycle wholly among them is stated and not condensed away.
- **Milestones.** The map names no milestone fields. Each milestone's Scope names its packages by `<subgroup>` / `<cluster>`: `<package>`, or a whole cluster by `<subgroup>` / `<cluster>`, in `milestones.md` ([chain](chain.md)). Where a Scope names only some packages of a cluster, only those become source-unit rows, and the cluster's row stays for the rest. It stays likewise for shared equipment, holding each wiring edge no refined milestone has added, until none is left.
- **Additions.** A later milestone widens a source-unit row by additions, each naming the milestone that makes it ([authoring](authoring.md), "Widening").
