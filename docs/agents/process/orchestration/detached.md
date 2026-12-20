# Detached

Part of [Orchestration](../orchestration.md).

- **Detached.** A finding is detached when the folder it was found on needs no edit that a check, dependent folder, or walk reads to meet it, and only where: its edit lies wholly in a planning document, and the folder conforms as it stands to the text that edit writes; or its edit, in the folder's own module documentation or another folder's, changes only prose that no check, dependent folder, or walk reads — no requirement or branch tag, cross-reference, executable documentation example, intra-doc link, package root declaration, build manifest entry, or code.
- **Detached on the same terms.** An addition an `implement` or `lint-complaint` run states, a module-documentation edit an `optimize` run states, and a module-documentation edit a `test-failure` run makes, is detached on the same terms as a finding.
- **What a detached item holds.** A detached finding or addition holds no unit: the unit that reported it proceeds to its commit, and its route runs as a unit of its own, as the [orchestrate role](../roles/orchestrators/orchestrate.md) routes it. A detached unit is no unit's predecessor.
