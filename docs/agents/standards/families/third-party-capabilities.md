# Third-party capabilities

Part of [Families](../families.md).

- **Third-party capabilities.** Every capability an existing third-party package provides is consumed from that package inside a concrete or adapter (or inside a product-owning package supplying fixed canonical format or wrapper mechanics where no plan selects among implementations of it and vendor types stay private; see [boundaries](../structure/boundaries/placement.md)) and never reimplemented. A third-party package is admitted to a build manifest only when its license is compatible with the workspace's license, no advisory is published against the admitted version, its registry does not mark it yanked or unmaintained, it enables only the features its consumer calls, and the committed lockfile pins its version.
