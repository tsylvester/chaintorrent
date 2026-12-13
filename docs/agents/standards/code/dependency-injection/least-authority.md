# Least authority

Part of [Dependency Injection](../dependency-injection.md).

A port handle is authority: its holder can do whatever the handle permits. The composition root constructs each adapter scoped to the resources, namespaces, and operations its holders' declarations name, never to the whole outside service, and constructs a separately scoped handle for each holder whose declared scope differs. The scope is a declared setting of the adapter, admitted by its settings admission (see [families](../../families/configuration-intake.md)). A holder never widens its handle's scope.
