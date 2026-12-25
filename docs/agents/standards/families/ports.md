# Concretes, adapters, and ports

Part of [Families](../families.md).

- **Concrete or adapter.** A **concrete** wraps a capability that runs in-process. An **adapter** wraps whatever lies across a process boundary. What lies on the other side decides which applies, not where the wrapped library runs. Both keep vendor types private inside their own package.
  - External-runtime counterparts (such as smart-contract suites or remote schemas) are owned privately by their concrete or adapter package under that member's identity and verified through their own toolchain from that package's test target.
- **Ports.** A family's package is the port for its concretes and adapters: it holds the interface each implements and the boundary objects that cross it.
  - The port is stated in the family's own terms: its operations, params, payloads, and outputs name what the application needs, never a vendor's operations or concepts renamed, so every member implements it whole whatever lies behind it.
  - The port declares only what can happen. An operation returns an error only for a refusal or failure that can occur, and has a future and a deadline only where it can make its caller wait. 
  - Operations that differ in whether they can fail or can wait are separate methods.