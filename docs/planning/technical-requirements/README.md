# Technical Requirements Entries

Refined per-milestone technical-requirements entries moved out of [../technical-requirements.md](../technical-requirements.md) under the "Move and link" protocol ([authoring.md](../../agents/standards/planning/planning-documents/authoring.md#move-and-link)). Each entry owns the flat `<package>/<folder>` source-unit file tree and explicit requirement identifier assignments for its milestone's Scope.

| Entry | Milestone | Refined package scope |
| --- | --- | --- |
| [host-cas-custody-settlement-and-application-stage-family-ports.md](./host-cas-custody-settlement-and-application-stage-family-ports.md) | Host, CAS, custody, settlement, and application-stage family ports | Ring 2a family-port packages across `platform-paths-port`, `ipc-port`, `artifact-verifier-port`, `lifecycle-port`, `credential-store-port`, `firewall-port`, `redirect-port`, `cas-port`, `package-host-port`, `ingest-port`, `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`, `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`, `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, and `claim-stage-port` (`26` packages, `161` flat node folders) |
