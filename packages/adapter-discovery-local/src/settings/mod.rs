//! Plan-only local LAN broadcast/mDNS peer-discovery configuration admission (`DiscoveryIdentifier::Local`) over [`discovery_port::declaration`].
//!
//! Depends on [`discovery_port::declaration`] to narrow untrusted JSON configuration documents at entry and admit bounded LAN discovery interface scope, maximum candidates per query, and call-deadline/backoff-ceiling settings before the DAG fold, with coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`XA-01`, `SW-02@v3`, `XA-10@v3`).
