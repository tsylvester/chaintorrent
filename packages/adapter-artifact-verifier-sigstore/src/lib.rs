//! Sigstore `cosign` and Rekor transparency-log process-boundary adapter package implementing `artifact-verifier-port` over `boundary-wrappers`, `protocol-products`, `fips204`, `p256`, `sha2`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns trusted Sigstore root and signer bounds, pre-parse bundle and provenance ceilings, and call-deadline and retry configuration admission narrowing untrusted JSON documents for `ArtifactVerifierIdentifier::Sigstore`, the static `ArtifactVerifierDeclaration` (`SigstoreCosignBundle`, `TransparencyLogAttestation`, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`), and the uniquely owned thread-safe `SigstoreVerifierError` confining `cosign`/Rekor vendor errors locally and returning unconsumed single-use verification tickets by move (`XA-01`, `SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//! Exposes the `Send`-future `IArtifactVerifierPort` adapter verifying Sigstore bundles, Rekor transparency-log inclusion, `SHA-512` artifact digests, release-version downgrade floors, and active, historical-rotated, and revoked key lifecycles fail-closed across Linux, macOS, and Windows release archives with direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `artifact-verifier-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
