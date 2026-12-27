//! Microsoft Authenticode PKCS#7 and `WinVerifyTrust` process-boundary adapter package implementing `artifact-verifier-port` over `boundary-wrappers`, `protocol-products`, `fips204`, `p256`, `sha2`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns trusted Authenticode root and signer bounds, pre-parse bundle and countersignature ceilings, and call-deadline and retry configuration admission narrowing untrusted JSON documents for `ArtifactVerifierIdentifier::Authenticode`, the static `ArtifactVerifierDeclaration` (`AuthenticodeSignedBinary`, `TimestampedCounterSignature`, Windows-only, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`), and the uniquely owned thread-safe `AuthenticodeVerifierError` confining `WinVerifyTrust`/PKCS#7 vendor errors locally and returning unconsumed single-use verification tickets by move (`XA-01`, `SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//! Exposes the `Send`-future `IArtifactVerifierPort` adapter verifying Microsoft Authenticode signatures, RFC 3161 countersignature timestamps, `SHA-512` artifact digests, release-version downgrade floors, and active, historical-rotated, and revoked key lifecycles fail-closed for Windows native executables, installers, and atomic update packages with direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `artifact-verifier-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
