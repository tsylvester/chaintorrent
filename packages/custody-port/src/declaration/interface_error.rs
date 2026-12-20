//! Secret-free thread-safe declaration validation error and `test-support` conformance runner and strategy types for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

#[cfg(any(test, feature = "test-support"))]
use super::interface_forms::{
    CustodyBlobHeader, CustodyInputFormDescriptor, UpgradeVerificationFormDescriptor,
};
use super::interface_identifiers::{
    CustodyDeclarationDomain, CustodyDerivationBranch, CustodyOperationKind, CustodyRecordKind,
    MultiDeviceCustodyMode, RecipientEnvelopeAlgebra,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_plan_and_decl::{CustodyMemberDeclaration, CustodyStagePlanParams};

/// Uniquely owned secret-free thread-safe error enumerating all declaration, wire-header, role-confinement, upgrade-form, plan-finality, and member-capability refusals (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyDeclarationError {
    /// Boundary spelling did not match any variant in `domain`.
    UnknownIdentifierName {
        /// Target closed-set domain.
        domain: CustodyDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed-set domain.
        domain: CustodyDeclarationDomain,
        /// Unrecognized boundary wire code.
        wire_code: u8,
    },
    /// Untrusted custody blob header slice was empty and lacked a leading version byte.
    EmptyBlobHeaderBytes,
    /// Untrusted custody blob header slice exceeded [`super::MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES`].
    BlobHeaderExceedsMaxBytes {
        /// Actual untrusted slice length in bytes.
        actual_bytes: usize,
        /// Pre-parse maximum byte ceiling.
        max_bytes: usize,
    },
    /// Leading custody blob version byte is not a retained [`super::CustodyBlobVersion`].
    UnsupportedBlobVersion {
        /// Unrecognized leading version byte.
        wire_code: u8,
    },
    /// Version-prefixed custody blob header slice did not equal the exact canonical wire width.
    InvalidBlobHeaderByteLength {
        /// Expected fixed wire width in bytes.
        expected_bytes: usize,
        /// Actual slice length in bytes.
        actual_bytes: usize,
    },
    /// Wrapping-key generation counter was zero (`< MIN_CUSTODY_KEY_GENERATION`).
    ZeroWrappingKeyGeneration,
    /// Derivation generation counter was zero (`< MIN_CUSTODY_KEY_GENERATION`).
    ZeroDerivationGeneration,
    /// `64`-byte wrapping-key reference digest was all zeros.
    ZeroWrappingKeyReferenceDigest,
    /// `64`-byte derivation salt digest was all zeros.
    ZeroDerivationSaltDigest,
    /// Memory-only secret material cannot be admitted into persistent custody.
    MemoryOnlySecretPersistenceForbidden {
        /// Refused memory-only [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
    },
    /// Wrapping keys are managed exclusively by the backing OS/HSM credential store, not stored inside custody blobs.
    WrappingKeyManagedByCredentialStore,
    /// `Root`-confined custody record kind was requested on a `Reader` device.
    RootOnlyRecordRefusedOnReader {
        /// Refused `Root`-confined [`CustodyRecordKind`].
        record_kind: CustodyRecordKind,
    },
    /// `Root`-confined secret material kind was requested on a `Reader` device.
    RootOnlyMaterialRefusedOnReader {
        /// Refused `Root`-confined [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
    },
    /// `Root`-confined derivation branch was requested on a `Reader` device.
    RootOnlyDerivationBranchRefusedOnReader {
        /// Refused `Root`-confined [`CustodyDerivationBranch`].
        branch: CustodyDerivationBranch,
    },
    /// `Root`-confined custody operation was planned or declared for a `Reader` device.
    RootOnlyOperationRefusedOnReader {
        /// Refused `Root`-confined [`CustodyOperationKind`].
        operation: CustodyOperationKind,
    },
    /// Ephemeral `Q17g` pairwise pairing envelope algebra cannot enter persistent custody.
    PairwisePairingAlgebraPersistenceForbidden {
        /// Refused pairwise [`EnvelopeAlgebraIdentifier`].
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Transient `Q17g` pairwise secret-sync envelope cannot be persisted as an entitlement record.
    PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
        /// Refused pairwise sync [`EnvelopeProductFormDescriptor`].
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Non-secret public single-use form was passed into the `R_Z`-erased issuance-secret slot.
    NonSecretSingleUseIssuanceRefused,
    /// Single-use wrapper scope disagreed with the issuance-secret form's identity scope.
    IssuanceSingleUseScopeMismatch {
        /// Scope required by `IssuanceSecretFormDescriptor::identity_scope`.
        expected_scope: SingleUseScope,
        /// Actual scope carried on `SingleUseFormDescriptor`.
        actual_scope: SingleUseScope,
    },
    /// Secret-backed single-use wrapper in the issuance-secret slot carried non-`IssuanceSecret` material.
    NonIssuanceSecretMaterialInIssuanceSlot {
        /// Actual refused [`SecretMaterialKind`].
        actual_kind: SecretMaterialKind,
    },
    /// Handshake key-commitment form descriptor does not admit `scheme_id`.
    SignatureSchemeDisallowedForHandshakeForm {
        /// Declared handshake key-commitment form.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
        /// Disallowed signing scheme.
        scheme_id: SignatureSchemeId,
    },
    /// `Root` upgrade verification omitted the mandatory Day-1 `ML-DSA-87` PQ anchor commitment form.
    MissingRootPqAnchorCommitmentForm,
    /// `Reader` upgrade verification supplied a `Root`-only PQ anchor commitment form.
    UnexpectedReaderPqAnchorCommitmentForm,
    /// `Reader` device upgrade verification supplied a non-`ML-DSA-87` device signing scheme.
    NonMlDsa87ReaderDeviceScheme {
        /// Actual refused signing scheme.
        actual_scheme: SignatureSchemeId,
    },
    /// Upgrade verification descriptor declared an empty recipient envelope algebra set.
    EmptyEnvelopeAlgebraSet,
    /// Held entitlement-envelope suite requires a recipient envelope algebra absent from the declared algebra set.
    HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
        /// Uncovered held credential suite.
        credential_form: CredentialForm,
        /// Required [`RecipientEnvelopeAlgebra`] for `credential_form`.
        required_algebra: RecipientEnvelopeAlgebra,
    },
    /// Explicit-rotation `Root` recovery requires [`PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`].
    ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
        /// Actual refused PQ anchor commitment form.
        actual_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Explicit-rotation `Root` recovery requires `ML-DSA-87` PQ rotation authority.
    NonMlDsa87ExplicitRotationScheme {
        /// Actual refused signing scheme.
        actual_scheme: SignatureSchemeId,
    },
    /// Read-only custody operation cannot carry an irreversible execution idempotency scope.
    ReadOnlyOperationForbidsExecutionIdempotencyScope,
    /// Irreversible custody operation omitted its required execution idempotency scope.
    IrreversibleOperationRequiresExecutionIdempotencyScope {
        /// Irreversible operation missing `execution_scope`.
        operation: CustodyOperationKind,
    },
    /// Compensable custody operation lacked wired finalizer and/or compensation handlers.
    CompensableOperationRequiresFinalizerAndCompensation {
        /// Compensable operation missing saga wiring.
        operation: CustodyOperationKind,
        /// Whether finalizer wiring was present.
        has_wired_finalizer: bool,
        /// Whether compensation wiring was present.
        has_wired_compensation: bool,
    },
    /// Non-compensable (read-only or resumable) custody operation carried finalizer or compensation wiring.
    NonCompensableOperationForbidsFinalizerOrCompensation {
        /// Non-compensable operation carrying forbidden saga wiring.
        operation: CustodyOperationKind,
        /// Whether finalizer wiring was present.
        has_wired_finalizer: bool,
        /// Whether compensation wiring was present.
        has_wired_compensation: bool,
    },
    /// Required capability set in a custody member declaration was empty.
    EmptyDeclarationCapabilitySet {
        /// Closed domain naming the empty capability set.
        domain: CustodyDeclarationDomain,
    },
    /// Member declaration declared zero supported durable outcome-record versions.
    EmptySupportedOutcomeRecordVersions,
    /// Member declaration's `multi_device_mode` conflicted with `supported_device_roles`.
    MultiDeviceModeInconsistentWithRoles {
        /// Conflicting [`MultiDeviceCustodyMode`].
        multi_device_mode: MultiDeviceCustodyMode,
    },
    /// Paired-reader topology requires [`super::DeviceAdmissionCapability::AccountSignerAndRoleDelegation`].
    PairedReadersRequireAccountDeviceAdmission,
    /// Paired-reader topology requires [`SignatureSchemeId::MlDsa87`] signing support.
    PairedReadersRequireMlDsa87SigningSupport,
    /// `Root`-capable member declaration declared zero `R_Z`-erased issuance-secret forms.
    RootDeclarationMissingIssuanceForms,
    /// `Reader`-only member declaration declared `Root`-confined issuance-secret forms.
    ReaderOnlyDeclarationForbidsIssuanceForms,
    /// `Root`-capable member declaration declared zero PQ anchor commitment forms.
    RootDeclarationMissingPqAnchorForms,
    /// `Reader`-only member declaration declared `Root`-confined PQ anchor commitment forms.
    ReaderOnlyDeclarationForbidsPqAnchorForms,
    /// `Root`-capable member declaration declared zero `Root` recovery modes.
    RootDeclarationMissingRecoveryModes,
    /// `Reader`-only member declaration declared `Root`-confined recovery modes.
    ReaderOnlyDeclarationForbidsRecoveryModes,
    /// Explicit-rotation recovery capability requires both `RotationGuardedMlDsa87` and `MlDsa87` signing support.
    ExplicitRotationCapabilityRequiresRotationGuardedAnchorSupport,
    /// `Reader`-only member declaration enabled `Root` publisher derivation seed custody.
    ReaderOnlyDeclarationForbidsPublisherSeed,
    /// Member declaration declared zero supported custody operations.
    EmptySupportedOperations,
}

/// Named `proptest` strategy alias generating valid [`CustodyBlobHeader`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyBlobHeaderStrategy = BoxedStrategy<CustodyBlobHeader>;

/// Named `proptest` strategy alias generating raw or malformed custody blob header byte frames.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyBlobHeaderBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias generating valid [`UpgradeVerificationFormDescriptor`] values.
#[cfg(any(test, feature = "test-support"))]
pub type UpgradeVerificationFormStrategy = BoxedStrategy<UpgradeVerificationFormDescriptor>;

/// Named `proptest` strategy alias generating valid [`CustodyInputFormDescriptor`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyInputFormStrategy = BoxedStrategy<CustodyInputFormDescriptor>;

/// Named `proptest` strategy alias generating valid [`CustodyStagePlanParams`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyStagePlanParamsStrategy = BoxedStrategy<CustodyStagePlanParams>;

/// Named `proptest` strategy alias generating valid [`CustodyMemberDeclaration`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyMemberDeclarationStrategy = BoxedStrategy<CustodyMemberDeclaration>;

/// Closed identifier naming every check executed by [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDeclarationConformanceCheck {
    /// Valid custody blob header `encode_wire` -> `decode_wire` round-trip check.
    BlobHeaderValidRoundTrip,
    /// Deterministic canonical re-encoding byte-equality check on decoded blob headers.
    BlobHeaderDeterministicReencode,
    /// Malformed custody blob header wire-decode refusal check.
    BlobHeaderMalformedRejected,
    /// Exhaustive closed-set identifier spelling and wire-code boundary round-trip check.
    IdentifierBoundaryRoundTrip,
    /// Role-confinement, memory-only secret refusal, and `Q17g` pairwise algebra refusal check.
    RoleAndMemoryOnlyConfinement,
}

/// Persisted custody blob header regression fixture replayed ahead of seeded `proptest` generation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyBlobHeaderRegressionCase {
    /// Target conformance check governing expected round-trip vs refusal behavior.
    pub check: CustodyDeclarationConformanceCheck,
    /// Raw or encoded custody blob header bytes replayed against `check`.
    pub header_bytes: Vec<u8>,
}

/// Stateless collaborator dependencies slot for [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyDeclarationConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyDeclarationConformancePayload {
    /// Persisted regression fixtures replayed ahead of seeded generation.
    pub regression_cases: Vec<CustodyBlobHeaderRegressionCase>,
}

/// Success return value of [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyDeclarationConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary checks, and seeded samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyDeclarationConformanceError {
    /// A valid custody blob header sample failed `decode_wire`.
    ValidHeaderDecodeFailed {
        /// Violated conformance check.
        check: CustodyDeclarationConformanceCheck,
        /// Replayed or shrunk failing regression fixture.
        minimized_regression: CustodyBlobHeaderRegressionCase,
        /// Underlying [`CustodyDeclarationError`] from `decode_wire`.
        error: CustodyDeclarationError,
    },
    /// Re-encoding a decoded custody blob header yielded differing bytes.
    NonDeterministicHeaderReencode {
        /// Violated conformance check.
        check: CustodyDeclarationConformanceCheck,
        /// Replayed or shrunk failing regression fixture.
        minimized_regression: CustodyBlobHeaderRegressionCase,
        /// Original header byte length.
        first_byte_length: usize,
        /// Re-encoded header byte length.
        second_byte_length: usize,
    },
    /// A malformed custody blob header unexpectedly decoded without error.
    MalformedHeaderAccepted {
        /// Violated conformance check.
        check: CustodyDeclarationConformanceCheck,
        /// Replayed or shrunk failing regression fixture.
        minimized_regression: CustodyBlobHeaderRegressionCase,
    },
    /// An identifier boundary round-trip or role/memory-only confinement invariant failed.
    InvariantCheckFailed {
        /// Violated conformance check.
        check: CustodyDeclarationConformanceCheck,
        /// Replayed or representative regression fixture.
        minimized_regression: CustodyBlobHeaderRegressionCase,
    },
}

/// Two-arm return type for [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CustodyDeclarationConformanceReturn =
    Result<CustodyDeclarationConformanceSuccessReturn, CustodyDeclarationConformanceError>;

/// Four-slot function-pointer type alias for [`super::run_custody_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CustodyDeclarationConformanceFn = fn(
    &CustodyDeclarationConformanceDeps,
    CustodyDeclarationConformanceParams,
    CustodyDeclarationConformancePayload,
) -> CustodyDeclarationConformanceReturn;
