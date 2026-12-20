//! Closed wire-coded identifiers, non-wire-coded subsets, and typed narrowing/plan sums for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::key_commitment::SignatureSchemeId;

/// Closed identifier naming every identifier and capability domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDeclarationDomain {
    /// Domain of [`CustodyDeclarationDomain`] itself (`1`).
    Domain,
    /// Domain of [`CustodyIdentifier`] (`2`).
    Identifier,
    /// Domain of [`DeviceRole`] (`3`).
    DeviceRole,
    /// Domain of [`CustodyBlobVersion`] (`4`).
    BlobVersion,
    /// Domain of [`CustodyRecordKind`] (`5`).
    RecordKind,
    /// Domain of [`ReaderCustodyRecordKind`] (`6`).
    ReaderRecordKind,
    /// Domain of [`WrappingKeyProtectionKind`] (`7`).
    WrappingKeyProtection,
    /// Domain of [`CustodyKdfProfile`] (`8`).
    KdfProfile,
    /// Domain of [`CustodyDerivationBranch`] (`9`).
    DerivationBranch,
    /// Domain of [`ReaderDerivationBranch`] (`10`).
    ReaderBranch,
    /// Domain of [`RecipientEnvelopeAlgebra`] (`11`).
    RecipientAlgebra,
    /// Domain of [`IssuanceCustodyOrigin`] (`12`).
    IssuanceOrigin,
    /// Domain of [`MultiDeviceCustodyMode`] (`13`).
    MultiDeviceMode,
    /// Domain of [`DeviceAdmissionCapability`] (`14`).
    DeviceAdmission,
    /// Domain of [`CustodyRecoveryMode`] (`15`).
    RecoveryMode,
    /// Domain of [`CustodyUserPresenceMode`] (`16`).
    UserPresence,
    /// Domain of [`CustodyFinalityMode`] (`17`).
    FinalityMode,
    /// Domain of [`CompensableRefusalTiming`] (`18`).
    RefusalTiming,
    /// Domain of [`CustodyCrashRepetitionBehavior`] (`19`).
    CrashRepetition,
    /// Domain of [`CustodyOperationKind`] (`20`).
    OperationKind,
    /// Domain of [`CustodyInputSlot`] (`21`).
    InputSlot,
    /// Domain of [`CustodyOutputSlot`] (`22`).
    OutputSlot,
    /// Domain of [`CustodyInheritedProperty`] (`23`).
    InheritedProperty,
    /// Domain of [`CustodyCrossSlotRelation`] (`24`).
    CrossSlotRelation,
    /// Domain of [`protocol_products::deployment_identity::PrincipalIdFormDescriptor`] (`25`).
    PrincipalIdForm,
    /// Domain of [`SignatureSchemeId`] (`26`).
    SigningScheme,
    /// Domain of [`protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor`] (`27`).
    HandshakeCommitmentForm,
    /// Domain of [`protocol_products::credential_forms::CredentialForm`] upgrade-verification suites (`28`).
    UpgradeVerificationSuite,
}

/// Closed custody adapter member identifier (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyIdentifier {
    /// Persistent OS-keyring custody adapter member (`"keyring"`, wire code `1_u8`).
    Keyring,
}

/// Closed device custody authority role (`IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, IW-05, CR-07, BRANCH-ROLE-ADMITS-HOLDER-SEED-ROOT, BRANCH-ROLE-REFUSES-HOLDER-SEED-READER, BRANCH-ADMIT-SECRET-FORM-REFUSE-MEMORY-ONLY, BRANCH-ADMIT-SECRET-FORM-REFUSE-ROOT-ONLY-ON-READER, BRANCH-ADMIT-SECRET-FORM-ADMITTED
/// // Contract: DeviceRole confines holder_seed and root authority to Root and refuses MemoryOnly secrets across every role.
/// // Arrange: DeviceRole::Root, DeviceRole::Reader, HolderSeed, and DecryptedCredential SecretFormDescriptors.
/// // Act: evaluate admits_holder_seed_and_root_authority and admit_secret_form on Root and Reader.
/// // Assert: Root admits HolderSeed, Reader refuses HolderSeed, and Root refuses MemoryOnly DecryptedCredential.
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use custody_port::declaration::{CustodyDeclarationError, CustodyRecordKind, DeviceRole};
///
/// // Arrange
/// let seed = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: 32,
/// };
/// let decrypted = SecretFormDescriptor::DecryptedCredential {
///     declared_byte_length: 32,
/// };
///
/// // Act
/// let root_seed = DeviceRole::Root.admit_secret_form(seed);
/// let reader_seed = DeviceRole::Reader.admit_secret_form(seed);
/// let memory_only = DeviceRole::Root.admit_secret_form(decrypted);
///
/// // Assert
/// assert!(DeviceRole::Root.admits_holder_seed_and_root_authority());
/// assert!(!DeviceRole::Reader.admits_holder_seed_and_root_authority());
/// assert_eq!(root_seed, Ok(CustodyRecordKind::HolderSeed));
/// assert_eq!(
///     reader_seed,
///     Err(CustodyDeclarationError::RootOnlyMaterialRefusedOnReader {
///         material_kind: SecretMaterialKind::HolderSeed,
///     })
/// );
/// assert_eq!(
///     memory_only,
///     Err(
///         CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
///             material_kind: SecretMaterialKind::DecryptedCredential,
///         }
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceRole {
    /// Root authority device holding `holder_seed`, root signing/PQ-anchor keys, publisher seeds, and `R_Z`-erased issuance secrets (`"root"`, wire code `1_u8`).
    Root,
    /// Paired reader device holding only per-device `ML-DSA-87` signers, synced recipient envelope secrets, and entitlement envelopes (`"reader"`, wire code `2_u8`).
    Reader,
}

/// Closed additive version tag prepended to every custody blob header (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyBlobVersion {
    /// Initial fixed `152`-byte canonical header format (`"v1"`, wire code `1_u8`).
    V1,
}

/// Closed custody record classification separating `Root`-confined authority and issuance material from reader-shared records (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRecordKind {
    /// `Root`-confined `holder_seed` master derivation seed (`1`).
    HolderSeed,
    /// `Root`-confined account identity signing secret key (`2`).
    RootIdentitySigningKey,
    /// `Root`-confined Day-1 `ML-DSA-87` post-quantum anchor signing key (`3`).
    RootPqAnchorKey,
    /// `Root`-confined deterministic publisher derivation seed (`4`).
    PublisherDerivationSeed,
    /// `Root`-confined single-use `R_Z`-erased credential issuance secret (`5`).
    ErasedRzIssuanceSecret,
    /// Per-device `ML-DSA-87` signer secret key admitted on both `Root` and `Reader` (`6`).
    DeviceMlDsa87SignerKey,
    /// Recipient credential-delivery envelope decryption secret admitted on both `Root` and `Reader` (`7`).
    RecipientEnvelopeSecret,
    /// Non-secret persisted entitlement-envelope record admitted on both `Root` and `Reader` (`8`).
    EntitlementEnvelopeRecord,
}

/// Narrowed closed subset of [`CustodyRecordKind`] admitted on [`DeviceRole::Reader`] (`IW-04`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReaderCustodyRecordKind {
    /// Per-device `ML-DSA-87` signer key (`1`).
    DeviceMlDsa87Signer,
    /// Synced recipient envelope decryption secret (`2`).
    RecipientEnvelopeSecret,
    /// Persisted entitlement envelope record (`3`).
    EntitlementEnvelope,
}

/// Consuming role-narrowing sum partitioning [`CustodyRecordKind`] into `Root`-only vs reader-shared records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRecordKindRoleNarrowing {
    /// Record kind confined exclusively to [`DeviceRole::Root`].
    RootOnly(CustodyRecordKind),
    /// Record kind admitted on both [`DeviceRole::Root`] and [`DeviceRole::Reader`].
    SharedWithReader(ReaderCustodyRecordKind),
}

/// Closed wrapping-key custody protection backing custody blob encryption (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WrappingKeyProtectionKind {
    /// Operating-system native credential store or keychain (`1`).
    OsNativeKeystore,
    /// Hardware security module or enclave-backed wrapping key (`2`).
    HardwareSecurityModule,
}

/// Closed key-derivation profile governing custody hierarchy derivation (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyKdfProfile {
    /// `NIST SP 800-185` `KMAC256` key derivation (`1`).
    Kmac256Sp800_185,
    /// Keyed `BLAKE3` derivation profile (`2`).
    Blake3Keyed,
}

/// Closed key-derivation hierarchy branch separating root control authority and publisher issuance from shared envelope and direct-wrap branches (`IW-02`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDerivationBranch {
    /// `Root`-confined identity control and anchor derivation branch (`1`).
    ControlAuthority,
    /// Recipient envelope-secret derivation branch admitted on `Root` and `Reader` (`2`).
    EnvelopeSecrets,
    /// `Root`-confined publisher issuance-secret derivation branch (`3`).
    PublisherIssuance,
    /// Direct wrapping branch without sub-derivation admitted on `Root` and `Reader` (`4`).
    DirectWrap,
}

/// Narrowed closed subset of [`CustodyDerivationBranch`] admitted on [`DeviceRole::Reader`] (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReaderDerivationBranch {
    /// Synced recipient envelope-secret derivation branch (`1`).
    EnvelopeSecrets,
    /// Direct wrapping branch (`2`).
    DirectWrap,
}

/// Consuming role-narrowing sum partitioning [`CustodyDerivationBranch`] into `Root`-only vs reader-shared branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDerivationBranchRoleNarrowing {
    /// Derivation branch confined exclusively to [`DeviceRole::Root`].
    RootOnly(CustodyDerivationBranch),
    /// Derivation branch admitted on both [`DeviceRole::Root`] and [`DeviceRole::Reader`].
    SharedWithReader(ReaderDerivationBranch),
}

/// Paired role-scoped record-kind and derivation-branch closed sum making illegal `Reader` combinations unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleScopedRecordAndBranch {
    /// `Root` device pairing any [`CustodyRecordKind`] and [`CustodyDerivationBranch`].
    Root {
        /// Admitted custody record kind.
        record_kind: CustodyRecordKind,
        /// Admitted derivation branch.
        derivation_branch: CustodyDerivationBranch,
    },
    /// `Reader` device restricted strictly to [`ReaderCustodyRecordKind`] and [`ReaderDerivationBranch`].
    Reader {
        /// Reader-admitted custody record kind.
        record_kind: ReaderCustodyRecordKind,
        /// Reader-admitted derivation branch.
        derivation_branch: ReaderDerivationBranch,
    },
}

/// Narrowed closed recipient credential-delivery envelope algebra excluding ephemeral `Q17g` pairwise pairing algebras (`IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, IW-05, CR-07, BRANCH-RECIPIENT-ALGEBRA-ADMIT-RECIPIENT-DELIVERY, BRANCH-RECIPIENT-ALGEBRA-REFUSE-PAIRWISE-PAIRING
/// // Contract: RecipientEnvelopeAlgebra admits recipient delivery algebras and refuses Q17g pairwise ML-KEM pairing algebras.
/// // Arrange: EnvelopeAlgebraIdentifier::ModuleLweCat5 and EnvelopeAlgebraIdentifier::MlKem1024Pairwise.
/// // Act: narrow both identifiers via RecipientEnvelopeAlgebra::try_from_envelope_algebra.
/// // Assert: ModuleLweCat5 succeeds while MlKem1024Pairwise fails with PairwisePairingAlgebraPersistenceForbidden.
/// use custody_port::declaration::{CustodyDeclarationError, RecipientEnvelopeAlgebra};
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let delivery = EnvelopeAlgebraIdentifier::ModuleLweCat5;
/// let pairwise = EnvelopeAlgebraIdentifier::MlKem1024Pairwise;
///
/// // Act
/// let admitted = RecipientEnvelopeAlgebra::try_from_envelope_algebra(delivery);
/// let refused = RecipientEnvelopeAlgebra::try_from_envelope_algebra(pairwise);
///
/// // Assert
/// assert_eq!(admitted, Ok(RecipientEnvelopeAlgebra::ModuleLweCat5));
/// assert_eq!(
///     refused,
///     Err(
///         CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
///             algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
///         }
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecipientEnvelopeAlgebra {
    /// Post-quantum `NIST` Category 5 `Module-LWE` recipient delivery algebra (`1`).
    ModuleLweCat5,
    /// Classical `BLS12-381` `ElGamal` recipient delivery algebra (`2`).
    ElGamalBls12_381,
    /// Classical `BN254` `ElGamal` recipient delivery algebra (`3`).
    ElGamalBn254,
    /// Dual `Module-LWE` + `BLS12-381` (`Alternative D`) recipient delivery algebra (`4`).
    DualModuleLweBls12_381,
    /// Post-quantum `NIST` Category 3 `Module-LWE` recipient delivery algebra (`5`).
    ModuleLweCat3,
}

/// Closed provenance classification for `R_Z`-erased issuance secrets stored under `Root` custody (`IW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IssuanceCustodyOrigin {
    /// Deterministically derived from the `Root` publisher derivation seed (`1`).
    PublisherSeedDerived,
    /// Randomly generated and escrowed directly under `Root` custody (`2`).
    RandomEscrowCustodian,
}

/// Closed multi-device custody topology mode (`IW-02`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MultiDeviceCustodyMode {
    /// Single `Root` device only with no paired readers (`1`).
    SingleRootOnly,
    /// `Root` device paired with registry-admitted `Reader` devices (`2`).
    AccountRegistryPairedReaders,
}

/// Closed account-registry device admission capability (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceAdmissionCapability {
    /// Device delegation and pairing disabled (`1`).
    Disabled,
    /// Account-registry signer and role delegation enabled (`2`).
    AccountSignerAndRoleDelegation,
}

/// Closed fresh-profile `Root` recovery mode (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRecoveryMode {
    /// Re-derive and verify preserved on-chain key commitments without rotation (`1`).
    PreserveBindings,
    /// Perform explicit `ML-DSA-87` rotation-guarded key-commitment migration (`2`).
    ExplicitRotation,
}

/// Closed user-presence confirmation policy guarding sensitive custody operations (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyUserPresenceMode {
    /// Interactive daemon confirmation prompt (`1`).
    InteractiveDaemonConfirmation,
    /// Combined OS keystore biometric/PIN prompt and daemon confirmation (`2`).
    KeystoreAndDaemonPrompt,
}

/// Closed irreversible-operation finality classification (`IW-02`, `IW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyFinalityMode {
    /// Operation commits provisionally and requires both idempotent finalizer and compensation wiring (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Operation completes monotonically by resuming under its idempotency key without compensation (`"resumable"`, wire code `2_u8`).
    Resumable,
}

/// Closed refusal-timing posture for [`CustodyFinalityMode::Compensable`] custody operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompensableRefusalTiming {
    /// Refusals occur strictly before any provisional persistent mutation (`1`).
    PreEffectOnly,
    /// Refusals may follow a provisional staged mutation and require compensation rollback (`2`).
    MayFollowProvisionalEffect,
}

/// Closed crash-repetition deduplication behavior declared by a custody member (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyCrashRepetitionBehavior {
    /// Crash retries deduplicate idempotently by stage idempotency key and blob identity (`1`).
    DeduplicatedByKeyAndBlobIdentity,
    /// Crash retries may repeat provisional effects and require explicit plan admission (`2`).
    MayRepeatRequiresPlanAdmission,
}

/// Closed operation kind enumerating all nine custody-port operations (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyOperationKind {
    /// Provision initial `Root` authority keys from `holder_seed` (`1`).
    ProvisionRootAuthority,
    /// Provision per-device `ML-DSA-87` signer and recipient envelope secrets (`2`).
    ProvisionDeviceAndEnvelopeSecrets,
    /// Store single-use `R_Z`-erased issuance secret under `Root` custody (`3`).
    StoreErasedRzIssuanceSecret,
    /// Persist an entitlement-envelope record with entitlement ID and interval index (`4`).
    PersistEntitlementEnvelope,
    /// Verify held-envelope decryption and stage an in-place custody upgrade (`5`).
    VerifyAndStageInPlaceUpgrade,
    /// Finalize a verified staged upgrade and retire superseded blobs (`6`).
    FinalizeVerifiedUpgrade,
    /// Recover a `Root` profile from `holder_seed` against on-chain binding expectations (`7`).
    RecoverRootFromHolderSeed,
    /// Purge custody blobs belonging to a revoked device (`8`).
    PurgeRevokedDeviceCustody,
    /// Read custodied material without irreversible side effects (`9`).
    ReadCustodiedMaterial,
}

/// Closed custody input-slot identifier for form contracts and output-inheritance tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyInputSlot {
    /// `holder_seed` secret input slot (`1`).
    HolderSeedMaterial,
    /// Signing secret key input slot (`2`).
    SigningSecretMaterial,
    /// Recipient envelope decryption secret input slot (`3`).
    RecipientEnvelopeSecret,
    /// Single-use `R_Z`-erased issuance secret input slot (`4`).
    ErasedRzIssuanceSecret,
    /// Entitlement-envelope record input slot (`5`).
    EntitlementEnvelope,
    /// On-chain binding expectation input slot (`6`).
    OnChainBindingExpectation,
    /// Custody blob header input slot (`7`).
    BlobHeader,
}

/// Closed custody output-slot identifier for form contracts and output-inheritance tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyOutputSlot {
    /// Emitted custody blob header output slot (`1`).
    BlobHeader,
    /// Derived handshake key-commitment output slot (`2`).
    HandshakeCommitment,
    /// Derived Day-1 `ML-DSA-87` PQ anchor commitment output slot (`3`).
    PqAnchorCommitment,
    /// Derived recipient envelope public-key output slot (`4`).
    RecipientEnvelopePublicKey,
    /// Decoded custodied material view output slot (`5`).
    CustodiedMaterialView,
    /// Upgrade or lifecycle receipt output slot (`6`).
    UpgradeOrLifecycleReceipt,
}

/// Closed form property inherited from a [`CustodyInputSlot`] to a [`CustodyOutputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyInheritedProperty {
    /// Inherited [`DeviceRole`] (`1`).
    DeviceRole,
    /// Inherited [`CustodyBlobVersion`] (`2`).
    BlobVersion,
    /// Inherited [`protocol_products::deployment_identity::PrincipalIdFormDescriptor`] (`3`).
    PrincipalIdForm,
    /// Inherited [`protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor`] (`4`).
    HandshakeCommitmentForm,
    /// Inherited [`protocol_products::key_commitment::PqKeyCommitmentFormDescriptor`] (`5`).
    PqAnchorCommitmentForm,
    /// Inherited [`RecipientEnvelopeAlgebra`] (`6`).
    RecipientEnvelopeAlgebra,
    /// Inherited [`protocol_products::credential_forms::CredentialForm`] suite (`7`).
    CredentialSuite,
    /// Inherited entitlement-ID and interval-index record forms (`8`).
    EntitlementRecordForms,
}

/// Closed cross-slot relation enforced across custody input and output forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyCrossSlotRelation {
    /// Device role admits the target record kind and derivation branch (`1`).
    RoleAdmitsRecordAndDerivationBranch,
    /// Signing scheme is admitted by the declared handshake commitment form (`2`).
    SigningSchemeAdmittedByHandshakeCommitmentForm,
    /// Issuance secret form matches the parameter-set digest credential suite (`3`).
    IssuanceSecretMatchesParameterSetDigestSuite,
    /// Every held entitlement-envelope suite is covered by registered or synced recipient envelope algebras (`4`).
    HeldEnvelopeSuitesCoveredByRecipientEnvelopeAlgebras,
    /// Explicit-rotation `Root` recovery requires `ML-DSA-87` rotation-guarded PQ anchor support (`5`).
    ExplicitRotationRecoveryRequiresRotationGuardedMlDsa87,
}

/// Closed subset of [`SignatureSchemeId`] admitted by [`protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqOrHybridHandshakeScheme {
    /// Pure `FIPS 204` `ML-DSA-87`.
    MlDsa87,
    /// Pure `FIPS 204` `ML-DSA-65`.
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite.
    CompositeMlDsa87EcdsaP384Sha512,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite.
    CompositeMlDsa65EcdsaP384Sha512,
}

/// Closed subset of [`SignatureSchemeId`] admitted by [`protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchStageHandshakeScheme {
    /// Pure `FIPS 204` `ML-DSA-87`.
    MlDsa87,
    /// Pure `FIPS 204` `ML-DSA-65`.
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite.
    CompositeMlDsa87EcdsaP384Sha512,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite.
    CompositeMlDsa65EcdsaP384Sha512,
    /// Classical launch-stage `RFC 8032` `Ed25519`.
    Ed25519,
}

/// Closed typed pair binding a [`protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor`] to a scheme it unconditionally admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdmittedHandshakeSchemePair {
    /// Strict post-quantum or `P-384` hybrid handshake commitment form and scheme.
    PostQuantumOrHybrid(PqOrHybridHandshakeScheme),
    /// Launch-stage handshake commitment form and scheme.
    LaunchStage(LaunchStageHandshakeScheme),
    /// General any-scheme signer commitment form and any closed [`SignatureSchemeId`].
    AnySigner(SignatureSchemeId),
}

/// Closed canonical effect profile projected for every [`CustodyOperationKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyOperationEffectProfile {
    /// Read-only operation with no irreversible persistent side effect.
    ReadOnlyNoIrreversibleEffect,
    /// Irreversible compensable operation carrying its [`CompensableRefusalTiming`].
    IrreversibleCompensable {
        /// Whether refusals precede or may follow provisional staged mutation.
        refusal_timing: CompensableRefusalTiming,
    },
    /// Irreversible resumable operation with pre-effect refusal only.
    IrreversibleResumable,
}

/// Closed subset of [`CustodyOperationKind`] covering `Root`-only compensable operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootOnlyCompensableOperation {
    /// Maps to [`CustodyOperationKind::ProvisionRootAuthority`].
    ProvisionRootAuthority,
    /// Maps to [`CustodyOperationKind::StoreErasedRzIssuanceSecret`].
    StoreErasedRzIssuanceSecret,
    /// Maps to [`CustodyOperationKind::RecoverRootFromHolderSeed`].
    RecoverRootFromHolderSeed,
}

/// Closed subset of [`CustodyOperationKind`] covering role-shared compensable operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SharedCompensableOperation {
    /// Maps to [`CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets`].
    ProvisionDeviceAndEnvelopeSecrets,
    /// Maps to [`CustodyOperationKind::PersistEntitlementEnvelope`].
    PersistEntitlementEnvelope,
    /// Maps to [`CustodyOperationKind::VerifyAndStageInPlaceUpgrade`].
    VerifyAndStageInPlaceUpgrade,
}

/// Closed subset of [`CustodyOperationKind`] covering role-shared resumable operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SharedResumableOperation {
    /// Maps to [`CustodyOperationKind::FinalizeVerifiedUpgrade`].
    FinalizeVerifiedUpgrade,
    /// Maps to [`CustodyOperationKind::PurgeRevokedDeviceCustody`].
    PurgeRevokedDeviceCustody,
}

/// Closed role- and finality-scoped operation plan making invalid stage-plan combinations unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleAndFinalityScopedOperationPlan {
    /// Read-only [`CustodyOperationKind::ReadCustodiedMaterial`] on `device_role`.
    ReadOnly {
        /// Target device custody role.
        device_role: DeviceRole,
    },
    /// `Root`-only compensable operation carrying its irreversible `execution_scope`.
    RootCompensable {
        /// `Root`-confined compensable operation.
        operation: RootOnlyCompensableOperation,
        /// Non-`SagaRun` idempotency execution scope.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
    /// Role-shared compensable operation carrying `device_role` and `execution_scope`.
    SharedCompensable {
        /// Target device custody role.
        device_role: DeviceRole,
        /// Role-shared compensable operation.
        operation: SharedCompensableOperation,
        /// Non-`SagaRun` idempotency execution scope.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
    /// Role-shared resumable operation carrying `device_role` and `execution_scope`.
    SharedResumable {
        /// Target device custody role.
        device_role: DeviceRole,
        /// Role-shared resumable operation.
        operation: SharedResumableOperation,
        /// Non-`SagaRun` idempotency execution scope.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
}

/// Closed additive custody-blob version progression guaranteeing `source <= target` without version downgrades (`IW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyBlobVersionProgression {
    /// In-place `V1 -> V1` rewrap or key rotation.
    V1ToV1,
}
