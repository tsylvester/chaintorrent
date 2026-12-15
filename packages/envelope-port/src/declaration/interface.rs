//! Public constants, closed domain/member/role/code-point/operation/slot/relation/effect/finality/crash-repetition identifiers, auxiliary closed output form descriptors, and boundary admission return aliases for [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

/// Inclusive minimum caller-supplied key-generation seed byte width (`32`, enforcing at least `256` bits of `DerivedKeyMaterial` or `EntropyDraw` material).
pub const MIN_KEY_GENERATION_SEED_BYTES: usize = 32;

/// Inclusive maximum caller-supplied key-generation seed byte width (`64`, bounding per-call key-generation seed slices at `512`-bit Category 5 width).
pub const MAX_KEY_GENERATION_SEED_BYTES: usize = 64;

/// Inclusive minimum plaintext byte length of a `Q17g` pairwise `envelope_secrets` payload (`16`, so `checked_add(AES_256_GCM_TAG_BYTES)` equals `32`).
pub const MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES: usize = 16;

/// Inclusive maximum plaintext byte length of a `Q17g` pairwise `envelope_secrets` payload (`262_128`, so `checked_add(AES_256_GCM_TAG_BYTES)` equals `262_144`).
pub const MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES: usize = 262_128;

/// Closed identifier naming every closed identifier and form-descriptor domain in [`super`] for typed boundary refusals (`1_u8..=12_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Closed `EnvelopeIdentifier` member set (`"member_identifier"`, wire code `2`).
    MemberIdentifier,
    /// Closed `EnvelopeChannelRole` role set (`"channel_role"`, wire code `3`).
    ChannelRole,
    /// Closed `PairwiseHpkeKemId` `Q17g` KEM code-point set (`"pairwise_kem_id"`, wire code `4`).
    PairwiseKemId,
    /// Closed `EnvelopeOperation` operation set (`"operation"`, wire code `5`).
    Operation,
    /// Closed `EnvelopeInputSlot` named input-slot set (`"input_slot"`, wire code `6`).
    InputSlot,
    /// Closed `EnvelopeOutputSlot` named output-slot set (`"output_slot"`, wire code `7`).
    OutputSlot,
    /// Closed `EnvelopeCrossSlotRelation` cross-slot relation set (`"cross_slot_relation"`, wire code `8`).
    CrossSlotRelation,
    /// Closed `EnvelopeEffectPosture` effect-posture set (`"effect_posture"`, wire code `9`).
    EffectPosture,
    /// Closed `EnvelopeFinalityMode` finality-mode set (`"finality_mode"`, wire code `10`).
    FinalityMode,
    /// Closed `EnvelopeCrashRepetitionPolicy` crash-repetition set (`"crash_repetition"`, wire code `11`).
    CrashRepetition,
    /// Closed `PairwiseSyncedSecretsFormDescriptor` synced-secrets form set (`"synced_secrets_form"`, wire code `12`).
    SyncedSecretsForm,
}

/// Two-arm boundary admission return type for [`EnvelopeDeclarationDomain`].
pub type EnvelopeDeclarationDomainAdmissionReturn =
    Result<EnvelopeDeclarationDomain, EnvelopeDeclarationError>;

/// Closed nine-member `envelope-port` concrete selection identifier (`CR-04`, `LC-08`, `IW-05`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, S32, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-MEMBER-PROJECTIONS-RECIPIENT-DELIVERY, BRANCH-MEMBER-CREDENTIAL-FORM-ADMITTED, BRANCH-MEMBER-CREDENTIAL-FORM-REFUSED, BRANCH-MEMBER-CHAIN-FORMS-ADMITTED, BRANCH-MEMBER-CHAIN-FORMS-REFUSED-CLASSICAL-ON-PQ
/// // Contract: Recipient delivery EnvelopeIdentifier variants expose and admit canonical snake-case names, project RecipientDelivery and CustodyProtected custody, enforce category-exact credential compatibility, and refuse classical ElGamal on ChainPq.
/// // Arrange: MlweCat5, DualMlweElgamalBls12_381, and ElgamalBn254Arkworks members alongside canonical name "mlwe_cat5", C12MpCat5Asset, C12MpCat3Asset, AlternativeDDualEntitlement, Evm, and ChainPq.
/// // Act: read cat5.name(), admit "mlwe_cat5" via try_from_name, read custody and commit-mode projections, and evaluate admits_credential_form and admits_chain_forms.
/// // Assert: cat5.name() equals "mlwe_cat5", try_from_name("mlwe_cat5") returns MlweCat5, MlweCat5 projects RecipientDelivery and CustodyProtected, MlweCat5 admits C12MpCat5Asset and refuses C12MpCat3Asset, DualMlweElgamalBls12_381 admits AlternativeDDualEntitlement and omits HolderAssistedGrantEmission, and ElgamalBn254Arkworks admits Evm while refusing ChainPq.
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use envelope_port::declaration::{
///     EnvelopeChannelRole, EnvelopeDeclarationError, EnvelopeIdentifier,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let cat5 = EnvelopeIdentifier::MlweCat5;
/// let dual = EnvelopeIdentifier::DualMlweElgamalBls12_381;
/// let bn254 = EnvelopeIdentifier::ElgamalBn254Arkworks;
///
/// // Act
/// let cat5_name = cat5.name();
/// let admitted = EnvelopeIdentifier::try_from_name("mlwe_cat5")?;
/// let cat5_ok = cat5.admits_credential_form(CredentialForm::C12MpCat5Asset);
/// let cat5_cross = cat5.admits_credential_form(CredentialForm::C12MpCat3Asset);
/// let dual_ok = dual.admits_credential_form(CredentialForm::AlternativeDDualEntitlement);
/// let bn254_evm = bn254.admits_chain_forms(SuiteChainFormsIdentifier::Evm);
/// let bn254_pq = bn254.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq);
///
/// // Assert
/// assert_eq!(cat5_name, "mlwe_cat5");
/// assert_eq!(admitted, EnvelopeIdentifier::MlweCat5);
/// assert_eq!(cat5.channel_role(), EnvelopeChannelRole::RecipientDelivery);
/// assert_eq!(cat5.secret_key_custody_class(), SecretCustodyClass::CustodyProtected);
/// assert!(cat5_ok);
/// assert!(!cat5_cross);
/// assert!(dual_ok);
/// assert_eq!(dual.accepted_wrap_commit_modes(), &[SingleUseCommitMode::OutputEmission]);
/// assert!(bn254_evm);
/// assert!(!bn254_pq);
/// # Ok::<(), EnvelopeDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeIdentifier {
    /// Post-quantum `NIST` Category 5 `Module-LWE` recipient delivery concrete (`"mlwe_cat5"`, wire code `1`).
    MlweCat5,
    /// Post-quantum `NIST` Category 3 `Module-LWE` recipient delivery concrete (`"mlwe_cat3"`, wire code `2`).
    MlweCat3,
    /// `Q17g` pure `FIPS 203` `ML-KEM-1024` (`0x0042`) pairwise reader device-pairing concrete (`"ml_kem_1024"`, wire code `3`).
    MlKem1024,
    /// `Q17g` hybrid `MLKEM1024-P384` (`0x0051`) pairwise reader device-pairing concrete (`"ml_kem_1024_p384"`, wire code `4`).
    MlKem1024P384,
    /// `Alternative D` dual (`Module-LWE` Category 5 + `BLS12-381` `ElGamal`) recipient delivery concrete (`"dual_mlwe_elgamal_bls12_381"`, wire code `5`).
    DualMlweElgamalBls12_381,
    /// Classical `BLS12-381` `ElGamal` (`arkworks`) recipient delivery concrete (`"elgamal_bls12_381_arkworks"`, wire code `6`).
    ElgamalBls12_381Arkworks,
    /// Classical `BLS12-381` `ElGamal` (`halo2curves`) recipient delivery concrete (`"elgamal_bls12_381_halo2curves"`, wire code `7`).
    ElgamalBls12_381Halo2curves,
    /// Classical `BN254` `ElGamal` (`arkworks`) recipient delivery concrete (`"elgamal_bn254_arkworks"`, wire code `8`).
    ElgamalBn254Arkworks,
    /// Classical `BN254` `ElGamal` (`halo2curves`) recipient delivery concrete (`"elgamal_bn254_halo2curves"`, wire code `9`).
    ElgamalBn254Halo2curves,
}

/// Two-arm boundary admission return type for [`EnvelopeIdentifier`].
pub type EnvelopeIdentifierAdmissionReturn = Result<EnvelopeIdentifier, EnvelopeDeclarationError>;

/// Closed channel-role identifier separating persistent suite-tagged recipient bearer-credential delivery from `Q17g` ephemeral reader device pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeChannelRole {
    /// Persistent suite-tagged recipient bearer-credential delivery (`"recipient_delivery"`, wire code `1`).
    RecipientDelivery,
    /// Ephemeral `Q17g` reader device pairing and `envelope_secrets` sync (`"pairwise_device_pairing"`, wire code `2`).
    PairwiseDevicePairing,
}

/// Two-arm boundary admission return type for [`EnvelopeChannelRole`].
pub type EnvelopeChannelRoleAdmissionReturn = Result<EnvelopeChannelRole, EnvelopeDeclarationError>;

/// Closed `draft-ietf-hpke-pq-05` `Q17g` `HPKE` KEM code-point identifier making unadmitted `u16` KEM IDs unrepresentable in stage plan parameters (`IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, BRANCH-PAIRWISE-HPKE-KEM-CODE-PROJECTION, BRANCH-PAIRWISE-HPKE-KEM-ADMIT-KNOWN-IANA-ID, BRANCH-PAIRWISE-HPKE-KEM-REFUSE-UNKNOWN-IANA-ID, BRANCH-MEMBER-PROJECTIONS-PAIRWISE-PAIRING
/// // Contract: PairwiseHpkeKemId projects and admits only Q17g 0x0042 and 0x0051 HPKE KEM IDs, and pairwise EnvelopeIdentifier members enforce MemoryOnly EphemeralPairingSecret custody with zero bearer credential delivery.
/// // Arrange: PairwiseHpkeKemId::PureMlKem1024, PairwiseHpkeKemId::HybridMlKem1024P384, classical HPKE KEM ID 0x0020, and EnvelopeIdentifier::MlKem1024.
/// // Act: project IANA KEM IDs and envelope algebras, admit 0x0042 and 0x0051, refuse 0x0020, and inspect MlKem1024 custody and accepted_credential_forms.
/// // Assert: 0x0042 and 0x0051 admit PureMlKem1024 (iana_kem_id 0x0042, MlKem1024Pairwise) and HybridMlKem1024P384 (MlKem1024P384Pairwise), 0x0020 fails closed with UnknownHpkeKemId, and MlKem1024 projects PairwiseDevicePairing, EphemeralPairingSecret, MemoryOnly, and empty accepted_credential_forms.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use envelope_port::declaration::{
///     EnvelopeChannelRole, EnvelopeDeclarationError, EnvelopeIdentifier, PairwiseHpkeKemId,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
/// };
///
/// // Arrange
/// let pure_kem = PairwiseHpkeKemId::PureMlKem1024;
/// let hybrid_kem = PairwiseHpkeKemId::HybridMlKem1024P384;
/// let pairwise_member = EnvelopeIdentifier::MlKem1024;
///
/// // Act
/// let admitted_pure = PairwiseHpkeKemId::try_from_iana_kem_id(HPKE_KEM_ID_ML_KEM_1024)?;
/// let admitted_hybrid = PairwiseHpkeKemId::try_from_iana_kem_id(HPKE_KEM_ID_MLKEM1024_P384)?;
/// let refused_classical = PairwiseHpkeKemId::try_from_iana_kem_id(0x0020_u16);
///
/// // Assert
/// assert_eq!(admitted_pure, pure_kem);
/// assert_eq!(admitted_hybrid, hybrid_kem);
/// assert_eq!(pure_kem.iana_kem_id(), 0x0042_u16);
/// assert_eq!(pure_kem.envelope_algebra(), EnvelopeAlgebraIdentifier::MlKem1024Pairwise);
/// assert_eq!(hybrid_kem.envelope_algebra(), EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise);
/// assert_eq!(
///     refused_classical,
///     Err(EnvelopeDeclarationError::UnknownHpkeKemId { iana_kem_id: 0x0020_u16 })
/// );
/// assert_eq!(pairwise_member.channel_role(), EnvelopeChannelRole::PairwiseDevicePairing);
/// assert_eq!(pairwise_member.secret_key_material_kind(), SecretMaterialKind::EphemeralPairingSecret);
/// assert_eq!(pairwise_member.secret_key_custody_class(), SecretCustodyClass::MemoryOnly);
/// assert!(pairwise_member.accepted_credential_forms().is_empty());
/// # Ok::<(), EnvelopeDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairwiseHpkeKemId {
    /// Pure `FIPS 203` `ML-KEM-1024` (`"ml_kem_1024"`, wire code `1`, IANA `HPKE` KEM ID `0x0042`).
    PureMlKem1024,
    /// Hybrid `MLKEM1024-P384` (`"ml_kem_1024_p384"`, wire code `2`, IANA `HPKE` KEM ID `0x0051`).
    HybridMlKem1024P384,
}

/// Two-arm boundary admission return type for [`PairwiseHpkeKemId`].
pub type PairwiseHpkeKemIdAdmissionReturn = Result<PairwiseHpkeKemId, EnvelopeDeclarationError>;

/// Closed operation identifier naming all four cohesive `IEnvelopePort` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeOperation {
    /// Recipient or pairwise ephemeral key-pair generation (`"generate_keys"`, wire code `1`).
    GenerateKeys,
    /// Recipient registration PoP or `Q17g` pairwise device-binding verification (`"verify_pop"`, wire code `2`).
    VerifyPop,
    /// Recipient bearer-credential or `Q17g` pairwise `envelope_secrets` wrapping (`"wrap"`, wire code `3`).
    Wrap,
    /// Recipient bearer-credential or `Q17g` pairwise `envelope_secrets` unwrapping (`"unwrap"`, wire code `4`).
    Unwrap,
}

/// Two-arm boundary admission return type for [`EnvelopeOperation`].
pub type EnvelopeOperationAdmissionReturn = Result<EnvelopeOperation, EnvelopeDeclarationError>;

/// Closed named input-slot identifier across all recipient and `Q17g` pairwise operations (`1_u8..=14_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeInputSlot {
    /// Caller-supplied `DerivedKeyMaterial` or `EntropyDraw` key-generation seed (`"key_generation_seed"`, wire code `1`).
    KeyGenerationSeed,
    /// Compatibility-suite identifier bound into recipient keys and registration PoP (`"compatibility_suite"`, wire code `2`).
    CompatibilitySuite,
    /// Recipient principal identifier bound into registration PoP (`"recipient_principal"`, wire code `3`).
    RecipientPrincipal,
    /// Handshake signer key commitment bound into registration PoP (`"signer_key_commitment"`, wire code `4`).
    SignerKeyCommitment,
    /// Root device post-quantum `ML-DSA-87` anchor commitment (`"root_pq_anchor"`, wire code `5`).
    RootPqAnchor,
    /// Reader device post-quantum `ML-DSA-87` anchor commitment (`"reader_pq_anchor"`, wire code `6`).
    ReaderPqAnchor,
    /// Recipient or pairwise ephemeral encapsulation public key (`"recipient_public_key"`, wire code `7`).
    RecipientPublicKey,
    /// Recipient or pairwise ephemeral decapsulation secret key (`"recipient_secret_key"`, wire code `8`).
    RecipientSecretKey,
    /// Recipient registration PoP or pairwise device-binding PoP statement (`"pop_statement"`, wire code `9`).
    PopStatement,
    /// Live parameter-set digest bound into recipient envelopes (`"parameter_set_digest"`, wire code `10`).
    ParameterSetDigest,
    /// Bearer credential payload wrapped for a recipient (`"credential_payload"`, wire code `11`).
    CredentialPayload,
    /// `CustodyProtected` recipient envelope secret bundle synced across `Q17g` pairwise pairing (`"pairwise_secrets_payload"`, wire code `12`).
    PairwiseSecretsPayload,
    /// Move-only single-use wrap randomness or hedged encapsulation coins (`"wrap_coins"`, wire code `13`).
    WrapCoins,
    /// Wrapped recipient credential or `Q17g` pairwise secret-sync envelope (`"wrapped_envelope"`, wire code `14`).
    WrappedEnvelope,
}

/// Two-arm boundary admission return type for [`EnvelopeInputSlot`].
pub type EnvelopeInputSlotAdmissionReturn = Result<EnvelopeInputSlot, EnvelopeDeclarationError>;

/// Closed named output-slot identifier across all recipient and `Q17g` pairwise operations (`1_u8..=8_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeOutputSlot {
    /// Generated recipient or pairwise ephemeral public key (`"generated_public_key"`, wire code `1`).
    GeneratedPublicKey,
    /// Generated recipient or pairwise ephemeral secret key (`"generated_secret_key"`, wire code `2`).
    GeneratedSecretKey,
    /// Generated recipient registration proof-of-possession statement (`"registration_pop"`, wire code `3`).
    RegistrationPop,
    /// Verified registration or pairwise device-binding PoP descriptor (`"verified_pop_binding"`, wire code `4`).
    VerifiedPopBinding,
    /// Emitted wrapped recipient credential or pairwise secret-sync envelope (`"wrapped_envelope"`, wire code `5`).
    WrappedEnvelope,
    /// Consumed single-use wrap-coins scope classification (`"wrap_coins_commit_scope"`, wire code `6`).
    WrapCoinsCommitScope,
    /// Decrypted bearer credential payload (`"decrypted_credential"`, wire code `7`).
    DecryptedCredential,
    /// Unwrapped `CustodyProtected` recipient envelope secret bundle (`"synced_envelope_secrets"`, wire code `8`).
    SyncedEnvelopeSecrets,
}

/// Two-arm boundary admission return type for [`EnvelopeOutputSlot`].
pub type EnvelopeOutputSlotAdmissionReturn = Result<EnvelopeOutputSlot, EnvelopeDeclarationError>;

/// Closed cross-slot form relation enforced at DAG fold and receipt acceptance (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeCrossSlotRelation {
    /// `RecipientPublicKey` form algebra equals the selected member's `EnvelopeAlgebraIdentifier` (`"public_key_matches_member_algebra"`, wire code `1`).
    PublicKeyMatchesMemberAlgebra,
    /// `RecipientSecretKey` form algebra equals the selected member's `EnvelopeAlgebraIdentifier` (`"secret_key_matches_member_algebra"`, wire code `2`).
    SecretKeyMatchesMemberAlgebra,
    /// `PopStatement` form matches `RecipientPublicKey` and commitment input forms (`"pop_matches_public_key_and_commitments"`, wire code `3`).
    PopMatchesPublicKeyAndCommitments,
    /// `SuiteChainFormsIdentifier` matches `RecipientPrincipal` and `SignerKeyCommitment` forms (`"chain_forms_matches_principal_and_handshake"`, wire code `4`).
    ChainFormsMatchesPrincipalAndHandshake,
    /// `RootPqAnchor` and `ReaderPqAnchor` require `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` (`"pairwise_anchors_require_initial_ml_dsa_87"`, wire code `5`).
    PairwiseAnchorsRequireInitialMlDsa87,
    /// `CredentialPayload` form is admitted by the member's `EnvelopeAlgebraIdentifier` (`"credential_matches_envelope_algebra"`, wire code `6`).
    CredentialMatchesEnvelopeAlgebra,
    /// `WrapCoins` form matches the target envelope form and `SingleUseCommitMode` (`"wrap_coins_matches_envelope_and_commit_mode"`, wire code `7`).
    WrapCoinsMatchesEnvelopeAndCommitMode,
    /// `PairwiseSecretsPayload` carries `SecretMaterialKind::RecipientEnvelopeSecret` within checked `AES-256-GCM` bounds (`"pairwise_secrets_require_recipient_envelope_material"`, wire code `8`).
    PairwiseSecretsRequireRecipientEnvelopeMaterial,
    /// `Unwrap` output form is inherited deterministically from `WrappedEnvelope` (`"unwrap_output_inherits_envelope_form"`, wire code `9`).
    UnwrapOutputInheritsEnvelopeForm,
}

/// Two-arm boundary admission return type for [`EnvelopeCrossSlotRelation`].
pub type EnvelopeCrossSlotRelationAdmissionReturn =
    Result<EnvelopeCrossSlotRelation, EnvelopeDeclarationError>;

/// Closed effect-posture identifier classifying stateless in-process vs irreversible side-effecting members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeEffectPosture {
    /// Stateless in-process transform performing zero irreversible side effects (`"stateless_in_process"`, wire code `1`).
    StatelessInProcess,
    /// Irreversible side-effecting posture (`"irreversible"`, wire code `2`).
    Irreversible,
}

/// Two-arm boundary admission return type for [`EnvelopeEffectPosture`].
pub type EnvelopeEffectPostureAdmissionReturn =
    Result<EnvelopeEffectPosture, EnvelopeDeclarationError>;

/// Closed irreversible-effect finality-mode identifier (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeFinalityMode {
    /// Irreversible effect compensable by a registered saga compensation stage (`"compensable"`, wire code `1`).
    Compensable,
    /// Irreversible effect resumable under durable idempotency custody (`"resumable"`, wire code `2`).
    Resumable,
    /// Terminal irreversible effect ordered at saga finality (`"terminal"`, wire code `3`).
    Terminal,
}

/// Two-arm boundary admission return type for [`EnvelopeFinalityMode`].
pub type EnvelopeFinalityModeAdmissionReturn =
    Result<EnvelopeFinalityMode, EnvelopeDeclarationError>;

/// Closed crash-repetition policy identifier governing single-use wrap-coins replay safety (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeCrashRepetitionPolicy {
    /// Stateless deterministic replay-safe stage (`"deterministic_replay_safe"`, wire code `1`).
    DeterministicReplaySafe,
    /// Single-use wrap-coins guarded stage refusing duplicate consumption of `WrapCoinsProduct` (`"single_use_wrap_coins_guarded"`, wire code `2`).
    SingleUseWrapCoinsGuarded,
}

/// Two-arm boundary admission return type for [`EnvelopeCrashRepetitionPolicy`].
pub type EnvelopeCrashRepetitionPolicyAdmissionReturn =
    Result<EnvelopeCrashRepetitionPolicy, EnvelopeDeclarationError>;

/// Closed output form descriptor emitted by `verify_pop` across recipient registration and `Q17g` pairwise device-binding roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifiedPopFormDescriptor {
    /// Verified recipient registration PoP binding algebra, principal form, and handshake signer commitment form.
    RecipientRegistration {
        /// Verified recipient envelope algebra.
        algebra: EnvelopeAlgebraIdentifier,
        /// Verified recipient principal form descriptor (`EvmBytes20` or `ProtocolBytes64`).
        principal_form: PrincipalIdFormDescriptor,
        /// Verified handshake signer key-commitment form descriptor.
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Verified `Q17g` pairwise device-binding PoP binding `HPKE` KEM ID and reader post-quantum anchor form (`IW-05`).
    PairwiseDeviceBinding {
        /// Verified `Q17g` `HPKE` KEM identifier (`0x0042` or `0x0051`).
        hpke_kem_id: PairwiseHpkeKemId,
        /// Verified reader post-quantum anchor commitment form (`InitialMlDsa87Anchor`).
        reader_anchor_form: PqKeyCommitmentFormDescriptor,
    },
}

/// Closed bounded output form descriptor for unwrapped `Q17g` pairwise `envelope_secrets` bundles (`IW-05`).
///
/// Bounding `[MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES]` (`16..=262_128`) makes `Q17g` `unwrap` output forms finite and computable ahead of execution without reading runtime ciphertext lengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairwiseSyncedSecretsFormDescriptor {
    /// `CustodyProtected` `RecipientEnvelopeSecret` bundle synced from root to reader device (`"pairwise_synced_recipient_envelope_secrets"`, wire code `1`).
    RecipientEnvelopeSecretBundle,
}

/// Two-arm boundary admission return type for [`PairwiseSyncedSecretsFormDescriptor`].
pub type PairwiseSyncedSecretsFormDescriptorAdmissionReturn =
    Result<PairwiseSyncedSecretsFormDescriptor, EnvelopeDeclarationError>;

pub use super::interface_bundles::{
    EnvelopeInputForms, EnvelopeOperationSlotDeclaration, EnvelopeOutputForms,
    EnvelopeOutputSlotInheritance, EnvelopeStagePlanParams, PairwiseGenerateKeysInputForms,
    PairwiseGenerateKeysOutputForms, PairwiseGenerateKeysPlanParams, PairwiseUnwrapInputForms,
    PairwiseUnwrapOutputForms, PairwiseUnwrapPlanParams, PairwiseVerifyPopInputForms,
    PairwiseVerifyPopOutputForms, PairwiseVerifyPopPlanParams, PairwiseWrapInputForms,
    PairwiseWrapOutputForms, PairwiseWrapPlanParams, RecipientGenerateKeysInputForms,
    RecipientGenerateKeysOutputForms, RecipientGenerateKeysPlanParams, RecipientUnwrapInputForms,
    RecipientUnwrapOutputForms, RecipientUnwrapPlanParams, RecipientVerifyPopInputForms,
    RecipientVerifyPopOutputForms, RecipientVerifyPopPlanParams, RecipientWrapInputForms,
    RecipientWrapOutputForms, RecipientWrapPlanParams,
};
pub use super::interface_declaration_and_error::{
    EnvelopeDeclarationError, EnvelopeDeclaredEffect, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParams, EnvelopeMemberDeclarationTryNewReturn,
};
