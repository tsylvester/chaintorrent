//! Effect-declaration sum type, validated static [`EnvelopeMemberDeclaration`] value object, constructor parameters, return aliases, and secret-free [`EnvelopeDeclarationError`] surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::interface::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclarationDomain,
    EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeOperation, PairwiseHpkeKemId,
};
use super::interface_bundles::EnvelopeOperationSlotDeclaration;

/// Closed effect-declaration sum type distinguishing stateless in-process transforms from irreversible side-effecting members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeDeclaredEffect {
    /// Stateless in-process cryptographic transform performing zero external or durable side effects.
    StatelessInProcess,
    /// Irreversible side-effecting posture (refused by [`EnvelopeMemberDeclaration::try_new`] on `envelope-port`).
    Irreversible {
        /// Declared irreversible-effect finality classification.
        finality_mode: EnvelopeFinalityMode,
        /// Whether a post-admission refusal can follow the member's own irreversible side effect.
        refusal_can_follow_own_effect: bool,
    },
}

/// Constructor input parameters validated by [`EnvelopeMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeMemberDeclarationConstructorParams {
    /// Concrete `envelope-port` member identifier.
    pub identifier: EnvelopeIdentifier,
    /// Envelope algebra implemented by `identifier`.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Recipient bearer-delivery vs `Q17g` pairwise device-pairing channel role.
    pub channel_role: EnvelopeChannelRole,
    /// Recipient credential-KEM algebraic capability choice (`None` on `Q17g` pairwise members).
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Suite envelope construction identifier (`None` on `Q17g` pairwise members).
    pub suite_envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Compatibility-statement form descriptor (`None` on `Q17g` pairwise members).
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// `Q17g` `HPKE` KEM identifier (`Some` on pairwise members; `None` on recipient members).
    pub pairwise_hpke_kem_id: Option<PairwiseHpkeKemId>,
    /// `W3C Controlled Identifiers v1.0` `keyAgreement` suite (`None` on classical `ElGamal`).
    pub did_key_agreement_suite: Option<DidKeyAgreementSuiteIdentifier>,
    /// Public-key product form descriptor for `identifier`.
    pub public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Secret-key product form descriptor for `identifier`.
    pub secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Required secret-key material classification (`RecipientEnvelopeSecret` vs `EphemeralPairingSecret`).
    pub secret_key_material_kind: SecretMaterialKind,
    /// Required secret-key custody persistence classification (`CustodyProtected` vs `MemoryOnly`).
    pub secret_key_custody_class: SecretCustodyClass,
    /// Registration PoP or pairwise device-binding statement form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Admitted caller-supplied key-generation seed material kinds (`{DerivedKeyMaterial, EntropyDraw}`; never `HolderSeed`).
    pub accepted_seed_material_kinds: BTreeSet<SecretMaterialKind>,
    /// Inclusive minimum key-generation seed byte length (`32`).
    pub min_seed_bytes: usize,
    /// Inclusive maximum key-generation seed byte length (`64`).
    pub max_seed_bytes: usize,
    /// Admitted bearer `CredentialForm` set (`empty` on `Q17g` pairwise members).
    pub accepted_credential_forms: BTreeSet<CredentialForm>,
    /// Admitted wrapped `EnvelopeProductFormDescriptor` set.
    pub accepted_envelope_forms: BTreeSet<EnvelopeProductFormDescriptor>,
    /// Admitted single-use `WrapCoinsFormDescriptor` set.
    pub accepted_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    /// Admitted `SingleUseCommitMode` set on `wrap`.
    pub accepted_wrap_commit_modes: BTreeSet<SingleUseCommitMode>,
    /// Admitted `Q17g` pairwise synced secret material kind (`None` on `RecipientDelivery`; `Some(RecipientEnvelopeSecret)` on `PairwiseDevicePairing`).
    pub pairwise_synced_secret_material_kind: Option<SecretMaterialKind>,
    /// Inclusive minimum `Q17g` pairwise plaintext `envelope_secrets` byte length (`0` on `RecipientDelivery`; `16` on `PairwiseDevicePairing`).
    pub min_pairwise_plaintext_secrets_bytes: usize,
    /// Inclusive maximum `Q17g` pairwise plaintext `envelope_secrets` byte length (`0` on `RecipientDelivery`; `262_128` on `PairwiseDevicePairing`).
    pub max_pairwise_plaintext_secrets_bytes: usize,
    /// Admitted `SuiteChainFormsIdentifier` profile set (`{Evm, ChainPq}` or `{Evm}`).
    pub admitted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Admitted `SuiteKdfIdentifier` collaborator set.
    pub admitted_suite_kdfs: BTreeSet<SuiteKdfIdentifier>,
    /// Admitted `SuiteHashToScalarIdentifier` pairing collaborator set (`empty` on pure-lattice and pairwise members).
    pub admitted_hash_to_scalars: BTreeSet<SuiteHashToScalarIdentifier>,
    /// Four-operation slot, cross-slot relation, and output-inheritance declarations in `[GenerateKeys, VerifyPop, Wrap, Unwrap]` order.
    pub operation_declarations: Vec<EnvelopeOperationSlotDeclaration>,
    /// Declared side-effect posture (`StatelessInProcess`).
    pub declared_effect: EnvelopeDeclaredEffect,
    /// Declared crash-repetition policy (`SingleUseWrapCoinsGuarded`).
    pub crash_repetition_policy: EnvelopeCrashRepetitionPolicy,
    /// Whether runtime `ValueRefusal` outcomes can occur after plan admission (`true`).
    pub can_raise_post_admission_refusal: bool,
}

/// Validated static member declaration value object for an `envelope-port` concrete, constructed exclusively through [`EnvelopeMemberDeclaration::try_new`].
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, IW-05, S32, BRANCH-MEMBER-DECLARATION-PARAMS@v2, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-ACCESSORS@v2, BRANCH-DECLARATION-HOLDER-SEED-DISALLOWED
/// // Contract: EnvelopeMemberDeclaration::try_new validates static member projections and exposes typed accessors while refusing SecretMaterialKind::HolderSeed on envelope-port channels.
/// // Arrange: canonical declaration_params() for DualMlweElgamalBls12_381 and MlKem1024 declaration_params() injecting SecretMaterialKind::HolderSeed into accepted_seed_material_kinds.
/// // Act: construct the valid declaration via try_new, inspect Wrap slot declaration, and attempt try_new on the HolderSeed-bearing parameters.
/// // Assert: declaration.identifier() == DualMlweElgamalBls12_381, !declaration.performs_irreversible_effect(), Wrap single-use slot [WrapCoins], and tampered parameters return Err(HolderSeedDisallowedOnEnvelopeChannel).
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use envelope_port::declaration::{
///     EnvelopeDeclarationError, EnvelopeIdentifier, EnvelopeInputSlot,
///     EnvelopeMemberDeclaration, EnvelopeOperation,
/// };
///
/// // Arrange
/// let valid_params = EnvelopeIdentifier::DualMlweElgamalBls12_381.declaration_params();
/// let mut holder_seed_params = EnvelopeIdentifier::MlKem1024.declaration_params();
/// holder_seed_params.accepted_seed_material_kinds.insert(SecretMaterialKind::HolderSeed);
///
/// // Act
/// let declaration = EnvelopeMemberDeclaration::try_new(valid_params)?;
/// let wrap_slots = declaration.operation_declaration(EnvelopeOperation::Wrap);
/// let refused = EnvelopeMemberDeclaration::try_new(holder_seed_params);
///
/// // Assert
/// assert_eq!(declaration.identifier(), EnvelopeIdentifier::DualMlweElgamalBls12_381);
/// assert!(!declaration.performs_irreversible_effect());
/// assert_eq!(wrap_slots.single_use_input_slots, &[EnvelopeInputSlot::WrapCoins]);
/// assert_eq!(
///     refused,
///     Err(EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel {
///         identifier: EnvelopeIdentifier::MlKem1024,
///     })
/// );
/// # Ok::<(), EnvelopeDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeMemberDeclaration {
    pub(super) identifier: EnvelopeIdentifier,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) channel_role: EnvelopeChannelRole,
    pub(super) capability_choice: Option<AlgebraicCapabilityChoice>,
    pub(super) suite_envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    pub(super) compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub(super) pairwise_hpke_kem_id: Option<PairwiseHpkeKemId>,
    pub(super) did_key_agreement_suite: Option<DidKeyAgreementSuiteIdentifier>,
    pub(super) public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pub(super) secret_key_material_kind: SecretMaterialKind,
    pub(super) secret_key_custody_class: SecretCustodyClass,
    pub(super) pop_statement_form: PopStatementFormDescriptor,
    pub(super) accepted_seed_material_kinds: BTreeSet<SecretMaterialKind>,
    pub(super) min_seed_bytes: usize,
    pub(super) max_seed_bytes: usize,
    pub(super) accepted_credential_forms: BTreeSet<CredentialForm>,
    pub(super) accepted_envelope_forms: BTreeSet<EnvelopeProductFormDescriptor>,
    pub(super) accepted_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    pub(super) accepted_wrap_commit_modes: BTreeSet<SingleUseCommitMode>,
    pub(super) pairwise_synced_secret_material_kind: Option<SecretMaterialKind>,
    pub(super) min_pairwise_plaintext_secrets_bytes: usize,
    pub(super) max_pairwise_plaintext_secrets_bytes: usize,
    pub(super) admitted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) admitted_suite_kdfs: BTreeSet<SuiteKdfIdentifier>,
    pub(super) admitted_hash_to_scalars: BTreeSet<SuiteHashToScalarIdentifier>,
    pub(super) operation_declarations: [EnvelopeOperationSlotDeclaration; 4],
    pub(super) declared_effect: EnvelopeDeclaredEffect,
    pub(super) crash_repetition_policy: EnvelopeCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal: bool,
}

/// Two-arm fallible constructor return type for [`EnvelopeMemberDeclaration::try_new`].
pub type EnvelopeMemberDeclarationTryNewReturn =
    Result<EnvelopeMemberDeclaration, EnvelopeDeclarationError>;

pub(super) type InternalAdmissionReturn<T> = Result<T, EnvelopeDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), EnvelopeDeclarationError>;
pub(super) type InternalOperationArrayReturn =
    Result<[EnvelopeOperationSlotDeclaration; 4], EnvelopeDeclarationError>;

/// Uniquely owned secret-free thread-safe error surface for `envelope-port/declaration` boundary admissions and static declaration validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeDeclarationError {
    /// Boundary identifier spelling matched no variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused `unrecognized_name`.
        domain: EnvelopeDeclarationDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain that refused `wire_code`.
        domain: EnvelopeDeclarationDomain,
        /// Unrecognized or zero `u8` wire code.
        wire_code: u8,
    },
    /// Boundary `u16` IANA `HPKE` KEM identifier is neither `0x0042` nor `0x0051` (`IW-05`).
    UnknownHpkeKemId {
        /// Refused `u16` IANA `HPKE` KEM code point.
        iana_kem_id: u16,
    },
    /// Declared `envelope_algebra` diverged from `identifier.envelope_algebra()`.
    AlgebraMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected algebra projected from `identifier`.
        expected_algebra: EnvelopeAlgebraIdentifier,
        /// Mismatched algebra supplied in constructor parameters.
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Declared `channel_role` diverged from `identifier.channel_role()`.
    ChannelRoleMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected channel role projected from `identifier`.
        expected_role: EnvelopeChannelRole,
        /// Mismatched channel role supplied in constructor parameters.
        actual_role: EnvelopeChannelRole,
    },
    /// Declared `capability_choice` diverged from `identifier.capability_choice()`.
    CapabilityChoiceMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected algebraic capability choice projected from `identifier`.
        expected_choice: Option<AlgebraicCapabilityChoice>,
        /// Mismatched algebraic capability choice supplied in constructor parameters.
        actual_choice: Option<AlgebraicCapabilityChoice>,
    },
    /// Declared `suite_envelope_construction` diverged from `identifier.suite_envelope_construction()`.
    SuiteConstructionMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected suite envelope construction projected from `identifier`.
        expected_construction: Option<SuiteEnvelopeConstructionIdentifier>,
        /// Mismatched suite envelope construction supplied in constructor parameters.
        actual_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    },
    /// Declared `compatibility_statement_form` diverged from `identifier.compatibility_statement_form()`.
    CompatibilityStatementFormMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected compatibility-statement form projected from `identifier`.
        expected_form: Option<CompatibilityStatementFormDescriptor>,
        /// Mismatched compatibility-statement form supplied in constructor parameters.
        actual_form: Option<CompatibilityStatementFormDescriptor>,
    },
    /// Declared `pairwise_hpke_kem_id` diverged from `identifier.pairwise_hpke_kem_id()`.
    HpkeKemIdMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected `Q17g` `HPKE` KEM identifier projected from `identifier`.
        expected_kem_id: Option<PairwiseHpkeKemId>,
        /// Mismatched `Q17g` `HPKE` KEM identifier supplied in constructor parameters.
        actual_kem_id: Option<PairwiseHpkeKemId>,
    },
    /// Declared `did_key_agreement_suite` diverged from `identifier.did_key_agreement_suite()`.
    DidKeyAgreementSuiteMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected DID `keyAgreement` suite projected from `identifier`.
        expected_suite: Option<DidKeyAgreementSuiteIdentifier>,
        /// Mismatched DID `keyAgreement` suite supplied in constructor parameters.
        actual_suite: Option<DidKeyAgreementSuiteIdentifier>,
    },
    /// Public-key, secret-key, or PoP statement form descriptor diverged from `identifier`.
    KeyOrPopFormMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
    /// Secret-key material classification or custody persistence class diverged from `identifier` (`IW-05`).
    SecretKeyCustodyMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Expected secret-key material kind projected from `identifier`.
        expected_material_kind: SecretMaterialKind,
        /// Mismatched secret-key material kind supplied in constructor parameters.
        actual_material_kind: SecretMaterialKind,
        /// Expected secret-key custody class projected from `identifier`.
        expected_custody_class: SecretCustodyClass,
        /// Mismatched secret-key custody class supplied in constructor parameters.
        actual_custody_class: SecretCustodyClass,
    },
    /// `SecretMaterialKind::HolderSeed` appeared in key-generation seed kinds or pairwise synced material (`IW-05`).
    HolderSeedDisallowedOnEnvelopeChannel {
        /// Target concrete member identifier refusing `HolderSeed`.
        identifier: EnvelopeIdentifier,
    },
    /// Key-generation seed material set or `[min_seed_bytes, max_seed_bytes]` bounds diverged from `[32, 64]`.
    SeedByteBoundsMismatch {
        /// Required minimum seed byte width (`32`).
        expected_min_bytes: usize,
        /// Required maximum seed byte width (`64`).
        expected_max_bytes: usize,
        /// Supplied minimum seed byte width.
        actual_min_bytes: usize,
        /// Supplied maximum seed byte width.
        actual_max_bytes: usize,
    },
    /// Pairwise `envelope_secrets` material kind or checked `AES-256-GCM` plaintext byte bounds diverged from `channel_role` (`IW-05`).
    PairwiseSecretsBoundsMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Supplied pairwise synced secret material kind.
        actual_material_kind: Option<SecretMaterialKind>,
        /// Supplied minimum pairwise plaintext byte length.
        actual_min_bytes: usize,
        /// Supplied maximum pairwise plaintext byte length.
        actual_max_bytes: usize,
    },
    /// Accepted credential, envelope, wrap-coins, or single-use commit-mode forms diverged from `identifier`.
    AcceptedFormsMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
    /// Admitted `SuiteChainFormsIdentifier` slice diverged from `identifier.admitted_chain_forms()`.
    AdmittedChainFormsMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
    /// Admitted `SuiteKdfIdentifier` slice diverged from `identifier.admitted_suite_kdfs()`.
    AdmittedSuiteKdfMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
    /// Admitted `SuiteHashToScalarIdentifier` slice diverged from `identifier.admitted_hash_to_scalars()`.
    AdmittedHashToScalarMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
    /// Per-operation slot, relation, or output-inheritance declaration diverged for `operation`.
    OperationSlotOrRelationMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// First `EnvelopeOperation` whose slot declaration was missing, extra, or mismatched.
        operation: EnvelopeOperation,
    },
    /// Stateless `envelope-port` refused an `EnvelopeDeclaredEffect::Irreversible` declaration.
    IrreversibleEffectDisallowedForEnvelopeFamily {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Refused irreversible finality mode.
        finality_mode: EnvelopeFinalityMode,
    },
    /// Declared `crash_repetition_policy` diverged from `SingleUseWrapCoinsGuarded`.
    CrashRepetitionPolicyMismatch {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
        /// Required crash-repetition policy (`SingleUseWrapCoinsGuarded`).
        expected_policy: EnvelopeCrashRepetitionPolicy,
        /// Mismatched crash-repetition policy supplied in constructor parameters.
        actual_policy: EnvelopeCrashRepetitionPolicy,
    },
    /// `can_raise_post_admission_refusal` was `false` on a family capable of runtime `ValueRefusal`.
    PostAdmissionRefusalMustBeDeclared {
        /// Target concrete member identifier.
        identifier: EnvelopeIdentifier,
    },
}
