//! Static classical `BLAKE3`/`Bao` `1 KiB`-leaf hashing member declaration for `HashingIdentifier::Blake3Bao` (`Classical128`, Option C1 refusing `PlaintextPublic` and `ClaimSet`) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::merkle_commitment`], and [`hashing_port::declaration`].
//!
//! This concrete-declaration folder sits directly above [`crate::settings`] in `concrete-hashing-blake3-bao` with zero process-boundary dependencies, zero inner family selections, and zero sibling-concrete edges. It owns the static pre-fold `HashingMemberDeclaration` assembly for `HashingIdentifier::Blake3Bao` (`CommitmentSchemeId::Blake3Bao1k`, `1 KiB` leaves, `32`-byte chaining values, `64`-byte parent nodes with `6.25%` outboard overhead, `HashingSecurityTier::Classical128` for classical `Base` suites), enforcing Option C1 exclusion of `PlaintextRootDisclosureMode::Public`, `MerkleObjectRole::ClaimSet`, and `HashingByteInputRole::ClaimSetTranscript` while admitting `Keyed`/`Absent` plaintext, `Ciphertext`, `Sidecar`, and classical `DigestBytes64`/`ExpandXof` operations over bounded byte, `SecretWrapper`, and move-only `SingleUseWrapper` capacities.
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//!
//! Architectural surface and owned types:
//! - Static member identity, Option C1 capability arrays, and capacity ceilings (single source of truth consumed by `declaration`, `error`, and `concrete` without duplicating literals):
//!   - `BLAKE3_BAO_IDENTIFIER` (`HashingIdentifier::Blake3Bao`), `BLAKE3_BAO_COMMITMENT_SCHEME_ID` (`CommitmentSchemeId::Blake3Bao1k`, pairing `BLAKE3_BAO_1K_LEAF_BYTES` (`1_024`), `BLAKE3_BAO_CHAINING_VALUE_BYTES` (`32`), `BLAKE3_BAO_PARENT_NODE_BYTES` (`64`), and zero-right-padded `MERKLE_ROOT_BYTE_LENGTH` (`64`) roots from [`protocol_products::merkle_commitment`]), and `BLAKE3_BAO_SECURITY_TIER` (`HashingSecurityTier::Classical128`, confining this concrete to `128`-bit classical `Base` suites so the DAG fold refuses selecting it on `PostQuantumCategory5` stages).
//!   - `BLAKE3_BAO_ACCEPTED_OBJECT_ROLES: [MerkleObjectRole; 3]` (`[MerkleObjectRole::Plaintext, MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar]` in strictly ascending `Ord` order, omitting `MerkleObjectRole::ClaimSet` under Option C1 universal `CtMerkle512_4kV1` ownership).
//!   - `BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES: [PlaintextRootDisclosureMode; 2]` (`[PlaintextRootDisclosureMode::Keyed, PlaintextRootDisclosureMode::Absent]` in strictly ascending `Ord` order, omitting `PlaintextRootDisclosureMode::Public` under Option C1 so `PlaintextPublic` roots and local CAS stay universally `CtMerkle512_4kV1`).
//!   - `BLAKE3_BAO_ACCEPTED_CODEC_KINDS: [MerkleCodecKind; 2]` (`MerkleCodecKind::ALL`: `[MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi]`).
//!   - `BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES: [HashingByteInputRole; 4]` (`[HashingByteInputRole::AsServedPlaintext, HashingByteInputRole::EncryptedPayload, HashingByteInputRole::HeaderSidecar, HashingByteInputRole::DomainMessage]` in strictly ascending `Ord` order, omitting `HashingByteInputRole::ClaimSetTranscript` under Option C1 because `ClaimSet` transcripts belong exclusively to `CtMerkle512_4kV1`).
//!   - `BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES: [HashingCustomizationMode; 2]` (`HashingCustomizationMode::ALL`: `[HashingCustomizationMode::Uncustomized, HashingCustomizationMode::DomainSeparated]`).
//!   - `BLAKE3_BAO_CROSS_SLOT_RELATIONS: [HashingCrossSlotRelation; 4]` (`HashingCrossSlotRelation::ALL`: `[KeyedPlaintextRequiresMatchingVerificationSecret, ExpectedRootMatchesCandidateSlice, CustodyChallengeMatchesScheme, ConfidentialSourceRequiresSecretOutput]`).
//!   - Seven non-zero bounded capacity ceilings matching the family maximums in [`hashing_port::declaration`] and [`protocol_products::merkle_commitment`] so classical `Base` deployments retain full `IHashingPort` substitutability without hidden narrower caps, with compile-time checks confirming secret and single-use ceilings lie within `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]` from [`boundary_wrappers::secret_wrapper`] and `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` from [`boundary_wrappers::single_use_wrapper`]:
//!     - `BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES: usize` (`MAX_HASHING_PUBLIC_INPUT_BYTES`, `16_777_216`)
//!     - `BLAKE3_BAO_MAX_SECRET_INPUT_BYTES: usize` (`MAX_HASHING_SECRET_INPUT_BYTES`, `65_536`)
//!     - `BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES: usize` (`MAX_HASHING_SINGLE_USE_INPUT_BYTES`, `65_536`)
//!     - `BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES: usize` (`MAX_VERIFIED_SLICE_BYTES`, `1_048_576`)
//!     - `BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES: usize` (`MAX_HASHING_DOMAIN_TAG_BYTES`, `256`)
//!     - `BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES: usize` (`MAX_HASHING_XOF_OUTPUT_BYTES`, `262_144`)
//!     - `BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES: usize` (`MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`, `262_144`)
//! - Standalone four-slot trusted declaration function surface:
//!   - `Blake3BaoDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because static leaf member-declaration assembly invokes zero injected ports or inner family calls).
//!   - `Blake3BaoDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because every declared capability set, security tier, commitment scheme, and byte ceiling for `HashingIdentifier::Blake3Bao` is fixed statically by this per-identifier concrete package).
//!   - `Blake3BaoDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default`) holding `pub settings: Blake3BaoSettings` from [`crate::settings`]. Requiring `Blake3BaoSettings` (which omits `Default` and is constructed exclusively via `admit_blake3_bao_settings`) proves at the type level that pre-fold zero-setting admission ran before the member declaration is constructed.
//!   - `Blake3BaoDeclarationSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub declaration: HashingMemberDeclaration`, `Blake3BaoDeclarationErrorReturn = HashingDeclarationError` (propagating `HashingMemberDeclaration::try_new`'s typed `HashingDeclarationError` intact without panicking or wrapping; because the static `BLAKE3_BAO_*` constants satisfy every `HashingMemberDeclaration::try_new` invariant, this error arm exists solely for panic-free fallible propagation under the two-arm standalone signature), `Blake3BaoDeclarationReturn = Result<Blake3BaoDeclarationSuccessReturn, Blake3BaoDeclarationErrorReturn>`, and `Blake3BaoDeclarationFn = fn(&Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, Blake3BaoDeclarationPayload) -> Blake3BaoDeclarationReturn`.
//!   - `blake3_bao_declaration(deps: &Blake3BaoDeclarationDeps, params: Blake3BaoDeclarationParams, payload: Blake3BaoDeclarationPayload) -> Blake3BaoDeclarationReturn`, assembling `HashingMemberDeclarationConstructorParams` from `payload.settings.member_identifier()` and the `BLAKE3_BAO_*` constants, delegating construction to `HashingMemberDeclaration::try_new`, and emitting a secret-free direct `tracing` span and outcome event carrying `HashingIdentifier::Blake3Bao.name()`, `CommitmentSchemeId::Blake3Bao1k.name()`, and `HashingSecurityTier::Classical128.name()`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for every owned struct (`Blake3BaoDeclarationDeps`, `Blake3BaoDeclarationParams`, `Blake3BaoDeclarationPayload` defaulting `settings` through `build_blake3_bao_settings` from [`crate::settings`], and `Blake3BaoDeclarationSuccessReturn` defaulting `declaration` through `blake3_bao_declaration`), plus `mock_blake3_bao_declaration` matching `Blake3BaoDeclarationFn`.
//!   - No invalidator or fuzz target is owned by this folder because `blake3_bao_declaration` operates in the trusted four-slot form over already-admitted `Blake3BaoSettings` rather than untrusted boundary input; untrusted JSON configuration intake is fuzzed in [`crate::settings`], and untrusted product frames are fuzzed in [`hashing_port::declaration`] and [`protocol_products::merkle_commitment`].
//!
//! Branches (`blake3_bao_declaration`):
//! - `BRANCH-DECLARE-BLAKE3-BAO-MEMBER`: Condition: `payload.settings` is any pre-fold admitted `Blake3BaoSettings` carrying `HashingIdentifier::Blake3Bao`.
//!   Decision: reads `payload.settings.member_identifier()` (`HashingIdentifier::Blake3Bao`), builds `HashingMemberDeclarationConstructorParams` from `BLAKE3_BAO_COMMITMENT_SCHEME_ID`, `BLAKE3_BAO_SECURITY_TIER`, the six Option C1 capability `BTreeSet`s (`BLAKE3_BAO_ACCEPTED_*` and `BLAKE3_BAO_CROSS_SLOT_RELATIONS`), and the seven `BLAKE3_BAO_MAX_*_BYTES` ceilings, and delegates admission to `HashingMemberDeclaration::try_new` (propagating `HashingDeclarationError` intact via `?` without panicking).
//!   Emits a secret-free `tracing` declaration event carrying `HashingIdentifier::Blake3Bao.name()`, `CommitmentSchemeId::Blake3Bao1k.name()`, and `HashingSecurityTier::Classical128.name()`.
//!   Dependency: `Blake3BaoSettings::member_identifier`, `HashingMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(Blake3BaoDeclarationSuccessReturn { declaration })` where `declaration.identifier() == HashingIdentifier::Blake3Bao`, `declaration.commitment_scheme_id() == CommitmentSchemeId::Blake3Bao1k`, `declaration.security_tier() == HashingSecurityTier::Classical128`, `declaration.accepted_object_roles()` excludes `MerkleObjectRole::ClaimSet`, `declaration.accepted_disclosure_modes()` excludes `PlaintextRootDisclosureMode::Public`, `declaration.accepted_byte_input_roles()` excludes `HashingByteInputRole::ClaimSetTranscript`, `declaration.inner_selections()` is empty, `declaration.effect_profile() == HashingEffectProfile::PureInProcessDeterministic`, `declaration.crash_repetition() == HashingCrashRepetition::SafeDeterministicReplay`, and `declaration.post_admission_refusal_behavior() == HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use hashing_port::declaration::{
    HashingMemberDeclaration, HashingMemberDeclarationConstructorParams,
};

pub use self::interface::{
    BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES, BLAKE3_BAO_ACCEPTED_CODEC_KINDS,
    BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES, BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES,
    BLAKE3_BAO_ACCEPTED_OBJECT_ROLES, BLAKE3_BAO_COMMITMENT_SCHEME_ID,
    BLAKE3_BAO_CROSS_SLOT_RELATIONS, BLAKE3_BAO_IDENTIFIER, BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES,
    BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES, BLAKE3_BAO_MAX_SECRET_INPUT_BYTES,
    BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES, BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES,
    BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES, BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES, BLAKE3_BAO_SECURITY_TIER,
    Blake3BaoDeclarationDeps, Blake3BaoDeclarationErrorReturn, Blake3BaoDeclarationFn,
    Blake3BaoDeclarationParams, Blake3BaoDeclarationPayload, Blake3BaoDeclarationReturn,
    Blake3BaoDeclarationSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Blake3BaoDeclarationDepsOverrides, Blake3BaoDeclarationParamsOverrides,
    Blake3BaoDeclarationPayloadOverrides, Blake3BaoDeclarationSuccessReturnOverrides,
    build_blake3_bao_declaration_deps, build_blake3_bao_declaration_params,
    build_blake3_bao_declaration_payload, build_blake3_bao_declaration_success_return,
    mock_blake3_bao_declaration,
};

/// Assembles the static pre-fold [`HashingMemberDeclaration`] for
/// [`hashing_port::declaration::HashingIdentifier::Blake3Bao`] (`CommitmentSchemeId::Blake3Bao1k`,
/// `HashingSecurityTier::Classical128`) over an already-admitted
/// [`crate::settings::Blake3BaoSettings`] token, enforcing Option C1 exclusions of
/// `PlaintextRootDisclosureMode::Public`, `MerkleObjectRole::ClaimSet`, and
/// `HashingByteInputRole::ClaimSetTranscript`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, BRANCH-DECLARE-BLAKE3-BAO-MEMBER
/// // Contract: blake3_bao_declaration turns an admitted Blake3BaoSettings token into a validated HashingMemberDeclaration for Blake3Bao/Blake3Bao1k/Classical128 enforcing Option C1 exclusions and pure deterministic replay metadata.
/// // Arrange: admit empty JSON settings {} into Blake3BaoSettings and assemble Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, and Blake3BaoDeclarationPayload.
/// // Act: call blake3_bao_declaration(&deps, params, payload).
/// // Assert: returned HashingMemberDeclaration reports Blake3Bao, Blake3Bao1k, Classical128, Option C1 exclusions, full family ceilings, empty inner_selections, PureInProcessDeterministic, SafeDeterministicReplay, and CanRaisePreEffectValueRefusalOnly.
/// use concrete_hashing_blake3_bao::declaration::{
///     Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, Blake3BaoDeclarationPayload,
///     blake3_bao_declaration,
/// };
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingCrashRepetition, HashingEffectProfile, HashingIdentifier,
///     HashingPostAdmissionRefusalBehavior, HashingSecurityTier, MAX_HASHING_DOMAIN_TAG_BYTES,
///     MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
///     MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
///     MAX_HASHING_XOF_OUTPUT_BYTES,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleObjectRole, PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let settings = admit_blake3_bao_settings(
///     &AdmitBlake3BaoSettingsDeps {},
///     AdmitBlake3BaoSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let deps = Blake3BaoDeclarationDeps {};
/// let params = Blake3BaoDeclarationParams {};
/// let payload = Blake3BaoDeclarationPayload { settings };
///
/// // Act
/// let declaration = blake3_bao_declaration(&deps, params, payload)?.declaration;
///
/// // Assert
/// assert_eq!(declaration.identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(declaration.commitment_scheme_id(), CommitmentSchemeId::Blake3Bao1k);
/// assert_eq!(declaration.security_tier(), HashingSecurityTier::Classical128);
/// assert!(!declaration.accepted_object_roles().contains(&MerkleObjectRole::ClaimSet));
/// assert!(!declaration.accepted_disclosure_modes().contains(&PlaintextRootDisclosureMode::Public));
/// assert!(!declaration.accepted_byte_input_roles().contains(&HashingByteInputRole::ClaimSetTranscript));
/// assert_eq!(declaration.max_public_input_bytes(), MAX_HASHING_PUBLIC_INPUT_BYTES);
/// assert_eq!(declaration.max_secret_input_bytes(), MAX_HASHING_SECRET_INPUT_BYTES);
/// assert_eq!(declaration.max_single_use_input_bytes(), MAX_HASHING_SINGLE_USE_INPUT_BYTES);
/// assert_eq!(declaration.max_verified_slice_bytes(), MAX_VERIFIED_SLICE_BYTES);
/// assert_eq!(declaration.max_domain_tag_bytes(), MAX_HASHING_DOMAIN_TAG_BYTES);
/// assert_eq!(declaration.max_xof_output_bytes(), MAX_HASHING_XOF_OUTPUT_BYTES);
/// assert_eq!(declaration.max_secret_xof_output_bytes(), MAX_HASHING_SECRET_XOF_OUTPUT_BYTES);
/// assert!(declaration.inner_selections().is_empty());
/// assert_eq!(declaration.effect_profile(), HashingEffectProfile::PureInProcessDeterministic);
/// assert_eq!(declaration.crash_repetition(), HashingCrashRepetition::SafeDeterministicReplay);
/// assert_eq!(
///     declaration.post_admission_refusal_behavior(),
///     HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn blake3_bao_declaration(
    deps: &Blake3BaoDeclarationDeps,
    params: Blake3BaoDeclarationParams,
    payload: Blake3BaoDeclarationPayload,
) -> Blake3BaoDeclarationReturn {
    let Blake3BaoDeclarationDeps {} = *deps;
    let Blake3BaoDeclarationParams {} = params;
    let member_identifier = payload.settings.member_identifier();

    let span = tracing::debug_span!(
        "blake3_bao_declaration",
        member = member_identifier.name(),
        commitment_scheme = BLAKE3_BAO_COMMITMENT_SCHEME_ID.name(),
        security_tier = BLAKE3_BAO_SECURITY_TIER.name()
    );
    let _entered = span.enter();

    let declaration =
        HashingMemberDeclaration::try_new(HashingMemberDeclarationConstructorParams {
            identifier: member_identifier,
            commitment_scheme_id: BLAKE3_BAO_COMMITMENT_SCHEME_ID,
            security_tier: BLAKE3_BAO_SECURITY_TIER,
            accepted_object_roles: BTreeSet::from(BLAKE3_BAO_ACCEPTED_OBJECT_ROLES),
            accepted_disclosure_modes: BTreeSet::from(BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES),
            accepted_codec_kinds: BTreeSet::from(BLAKE3_BAO_ACCEPTED_CODEC_KINDS),
            accepted_byte_input_roles: BTreeSet::from(BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES),
            accepted_customization_modes: BTreeSet::from(BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES),
            cross_slot_relations: BTreeSet::from(BLAKE3_BAO_CROSS_SLOT_RELATIONS),
            max_public_input_bytes: BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES,
            max_secret_input_bytes: BLAKE3_BAO_MAX_SECRET_INPUT_BYTES,
            max_single_use_input_bytes: BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES,
            max_verified_slice_bytes: BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES,
            max_domain_tag_bytes: BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES,
            max_xof_output_bytes: BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES,
            max_secret_xof_output_bytes: BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES,
        })?;

    tracing::debug!(
        member = member_identifier.name(),
        commitment_scheme = BLAKE3_BAO_COMMITMENT_SCHEME_ID.name(),
        security_tier = BLAKE3_BAO_SECURITY_TIER.name(),
        outcome = "declared",
        "assembled static BLAKE3/Bao hashing member declaration"
    );

    Ok(Blake3BaoDeclarationSuccessReturn { declaration })
}

const _: Blake3BaoDeclarationFn = blake3_bao_declaration;
