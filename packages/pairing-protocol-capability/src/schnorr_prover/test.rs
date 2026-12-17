//! Unit tests for constants, closed identifiers, addressing byte enums, and closed-set ordering.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use hash_to_scalar_capability::scalar_hash_trait::MAX_SCALAR_HASH_DOMAIN_TAG_BYTES;
use pairing_capability::pairing_trait::{SCALAR_CANONICAL_BYTES, WIDE_SCALAR_REDUCTION_BYTES};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::elgamal_envelope::{EVM_PRINCIPAL_BYTE_LENGTH, PROTOCOL_PRINCIPAL_BYTE_LENGTH};

use super::{
    EVM_ENTITLEMENT_FRAME_TAG, EVM_UINT256_ENTITLEMENT_BYTE_LENGTH_U16, MINT_NONCE_COUNT,
    PROTOCOL_ENTITLEMENT_BYTE_LENGTH_U16, PROTOCOL_ENTITLEMENT_FRAME_TAG,
    SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG, SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG,
    SHARED_T3_DIGEST_ABSENT_TAG, SHARED_T3_DIGEST_PRESENT_TAG, SchnorrAssetRootScheme,
    SchnorrContextField, SchnorrEntitlementBytes, SchnorrIdentityScope, SchnorrMintEquationSlot,
    SchnorrPqAnchorScheme, SchnorrPrincipalBytes, SchnorrProverConformanceCheck,
    SchnorrProverError, SchnorrProverIdentifierDomain, SchnorrSecretSlot,
    SchnorrTransferEquationSlot, TRANSFER_NONCE_COUNT,
};

/// Covers: CR-09, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: All eight closed identifier enums map every variant in ALL to distinct canonical snake-case spellings and nonzero tags, admit known spellings via try_from_name/TryFrom<&str>, and refuse unknown text with the owning SchnorrProverIdentifierDomain.
/// Arrange: ALL slices of all eight production closed identifier enums alongside unrecognized boundary strings.
/// Act: project name() and tag(), round-trip every variant spelling through try_from_name and TryFrom<&str>, and evaluate unknown names.
/// Assert: domain tags and constants match exact declared values, every spelling round-trips with nonzero sequential tags, and unknown names return exact UnknownIdentifierName errors.
#[test]
fn closed_identifiers_map_distinct_spellings_nonzero_tags_and_boundary_admissions() {
    // Arrange
    let bad = "not_a_valid_identifier";

    // Act
    let domain_refused = SchnorrProverIdentifierDomain::try_from_name(bad);
    let scope_refused = SchnorrIdentityScope::try_from(bad);
    let root_refused = SchnorrAssetRootScheme::try_from_name(bad);
    let pq_refused = SchnorrPqAnchorScheme::try_from(bad);
    let slot_refused = SchnorrSecretSlot::try_from_name(bad);
    let field_refused = SchnorrContextField::try_from(bad);
    let mint_eq_refused = SchnorrMintEquationSlot::try_from_name(bad);
    let xfer_eq_refused = SchnorrTransferEquationSlot::try_from(bad);

    // Assert
    assert_eq!(
        SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG,
        "chaintorrent.schnorr-delivery.mint.v1"
    );
    assert_eq!(
        SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG,
        "chaintorrent.schnorr-delivery.transfer.v1"
    );
    assert!(
        SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG.len() <= MAX_SCALAR_HASH_DOMAIN_TAG_BYTES
            && SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG.len()
                <= MAX_SCALAR_HASH_DOMAIN_TAG_BYTES
    );
    assert_eq!(EVM_UINT256_ENTITLEMENT_BYTE_LENGTH_U16, 32_u16);
    assert_eq!(PROTOCOL_ENTITLEMENT_BYTE_LENGTH_U16, 64_u16);
    assert_eq!(EVM_ENTITLEMENT_FRAME_TAG, 1_u8);
    assert_eq!(PROTOCOL_ENTITLEMENT_FRAME_TAG, 2_u8);
    assert_eq!(SHARED_T3_DIGEST_ABSENT_TAG, 1_u8);
    assert_eq!(SHARED_T3_DIGEST_PRESENT_TAG, 2_u8);
    assert_eq!(MINT_NONCE_COUNT, 4);
    assert_eq!(TRANSFER_NONCE_COUNT, 5);

    for (idx, item) in SchnorrProverIdentifierDomain::ALL
        .iter()
        .copied()
        .enumerate()
    {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(
            SchnorrProverIdentifierDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            SchnorrProverIdentifierDomain::try_from(item.name()),
            Ok(item)
        );
    }
    for (idx, item) in SchnorrIdentityScope::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(SchnorrIdentityScope::try_from_name(item.name()), Ok(item));
        assert_eq!(SchnorrIdentityScope::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrAssetRootScheme::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(SchnorrAssetRootScheme::try_from_name(item.name()), Ok(item));
        assert_eq!(SchnorrAssetRootScheme::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrPqAnchorScheme::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(SchnorrPqAnchorScheme::try_from_name(item.name()), Ok(item));
        assert_eq!(SchnorrPqAnchorScheme::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrSecretSlot::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(SchnorrSecretSlot::try_from_name(item.name()), Ok(item));
        assert_eq!(SchnorrSecretSlot::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrContextField::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(SchnorrContextField::try_from_name(item.name()), Ok(item));
        assert_eq!(SchnorrContextField::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrMintEquationSlot::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(
            SchnorrMintEquationSlot::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(SchnorrMintEquationSlot::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrTransferEquationSlot::ALL.iter().copied().enumerate() {
        assert_eq!(usize::from(item.tag()), idx + 1);
        assert_eq!(
            SchnorrTransferEquationSlot::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(SchnorrTransferEquationSlot::try_from(item.name()), Ok(item));
    }

    assert_eq!(
        domain_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::Domain,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        scope_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::IdentityScope,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        root_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::AssetRootScheme,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        pq_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::PqAnchorScheme,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        slot_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::SecretSlot,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        field_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::ContextField,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        mint_eq_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::MintEquation,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        xfer_eq_refused,
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::TransferEquation,
            unrecognized_name: String::from(bad),
        })
    );
} // closed_identifiers_map_distinct_spellings_nonzero_tags_and_boundary_admissions

/// Covers: CD-01, CD-02, CR-09, BRANCH-IDENTITY-SCOPE-PROJECTIONS-AND-CREDENTIAL-FORM-RESOLVE
/// Contract: SchnorrIdentityScope, SchnorrAssetRootScheme, and SchnorrPqAnchorScheme project bijectively onto CredentialForm, IdentityScope, CommitmentSchemeId, and SignatureSchemeId::MlDsa87 while refusing non-pairing verifiers, asset-scoped Alternative D, and non-MlDsa87 signature schemes.
/// Arrange: Asset and Entitlement scopes, CtMerkle512_4kV1 and Blake3Bao1k asset-root schemes, and SignatureSchemeId::MlDsa87 vs MlDsa65.
/// Act: evaluate scope/scheme conversions, grant eligibility, wire codes, and credential-form resolution across all VerifierForm variants.
/// Assert: all five pairing CredentialForm bijections hold, Lnp22Ve* returns NonPairingVerifierForm, Asset + Alternative D returns AlternativeDRequiresEntitlementScope, and MlDsa65 returns NonMlDsa87PqAnchorScheme.
#[test]
fn identity_scope_asset_root_and_pq_anchor_projections_biject_and_refuse_invalid_combinations() {
    // Arrange
    let asset = SchnorrIdentityScope::Asset;
    let ent = SchnorrIdentityScope::Entitlement;

    // Act
    let lnp_refused = asset.resolve_credential_form(VerifierForm::Lnp22VeCat5RegimeB);
    let alt_asset_refused =
        asset.resolve_credential_form(VerifierForm::AlternativeDConjunctiveRegimeA);
    let pq_ok = SchnorrPqAnchorScheme::try_from_signature_scheme_id(SignatureSchemeId::MlDsa87);
    let pq_refused =
        SchnorrPqAnchorScheme::try_from_signature_scheme_id(SignatureSchemeId::MlDsa65);

    // Assert
    assert_eq!(asset.to_credential_identity_scope(), IdentityScope::Asset);
    assert_eq!(
        ent.to_credential_identity_scope(),
        IdentityScope::Entitlement
    );
    assert_eq!(
        SchnorrIdentityScope::from_credential_identity_scope(IdentityScope::Asset),
        asset
    );
    assert_eq!(
        SchnorrIdentityScope::from_credential_identity_scope(IdentityScope::Entitlement),
        ent
    );
    assert!(asset.admits_holder_assisted_grant());
    assert!(!ent.admits_holder_assisted_grant());
    assert_eq!(
        asset.resolve_credential_form(VerifierForm::SchnorrG2Direct),
        Ok(CredentialForm::BonehBoyenBls12_381Asset)
    );
    assert_eq!(
        ent.resolve_credential_form(VerifierForm::SchnorrG2Direct),
        Ok(CredentialForm::BonehBoyenBls12_381Entitlement)
    );
    assert_eq!(
        asset.resolve_credential_form(VerifierForm::SchnorrBn254G2FirstMessage),
        Ok(CredentialForm::BonehBoyenBn254Asset)
    );
    assert_eq!(
        ent.resolve_credential_form(VerifierForm::SchnorrBn254G2FirstMessage),
        Ok(CredentialForm::BonehBoyenBn254Entitlement)
    );
    assert_eq!(
        ent.resolve_credential_form(VerifierForm::AlternativeDConjunctiveRegimeB),
        Ok(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        ent.resolve_credential_form(VerifierForm::AlternativeDConjunctiveRegimeA),
        Ok(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        lnp_refused,
        Err(SchnorrProverError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
    assert_eq!(
        alt_asset_refused,
        Err(SchnorrProverError::AlternativeDRequiresEntitlementScope {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
            identity_scope: SchnorrIdentityScope::Asset,
        })
    );

    assert_eq!(SchnorrAssetRootScheme::CtMerkle512_4kV1.wire_code(), 1_u8);
    assert_eq!(SchnorrAssetRootScheme::Blake3Bao1k.wire_code(), 2_u8);
    assert_eq!(
        SchnorrAssetRootScheme::from_commitment_scheme_id(
            SchnorrAssetRootScheme::CtMerkle512_4kV1.to_commitment_scheme_id()
        ),
        SchnorrAssetRootScheme::CtMerkle512_4kV1
    );
    assert_eq!(
        SchnorrAssetRootScheme::Blake3Bao1k.to_commitment_scheme_id(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(SchnorrPqAnchorScheme::MlDsa87.wire_code(), 0x0001_u16);
    assert_eq!(
        SchnorrPqAnchorScheme::MlDsa87.to_signature_scheme_id(),
        SignatureSchemeId::MlDsa87
    );
    assert_eq!(pq_ok, Ok(SchnorrPqAnchorScheme::MlDsa87));
    assert_eq!(
        pq_refused,
        Err(SchnorrProverError::NonMlDsa87PqAnchorScheme {
            actual_scheme_wire_code: SignatureSchemeId::MlDsa65.wire_code(),
        })
    );
} // identity_scope_asset_root_and_pq_anchor_projections_biject_and_refuse_invalid_combinations

/// Covers: CR-09, BRANCH-SECRET-SLOT-MATERIAL-CLASSIFICATION
/// Contract: SchnorrSecretSlot maps all fourteen slots to their canonical 32-byte SecretFormDescriptor and SecretMaterialKind, and admits_seed_secret_form enforces 32/64-byte width plus canonical, EntropyDraw, or MintMasterAlpha ProtocolWitness material kind.
/// Arrange: all fourteen SchnorrSecretSlot variants alongside 32-byte ProtocolWitness, 32-byte DecryptedCredential, 32-byte EntropyDraw, and 64-byte EntropyDraw descriptors.
/// Act: inspect canonical_secret_form, canonical_material_kind, expected_seed_secret_form, and admits_seed_secret_form across canonical and wide widths.
/// Assert: MintMasterAlpha uses CustodyProtected IssuanceSecret and also admits 32-byte ProtocolWitness; TransferAuthorScalarX/Y use CustodyProtected RecipientEnvelopeSecret; witness/coin slots use ProtocolWitness; Nonce* slots use EphemeralPairingSecret; misclassified or wrong-width forms are refused.
#[test]
fn secret_slot_classifies_custody_and_admits_canonical_or_entropy_draw_seeds() {
    // Arrange
    let witness_32 = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let wrong_kind_32 = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let entropy_32 = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let entropy_64 = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
    };

    // Act
    let alpha_custody = SchnorrSecretSlot::MintMasterAlpha
        .canonical_secret_form()
        .custody_class();
    let alpha_admits_witness =
        SchnorrSecretSlot::MintMasterAlpha.admits_seed_secret_form(false, witness_32);
    let nonce_admits_witness =
        SchnorrSecretSlot::NonceAlpha.admits_seed_secret_form(false, witness_32);
    let author_x_kind = SchnorrSecretSlot::TransferAuthorScalarX.canonical_material_kind();
    let nonce_sigma_kind = SchnorrSecretSlot::NonceWrapSigma.canonical_material_kind();

    // Assert
    assert_eq!(alpha_custody, SecretCustodyClass::CustodyProtected);
    assert!(alpha_admits_witness);
    assert!(!nonce_admits_witness);

    for slot in SchnorrSecretSlot::ALL {
        let canonical = slot.canonical_secret_form();
        assert_eq!(canonical.declared_byte_length(), SCALAR_CANONICAL_BYTES);
        assert_eq!(slot.canonical_material_kind(), canonical.material_kind());
        assert_eq!(slot.expected_seed_secret_form(false), canonical);
        assert_eq!(slot.expected_seed_secret_form(true), entropy_64);
        assert!(slot.admits_seed_secret_form(false, canonical));
        assert!(slot.admits_seed_secret_form(false, entropy_32));
        assert!(slot.admits_seed_secret_form(true, entropy_64));
        assert!(!slot.admits_seed_secret_form(false, entropy_64));
        assert!(!slot.admits_seed_secret_form(true, canonical));
        assert!(!slot.admits_seed_secret_form(false, wrong_kind_32));
    }
    assert_eq!(author_x_kind, SecretMaterialKind::RecipientEnvelopeSecret);
    assert_eq!(nonce_sigma_kind, SecretMaterialKind::EphemeralPairingSecret);
} // secret_slot_classifies_custody_and_admits_canonical_or_entropy_draw_seeds

/// Covers: CR-09, BRANCH-ADDRESSING-BYTES-PROJECTIONS
/// Contract: SchnorrPrincipalBytes and SchnorrEntitlementBytes return nonzero frame tags, exact u16 byte widths, borrowed slices, and accurate all-zero detection across Evm and Protocol64 variants.
/// Arrange: zero and nonzero Evm20, Protocol64 principal, EvmUint256, and Protocol64 entitlement values.
/// Act: query frame_tag, byte_length_u16, as_bytes, and is_all_zero on each value.
/// Assert: frame tags (1 vs 2), byte lengths (20/64 and 32/64), slice lengths, and is_all_zero verdicts match exact specifications.
#[test]
fn addressing_bytes_project_frame_tags_widths_slices_and_zero_detection() {
    // Arrange
    let p_evm_zero = SchnorrPrincipalBytes::Evm20([0_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
    let p_pq = SchnorrPrincipalBytes::Protocol64([0xAB_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
    let e_evm = SchnorrEntitlementBytes::EvmUint256([0xCD_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]);
    let e_pq_zero = SchnorrEntitlementBytes::Protocol64([0_u8; BYTES64_IDENTIFIER_BYTES]);

    // Act
    let p_evm_zero_info = (
        p_evm_zero.frame_tag(),
        p_evm_zero.byte_length_u16(),
        p_evm_zero.as_bytes().len(),
        p_evm_zero.is_all_zero(),
    );
    let p_pq_info = (
        p_pq.frame_tag(),
        p_pq.byte_length_u16(),
        p_pq.as_bytes().len(),
        p_pq.is_all_zero(),
    );
    let e_evm_info = (
        e_evm.frame_tag(),
        e_evm.byte_length_u16(),
        e_evm.as_bytes().len(),
        e_evm.is_all_zero(),
    );
    let e_pq_zero_info = (
        e_pq_zero.frame_tag(),
        e_pq_zero.byte_length_u16(),
        e_pq_zero.as_bytes().len(),
        e_pq_zero.is_all_zero(),
    );

    // Assert
    assert_eq!(p_evm_zero_info, (1_u8, 20_u16, 20, true));
    assert_eq!(p_pq_info, (2_u8, 64_u16, 64, false));
    assert_eq!(e_evm_info, (1_u8, 32_u16, 32, false));
    assert_eq!(e_pq_zero_info, (2_u8, 64_u16, 64, true));
} // addressing_bytes_project_frame_tags_widths_slices_and_zero_detection

fn assert_closed_set_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: Derived Ord on all eleven closed-set types in schnorr_prover orders variants strictly in ascending declaration and tag/wire_code/frame_tag order, and collecting reversed ALL into BTreeSet reproduces ALL.
/// Arrange: ALL slices of all nine closed identifier enums plus variant-ordered samples of SchnorrPrincipalBytes and SchnorrEntitlementBytes.
/// Act: compare adjacent elements under Ord and collect reversed slices into BTreeSet.
/// Assert: every closed set is strictly ascending and BTreeSet iteration matches declared order.
#[test]
fn closed_set_types_maintain_strict_ascending_canonical_order() {
    // Arrange
    let principals = [
        SchnorrPrincipalBytes::Evm20([0x01_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
        SchnorrPrincipalBytes::Evm20([0x02_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
        SchnorrPrincipalBytes::Protocol64([0x01_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]),
    ];
    let entitlements = [
        SchnorrEntitlementBytes::EvmUint256([0x01_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
        SchnorrEntitlementBytes::EvmUint256([0x02_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
        SchnorrEntitlementBytes::Protocol64([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
    ];

    // Act
    let reordered_domains: Vec<SchnorrProverIdentifierDomain> = SchnorrProverIdentifierDomain::ALL
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<SchnorrProverIdentifierDomain>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        reordered_domains.as_slice(),
        &SchnorrProverIdentifierDomain::ALL
    );
    assert_closed_set_ascending(&SchnorrProverIdentifierDomain::ALL);
    assert_closed_set_ascending(&SchnorrIdentityScope::ALL);
    assert_closed_set_ascending(&SchnorrAssetRootScheme::ALL);
    assert_closed_set_ascending(&SchnorrPqAnchorScheme::ALL);
    assert_closed_set_ascending(&SchnorrSecretSlot::ALL);
    assert_closed_set_ascending(&SchnorrContextField::ALL);
    assert_closed_set_ascending(&SchnorrMintEquationSlot::ALL);
    assert_closed_set_ascending(&SchnorrTransferEquationSlot::ALL);
    assert_closed_set_ascending(&SchnorrProverConformanceCheck::ALL);
    assert_closed_set_ascending(&principals);
    assert_closed_set_ascending(&entitlements);
} // closed_set_types_maintain_strict_ascending_canonical_order
