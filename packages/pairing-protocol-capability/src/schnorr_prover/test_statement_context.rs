//! Unit tests for [`SchnorrStatementContext::try_new`] invariants and accessors and [`SchnorrProverSuiteDeclaration`] metadata and curve admission.

use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::elgamal_envelope::{EVM_PRINCIPAL_BYTE_LENGTH, PROTOCOL_PRINCIPAL_BYTE_LENGTH};

use super::{
    SchnorrAssetRootScheme, SchnorrContextField, SchnorrEntitlementBytes, SchnorrIdentityScope,
    SchnorrPrincipalBytes, SchnorrProverError, SchnorrProverSuiteDeclarationOverrides,
    SchnorrStatementContext, SchnorrStatementContextConstructorParamsOverrides,
    build_schnorr_prover_suite_declaration, build_schnorr_statement_context,
    build_schnorr_statement_context_constructor_params,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-STATEMENT-CONTEXT-VERIFIER-OR-SCOPE-REFUSAL, BRANCH-STATEMENT-CONTEXT-ZERO-OR-WIDTH-REFUSAL, BRANCH-STATEMENT-CONTEXT-TRANSITION-OR-DIGEST-PRESENCE-REFUSAL, BRANCH-STATEMENT-CONTEXT-VALID-AND-PROJECTIONS
/// Contract: SchnorrStatementContext::try_new enforces verifier/scope/grant admission, non-zero identifiers and timestamps, uniform addressing widths, per-purpose interval/entitlement/principal transitions, and T3/E_o digest presence, and exposes exact value accessors on valid contexts.
/// Arrange: base valid constructor params plus targeted invalid overrides for each refusal invariant and valid Protocol64 Alternative D Resale params.
/// Act: invoke SchnorrStatementContext::try_new across every refusal variation and valid configuration.
/// Assert: every refusal returns its exact SchnorrProverError variant and valid contexts project exact stored fields and resolved form descriptors.
#[test]
fn statement_context_try_new_enforces_all_invariants_and_projects_validated_fields() {
    // Arrange
    let lnp_params = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeA),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let alt_asset_params = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let ent_grant_params = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Grant),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let zero_chain = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            chain_id: Some(0),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let zero_expiry = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            expiry_unix_seconds: Some(0),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let zero_suite = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            suite_id_bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let mixed_principal_width = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            author_principal: Some(SchnorrPrincipalBytes::Protocol64(
                [0x22_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            )),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let mixed_ent_width = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            target_entitlement: Some(SchnorrEntitlementBytes::Protocol64(
                [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            )),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let incompatible_widths = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            source_entitlement: Some(SchnorrEntitlementBytes::Protocol64(
                [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            )),
            target_entitlement: Some(SchnorrEntitlementBytes::Protocol64(
                [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            )),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let bad_ent_transition = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            target_entitlement: Some(SchnorrEntitlementBytes::EvmUint256(
                [0x99_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
            )),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let overflow_interval = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            purpose: Some(DeliveryPurpose::Resale),
            old_interval: Some(u64::MAX),
            new_interval: Some(0),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let self_transfer = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            purpose: Some(DeliveryPurpose::Resale),
            author_principal: Some(SchnorrPrincipalBytes::Evm20(
                [0x44_u8; EVM_PRINCIPAL_BYTE_LENGTH],
            )),
            recipient_principal: Some(SchnorrPrincipalBytes::Evm20(
                [0x44_u8; EVM_PRINCIPAL_BYTE_LENGTH],
            )),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let bad_t3_presence = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            shared_t3_context_digest: Some(Some([0x77_u8; BYTES64_IDENTIFIER_BYTES])),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );
    let bad_prev_presence = build_schnorr_statement_context_constructor_params(
        SchnorrStatementContextConstructorParamsOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            previous_envelope_digest: Some(Some([0x88_u8; BYTES64_IDENTIFIER_BYTES])),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        },
    );

    let valid_alt_d =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            entitlement_contract: Some(SchnorrPrincipalBytes::Protocol64(
                [0x21_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            )),
            author_principal: Some(SchnorrPrincipalBytes::Protocol64(
                [0x22_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            )),
            recipient_principal: Some(SchnorrPrincipalBytes::Protocol64(
                [0x23_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            )),
            source_entitlement: Some(SchnorrEntitlementBytes::Protocol64(
                [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            )),
            target_entitlement: Some(SchnorrEntitlementBytes::Protocol64(
                [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            )),
            asset_root_scheme: Some(SchnorrAssetRootScheme::Blake3Bao1k),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    // Act
    let lnp_res = SchnorrStatementContext::try_new(lnp_params);
    let alt_asset_res = SchnorrStatementContext::try_new(alt_asset_params);
    let ent_grant_res = SchnorrStatementContext::try_new(ent_grant_params);
    let zero_chain_res = SchnorrStatementContext::try_new(zero_chain);
    let zero_expiry_res = SchnorrStatementContext::try_new(zero_expiry);
    let zero_suite_res = SchnorrStatementContext::try_new(zero_suite);
    let mixed_principal_width_res = SchnorrStatementContext::try_new(mixed_principal_width);
    let mixed_ent_width_res = SchnorrStatementContext::try_new(mixed_ent_width);
    let incompatible_widths_res = SchnorrStatementContext::try_new(incompatible_widths);
    let bad_ent_transition_res = SchnorrStatementContext::try_new(bad_ent_transition);
    let overflow_interval_res = SchnorrStatementContext::try_new(overflow_interval);
    let self_transfer_res = SchnorrStatementContext::try_new(self_transfer);
    let bad_t3_presence_res = SchnorrStatementContext::try_new(bad_t3_presence);
    let bad_prev_presence_res = SchnorrStatementContext::try_new(bad_prev_presence);

    // Assert
    assert_eq!(
        lnp_res,
        Err(SchnorrProverError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat3RegimeA,
        })
    );
    assert_eq!(
        alt_asset_res,
        Err(SchnorrProverError::AlternativeDRequiresEntitlementScope {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            identity_scope: SchnorrIdentityScope::Asset,
        })
    );
    assert_eq!(
        ent_grant_res,
        Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
            identity_scope: SchnorrIdentityScope::Entitlement,
        })
    );
    assert_eq!(zero_chain_res, Err(SchnorrProverError::ZeroChainId));
    assert_eq!(
        zero_expiry_res,
        Err(SchnorrProverError::ZeroSettlementExpiry)
    );
    assert_eq!(
        zero_suite_res,
        Err(SchnorrProverError::ZeroContextComponent {
            field: SchnorrContextField::SuiteId,
        })
    );
    assert_eq!(
        mixed_principal_width_res,
        Err(SchnorrProverError::PrincipalWidthDisagreement)
    );
    assert_eq!(
        mixed_ent_width_res,
        Err(SchnorrProverError::EntitlementWidthDisagreement)
    );
    assert_eq!(
        incompatible_widths_res,
        Err(SchnorrProverError::IncompatiblePrincipalAndEntitlementWidths)
    );
    assert_eq!(
        bad_ent_transition_res,
        Err(SchnorrProverError::EntitlementTransitionViolation {
            purpose: DeliveryPurpose::Mint,
        })
    );
    assert_eq!(
        overflow_interval_res,
        Err(SchnorrProverError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: u64::MAX,
            new_interval: 0,
        })
    );
    assert_eq!(
        self_transfer_res,
        Err(SchnorrProverError::SelfTransferPrincipalDisallowed {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        bad_t3_presence_res,
        Err(SchnorrProverError::SharedT3ContextDigestPresenceMismatch {
            verifier_form: VerifierForm::SchnorrG2Direct,
        })
    );
    assert_eq!(
        bad_prev_presence_res,
        Err(SchnorrProverError::PreviousEnvelopeDigestPresenceMismatch {
            purpose: DeliveryPurpose::Mint,
        })
    );

    assert_eq!(
        valid_alt_d.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert_eq!(
        valid_alt_d.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(
        valid_alt_d.credential_identity_scope(),
        IdentityScope::Entitlement
    );
    assert_eq!(
        valid_alt_d.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert_eq!(
        valid_alt_d.expected_statement_form(),
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
    );
    assert_eq!(
        valid_alt_d.expected_proof_form(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
    );
    assert_eq!(valid_alt_d.old_interval(), 0);
    assert_eq!(valid_alt_d.new_interval(), 1);
    assert!(valid_alt_d.shared_t3_context_digest().is_some());
    assert!(valid_alt_d.previous_envelope_digest().is_some());
    assert_eq!(
        valid_alt_d.asset_root_bytes()[32..MERKLE_ROOT_BYTE_LENGTH],
        [0_u8; 32]
    );
} // statement_context_try_new_enforces_all_invariants_and_projects_validated_fields

/// Covers: CR-09, BRANCH-SUITE-DECLARATION-INSPECT-AND-ADMISSION
/// Contract: SchnorrProverSuiteDeclaration projects curve, pairing_verifier_form, target_group_encoding, scalar_modulus_id, and scalar_hash_algorithm, and admits only curve-compatible pairing VerifierForm values and statement contexts.
/// Arrange: built BN254 and BLS12-381 SchnorrProverSuiteDeclaration values alongside BN254, BLS12-381, and Alternative D statement contexts.
/// Act: inspect metadata accessors and evaluate admits_verifier_form and admits_statement_context on both declarations.
/// Assert: BLS12-381 admits SchnorrG2Direct and AlternativeDConjunctive* while refusing BN254 and Lnp22Ve*; BN254 admits SchnorrBn254G2FirstMessage alone.
#[test]
fn suite_declaration_projects_metadata_and_gates_verifier_forms_by_curve() {
    // Arrange
    let bn_decl =
        build_schnorr_prover_suite_declaration(SchnorrProverSuiteDeclarationOverrides::default());
    let bls_decl = build_schnorr_prover_suite_declaration(SchnorrProverSuiteDeclarationOverrides {
        curve: Some(PairingCurveIdentifier::Bls12_381),
        ..SchnorrProverSuiteDeclarationOverrides::default()
    });
    let bn_ctx = build_schnorr_statement_context(
        SchnorrStatementContextConstructorParamsOverrides::default(),
    );
    let alt_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    // Act
    let bn_meta = (
        bn_decl.curve(),
        bn_decl.pairing_verifier_form(),
        bn_decl.target_group_encoding(),
        bn_decl.scalar_modulus_id(),
        bn_decl.scalar_hash_algorithm(),
    );
    let bn_admits_bn_ctx = bn_decl.admits_statement_context(&bn_ctx);
    let bn_admits_alt_ctx = bn_decl.admits_statement_context(&alt_ctx);
    let bls_admits_alt_ctx = bls_decl.admits_statement_context(&alt_ctx);
    let bls_admits_bn_ctx = bls_decl.admits_statement_context(&bn_ctx);

    // Assert
    assert_eq!(
        bn_meta,
        (
            PairingCurveIdentifier::Bn254,
            PairingVerifierFormIdentifier::G1ArithmeticOnly,
            TargetGroupEncodingIdentifier::Bn254Eip197,
            ScalarFieldModulusId::Bn254,
            HashToScalarAlgorithmId::CShake256Wide,
        )
    );
    assert!(bn_decl.admits_verifier_form(VerifierForm::SchnorrBn254G2FirstMessage));
    assert!(!bn_decl.admits_verifier_form(VerifierForm::SchnorrG2Direct));
    assert!(!bn_decl.admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB));
    assert!(!bn_decl.admits_verifier_form(VerifierForm::Lnp22VeCat5RegimeB));
    assert!(bn_admits_bn_ctx);
    assert!(!bn_admits_alt_ctx);

    assert!(bls_decl.admits_verifier_form(VerifierForm::SchnorrG2Direct));
    assert!(bls_decl.admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB));
    assert!(bls_decl.admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA));
    assert!(!bls_decl.admits_verifier_form(VerifierForm::SchnorrBn254G2FirstMessage));
    assert!(!bls_decl.admits_verifier_form(VerifierForm::Lnp22VeCat3RegimeB));
    assert!(bls_admits_alt_ctx);
    assert!(!bls_admits_bn_ctx);
} // suite_declaration_projects_metadata_and_gates_verifier_forms_by_curve
