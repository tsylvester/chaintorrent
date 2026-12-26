//! Unit tests for [`SchnorrBls12_381ArkworksError`] typed inner-error accessors, `Error::source`, and nested opaque-source downcasting.

use std::error::Error;

use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsDomain};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, SampleChainFormsMemberError,
    SampleChainFormsMemberErrorOverrides, build_chain_forms_error,
    build_sample_chain_forms_member_error,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use envelope_port::declaration::{
    EnvelopeDeclarationDomain, EnvelopeDeclarationError, EnvelopeIdentifier, EnvelopeOperation,
};
use envelope_port::error::{
    EnvelopeDisposition, EnvelopeErrorCause, EnvelopeErrorConstructorParamsOverrides,
    SampleEnvelopeMemberError, SampleEnvelopeMemberErrorOverrides, build_envelope_error,
    build_sample_envelope_member_error,
};
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemSupportedScopes};
use kem_port::error::{
    KemDisposition, KemErrorCause, KemErrorOverrides, SampleKemMemberError, build_kem_error,
};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError,
    DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::SchnorrBls12_381ArkworksDeclarationError;

use super::{
    SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksSlotRefusalKind, SchnorrBls12_381ArkworksVerificationStage,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-UPSTREAM
/// Contract: all seven declaration variants and all five inner collaborator variants expose their inner error on the matching typed accessor and Error::source(), return None on non-matching accessors, and preserve nested opaque-source downcasting across all five inner families.
/// Arrange: all twelve upstream-error SchnorrBls12_381ArkworksError variants, with Entropy, Hashing, ChainForms, Kem, and Envelope each carrying a typed nested opaque member error built via owning builders.
/// Act: inspect matching and non-matching typed accessors, downcast Error::source() to each upstream error type, and downcast nested inner opaque member sources.
/// Assert: every matching typed accessor and Error::source() downcast returns the exact expected upstream error, every non-matching accessor returns None, and all five nested opaque inner member errors downcast intact.
#[test]
fn upstream_error_variants_expose_typed_accessors_std_source_and_nested_downcast() {
    // Arrange
    let decl_inner = SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
        EntropyDeclarationError::ZeroDrawByteLength,
    );
    let proof_decl_inner = DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
        attempted_repetitions: 3,
    };
    let entropy_decl_inner = EntropyDeclarationError::UnknownIdentifierSpelling;
    let hashing_decl_inner = HashingDeclarationError::FormDescriptorMismatch;
    let chain_decl_inner = ChainFormsDeclarationError::UnknownWireCode {
        domain: ChainFormsDomain::Domain,
        wire_code: 0,
    };
    let kem_decl_inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::Bb1Bls12_381Arkworks,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let env_decl_inner = EnvelopeDeclarationError::UnknownWireCode {
        domain: EnvelopeDeclarationDomain::Domain,
        wire_code: 0,
    };

    let nested_entropy_member = EntropyDeclarationError::ZeroDrawByteLength;
    let entropy_err = SchnorrBls12_381ArkworksError::Entropy(Box::new(
        EntropyError::from_member_source(build_entropy_member_source_params(
            nested_entropy_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        )),
    ));
    let nested_hashing_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(412),
        });
    let hashing_err = SchnorrBls12_381ArkworksError::Hashing(Box::new(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(nested_hashing_member),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        },
    )));
    let nested_chain_member =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(901),
            detail: Some("evm_nested_failure"),
        });
    let chain_forms_err = SchnorrBls12_381ArkworksError::ChainForms(Box::new(
        build_chain_forms_error(ChainFormsErrorParamsOverrides {
            classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::PreEffectFailure,
                cause: ChainFormsErrorCause::from_member_error(nested_chain_member.clone()),
            }),
            ..ChainFormsErrorParamsOverrides::default()
        }),
    ));
    let kem_err =
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(
                SampleKemMemberError::InnerCollaboratorFailure,
            )),
            unconsumed_single_use: Some(None),
        })));
    let nested_env_member =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
            operation: Some(EnvelopeOperation::Unwrap),
        });
    let envelope_err = SchnorrBls12_381ArkworksError::Envelope(Box::new(build_envelope_error(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::ValueRefusal),
            cause: Some(EnvelopeErrorCause::from_member_error(
                nested_env_member.clone(),
            )),
            ..EnvelopeErrorConstructorParamsOverrides::default()
        },
    )));

    let decl_err = SchnorrBls12_381ArkworksError::Declaration(Box::new(decl_inner.clone()));
    let proof_decl_err =
        SchnorrBls12_381ArkworksError::ProofDeclaration(Box::new(proof_decl_inner.clone()));
    let entropy_decl_err =
        SchnorrBls12_381ArkworksError::EntropyDeclaration(Box::new(entropy_decl_inner));
    let hashing_decl_err =
        SchnorrBls12_381ArkworksError::HashingDeclaration(Box::new(hashing_decl_inner.clone()));
    let chain_decl_err =
        SchnorrBls12_381ArkworksError::ChainFormsDeclaration(Box::new(chain_decl_inner.clone()));
    let kem_decl_err =
        SchnorrBls12_381ArkworksError::KemDeclaration(Box::new(kem_decl_inner.clone()));
    let env_decl_err =
        SchnorrBls12_381ArkworksError::EnvelopeDeclaration(Box::new(env_decl_inner.clone()));

    // Act
    let recovered_entropy_nested = entropy_err
        .entropy_error()
        .and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>);
    let recovered_hashing_nested = hashing_err
        .hashing_error()
        .and_then(|err| err.downcast_member_source::<HashingSyntheticMemberError>());
    let recovered_chain_nested = chain_forms_err
        .chain_forms_error()
        .and_then(|err| err.downcast_member_source::<SampleChainFormsMemberError>());
    let recovered_kem_nested = kem_err
        .kem_error()
        .and_then(|err| err.downcast_member_source_ref::<SampleKemMemberError>());
    let recovered_env_nested = envelope_err
        .envelope_error()
        .and_then(|err| err.downcast_member_source_ref::<SampleEnvelopeMemberError>());

    // Assert
    assert_eq!(decl_err.declaration_error(), Some(&decl_inner));
    assert!(decl_err.proof_declaration_error().is_none());
    assert!(decl_err.entropy_error().is_none());
    assert_eq!(
        decl_err
            .source()
            .and_then(|src| src.downcast_ref::<SchnorrBls12_381ArkworksDeclarationError>()),
        Some(&decl_inner)
    );
    assert_eq!(
        proof_decl_err.proof_declaration_error(),
        Some(&proof_decl_inner)
    );
    assert!(proof_decl_err.declaration_error().is_none());
    assert_eq!(
        proof_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<DeliveryProofDeclarationError>()),
        Some(&proof_decl_inner)
    );
    assert_eq!(
        entropy_decl_err.entropy_declaration_error(),
        Some(&entropy_decl_inner)
    );
    assert_eq!(
        entropy_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<EntropyDeclarationError>()),
        Some(&entropy_decl_inner)
    );
    assert_eq!(
        hashing_decl_err.hashing_declaration_error(),
        Some(&hashing_decl_inner)
    );
    assert_eq!(
        hashing_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<HashingDeclarationError>()),
        Some(&hashing_decl_inner)
    );
    assert_eq!(
        chain_decl_err.chain_forms_declaration_error(),
        Some(&chain_decl_inner)
    );
    assert_eq!(
        chain_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&chain_decl_inner)
    );
    assert_eq!(kem_decl_err.kem_declaration_error(), Some(&kem_decl_inner));
    assert_eq!(
        kem_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<KemDeclarationError>()),
        Some(&kem_decl_inner)
    );
    assert_eq!(
        env_decl_err.envelope_declaration_error(),
        Some(&env_decl_inner)
    );
    assert_eq!(
        env_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<EnvelopeDeclarationError>()),
        Some(&env_decl_inner)
    );

    assert_eq!(recovered_entropy_nested, Some(&nested_entropy_member));
    assert!(
        entropy_err
            .source()
            .and_then(|src| src.downcast_ref::<EntropyError>())
            .is_some()
    );
    assert!(entropy_err.hashing_error().is_none());
    assert_eq!(recovered_hashing_nested, Some(&nested_hashing_member));
    assert!(
        hashing_err
            .source()
            .and_then(|src| src.downcast_ref::<hashing_port::error::HashingError>())
            .is_some()
    );
    assert!(hashing_err.chain_forms_error().is_none());
    assert_eq!(recovered_chain_nested, Some(&nested_chain_member));
    assert!(
        chain_forms_err
            .source()
            .and_then(|src| src.downcast_ref::<chain_forms_port::error::ChainFormsError>())
            .is_some()
    );
    assert!(chain_forms_err.kem_error().is_none());
    assert_eq!(
        recovered_kem_nested,
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert!(
        kem_err
            .source()
            .and_then(|src| src.downcast_ref::<kem_port::error::KemError>())
            .is_some()
    );
    assert!(kem_err.envelope_error().is_none());
    assert_eq!(recovered_env_nested, Some(&nested_env_member));
    assert!(
        envelope_err
            .source()
            .and_then(|src| src.downcast_ref::<envelope_port::error::EnvelopeError>())
            .is_some()
    );
    assert!(envelope_err.declaration_error().is_none());
} // upstream_error_variants_expose_typed_accessors_std_source_and_nested_downcast

/// Covers: CD-01, CD-02, CR-09, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-MEMBER-ORIGINATED
/// Contract: all six concrete-originated refusal variants return None from every typed upstream accessor and from std::error::Error::source().
/// Arrange: all six concrete-originated SchnorrBls12_381ArkworksError variants.
/// Act: query all twelve typed upstream accessors and std::error::Error::source() on each variant.
/// Assert: every typed accessor and Error::source() returns None across all six variants.
#[test]
fn member_originated_variants_report_no_upstream_accessor_or_std_source() {
    // Arrange
    let cases = [
        SchnorrBls12_381ArkworksError::SlotEncoding {
            operation: DeliveryProofOperationKind::ProveMint,
            slot: DeliveryProofInputSlot::SingleUseWitness,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::SubgroupCheckFailed,
        },
        SchnorrBls12_381ArkworksError::CrossSlotInvariant {
            operation: DeliveryProofOperationKind::ProveTransfer,
            relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
        },
        SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
            operation: DeliveryProofOperationKind::ProveMint,
            expected_byte_length: 32,
            actual_byte_length: 16,
        },
        SchnorrBls12_381ArkworksError::ProvingArithmetic {
            operation: DeliveryProofOperationKind::ProveMint,
            stage: SchnorrBls12_381ArkworksArithmeticStage::GroupCommitmentEvaluation,
        },
        SchnorrBls12_381ArkworksError::VerificationFailed {
            stage: SchnorrBls12_381ArkworksVerificationStage::ProofPointDecode,
        },
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::CanonicalChainForms,
        },
    ];

    // Act
    let any_present = cases.iter().any(|err| {
        err.declaration_error().is_some()
            || err.proof_declaration_error().is_some()
            || err.entropy_declaration_error().is_some()
            || err.hashing_declaration_error().is_some()
            || err.chain_forms_declaration_error().is_some()
            || err.kem_declaration_error().is_some()
            || err.envelope_declaration_error().is_some()
            || err.entropy_error().is_some()
            || err.hashing_error().is_some()
            || err.chain_forms_error().is_some()
            || err.kem_error().is_some()
            || err.envelope_error().is_some()
            || err.source().is_some()
    });

    // Assert
    assert!(!any_present);
} // member_originated_variants_report_no_upstream_accessor_or_std_source
