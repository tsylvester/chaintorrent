//! Unit tests for [`DeliveryStatementProduct::try_new`] and [`DeliveryStatementProduct::form_descriptor`] across all statement encode validation and success branches.

#![allow(clippy::expect_used, clippy::panic)]

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_entitlement_id,
    build_principal_id,
};
use crate::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use super::{
    AlternativeDConjunctiveMintStatementViewOverrides, ChainedSchnorrMintStatementViewOverrides,
    ChainedSchnorrTransferStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementView,
    DeliveryStatementsError, UnchainedLnp22StatementViewOverrides, VerifierForm,
    build_alternative_d_conjunctive_mint_statement_view, build_chained_schnorr_mint_statement_view,
    build_chained_schnorr_transfer_statement_view, build_delivery_statement_common_context,
    build_delivery_statement_constructor_params, build_unchained_lnp22_statement_view,
};

/// Covers: CD-01@v2, CD-02@v2, S32@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-FORM-OR-PURPOSE-MISMATCH@v2, BRANCH-STATEMENT-ENCODE-ZERO-CHAIN-EXPIRY-OR-CONTEXT-DIGEST
/// Contract: DeliveryStatementProduct::try_new refuses mismatched form_descriptor, inner verifier_form (including Cat5 vs Cat3) or credential_form, disallowed DeliveryPurpose (including Grant under IdentityScope::Entitlement), zero chain_id, zero expiry_unix_seconds, zero shared_t3_context_digest, and zero previous_envelope_digest.
/// Arrange: nine built DeliveryStatementConstructorParams fixtures covering outer form mismatch, inner Cat5/Cat3 VerifierFormMismatch, inner CredentialFormMismatch, IdentityScope::Entitlement Grant refusal, AssetMint Resale refusal, zero chain_id, zero expiry_unix_seconds, zero shared_t3_context_digest, and zero previous_envelope_digest.
/// Act: invoke DeliveryStatementProduct::try_new on each of the nine arranged constructor-parameter fixtures.
/// Assert: each call returns the exact whole expected DeliveryStatementsError variant.
#[test]
fn statement_try_new_refuses_form_purpose_and_zero_scalar_or_digest_violations() {
    // Arrange
    let outer_form_mismatch =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides::default(),
                ),
            )),
        });
    let inner_verifier_mismatch =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )),
        });
    let inner_credential_mismatch =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        verifier_form: Some(VerifierForm::SchnorrG2Direct),
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let entitlement_grant_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            ),
            view: Some(
                DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(
                    build_chained_schnorr_transfer_statement_view(
                        ChainedSchnorrTransferStatementViewOverrides {
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                            common: Some(build_delivery_statement_common_context(
                                DeliveryStatementCommonContextOverrides {
                                    purpose: Some(DeliveryPurpose::Grant),
                                    ..DeliveryStatementCommonContextOverrides::default()
                                },
                            )),
                            ..ChainedSchnorrTransferStatementViewOverrides::default()
                        },
                    ),
                ),
            ),
        });
    let disallowed_resale_on_mint =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Resale),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_chain_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                chain_id: Some(0),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_expiry_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                expiry_unix_seconds: Some(0),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_t3_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
            ),
            view: Some(DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        shared_t3_context_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..AlternativeDConjunctiveMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_prev_env_digest_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        previous_envelope_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )),
        });

    // Act
    let r_outer = DeliveryStatementProduct::try_new(outer_form_mismatch);
    let r_vf = DeliveryStatementProduct::try_new(inner_verifier_mismatch);
    let r_cf = DeliveryStatementProduct::try_new(inner_credential_mismatch);
    let r_grant = DeliveryStatementProduct::try_new(entitlement_grant_params);
    let r_purpose = DeliveryStatementProduct::try_new(disallowed_resale_on_mint);
    let r_chain = DeliveryStatementProduct::try_new(zero_chain_params);
    let r_expiry = DeliveryStatementProduct::try_new(zero_expiry_params);
    let r_t3 = DeliveryStatementProduct::try_new(zero_t3_params);
    let r_prev = DeliveryStatementProduct::try_new(zero_prev_env_digest_params);

    // Assert
    assert_eq!(
        r_outer,
        Err(DeliveryStatementsError::DeliveryStatementFormMismatch {
            expected_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            actual_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        })
    );
    assert_eq!(
        r_vf,
        Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        })
    );
    assert_eq!(
        r_cf,
        Err(DeliveryStatementsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        })
    );
    assert_eq!(
        r_grant,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        r_purpose,
        Err(DeliveryStatementsError::PurposeDisallowedForForm {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(r_chain, Err(DeliveryStatementsError::ZeroChainId));
    assert_eq!(r_expiry, Err(DeliveryStatementsError::ZeroSettlementExpiry));
    assert_eq!(
        r_t3,
        Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)
    );
    assert_eq!(
        r_prev,
        Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest)
    );
} // statement_try_new_refuses_form_purpose_and_zero_scalar_or_digest_violations

/// Covers: CR-09@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-WIDTH-OR-PQ-ANCHOR-REFUSAL
/// Contract: DeliveryStatementProduct::try_new enforces uniform chain-addressing widths across contract, author/recipient principals, and source/target entitlements and requires compact InitialMlDsa87Anchor form on recipient_pq_key_commitment.
/// Arrange: five negative DeliveryStatementConstructorParams fixtures (author PrincipalFormMismatch, recipient PrincipalFormMismatch, EntitlementFormMismatch, IncompatiblePrincipalAndEntitlementWidths, and RotationGuardedMlDsa87 NonInitialPqAnchorForm).
/// Act: invoke DeliveryStatementProduct::try_new on each of the five arranged fixtures.
/// Assert: each call returns the exact whole expected DeliveryStatementsError variant.
#[test]
fn statement_try_new_refuses_mismatched_principal_and_entitlement_widths_and_rotated_pq_anchors() {
    // Arrange
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let proto_entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let rotated_pq = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });

    let bad_author_width =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                author_principal: Some(proto_principal.clone()),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let bad_recipient_width =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                recipient_principal: Some(proto_principal),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let bad_entitlement_form =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                target_entitlement: Some(proto_entitlement.clone()),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let incompatible_widths =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                source_entitlement: Some(proto_entitlement.clone()),
                                target_entitlement: Some(proto_entitlement),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let non_initial_pq =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                recipient_pq_key_commitment: Some(rotated_pq),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });

    // Act
    let r_author_w = DeliveryStatementProduct::try_new(bad_author_width);
    let r_recip_w = DeliveryStatementProduct::try_new(bad_recipient_width);
    let r_ent_f = DeliveryStatementProduct::try_new(bad_entitlement_form);
    let r_incomp_w = DeliveryStatementProduct::try_new(incompatible_widths);
    let r_pq = DeliveryStatementProduct::try_new(non_initial_pq);

    // Assert
    assert_eq!(
        r_author_w,
        Err(DeliveryStatementsError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        r_recip_w,
        Err(DeliveryStatementsError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        r_ent_f,
        Err(DeliveryStatementsError::EntitlementFormMismatch {
            expected_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        r_incomp_w,
        Err(
            DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        r_pq,
        Err(DeliveryStatementsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
} // statement_try_new_refuses_mismatched_principal_and_entitlement_widths_and_rotated_pq_anchors
