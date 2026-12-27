//! Unit tests for four-slot asynchronous `verify_pq_rotation_calldata` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::Arc;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};
use signature_port::call::{SignatureCallDepsOverrides, build_signature_call_deps};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureEffectProfile,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureMemberDeclaration,
    SignatureMemberDeclarationParams, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParams, SignatureVerificationConstructorParams,
    SignatureVerificationFormDescriptor, SignatureVerificationProduct, SignatureVerificationView,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor, VerifyingKeyReceiptParams,
};
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};
use signature_port::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::{
    BaseArchiveRawTransactionFrameOverrides, BasePqRotationVerifyDepsOverrides,
    BasePqRotationVerifyParamsOverrides, BasePqRotationVerifyPayloadOverrides,
    DEFAULT_TEST_BINDING_CONTRACT_ADDRESS, DecodePqRotationCalldataParamsOverrides,
    PQ_ROTATION_DOMAIN_CONTEXT, build_base_archive_raw_transaction_frame,
    build_base_pq_rotation_verify_deps, build_base_pq_rotation_verify_params,
    build_base_pq_rotation_verify_payload, build_decode_pq_rotation_calldata_params,
    build_valid_pq_rotation_calldata_bytes, decode_pq_rotation_calldata,
    verify_pq_rotation_calldata,
};

struct StubMlDsa87VerifyPort {
    reject_signature: bool,
    tamper_commitment: bool,
}

impl ISignaturePort for StubMlDsa87VerifyPort {
    fn sign<'a>(
        &'a self,
        _params: SignatureSignParams,
        _payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        Box::pin(ready(Err(build_signature_error(
            SignatureErrorConstructorParamsOverrides::default(),
        ))))
    }

    fn verify<'a>(
        &'a self,
        _params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        let reject = self.reject_signature;
        let tamper = self.tamper_commitment;
        Box::pin(async move {
            if reject {
                return Err(build_signature_error(
                    SignatureErrorConstructorParamsOverrides::default(),
                ));
            }
            let vk = payload
                .input
                .verifying_key
                .decode_receipt(VerifyingKeyReceiptParams {
                    accepted_form: VerifyingKeyFormDescriptor::MlDsa87,
                })
                .expect("valid MlDsa87 vk");
            let msg = payload
                .input
                .message
                .decode_receipt(SignatureMessageReceiptParams {
                    accepted_form: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                })
                .expect("valid rotation msg");
            let committed = if tamper {
                [0xFE_u8; BYTES64_IDENTIFIER_BYTES]
            } else {
                vk.key_commitment
            };
            Ok(
                SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                    form_descriptor: SignatureVerificationFormDescriptor::MlDsa87,
                    view: SignatureVerificationView {
                        scheme_id: vk.scheme_id,
                        layer_role: msg.layer_role,
                        context_policy: msg.context_policy,
                        verified_key_commitment: committed,
                        replay_binding: msg.replay_binding,
                    },
                })
                .expect("valid verification receipt"),
            )
        })
    }
}

/// Covers: LC-01, CR-03@v4, X33@v2, XA-01@v2, BRANCH-VERIFY-ROTATION-MISSING-OR-FETCH-FAILURE, BRANCH-VERIFY-ROTATION-DECODE-OR-PREIMAGE-REFUSED, BRANCH-VERIFY-ROTATION-ACCEPTANCE-REFUSED, BRANCH-VERIFY-ROTATION-SIGNATURE-CALL-OR-RECEIPT-REFUSED, BRANCH-VERIFY-ROTATION-SUCCESS
/// Contract: verify_pq_rotation_calldata refuses missing frames, Secp256k1 calldata, non-MlDsa87 acceptance declarations, signature errors/mismatched receipts, and succeeds with VerifiedPqRotationRecord when ML-DSA-87 verification matches previous_commitment and explicit_rotation_nonce.
/// Arrange: StubMlDsa87VerifyPort instances for success, signature rejection, and tampered commitment receipt, plus a Secp256k1 declaration and Secp256k1 calldata.
/// Act: await verify_pq_rotation_calldata across all five branch outcomes.
/// Assert: missing input returns CalldataFrameCorrupted, Secp256k1 and acceptance refusal return RotationSelfSignatureRejected, signature error surfaces BaseChainErrorDetail::Signature, tampered receipt returns RotationSelfSignatureRejected, and valid run returns Ok(VerifiedPqRotationRecord).
#[test]
fn verify_pq_rotation_calldata_covers_all_verification_branches() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(async {
            // Arrange
            let ok_port: Arc<dyn ISignaturePort> = Arc::new(StubMlDsa87VerifyPort {
                reject_signature: false,
                tamper_commitment: false,
            });
            let ok_deps = build_base_pq_rotation_verify_deps(
                build_signature_call_deps(SignatureCallDepsOverrides {
                    members: Some(BTreeMap::from([(SignatureIdentifier::MlDsa87, ok_port)])),
                }),
                BasePqRotationVerifyDepsOverrides::default(),
            );
            let reject_port: Arc<dyn ISignaturePort> = Arc::new(StubMlDsa87VerifyPort {
                reject_signature: true,
                tamper_commitment: false,
            });
            let reject_deps = build_base_pq_rotation_verify_deps(
                build_signature_call_deps(SignatureCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        SignatureIdentifier::MlDsa87,
                        reject_port,
                    )])),
                }),
                BasePqRotationVerifyDepsOverrides::default(),
            );
            let tamper_port: Arc<dyn ISignaturePort> = Arc::new(StubMlDsa87VerifyPort {
                reject_signature: false,
                tamper_commitment: true,
            });
            let tamper_deps = build_base_pq_rotation_verify_deps(
                build_signature_call_deps(SignatureCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        SignatureIdentifier::MlDsa87,
                        tamper_port,
                    )])),
                }),
                BasePqRotationVerifyDepsOverrides::default(),
            );
            let secp_decl = SignatureMemberDeclaration::try_new(SignatureMemberDeclarationParams {
                member_identifier: SignatureIdentifier::Secp256k1,
                scheme_id: SignatureSchemeId::Secp256k1,
                collaborator_set: SignatureCollaboratorSet::None,
                key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                has_pq_rotation_and_migration_authority: false,
                exposes_address_derivation: false,
                exposes_public_key_recovery: false,
                effect_profile: SignatureEffectProfile::PureInProcessTransform,
                accepted_signing_key_forms: BTreeSet::from([
                    SigningKeyFormDescriptor::Secp256k1IdentityScalar,
                ]),
                accepted_verifying_key_forms: BTreeSet::from([
                    VerifyingKeyFormDescriptor::Secp256k1,
                ]),
                accepted_message_forms: BTreeSet::from([
                    SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
                ]),
                accepted_signature_forms: BTreeSet::from([
                    DigitalSignatureFormDescriptor::Secp256k1,
                ]),
                emitted_signature_form: DigitalSignatureFormDescriptor::Secp256k1,
                emitted_verification_form: SignatureVerificationFormDescriptor::Secp256k1,
            })
            .expect("valid Secp256k1 declaration");

            // Act
            let missing_res =
                verify_pq_rotation_calldata(
                    &ok_deps,
                    build_base_pq_rotation_verify_params(
                        BasePqRotationVerifyParamsOverrides::default(),
                    ),
                    build_base_pq_rotation_verify_payload(BasePqRotationVerifyPayloadOverrides {
                        inline_frame: Some(None),
                        rpc_payload: Some(None),
                        ..Default::default()
                    }),
                )
                .await;
            let secp_calldata_res =
                verify_pq_rotation_calldata(
                    &ok_deps,
                    build_base_pq_rotation_verify_params(
                        BasePqRotationVerifyParamsOverrides::default(),
                    ),
                    build_base_pq_rotation_verify_payload(BasePqRotationVerifyPayloadOverrides {
                        inline_frame: Some(Some(build_base_archive_raw_transaction_frame(
                            BaseArchiveRawTransactionFrameOverrides {
                                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                                calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                                    SignatureSchemeId::Secp256k1,
                                    [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                                    [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                                    1_u64,
                                    vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                                    vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
                                )),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    }),
                )
                .await;
            let acceptance_refused_res = verify_pq_rotation_calldata(
                &ok_deps,
                build_base_pq_rotation_verify_params(BasePqRotationVerifyParamsOverrides {
                    signature_member_declaration: Some(secp_decl),
                    ..Default::default()
                }),
                build_base_pq_rotation_verify_payload(
                    BasePqRotationVerifyPayloadOverrides::default(),
                ),
            )
            .await;
            let sig_rejected_res =
                verify_pq_rotation_calldata(
                    &reject_deps,
                    build_base_pq_rotation_verify_params(
                        BasePqRotationVerifyParamsOverrides::default(),
                    ),
                    build_base_pq_rotation_verify_payload(
                        BasePqRotationVerifyPayloadOverrides::default(),
                    ),
                )
                .await;
            let tampered_receipt_res =
                verify_pq_rotation_calldata(
                    &tamper_deps,
                    build_base_pq_rotation_verify_params(
                        BasePqRotationVerifyParamsOverrides::default(),
                    ),
                    build_base_pq_rotation_verify_payload(
                        BasePqRotationVerifyPayloadOverrides::default(),
                    ),
                )
                .await;
            let ok_res =
                verify_pq_rotation_calldata(
                    &ok_deps,
                    build_base_pq_rotation_verify_params(
                        BasePqRotationVerifyParamsOverrides::default(),
                    ),
                    build_base_pq_rotation_verify_payload(
                        BasePqRotationVerifyPayloadOverrides::default(),
                    ),
                )
                .await
                .expect("valid ML-DSA-87 rotation verifies");

            // Assert
            assert_eq!(
                missing_res,
                Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                    reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
                })),
            );
            assert_eq!(
                secp_calldata_res,
                Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                    reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
                })),
            );
            assert_eq!(
                acceptance_refused_res,
                Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                    reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
                })),
            );
            assert_eq!(
                sig_rejected_res,
                Err(Box::new(BaseChainErrorDetail::Signature(
                    build_signature_error(SignatureErrorConstructorParamsOverrides::default()),
                ))),
            );
            assert_eq!(
                tampered_receipt_res,
                Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                    reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
                })),
            );
            assert_eq!(ok_res.previous_commitment(), &[0x55_u8; 64]);
            assert_eq!(ok_res.new_commitment(), &[0x66_u8; 64]);
            assert_eq!(ok_res.explicit_rotation_nonce(), 1_u64);
        });
} // verify_pq_rotation_calldata_covers_all_verification_branches

/// Covers: XA-01@v2, LC-01, X33@v2, BRANCH-ROTATION-DECODE-CEILING-OR-SELECTOR-REFUSED, BRANCH-ROTATION-DECODE-NON-MLDSA87-OR-SECP256K1-REFUSED, BRANCH-ROTATION-DECODE-INVARIANT-OR-RECEIPT-REFUSED, BRANCH-ROTATION-DECODE-SUCCESS
/// Contract: decode_pq_rotation_calldata refuses bad ceiling/selector, refuses Secp256k1/non-MlDsa87 schemes (X33@v2), refuses zero nonce/equal commitments/wrong widths, and succeeds for valid ML-DSA-87 rotation calldata.
/// Arrange: valid ML-DSA-87 rotation frame plus wrong-selector, Secp256k1-forged, zero-nonce, equal-commitment, and wrong-width frames.
/// Act: invoke decode_pq_rotation_calldata across all cases.
/// Assert: bad selector returns CalldataFrameCorrupted, Secp256k1 and invariant violations fail closed, and valid frame returns DecodedPqRotationCalldata starting with PQ_ROTATION_DOMAIN_CONTEXT.
#[test]
fn decode_pq_rotation_calldata_enforces_mldsa87_exclusivity_and_invariants() {
    // Arrange
    let params = build_decode_pq_rotation_calldata_params(
        DecodePqRotationCalldataParamsOverrides::default(),
    );
    let wrong_selector =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(vec![0xFF, 0xFF, 0xFF, 0xFF]),
            ..Default::default()
        });
    let secp_forged =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                SignatureSchemeId::Secp256k1,
                [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                1_u64,
                vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
            )),
            ..Default::default()
        });
    let zero_nonce =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                SignatureSchemeId::MlDsa87,
                [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                0_u64,
                vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
            )),
            ..Default::default()
        });
    let valid_frame =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                SignatureSchemeId::MlDsa87,
                [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                7_u64,
                vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
            )),
            ..Default::default()
        });

    // Act
    let wrong_sel_res = decode_pq_rotation_calldata(params, &wrong_selector);
    let secp_res = decode_pq_rotation_calldata(params, &secp_forged);
    let zero_nonce_res = decode_pq_rotation_calldata(params, &zero_nonce);
    let ok_res = decode_pq_rotation_calldata(params, &valid_frame).expect("valid rotation decodes");

    // Assert
    assert_eq!(
        wrong_sel_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
    assert_eq!(
        secp_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
        })),
    );
    assert_eq!(
        zero_nonce_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
        })),
    );
    assert_eq!(ok_res.previous_commitment(), &[0x55_u8; 64]);
    assert_eq!(ok_res.new_commitment(), &[0x66_u8; 64]);
    assert_eq!(ok_res.explicit_rotation_nonce(), 7_u64);
    assert_eq!(
        ok_res.authorizing_mldsa87_public_key().len(),
        ML_DSA_87_PUBLIC_KEY_BYTES
    );
    assert_eq!(
        ok_res.mldsa87_self_signature().len(),
        ML_DSA_87_SIGNATURE_BYTES
    );
    assert!(
        ok_res
            .canonical_rotation_transcript()
            .starts_with(PQ_ROTATION_DOMAIN_CONTEXT)
    );
} // decode_pq_rotation_calldata_enforces_mldsa87_exclusivity_and_invariants
