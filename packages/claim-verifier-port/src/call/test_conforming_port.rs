//! In-memory conforming [`IClaimVerifierPort`] test double enforcing acceptance, voucher decoding, key status (`PC-07`), and `VoucherNonce` deduplication (`X33`).

use std::collections::BTreeSet;
use std::future::ready;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, ParameterSetDigestReceiptParams,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, ClaimVoucherReceiptParams,
    ClaimVoucherView, ED25519_SIGNATURE_BYTES, PqClaimVoucherView,
    VoucherNonceConstructorParamsOverrides, build_caip2_chain_id, build_claim_voucher_product,
    build_voucher_nonce,
};
use protocol_products::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::acceptance::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
};
use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration, ClaimVerifierOutput,
    ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierSlotRelation, ClaimVoucherRequestInput, ClaimVoucherVerificationInput,
    IssuedClaimVoucherOutputConstructorParamsOverrides, IssuedVoucherOutputForm,
    QueriedVerifierKeysOutputForm, VerifiedClaimVoucherOutputConstructorParamsOverrides,
    VerifiedVoucherOutputForm, VerifierKeyQueryInput,
    VerifierKeyQueryOutputConstructorParamsOverrides, VerifierKeyRecord,
    VerifierKeySetConstructorParamsOverrides, VerifierKeyStatus, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParamsOverrides, build_issued_claim_voucher_output,
    build_verified_claim_voucher_output, build_verifier_key_query_output, build_verifier_key_set,
    build_voucher_deduplication_identity,
};
use crate::error::{
    ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierRefusalConstructorParams,
    ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
};
use crate::port::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};

use super::test_fixtures::{
    CLASSICAL_KEY_COMMITMENT, CLASSICAL_KEY_ID, PQ_KEY_COMMITMENT, PQ_KEY_ID, active_classical_key,
    active_pq_key, alt_active_pq_key,
};
use super::test_harness::{OpaqueTestMemberError, extract_unconsumed};

pub(super) struct ConformingTestPort {
    declaration: ClaimVerifierMemberDeclaration,
    next_nonce: AtomicU64,
    spent_nonces: Mutex<BTreeSet<VoucherDeduplicationIdentity>>,
}

impl ConformingTestPort {
    pub(super) fn shared(
        declaration: ClaimVerifierMemberDeclaration,
    ) -> Arc<dyn IClaimVerifierPort> {
        Arc::new(Self {
            declaration,
            next_nonce: AtomicU64::new(1),
            spent_nonces: Mutex::new(BTreeSet::new()),
        })
    }

    fn handle_request(
        &self,
        params: &ClaimVerifierPortParams,
        timestamp: u64,
        req: ClaimVoucherRequestInput,
    ) -> ClaimVerifierPortReturn {
        let member_id = params.plan_params.member_id();
        let parts = req.into_parts();
        let nonce_val = self.next_nonce.fetch_add(1, Ordering::Relaxed);
        let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
            replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            nonce: Some(nonce_val),
        });
        let claim_set_root =
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
        let Ok(param_set_view) =
            parts
                .claimant_param_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: parts.claimant_param_set_digest.form_descriptor(),
                })
        else {
            return Err(ClaimVerifierError::value_refusal(
                ClaimVerifierMemberValueRefusalConstructorParams {
                    member_id,
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                        parts.raw_proof_material,
                    )),
                    category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                    source: Box::new(OpaqueTestMemberError {
                        code: 400,
                        private_detail: String::from("param set decode failed"),
                    }),
                },
            ));
        };
        let Ok(registry_view) = parts
            .registry_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: parts.registry_contract.form_descriptor(),
            })
        else {
            return Err(ClaimVerifierError::value_refusal(
                ClaimVerifierMemberValueRefusalConstructorParams {
                    member_id,
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                        parts.raw_proof_material,
                    )),
                    category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                    source: Box::new(OpaqueTestMemberError {
                        code: 400,
                        private_detail: String::from("registry decode failed"),
                    }),
                },
            ));
        };
        let Ok(claimant_view) = parts
            .claimant_identity
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: parts.claimant_identity.form_descriptor(),
            })
        else {
            return Err(ClaimVerifierError::value_refusal(
                ClaimVerifierMemberValueRefusalConstructorParams {
                    member_id,
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                        parts.raw_proof_material,
                    )),
                    category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                    source: Box::new(OpaqueTestMemberError {
                        code: 400,
                        private_detail: String::from("claimant decode failed"),
                    }),
                },
            ));
        };
        let expires_at =
            timestamp.saturating_add(params.plan_params.max_voucher_ttl_seconds().min(600));
        let (voucher_view, signing_classical_key) =
            match (parts.input_form.voucher_form, registry_view, claimant_view) {
                (
                    ClaimVoucherFormDescriptor::BaseDualSigned,
                    PrincipalIdView::EvmBytes20(reg),
                    PrincipalIdView::EvmBytes20(claimant),
                ) => (
                    ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
                        chain_id: parts.chain_id.chain_id(),
                        registry_contract: reg.bytes,
                        voucher_nonce,
                        verifier_key_id: PQ_KEY_ID,
                        claimant_identity: claimant.bytes,
                        claimant_pq_commitment: parts.claimant_pq_commitment,
                        claimant_param_set_digest: param_set_view.bytes,
                        proof_class: parts.proof_class,
                        claim_set_root: claim_set_root.into_merkle_root(),
                        issued_at_unix_seconds: timestamp,
                        expires_at_unix_seconds: expires_at,
                        pq_verifier_scheme: SignatureSchemeId::MlDsa87,
                        pq_verifier_key_commitment: PQ_KEY_COMMITMENT,
                        mldsa87_signature: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
                        classical_verifier_key_id: CLASSICAL_KEY_ID,
                        classical_verifier_scheme: SignatureSchemeId::Ed25519,
                        classical_verifier_key_commitment: CLASSICAL_KEY_COMMITMENT,
                        classical_signature: vec![0x7A_u8; ED25519_SIGNATURE_BYTES],
                    }),
                    Some(active_classical_key()),
                ),
                (
                    ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    PrincipalIdView::ProtocolBytes64(reg),
                    PrincipalIdView::ProtocolBytes64(claimant),
                ) => (
                    ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
                        chain_id: parts.chain_id.chain_id(),
                        registry_contract: reg.bytes,
                        voucher_nonce,
                        verifier_key_id: PQ_KEY_ID,
                        claimant_identity: claimant.bytes,
                        claimant_pq_commitment: parts.claimant_pq_commitment,
                        claimant_param_set_digest: param_set_view.bytes,
                        proof_class: parts.proof_class,
                        claim_set_root: claim_set_root.into_merkle_root(),
                        issued_at_unix_seconds: timestamp,
                        expires_at_unix_seconds: expires_at,
                        pq_verifier_scheme: SignatureSchemeId::MlDsa87,
                        pq_verifier_key_commitment: PQ_KEY_COMMITMENT,
                        mldsa87_signature: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
                    }),
                    None,
                ),
                (
                    ClaimVoucherFormDescriptor::BaseDualSigned,
                    PrincipalIdView::ProtocolBytes64(_),
                    _,
                )
                | (
                    ClaimVoucherFormDescriptor::BaseDualSigned,
                    PrincipalIdView::EvmBytes20(_),
                    PrincipalIdView::ProtocolBytes64(_),
                )
                | (ClaimVoucherFormDescriptor::PqPureMlDsa87, PrincipalIdView::EvmBytes20(_), _)
                | (
                    ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    PrincipalIdView::ProtocolBytes64(_),
                    PrincipalIdView::EvmBytes20(_),
                ) => {
                    return Err(ClaimVerifierError::value_refusal(
                        ClaimVerifierMemberValueRefusalConstructorParams {
                            member_id,
                            unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                                parts.raw_proof_material,
                            )),
                            category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                            source: Box::new(OpaqueTestMemberError {
                                code: 400,
                                private_detail: String::from("principal form mismatch"),
                            }),
                        },
                    ));
                }
            };
        let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(parts.input_form.voucher_form),
            view: Some(voucher_view),
        });
        let dedup = build_voucher_deduplication_identity(
            VoucherDeduplicationIdentityConstructorParamsOverrides {
                chain_id: Some(parts.chain_id),
                registry_contract: Some(parts.registry_contract),
                verifier_key_id: Some(PQ_KEY_ID),
                voucher_nonce: Some(voucher_nonce),
            },
        );
        let commit_receipt = match parts.raw_proof_material.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(ClaimVerifierError::value_refusal(
                    ClaimVerifierMemberValueRefusalConstructorParams {
                        member_id,
                        unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                            commit_err.into_unconsumed(),
                        )),
                        category: ClaimVerifierMemberRefusalCategory::ProofRefused,
                        source: Box::new(OpaqueTestMemberError {
                            code: 400,
                            private_detail: String::from("proof commit failed"),
                        }),
                    },
                ));
            }
        };
        let output_form = IssuedVoucherOutputForm {
            voucher_version: parts.input_form.voucher_version,
            voucher_form: parts.input_form.voucher_form,
            caip2_namespace: parts.input_form.caip2_namespace,
            principal_form: parts.input_form.principal_form,
            proof_class: parts.input_form.proof_class,
            replay_keying_policy: parts.input_form.replay_keying_policy,
            claim_set_policy: parts.input_form.claim_set_policy,
            max_covered_records: parts.input_form.max_covered_records,
            exposes_raw_proof_material: false,
        };
        let issued =
            build_issued_claim_voucher_output(IssuedClaimVoucherOutputConstructorParamsOverrides {
                output_form: Some(output_form),
                voucher: Some(voucher),
                deduplication_identity: Some(dedup),
                claim_set_root: Some(claim_set_root),
                covered_record_count: Some(1),
                signing_pq_key: Some(active_pq_key()),
                signing_classical_key: Some(signing_classical_key),
                proof_material_commit_receipt: Some(commit_receipt),
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::IssuedVoucher(issued),
        })
    }

    fn handle_query(&self, query: VerifierKeyQueryInput) -> ClaimVerifierPortReturn {
        let input_form = query.input_form();
        let all = vec![active_pq_key(), alt_active_pq_key()];
        let filtered: Vec<VerifierKeyRecord> = match query.filter_verifier_key_id() {
            Some(expected) => all
                .into_iter()
                .filter(|record| record.verifier_key_id() == expected)
                .collect(),
            None => all,
        };
        let keys = build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
            records: Some(filtered),
        });
        let output =
            build_verifier_key_query_output(VerifierKeyQueryOutputConstructorParamsOverrides {
                output_form: Some(QueriedVerifierKeysOutputForm {
                    caip2_namespace: input_form.caip2_namespace,
                    principal_form: input_form.principal_form,
                    verifier_key_form: input_form.verifier_key_form,
                    max_keys_returned: input_form.max_keys_returned,
                }),
                keys: Some(keys),
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::QueriedKeys(output),
        })
    }

    fn handle_verify(
        &self,
        params: &ClaimVerifierPortParams,
        timestamp: u64,
        verify: ClaimVoucherVerificationInput,
    ) -> ClaimVerifierPortReturn {
        let input_form = verify.input_form();
        let decoded = match verify.voucher().decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: input_form.voucher_form,
        }) {
            Ok(view) => view,
            Err(err) => {
                let parts = verify.into_parts();
                return Err(ClaimVerifierError::family_refusal(
                    ClaimVerifierRefusalConstructorParams {
                        member_id: params.plan_params.member_id(),
                        unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                            Box::new(parts.voucher),
                        )),
                        detail: ClaimVerifierRefusalDetail::VoucherForms(err),
                    },
                ));
            }
        };
        let allow_rotated = params.plan_params.allow_rotated_keys_for_verification();
        let (
            chain_id,
            registry_contract,
            voucher_nonce,
            pq_key_id,
            classical_key_id,
            proof_class,
            claim_set_root,
            issued_at,
            expires_at,
        ) = match decoded {
            ClaimVoucherView::BaseDualSigned(dual) => (
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::Eip155),
                    chain_id: Some(dual.chain_id),
                }),
                build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: dual.registry_contract,
                    })),
                }),
                dual.voucher_nonce,
                dual.verifier_key_id,
                Some(dual.classical_verifier_key_id),
                dual.proof_class,
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some(dual.claim_set_root.to_bytes()),
                }),
                dual.issued_at_unix_seconds,
                dual.expires_at_unix_seconds,
            ),
            ClaimVoucherView::PqPureMlDsa87(pq) => (
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(pq.chain_id),
                }),
                build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    view: Some(PrincipalIdView::ProtocolBytes64(
                        ProtocolBytes64PrincipalView {
                            bytes: pq.registry_contract,
                        },
                    )),
                }),
                pq.voucher_nonce,
                pq.verifier_key_id,
                None,
                pq.proof_class,
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some(pq.claim_set_root.to_bytes()),
                }),
                pq.issued_at_unix_seconds,
                pq.expires_at_unix_seconds,
            ),
        };
        let pq_record = verify.registered_keys().get(&pq_key_id).copied();
        let classical_record =
            classical_key_id.and_then(|id| verify.registered_keys().get(&id).copied());
        let Some(verified_pq_key) = pq_record.filter(|rec| {
            rec.admits_verification_at(issued_at, expires_at, timestamp, allow_rotated)
        }) else {
            let parts = verify.into_parts();
            return Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: params.plan_params.member_id(),
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                        parts.voucher,
                    ))),
                    detail: ClaimVerifierRefusalDetail::SlotRelationRefusal {
                        relation: ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                    },
                },
            ));
        };
        let classical_ok = match classical_key_id {
            Some(_) => classical_record.is_some_and(|rec| {
                rec.admits_verification_at(issued_at, expires_at, timestamp, allow_rotated)
            }),
            None => true,
        };
        if !classical_ok {
            let parts = verify.into_parts();
            return Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: params.plan_params.member_id(),
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                        parts.voucher,
                    ))),
                    detail: ClaimVerifierRefusalDetail::SlotRelationRefusal {
                        relation: ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                    },
                },
            ));
        }
        let dedup = build_voucher_deduplication_identity(
            VoucherDeduplicationIdentityConstructorParamsOverrides {
                chain_id: Some(chain_id),
                registry_contract: Some(registry_contract),
                verifier_key_id: Some(pq_key_id),
                voucher_nonce: Some(voucher_nonce),
            },
        );
        let mut spent = self
            .spent_nonces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !spent.insert(dedup.clone()) {
            drop(spent);
            let parts = verify.into_parts();
            return Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: params.plan_params.member_id(),
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                        parts.voucher,
                    ))),
                    detail: ClaimVerifierRefusalDetail::SlotRelationRefusal {
                        relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                    },
                },
            ));
        }
        drop(spent);
        let parts = verify.into_parts();
        let verified = build_verified_claim_voucher_output(
            VerifiedClaimVoucherOutputConstructorParamsOverrides {
                output_form: Some(VerifiedVoucherOutputForm {
                    voucher_version: input_form.voucher_version,
                    voucher_form: input_form.voucher_form,
                    caip2_namespace: input_form.caip2_namespace,
                    principal_form: input_form.principal_form,
                    pq_verifier_key_form: input_form.pq_verifier_key_form,
                    classical_verifier_key_form: input_form.classical_verifier_key_form,
                    replay_keying_policy: input_form.replay_keying_policy,
                }),
                voucher: Some(parts.voucher),
                deduplication_identity: Some(dedup),
                proof_class: Some(proof_class),
                claim_set_root: Some(claim_set_root),
                verified_pq_key: Some(verified_pq_key),
                verified_classical_key: Some(classical_record),
            },
        );
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::VerifiedVoucher(verified),
        })
    }
}

impl IClaimVerifierPort for ConformingTestPort {
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        let key_status_expectation = match payload.input_form_descriptor() {
            ClaimVerifierInputFormDescriptor::KeyQuery(_) => {
                ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
            }
            ClaimVerifierInputFormDescriptor::VoucherRequest(form) => match form.voucher_form {
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                        pq_key_status: VerifierKeyStatus::Active,
                        classical_key_status: VerifierKeyStatus::Active,
                    }
                }
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                    ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                        pq_key_status: VerifierKeyStatus::Active,
                    }
                }
            },
            ClaimVerifierInputFormDescriptor::VoucherVerification(form) => {
                match form.voucher_form {
                    ClaimVoucherFormDescriptor::BaseDualSigned => {
                        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                            pq_key_status: VerifierKeyStatus::Active,
                            classical_key_status: VerifierKeyStatus::Active,
                        }
                    }
                    ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                        ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                            pq_key_status: VerifierKeyStatus::Active,
                        }
                    }
                }
            }
        };
        let acceptance = admit_claim_verifier_composition(
            &ClaimVerifierAcceptanceDeps {},
            ClaimVerifierAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
                bound_signature_schemes: self.declaration.required_signature_schemes().clone(),
            },
            ClaimVerifierAcceptancePayload {
                input_form: payload.input_form_descriptor(),
                key_status_expectation,
            },
        );
        if acceptance.is_err() {
            let member_id = params.plan_params.member_id();
            let unconsumed = extract_unconsumed(payload.body);
            return Box::pin(ready(Err(ClaimVerifierError::value_refusal(
                ClaimVerifierMemberValueRefusalConstructorParams {
                    member_id,
                    unconsumed,
                    category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                    source: Box::new(OpaqueTestMemberError {
                        code: 400,
                        private_detail: String::from("receipt acceptance refused"),
                    }),
                },
            ))));
        }
        let timestamp = payload.context.call_timestamp_unix_seconds();
        let outcome = match payload.body {
            ClaimVerifierPayloadBody::VoucherRequest(req) => {
                self.handle_request(&params, timestamp, req)
            }
            ClaimVerifierPayloadBody::KeyQuery(query) => self.handle_query(query),
            ClaimVerifierPayloadBody::VoucherVerification(verify) => {
                self.handle_verify(&params, timestamp, verify)
            }
        };
        Box::pin(ready(outcome))
    }
}
