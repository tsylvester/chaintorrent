//! Deterministic `KMAC256`-backed reference [`IHashingPort`] test fixture for [`super`] producer and consumer contract
//! runner unit tests (without depending on any concrete package).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerificationSecretParams, MerkleObjectRole, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
    MerkleVerificationSecretForm, MerkleVerificationSecretProduct, PlaintextRootDisclosureMode,
};

use crate::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use crate::declaration::{
    DecodeHashingByteInputParams, HashingIdentifier, HashingInput, HashingMemberDeclaration,
    HashingOperationKind, HashingOutput, HashingOutputForm, HashingStagePlanParams,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberErrorOverrides, build_hashing_synthetic_member_error,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};

pub(super) struct ReferenceTestHashingPort {
    pub(super) declaration: HashingMemberDeclaration,
}

pub(super) fn member_value_refusal(
    identifier: HashingIdentifier,
    operation: HashingOperationKind,
    detail_code: u16,
    unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
) -> HashingError {
    HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: identifier,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides {
                    operation: Some(operation),
                    detail_code: Some(detail_code),
                },
            )),
            unconsumed_single_use_inputs,
        },
    })
}

pub(super) fn kmac_stream_64(key: &[u8], customization: &[u8], payload: &[u8]) -> [u8; 64] {
    let safe_key = if key.is_empty() {
        &[0xA5_u8; 32][..]
    } else {
        key
    };
    let safe_custom = if customization.is_empty() {
        b"ct.ref.uncustomized.v1"
    } else {
        customization
    };
    let mut acc = [0x3C_u8; 64];
    let len_le = u64::try_from(payload.len())
        .expect("payload length fits in u64")
        .to_le_bytes();
    let seed_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        },
        secret_bytes: acc.to_vec(),
    })
    .expect("64-byte DerivedKeyMaterial valid");
    acc = seed_secret
        .keyed_digest(KeyedDigestParams {
            digest_key: safe_key,
            customization: safe_custom,
            context: &len_le,
        })
        .expect("valid header digest")
        .bytes;
    for chunk in payload.chunks(32_768) {
        let state = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64,
            },
            secret_bytes: acc.to_vec(),
        })
        .expect("64-byte state valid");
        acc = state
            .keyed_digest(KeyedDigestParams {
                digest_key: safe_key,
                customization: safe_custom,
                context: chunk,
            })
            .expect("valid chunk digest")
            .bytes;
    }
    acc
}

pub(super) fn expand_kmac_bytes(
    key: &[u8],
    customization: &[u8],
    seed_digest: &[u8; 64],
    output_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(output_len);
    let mut counter = 0_u64;
    while out.len() < output_len {
        let block = kmac_stream_64(
            key,
            customization,
            &[seed_digest.as_slice(), &counter.to_le_bytes()].concat(),
        );
        let take = (output_len - out.len()).min(64);
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    out
}

pub(super) fn compute_merkle_root(
    scheme_id: CommitmentSchemeId,
    role: MerkleObjectRole,
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
    verification_key: Option<&[u8]>,
    object_bytes: &[u8],
) -> MerkleRoot {
    super::test_reference_port_streaming::compute_bao_root_and_outboard(
        scheme_id,
        role,
        disclosure_mode,
        verification_key,
        object_bytes,
    )
    .0
}

pub(super) fn synthesize_committed_outboard_bytes(
    scheme_id: CommitmentSchemeId,
    role: MerkleObjectRole,
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
    verification_key: Option<&[u8]>,
    object_bytes: &[u8],
) -> Option<Vec<u8>> {
    let total = u64::try_from(object_bytes.len()).ok()?;
    let expected_len = scheme_id.expected_outboard_byte_length(total)?;
    let outboard = super::test_reference_port_streaming::compute_bao_root_and_outboard(
        scheme_id,
        role,
        disclosure_mode,
        verification_key,
        object_bytes,
    )
    .1;
    if outboard.len() == expected_len {
        Some(outboard)
    } else {
        None
    }
}

pub(super) fn decode_optional_secret(
    identifier: HashingIdentifier,
    operation: HashingOperationKind,
    expected_form: Option<MerkleVerificationSecretForm>,
    product: Option<MerkleVerificationSecretProduct>,
) -> Result<Option<Vec<u8>>, HashingError> {
    match (expected_form, product) {
        (None, None) => Ok(None),
        (Some(accepted_form), Some(prod)) => prod
            .decode_receipt(DecodeMerkleVerificationSecretParams { accepted_form })
            .map(|ok| Some(ok.view.verification_secret.expose_secret_bytes().to_vec()))
            .map_err(|_| member_value_refusal(identifier, operation, 501, Vec::new())),
        (Some(_), None) | (None, Some(_)) => {
            Err(member_value_refusal(identifier, operation, 502, Vec::new()))
        }
    }
}

fn build_root_view(form: MerkleRootForm, root: Option<MerkleRoot>) -> MerkleRootView {
    match (form, root) {
        (MerkleRootForm::PlaintextPublic { .. }, Some(r)) => {
            MerkleRootView::PlaintextPublic { root: r }
        }
        (MerkleRootForm::PlaintextKeyed { scheme_id, .. }, Some(r)) => {
            MerkleRootView::PlaintextKeyed { scheme_id, root: r }
        }
        (MerkleRootForm::PlaintextAbsent { .. }, None) => MerkleRootView::PlaintextAbsent,
        (MerkleRootForm::Ciphertext { scheme_id, .. }, Some(r)) => {
            MerkleRootView::Ciphertext { scheme_id, root: r }
        }
        (MerkleRootForm::Sidecar { scheme_id, .. }, Some(r)) => {
            MerkleRootView::Sidecar { scheme_id, root: r }
        }
        (MerkleRootForm::ClaimSet { .. }, Some(r)) => MerkleRootView::ClaimSet { root: r },
        (
            MerkleRootForm::PlaintextPublic { .. }
            | MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. },
            None,
        )
        | (MerkleRootForm::PlaintextAbsent { .. }, Some(_)) => {
            panic!("invalid root/form combination")
        }
    }
}

impl ReferenceTestHashingPort {
    fn handle_commit_merkle(
        &self,
        root_form: MerkleRootForm,
        outboard_form: Option<MerkleOutboardForm>,
        payload_bytes: crate::declaration::HashingByteInputProduct,
        verification_secret: Option<MerkleVerificationSecretProduct>,
    ) -> HashingPortReturn {
        let id = self.declaration.identifier();
        let op = HashingOperationKind::CommitMerkle;
        let byte_form = payload_bytes.form();
        let sec_form = verification_secret
            .as_ref()
            .map(MerkleVerificationSecretProduct::form);
        let bytes = payload_bytes
            .decode_receipt(DecodeHashingByteInputParams {
                accepted_form: byte_form,
            })
            .map_err(|_| member_value_refusal(id, op, 510, Vec::new()))?
            .view
            .payload_bytes;
        let vk = decode_optional_secret(id, op, sec_form, verification_secret)?;
        let root_opt = root_form.scheme_id().map(|scheme_id| {
            compute_merkle_root(
                scheme_id,
                root_form.role(),
                root_form.disclosure_mode(),
                vk.as_deref(),
                &bytes,
            )
        });
        let root_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: root_form,
            view: build_root_view(root_form, root_opt),
        })
        .map_err(|_| member_value_refusal(id, op, 511, Vec::new()))?;

        let outboard = match (outboard_form, root_opt) {
            (None, _) => None,
            (Some(out_form), Some(root_val)) => {
                let total = u64::try_from(bytes.len()).expect("payload length fits in u64");
                let outboard_bytes = synthesize_committed_outboard_bytes(
                    out_form.scheme_id(),
                    out_form.role(),
                    out_form.disclosure_mode(),
                    vk.as_deref(),
                    &bytes,
                )
                .ok_or_else(|| member_value_refusal(id, op, 512, Vec::new()))?;
                Some(
                    MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                        form: out_form,
                        view: MerkleOutboardView {
                            scheme_id: out_form.scheme_id(),
                            disclosure_mode: out_form.disclosure_mode(),
                            root: root_val,
                            total_byte_length: total,
                            outboard_bytes,
                        },
                    })
                    .map_err(|_| member_value_refusal(id, op, 513, Vec::new()))?,
                )
            }
            (Some(_), None) => return Err(member_value_refusal(id, op, 514, Vec::new())),
        };
        Ok(HashingOutput::CommitMerkle {
            root: root_product,
            outboard,
        })
    }
}

impl IHashingPort for ReferenceTestHashingPort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        let id = self.declaration.identifier();
        let op = params.operation_kind();
        if !payload.kind().admits_in_process_hashing() {
            return Err(member_value_refusal(
                id,
                op,
                400,
                payload.into_unconsumed_single_use_wrappers(),
            ));
        }
        let input_form = match &payload.envelope {
            HashingInvocationEnvelope::Fresh(input) => input.form(),
            HashingInvocationEnvelope::ResumeByKey => {
                return Err(member_value_refusal(
                    id,
                    op,
                    400,
                    payload.into_unconsumed_single_use_wrappers(),
                ));
            }
        };
        let expected_output_form = match accept_hashing_forms(
            &HashingAcceptanceDeps,
            HashingAcceptanceParams {
                member_declaration: self.declaration.clone(),
                stage_params: params.plan_params.clone(),
            },
            HashingAcceptancePayload { input_form },
        ) {
            Ok(form) => form,
            Err(_) => {
                return Err(member_value_refusal(
                    id,
                    op,
                    401,
                    payload.into_unconsumed_single_use_wrappers(),
                ));
            }
        };
        let HashingInvocationEnvelope::Fresh(input) = payload.envelope else {
            unreachable!("ResumeByKey returned above");
        };
        match expected_output_form {
            HashingOutputForm::CommitMerkle { root, outboard } => {
                let HashingInput::CommitMerkle {
                    payload_bytes,
                    verification_secret,
                } = input
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                self.handle_commit_merkle(root, outboard, payload_bytes, verification_secret)
            }
            HashingOutputForm::ExtractVerifiedSlice { verified_slice } => {
                let HashingInput::ExtractVerifiedSlice {
                    object_bytes,
                    outboard,
                    slice_range,
                    verification_secret,
                } = input
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_streaming::handle_extract_verified_slice(
                    id,
                    verified_slice,
                    object_bytes,
                    outboard,
                    slice_range,
                    verification_secret,
                )
            }
            HashingOutputForm::VerifySliceProof { verified_bytes } => {
                let HashingInput::VerifySliceProof {
                    expected_root,
                    candidate_slice,
                    verification_secret,
                } = input
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_streaming::handle_verify_slice_proof(
                    id,
                    verified_bytes,
                    expected_root,
                    candidate_slice,
                    verification_secret,
                )
            }
            HashingOutputForm::AnswerCustodyChallenge { audit_packet } => {
                let HashingInput::AnswerCustodyChallenge {
                    object_bytes,
                    outboard,
                    challenge_request,
                    verification_secret,
                } = input
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_streaming::handle_answer_custody_challenge(
                    id,
                    audit_packet,
                    object_bytes,
                    outboard,
                    challenge_request,
                    verification_secret,
                )
            }
            HashingOutputForm::AuditCustodyResponse { outcome } => {
                let HashingInput::AuditCustodyResponse {
                    challenge_request,
                    audit_packet,
                    verification_secret,
                } = input
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_streaming::handle_audit_custody_response(
                    id,
                    outcome,
                    challenge_request,
                    audit_packet,
                    verification_secret,
                )
            }
            HashingOutputForm::DigestBytes64 { digest } => {
                let (
                    HashingStagePlanParams::DigestBytes64 { ref domain_tag, .. },
                    HashingInput::DigestBytes64 {
                        public_prefix,
                        source,
                    },
                ) = (params.plan_params, input)
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_digest::handle_digest_bytes64(
                    id,
                    domain_tag,
                    digest,
                    public_prefix,
                    source,
                )
            }
            HashingOutputForm::ExpandXof { xof_output } => {
                let (
                    HashingStagePlanParams::ExpandXof { ref domain_tag, .. },
                    HashingInput::ExpandXof {
                        public_prefix,
                        source,
                    },
                ) = (params.plan_params, input)
                else {
                    return Err(member_value_refusal(id, op, 499, Vec::new()));
                };
                super::test_reference_port_digest::handle_expand_xof(
                    id,
                    domain_tag,
                    xof_output,
                    public_prefix,
                    source,
                )
            }
        }
    }
}
