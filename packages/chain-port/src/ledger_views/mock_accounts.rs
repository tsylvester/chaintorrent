//! Reusable `test-support` builders for `AccountDeviceSignerEntry`, `RegisteredEnvelopeKeyRecordView`, and `ChainAccountStateView`.

#![allow(clippy::expect_used)]

use envelope_port::declaration::EnvelopeIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, PrincipalId, build_compatibility_suite_id,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDPublicKeyViewOverrides, ElGamalBls12_381PublicKeyViewOverrides,
    ElGamalBn254PublicKeyViewOverrides, EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopePublicKeyView, MlweEnvelopePublicKeyViewOverrides, PopStatementFormDescriptor,
    build_alternative_d_public_key_view, build_elgamal_bls12_381_public_key_view,
    build_elgamal_bn254_public_key_view, build_envelope_public_key_product,
    build_mlwe_envelope_public_key_view,
};
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, IntentNonceConstructorParamsOverrides, build_intent_nonce,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, SignatureSchemeId,
    build_did_document_anchor, build_handshake_key_commitment, build_handshake_key_commitment_view,
    build_pq_key_commitment,
};

use super::interface::{BFreezeContinuityPosture, ChainIdentifier};
use super::interface_entitlements_and_accounts::{
    AccountDeviceSignerEntry, AccountDeviceSignerEntryConstructorParams, ChainAccountStateView,
    ChainAccountStateViewConstructorParams, RegisteredEnvelopeKeyRecordView,
    RegisteredEnvelopeKeyRecordViewConstructorParams,
};
use super::interface_references_and_auth::SettlementReference;
use super::mock::{
    DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS, SettlementReferenceOverrides, build_pq_handshake_key,
    build_principal_for_chain, build_settlement_reference, declare_view_builder_from_params,
};

pub(super) fn build_public_key_for_member_and_suite(
    member: EnvelopeIdentifier,
    suite_id: CompatibilitySuiteId,
) -> EnvelopePublicKeyProduct {
    let form = member.public_key_form();
    let view = match form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    ..MlweEnvelopePublicKeyViewOverrides::default()
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopePublicKeyView::ModuleLweCat3Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    ..MlweEnvelopePublicKeyViewOverrides::default()
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    ..ElGamalBls12_381PublicKeyViewOverrides::default()
                }),
            )
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(build_elgamal_bn254_public_key_view(
                ElGamalBn254PublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    ..ElGamalBn254PublicKeyViewOverrides::default()
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
                AlternativeDPublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    ..AlternativeDPublicKeyViewOverrides::default()
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            );
        }
    };
    build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_account_device_signer_entry_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccountDeviceSignerEntryConstructorParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `scheme_id`.
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `handshake_key_commitment`.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `role_wire_code`.
    pub role_wire_code: Option<u8>,
    /// Optional replacement `permissions_mask`.
    pub permissions_mask: Option<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]>,
    /// Optional replacement `has_control_branch_permission`.
    pub has_control_branch_permission: Option<bool>,
    /// Optional replacement `has_pq_rotation_authority`.
    pub has_pq_rotation_authority: Option<bool>,
    /// Optional replacement `admitted_at_unix_seconds`.
    pub admitted_at_unix_seconds: Option<u64>,
    /// Optional replacement `revoked_at_unix_seconds`.
    pub revoked_at_unix_seconds: Option<Option<u64>>,
}

/// Builds valid [`AccountDeviceSignerEntryConstructorParams`].
#[must_use]
pub fn build_account_device_signer_entry_constructor_params(
    overrides: AccountDeviceSignerEntryConstructorParamsOverrides,
) -> AccountDeviceSignerEntryConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let handshake_key_commitment = overrides.handshake_key_commitment.unwrap_or_else(|| {
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(scheme_id),
                    commitment: Some([0x61_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        })
    });
    let has_control_branch_permission = overrides.has_control_branch_permission.unwrap_or(true);
    let default_rot =
        scheme_id.has_pq_rotation_and_migration_authority() && has_control_branch_permission;
    AccountDeviceSignerEntryConstructorParams {
        chain_identifier,
        scheme_id,
        handshake_key_commitment,
        role_wire_code: overrides.role_wire_code.unwrap_or(1_u8),
        permissions_mask: overrides
            .permissions_mask
            .unwrap_or([0xFF_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
        has_control_branch_permission,
        has_pq_rotation_authority: overrides.has_pq_rotation_authority.unwrap_or(default_rot),
        admitted_at_unix_seconds: overrides
            .admitted_at_unix_seconds
            .unwrap_or(DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS),
        revoked_at_unix_seconds: overrides.revoked_at_unix_seconds.unwrap_or(None),
    }
}

declare_view_builder_from_params!(
    AccountDeviceSignerEntry,
    AccountDeviceSignerEntryOverrides,
    build_account_device_signer_entry,
    AccountDeviceSignerEntryConstructorParamsOverrides,
    build_account_device_signer_entry_constructor_params,
    "built AccountDeviceSignerEntryConstructorParams satisfy X33/LC-13 signer invariants",
    {
        /// Optional replacement `chain_identifier`.
        chain_identifier: ChainIdentifier,
        /// Optional replacement `scheme_id`.
        scheme_id: SignatureSchemeId,
        /// Optional replacement `handshake_key_commitment`.
        handshake_key_commitment: HandshakeKeyCommitment,
        /// Optional replacement `role_wire_code`.
        role_wire_code: u8,
        /// Optional replacement `permissions_mask`.
        permissions_mask: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        /// Optional replacement `has_control_branch_permission`.
        has_control_branch_permission: bool,
        /// Optional replacement `has_pq_rotation_authority`.
        has_pq_rotation_authority: bool,
        /// Optional replacement `admitted_at_unix_seconds`.
        admitted_at_unix_seconds: u64,
        /// Optional replacement `revoked_at_unix_seconds`.
        revoked_at_unix_seconds: Option<u64>,
    }
);

/// Optional field overrides for [`build_registered_envelope_key_record_view_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides {
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
    /// Optional replacement `compatibility_suite_id`.
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `envelope_member`.
    pub envelope_member: Option<EnvelopeIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `public_key`.
    pub public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `verified_pop_form`.
    pub verified_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement `public_key_digest`.
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `registered_at_block_height`.
    pub registered_at_block_height: Option<u64>,
}

/// Builds valid [`RegisteredEnvelopeKeyRecordViewConstructorParams`].
#[must_use]
pub fn build_registered_envelope_key_record_view_constructor_params(
    overrides: RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides,
) -> RegisteredEnvelopeKeyRecordViewConstructorParams {
    let account_principal = overrides
        .account_principal
        .unwrap_or_else(|| build_principal_for_chain(ChainIdentifier::Base, 0x65));
    let compatibility_suite_id = overrides.compatibility_suite_id.unwrap_or_else(|| {
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
    });
    let envelope_member = overrides
        .envelope_member
        .unwrap_or(EnvelopeIdentifier::MlweCat5);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| envelope_member.envelope_algebra());
    let verified_pop_form = overrides
        .verified_pop_form
        .unwrap_or_else(|| envelope_member.pop_statement_form());
    let public_key = overrides.public_key.unwrap_or_else(|| {
        build_public_key_for_member_and_suite(envelope_member, compatibility_suite_id.clone())
    });
    RegisteredEnvelopeKeyRecordViewConstructorParams {
        account_principal,
        compatibility_suite_id,
        envelope_member,
        envelope_algebra,
        public_key,
        verified_pop_form,
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([0x69_u8; BYTES64_IDENTIFIER_BYTES]),
        registered_at_block_height: overrides.registered_at_block_height.unwrap_or(75),
    }
}

declare_view_builder_from_params!(
    RegisteredEnvelopeKeyRecordView,
    RegisteredEnvelopeKeyRecordViewOverrides,
    build_registered_envelope_key_record_view,
    RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides,
    build_registered_envelope_key_record_view_constructor_params,
    "built RegisteredEnvelopeKeyRecordViewConstructorParams satisfy LC-08 PoP envelope-key invariants",
    {
        /// Optional replacement `account_principal`.
        account_principal: PrincipalId,
        /// Optional replacement `compatibility_suite_id`.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Optional replacement `envelope_member`.
        envelope_member: EnvelopeIdentifier,
        /// Optional replacement `envelope_algebra`.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Optional replacement `public_key`.
        public_key: EnvelopePublicKeyProduct,
        /// Optional replacement `verified_pop_form`.
        verified_pop_form: PopStatementFormDescriptor,
        /// Optional replacement `public_key_digest`.
        public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `registered_at_block_height`.
        registered_at_block_height: u64,
    }
);

/// Optional field overrides for [`build_chain_account_state_view_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainAccountStateViewConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
    /// Optional replacement `primary_handshake_key`.
    pub primary_handshake_key: Option<HandshakeKeyCommitment>,
    /// Optional replacement `pq_key_commitment`.
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `did_document_anchor`.
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement `next_intent_nonce`.
    pub next_intent_nonce: Option<IntentNonce>,
    /// Optional replacement `b_freeze_continuity`.
    pub b_freeze_continuity: Option<BFreezeContinuityPosture>,
    /// Optional replacement `device_signers`.
    pub device_signers: Option<Vec<AccountDeviceSignerEntry>>,
    /// Optional replacement `registered_envelope_keys`.
    pub registered_envelope_keys: Option<Vec<RegisteredEnvelopeKeyRecordView>>,
}

/// Builds valid [`ChainAccountStateViewConstructorParams`].
#[must_use]
pub fn build_chain_account_state_view_constructor_params(
    overrides: ChainAccountStateViewConstructorParamsOverrides,
) -> ChainAccountStateViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    let account_principal = overrides
        .account_principal
        .unwrap_or_else(|| build_principal_for_chain(chain, 0x67));
    let default_continuity = match chain {
        ChainIdentifier::Base => BFreezeContinuityPosture::PreCutoverBaseLive,
        ChainIdentifier::ChainPq => BFreezeContinuityPosture::ImportedHardBFreezeSnapshot,
    };
    ChainAccountStateViewConstructorParams {
        settlement_reference,
        account_principal: account_principal.clone(),
        primary_handshake_key: overrides
            .primary_handshake_key
            .unwrap_or_else(|| build_pq_handshake_key(0x68)),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
        next_intent_nonce: overrides.next_intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        b_freeze_continuity: overrides.b_freeze_continuity.unwrap_or(default_continuity),
        device_signers: overrides.device_signers.unwrap_or_else(|| {
            vec![build_account_device_signer_entry(
                AccountDeviceSignerEntryOverrides {
                    chain_identifier: Some(chain),
                    ..AccountDeviceSignerEntryOverrides::default()
                },
            )]
        }),
        registered_envelope_keys: overrides.registered_envelope_keys.unwrap_or_else(|| {
            vec![build_registered_envelope_key_record_view(
                RegisteredEnvelopeKeyRecordViewOverrides {
                    account_principal: Some(account_principal),
                    ..RegisteredEnvelopeKeyRecordViewOverrides::default()
                },
            )]
        }),
    }
}

declare_view_builder_from_params!(
    ChainAccountStateView,
    ChainAccountStateViewOverrides,
    build_chain_account_state_view,
    ChainAccountStateViewConstructorParamsOverrides,
    build_chain_account_state_view_constructor_params,
    "built ChainAccountStateViewConstructorParams satisfy IdentityAccount invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `account_principal`.
        account_principal: PrincipalId,
        /// Optional replacement `primary_handshake_key`.
        primary_handshake_key: HandshakeKeyCommitment,
        /// Optional replacement `pq_key_commitment`.
        pq_key_commitment: PqKeyCommitment,
        /// Optional replacement `did_document_anchor`.
        did_document_anchor: DidDocumentAnchor,
        /// Optional replacement `next_intent_nonce`.
        next_intent_nonce: IntentNonce,
        /// Optional replacement `b_freeze_continuity`.
        b_freeze_continuity: BFreezeContinuityPosture,
        /// Optional replacement `device_signers`.
        device_signers: Vec<AccountDeviceSignerEntry>,
        /// Optional replacement `registered_envelope_keys`.
        registered_envelope_keys: Vec<RegisteredEnvelopeKeyRecordView>,
    }
);
