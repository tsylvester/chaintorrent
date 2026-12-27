//! Reusable `test-support` owned-object `Overrides` and `build_*` builders and standalone function mock for [`super`] (`IW-01`, `IW-03`, `PC-01`, `S42`).

use std::collections::BTreeSet;

use identity_port::declaration::{
    IdentityIdentifier, IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
};

use crate::settings::{
    PublisherAuthorityIdentitySettings, PublisherAuthorityIdentitySettingsOverrides,
    build_publisher_authority_identity_settings,
};

use super::interface::{
    PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES, PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
    PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL, PUBLISHER_AUTHORITY_FINALITY_MODE,
    PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER, PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT,
    PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS, PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS,
    PublisherAuthorityIdentityDeclarationDeps, PublisherAuthorityIdentityDeclarationError,
    PublisherAuthorityIdentityDeclarationFn, PublisherAuthorityIdentityDeclarationParams,
    PublisherAuthorityIdentityDeclarationPayload, PublisherAuthorityIdentityDeclarationReturn,
};

/// Optional field overrides for [`build_publisher_authority_identity_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityIdentityDeclarationDepsOverrides {}

/// Builds a valid fieldless [`PublisherAuthorityIdentityDeclarationDeps`] value.
#[must_use]
pub const fn build_publisher_authority_identity_declaration_deps(
    overrides: PublisherAuthorityIdentityDeclarationDepsOverrides,
) -> PublisherAuthorityIdentityDeclarationDeps {
    let PublisherAuthorityIdentityDeclarationDepsOverrides {} = overrides;
    PublisherAuthorityIdentityDeclarationDeps {}
}

/// Optional field overrides for [`build_publisher_authority_identity_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityDeclarationParamsOverrides {
    /// Optional replacement expected `identity-port` member identifier (defaults to [`IdentityIdentifier::PublisherAuthority`]).
    pub expected_member_identifier: Option<IdentityIdentifier>,
}

/// Builds a valid [`PublisherAuthorityIdentityDeclarationParams`] value defaulting to [`IdentityIdentifier::PublisherAuthority`].
#[must_use]
pub fn build_publisher_authority_identity_declaration_params(
    overrides: PublisherAuthorityIdentityDeclarationParamsOverrides,
) -> PublisherAuthorityIdentityDeclarationParams {
    PublisherAuthorityIdentityDeclarationParams {
        expected_member_identifier: overrides
            .expected_member_identifier
            .unwrap_or(IdentityIdentifier::PublisherAuthority),
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityDeclarationPayloadOverrides {
    /// Optional replacement admitted [`PublisherAuthorityIdentitySettings`] (defaults to [`build_publisher_authority_identity_settings`]).
    pub settings: Option<PublisherAuthorityIdentitySettings>,
}

/// Builds a valid [`PublisherAuthorityIdentityDeclarationPayload`] value defaulting to admitted zero-setting configuration for [`IdentityIdentifier::PublisherAuthority`].
#[must_use]
pub fn build_publisher_authority_identity_declaration_payload(
    overrides: PublisherAuthorityIdentityDeclarationPayloadOverrides,
) -> PublisherAuthorityIdentityDeclarationPayload {
    PublisherAuthorityIdentityDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_publisher_authority_identity_settings(
                PublisherAuthorityIdentitySettingsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`PublisherAuthorityIdentityDeclarationFn`] with identical signature and zero extra parameters, returning the static validated `ExplicitPublisher` [`IdentityMemberDeclaration`].
pub fn mock_declare_publisher_authority_identity(
    deps: &PublisherAuthorityIdentityDeclarationDeps,
    params: PublisherAuthorityIdentityDeclarationParams,
    payload: PublisherAuthorityIdentityDeclarationPayload,
) -> PublisherAuthorityIdentityDeclarationReturn {
    let PublisherAuthorityIdentityDeclarationDeps {} = *deps;
    let _ = (params, payload);

    IdentityMemberDeclaration::try_new(IdentityMemberDeclarationConstructorParams {
        identifier: PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER,
        authority_posture: PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
        supported_operations: BTreeSet::from(PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS),
        accepted_chain_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS),
        accepted_principal_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS),
        accepted_publisher_binding_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS,
        ),
        accepted_handshake_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS),
        accepted_pq_anchor_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS),
        accepted_did_anchor_forms: BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS),
        accepted_envelope_public_key_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS,
        ),
        accepted_pop_statement_forms: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS,
        ),
        accepted_escrow_forms: BTreeSet::new(),
        accepted_upstream_attestation_presences: BTreeSet::new(),
        accepted_replay_keying_modes: BTreeSet::from(
            PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES,
        ),
        required_slot_relations: BTreeSet::from(PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS),
        consumed_single_use_forms: BTreeSet::new(),
        finality_mode: PUBLISHER_AUTHORITY_FINALITY_MODE,
        can_raise_post_admission_refusal: PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL,
        refusal_can_follow_own_effect: PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT,
    })
    .map_err(PublisherAuthorityIdentityDeclarationError::IdentityDeclaration)
}

const _: PublisherAuthorityIdentityDeclarationFn = mock_declare_publisher_authority_identity;
