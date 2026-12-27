//! Implementation of [`NamedPipeInnerEntropyRequirement`], [`NamedPipeInnerEntropySelection`], [`NamedPipeIpcDeclaration`], and [`build_named_pipe_ipc_declaration`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
    EntropyDrawFormDescriptor, EntropyHandleScope, EntropyHandleScopeConstructorParams,
    EntropyIdentifier, EntropyRequestFormDescriptor,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcMemberDeclaration,
    IpcMemberDeclarationConstructorParams, IpcOperationIdentifier, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, IpcSlotInheritanceRule,
    IpcSupplyChainThreatKind, MAX_PRESENCE_NONCE_BYTES, MIN_PRESENCE_NONCE_BYTES,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::NamedPipeIpcSettings;

use super::interface::{
    BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationParams,
    NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES, NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL,
    NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE, NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER,
    NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL, NAMED_PIPE_DECLARATION_PATH_PREFIX,
    NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS, NAMED_PIPE_INNER_ENTROPY_IDENTIFIER,
    NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT, NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES,
    NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT, NamedPipeInnerEntropyRequirement,
    NamedPipeInnerEntropySelection, NamedPipeInnerEntropySelectionConstructorParams,
    NamedPipeInnerEntropySelectionReturn, NamedPipeIpcDeclaration, NamedPipeIpcDeclarationError,
    NamedPipeIpcDeclarationReturn, NamedPipeScopedEntropyDeclarationReturn,
};

impl NamedPipeInnerEntropyRequirement {
    /// Returns the canonical lowercase snake-case spelling (`"not_required"` or `"required"`).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Required(_) => "required",
        }
    }

    /// Returns `true` iff this declaration requires an inner `entropy-port` selection.
    #[must_use]
    pub const fn is_required(&self) -> bool {
        match self {
            Self::NotRequired => false,
            Self::Required(_) => true,
        }
    }

    /// Returns the validated [`NamedPipeInnerEntropySelection`] when required, or `None` otherwise.
    #[must_use]
    pub const fn selection(&self) -> Option<NamedPipeInnerEntropySelection> {
        match self {
            Self::NotRequired => None,
            Self::Required(selection) => Some(*selection),
        }
    }
}

impl NamedPipeInnerEntropySelection {
    /// Validates `nonce_byte_length` within `32..=64` and builds a least-authority `EntropyIdentifier::Os` selection narrowed strictly to `[nonce_byte_length, nonce_byte_length]`.
    pub fn try_new(
        params: NamedPipeInnerEntropySelectionConstructorParams,
    ) -> NamedPipeInnerEntropySelectionReturn {
        if !(MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES)
            .contains(&params.nonce_byte_length)
        {
            return Err(
                NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
                    declared_bytes: params.nonce_byte_length,
                    min_bytes: MIN_PRESENCE_NONCE_BYTES,
                    max_bytes: MAX_PRESENCE_NONCE_BYTES,
                },
            );
        }

        let member_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: MIN_PRESENCE_NONCE_BYTES,
            max_draw_byte_length: MAX_PRESENCE_NONCE_BYTES,
        })
        .map_err(NamedPipeIpcDeclarationError::EntropyDeclaration)?;

        let draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: params.nonce_byte_length,
            max_draw_byte_length: params.nonce_byte_length,
        })
        .map_err(NamedPipeIpcDeclarationError::EntropyDeclaration)?;

        let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
            member_draw_bounds,
            holder_draw_bounds: draw_bounds,
        })
        .map_err(NamedPipeIpcDeclarationError::EntropyDeclaration)?;

        Ok(Self {
            entropy_member_id: NAMED_PIPE_INNER_ENTROPY_IDENTIFIER,
            nonce_byte_length: params.nonce_byte_length,
            draw_bounds,
            handle_scope,
            request_form: EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: params.nonce_byte_length,
            },
            draw_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: params.nonce_byte_length,
            },
        })
    }

    /// Returns the fixed inner `entropy-port` member identifier (`EntropyIdentifier::Os`).
    #[must_use]
    pub const fn entropy_member_id(&self) -> EntropyIdentifier {
        self.entropy_member_id
    }

    /// Returns the validated single-use presence nonce byte width (`32..=64`).
    #[must_use]
    pub const fn nonce_byte_length(&self) -> usize {
        self.nonce_byte_length
    }

    /// Returns the exact single-width `[nonce_byte_length, nonce_byte_length]` draw bounds.
    #[must_use]
    pub const fn draw_bounds(&self) -> EntropyDrawBounds {
        self.draw_bounds
    }

    /// Returns the least-authority [`EntropyHandleScope`] narrowed strictly to `self.draw_bounds()`.
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.handle_scope
    }

    /// Returns the `FreshDraw` request form descriptor matching `self.nonce_byte_length()`.
    #[must_use]
    pub const fn request_form(&self) -> EntropyRequestFormDescriptor {
        self.request_form
    }

    /// Returns the `SecretRandomBytes` draw form descriptor matching `self.nonce_byte_length()`.
    #[must_use]
    pub const fn draw_form(&self) -> EntropyDrawFormDescriptor {
        self.draw_form
    }

    /// Narrows an upstream [`EntropyDeclaration`] strictly to `self.handle_scope()` without widening.
    pub fn scope_entropy_declaration(
        &self,
        entropy_declaration: &EntropyDeclaration,
    ) -> NamedPipeScopedEntropyDeclarationReturn {
        entropy_declaration
            .try_with_handle_scope(self.handle_scope)
            .map_err(NamedPipeIpcDeclarationError::EntropyDeclaration)
    }
}

impl NamedPipeIpcDeclaration {
    /// Returns the fixed `ipc-port` family member identifier (`IpcIdentifier::NamedPipe`).
    #[must_use]
    pub const fn member_id(&self) -> IpcIdentifier {
        self.member_declaration.member_id()
    }

    /// Borrows the validated [`IpcMemberDeclaration`] projected from settings.
    #[must_use]
    pub const fn member_declaration(&self) -> &IpcMemberDeclaration {
        &self.member_declaration
    }

    /// Returns the inner `entropy-port` requirement (`NotRequired` or `Required(selection)`).
    #[must_use]
    pub const fn inner_entropy(&self) -> NamedPipeInnerEntropyRequirement {
        self.inner_entropy
    }

    /// Borrows the exact `SingleUseFormDescriptor` set derived for `XA-02@v2` presence confirmation nonces.
    #[must_use]
    pub const fn accepted_presence_single_use_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.accepted_presence_single_use_forms
    }

    /// Borrows the accepted non-`SagaRun` mutation idempotency scopes (empty when all supported operations are read-only).
    #[must_use]
    pub const fn accepted_mutation_idempotency_scopes(&self) -> &BTreeSet<IdempotencyScopeKind> {
        &self.accepted_mutation_idempotency_scopes
    }

    /// Returns the non-configurable irreversibility posture (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT
    }

    /// Returns the non-widening local Windows named-pipe namespace prefix (`\\.\pipe\`).
    #[must_use]
    pub const fn pipe_path_prefix(&self) -> &'static str {
        NAMED_PIPE_DECLARATION_PATH_PREFIX
    }

    /// Returns the non-widening protected owner-only Windows SDDL security descriptor (`D:P(A;;GA;;;OW)`).
    #[must_use]
    pub const fn owner_only_sddl(&self) -> &'static str {
        NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL
    }

    /// Returns the non-widening remote-client rejection flag (`true`).
    #[must_use]
    pub const fn reject_remote_clients(&self) -> bool {
        NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS
    }

    /// Returns the non-widening first-instance anti-squatting flag (`true`).
    #[must_use]
    pub const fn first_instance_exclusive(&self) -> bool {
        NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE
    }
}

fn build_accepted_principal_forms(
    mechanism: IpcPrincipalAuthMechanism,
    token_bytes: Option<usize>,
    allows_local_presence_escalation: bool,
) -> Result<BTreeSet<IpcControlPrincipalFormDescriptor>, NamedPipeIpcDeclarationError> {
    match mechanism {
        IpcPrincipalAuthMechanism::UnauthenticatedLocal => Ok(BTreeSet::from([
            IpcControlPrincipalFormDescriptor::PackageCallerOnly,
        ])),
        IpcPrincipalAuthMechanism::OsPeerCredentials => Ok(PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(
                |principal_form| IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form,
                    allows_local_presence_escalation,
                },
            )
            .collect()),
        IpcPrincipalAuthMechanism::UserOnlyTokenFile => {
            let Some(declared_byte_length) = token_bytes else {
                return Err(NamedPipeIpcDeclarationError::IpcDeclaration(
                    IpcDeclarationError::MissingAuthTokenForTokenFile,
                ));
            };
            let token_secret_form = SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            };
            Ok(PrincipalIdFormDescriptor::ALL
                .into_iter()
                .map(|principal_form| {
                    IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                        principal_form,
                        token_secret_form,
                        allows_local_presence_escalation,
                    }
                })
                .collect())
        }
    }
}

fn build_emitted_outbound_frame_forms(
    max_tier: IpcCallerAuthorityTier,
    frame_bound: IpcFrameBoundFormDescriptor,
    allowed_operations: &BTreeSet<IpcOperationIdentifier>,
) -> BTreeSet<IpcFrameEnvelopeFormDescriptor> {
    let mut forms = BTreeSet::new();
    for tier in IpcCallerAuthorityTier::ALL {
        if !max_tier.satisfies_required_tier(tier) {
            continue;
        }
        for &operation in allowed_operations {
            if tier.satisfies_required_tier(operation.required_authority_tier()) {
                forms.insert(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound,
                    authority_tier: tier,
                    requires_idempotency_key: operation.is_mutating(),
                });
            }
        }
    }
    forms
}

/// Projects admitted [`NamedPipeIpcSettings`] into a validated [`NamedPipeIpcDeclaration`] binding `IpcIdentifier::NamedPipe`, non-irreversibility, fixed Windows named-pipe security posture, and conditional inner `entropy-port` selection (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
pub fn build_named_pipe_ipc_declaration(
    deps: &BuildNamedPipeIpcDeclarationDeps,
    params: BuildNamedPipeIpcDeclarationParams,
    payload: &NamedPipeIpcSettings,
) -> NamedPipeIpcDeclarationReturn {
    let BuildNamedPipeIpcDeclarationDeps {} = deps;
    let BuildNamedPipeIpcDeclarationParams {} = params;

    let max_tier = payload.max_caller_authority_tier();
    let allows_local_presence_escalation =
        max_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;

    let accepted_frame_bounds = BTreeSet::from([payload.frame_bound()]);
    let accepted_principal_forms = build_accepted_principal_forms(
        payload.control_auth_mechanism(),
        payload.control_auth_token_bytes(),
        allows_local_presence_escalation,
    )?;

    let mut accepted_presence_nonce_forms = BTreeSet::new();
    let mut accepted_presence_receipt_forms = BTreeSet::new();
    let mut accepted_presence_single_use_forms = BTreeSet::new();
    let mut output_inheritance_rules: BTreeSet<IpcSlotInheritanceRule> =
        NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES
            .into_iter()
            .collect();

    let inner_entropy = match max_tier {
        IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
            NamedPipeInnerEntropyRequirement::NotRequired
        }
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            let Some(nonce_byte_length) = payload.presence_nonce_bytes() else {
                return Err(
                    NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
                        declared_bytes: 0,
                        min_bytes: MIN_PRESENCE_NONCE_BYTES,
                        max_bytes: MAX_PRESENCE_NONCE_BYTES,
                    },
                );
            };
            let Some(max_ttl_millis) = payload.presence_ttl_millis() else {
                return Err(NamedPipeIpcDeclarationError::IpcDeclaration(
                    IpcDeclarationError::MissingPresenceTtlForEscalation,
                ));
            };
            let selection = NamedPipeInnerEntropySelection::try_new(
                NamedPipeInnerEntropySelectionConstructorParams { nonce_byte_length },
            )?;
            for principal_form in PrincipalIdFormDescriptor::ALL {
                for &allowed_surface in payload.required_presence_surfaces() {
                    let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                        nonce_byte_length,
                        max_ttl_millis,
                        principal_form,
                        allowed_surface,
                    };
                    let single_use_form = nonce_form
                        .single_use_form_descriptor()
                        .map_err(NamedPipeIpcDeclarationError::IpcDeclaration)?;
                    accepted_presence_nonce_forms.insert(nonce_form);
                    accepted_presence_single_use_forms.insert(single_use_form);
                    accepted_presence_receipt_forms.insert(
                        IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                            principal_form,
                            confirmation_surface: allowed_surface,
                        },
                    );
                }
            }
            output_inheritance_rules.extend(NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES);
            NamedPipeInnerEntropyRequirement::Required(selection)
        }
    };

    let emitted_outbound_frame_forms = build_emitted_outbound_frame_forms(
        max_tier,
        payload.frame_bound(),
        payload.allowed_operations(),
    );

    let accepted_mutation_idempotency_scopes = if payload
        .allowed_operations()
        .iter()
        .any(|op| op.is_mutating())
    {
        ExecutionIdempotencyScopeKind::ALL
            .into_iter()
            .map(ExecutionIdempotencyScopeKind::into_scope_kind)
            .collect()
    } else {
        BTreeSet::new()
    };

    let member_declaration = IpcMemberDeclaration::try_new(IpcMemberDeclarationConstructorParams {
        member_id: NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER,
        accepted_frame_bounds,
        accepted_principal_forms,
        accepted_presence_nonce_forms,
        accepted_presence_receipt_forms,
        emitted_outbound_frame_forms,
        supported_operations: payload.allowed_operations().clone(),
        required_cross_slot_relations: IpcCrossSlotRelation::ALL.into_iter().collect(),
        output_inheritance_rules,
        countered_threats: IpcSupplyChainThreatKind::ALL.into_iter().collect(),
        performs_irreversible_effect: NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT,
        can_raise_runtime_refusal: NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL,
        refusal_can_follow_own_effect: NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT,
    })
    .map_err(NamedPipeIpcDeclarationError::IpcDeclaration)?;

    Ok(NamedPipeIpcDeclaration {
        member_declaration,
        inner_entropy,
        accepted_presence_single_use_forms,
        accepted_mutation_idempotency_scopes,
    })
}
