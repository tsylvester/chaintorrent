//! Fallible Stage-1 `Base` EVM delivery transcript, recipient PoP transcript, and intent signer-authority resolvers on [`EvmChainFormsDeclaration`] for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use protocol_products::delivery_statements::DeliveryStatementVersion;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;

use super::interface::{
    EvmChainFormsDeclaration, EvmChainFormsDeclarationError, EvmDeliveryTranscriptFamily,
    EvmDeliveryTranscriptResolveParams, EvmDeliveryTranscriptResolveReturn,
    EvmIntentSignerAdmissionReturn, EvmIntentSignerCheckParams, EvmPopTranscriptFamily,
    EvmPopTranscriptResolveParams, EvmPopTranscriptResolveReturn,
};

impl EvmChainFormsDeclaration {
    /// Resolves a `(DeliveryStatementFormDescriptor, DeliveryPurpose)` pair to its Stage-1 `Base` EVM [`EvmDeliveryTranscriptFamily`], refusing disallowed purposes ahead of selection (`CR-09`, `BS33`, `S32`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-09@v2, BS33, S32, BRANCH-DELIVERY-TRANSCRIPT-PURPOSE-REFUSED, BRANCH-DELIVERY-TRANSCRIPT-CHAINED-SCHNORR, BRANCH-DELIVERY-TRANSCRIPT-UNCHAINED-LNP22, BRANCH-DELIVERY-TRANSCRIPT-ALTERNATIVE-D-CONJUNCTIVE
    /// // Contract: resolve_delivery_transcript_family refuses Grant on AlternativeD forms and maps admitted pairs to ChainedSchnorr, UnchainedLnp22, or AlternativeDConjunctive.
    /// // Arrange: EvmChainFormsDeclaration and four (statement_form, purpose) inputs covering refusal and all three admitted families.
    /// // Act: call resolve_delivery_transcript_family on each input.
    /// // Assert: Grant on AlternativeD fails with PurposeDisallowedForStatementForm, while admitted forms resolve to ChainedSchnorr, UnchainedLnp22, and AlternativeDConjunctive.
    /// use concrete_chain_forms_evm::declaration::{
    ///     EvmChainFormsDeclaration, EvmChainFormsDeclarationConstructorParams,
    ///     EvmChainFormsDeclarationError, EvmDeliveryTranscriptFamily,
    ///     EvmDeliveryTranscriptResolveParams,
    /// };
    /// use concrete_chain_forms_evm::settings::{
    ///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
    /// };
    /// use protocol_products::delivery_statements::{
    ///     DeliveryPurpose, DeliveryStatementFormDescriptor,
    /// };
    ///
    /// // Arrange
    /// let declaration = EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
    ///     settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
    /// });
    ///
    /// // Act
    /// let refused = declaration.resolve_delivery_transcript_family(
    ///     EvmDeliveryTranscriptResolveParams {
    ///         statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
    ///         purpose: DeliveryPurpose::Grant,
    ///     },
    /// );
    /// let schnorr = declaration.resolve_delivery_transcript_family(
    ///     EvmDeliveryTranscriptResolveParams {
    ///         statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
    ///         purpose: DeliveryPurpose::Mint,
    ///     },
    /// )?;
    /// let lnp22 = declaration.resolve_delivery_transcript_family(
    ///     EvmDeliveryTranscriptResolveParams {
    ///         statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
    ///         purpose: DeliveryPurpose::Grant,
    ///     },
    /// )?;
    /// let alt_d = declaration.resolve_delivery_transcript_family(
    ///     EvmDeliveryTranscriptResolveParams {
    ///         statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
    ///         purpose: DeliveryPurpose::Mint,
    ///     },
    /// )?;
    ///
    /// // Assert
    /// assert_eq!(
    ///     refused,
    ///     Err(
    ///         EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm {
    ///             statement_form:
    ///                 DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
    ///             purpose: DeliveryPurpose::Grant,
    ///         }
    ///     ),
    /// );
    /// assert_eq!(schnorr, EvmDeliveryTranscriptFamily::ChainedSchnorr);
    /// assert_eq!(lnp22, EvmDeliveryTranscriptFamily::UnchainedLnp22);
    /// assert_eq!(alt_d, EvmDeliveryTranscriptFamily::AlternativeDConjunctive);
    /// # Ok::<(), EvmChainFormsDeclarationError>(())
    /// ```
    pub fn resolve_delivery_transcript_family(
        &self,
        params: EvmDeliveryTranscriptResolveParams,
    ) -> EvmDeliveryTranscriptResolveReturn {
        if !params.statement_form.admits_purpose(params.purpose) {
            return Err(
                EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                    statement_form: params.statement_form,
                    purpose: params.purpose,
                },
            );
        }
        match params.statement_form.statement_version() {
            DeliveryStatementVersion::ChainedSchnorr => {
                Ok(EvmDeliveryTranscriptFamily::ChainedSchnorr)
            }
            DeliveryStatementVersion::UnchainedLnp22 => {
                Ok(EvmDeliveryTranscriptFamily::UnchainedLnp22)
            }
            DeliveryStatementVersion::AlternativeDConjunctive => {
                Ok(EvmDeliveryTranscriptFamily::AlternativeDConjunctive)
            }
        }
    }

    /// Resolves a [`PopStatementFormDescriptor`] to its Stage-1 `Base` EVM [`EvmPopTranscriptFamily`], refusing off-chain `Q17g` pairwise PoPs (`CR-09`, `BS33`, `S32`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-09@v2, BS33, S32, BRANCH-POP-TRANSCRIPT-PAIRWISE-REFUSED, BRANCH-POP-TRANSCRIPT-CLASSICAL-SCHNORR, BRANCH-POP-TRANSCRIPT-MLWE-T1-SHORT-KEY, BRANCH-POP-TRANSCRIPT-ALTERNATIVE-D-DUAL
    /// // Contract: resolve_pop_transcript_family refuses off-chain Q17g pairwise PoPs and maps Schnorr, Module-LWE T1, and Alternative D PoPs to ClassicalSchnorr, MlweT1ShortKey, and AlternativeDDual.
    /// // Arrange: EvmChainFormsDeclaration and one PopStatementFormDescriptor per branch.
    /// // Act: invoke resolve_pop_transcript_family on each descriptor.
    /// // Assert: pairwise device binding returns PairwisePopDisallowedOnChain and the three on-chain recipient PoPs resolve to ClassicalSchnorr, MlweT1ShortKey, and AlternativeDDual.
    /// use concrete_chain_forms_evm::declaration::{
    ///     EvmChainFormsDeclaration, EvmChainFormsDeclarationConstructorParams,
    ///     EvmChainFormsDeclarationError, EvmPopTranscriptFamily, EvmPopTranscriptResolveParams,
    /// };
    /// use concrete_chain_forms_evm::settings::{
    ///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
    /// };
    /// use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
    ///
    /// // Arrange
    /// let declaration = EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
    ///     settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
    /// });
    ///
    /// // Act
    /// let pairwise = declaration.resolve_pop_transcript_family(EvmPopTranscriptResolveParams {
    ///     pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
    /// });
    /// let classical = declaration.resolve_pop_transcript_family(EvmPopTranscriptResolveParams {
    ///     pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
    /// })?;
    /// let mlwe = declaration.resolve_pop_transcript_family(EvmPopTranscriptResolveParams {
    ///     pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    /// })?;
    /// let alt_d = declaration.resolve_pop_transcript_family(EvmPopTranscriptResolveParams {
    ///     pop_form: PopStatementFormDescriptor::AlternativeDDualPop,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(
    ///     pairwise,
    ///     Err(EvmChainFormsDeclarationError::PairwisePopDisallowedOnChain {
    ///         pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
    ///     }),
    /// );
    /// assert_eq!(classical, EvmPopTranscriptFamily::ClassicalSchnorr);
    /// assert_eq!(mlwe, EvmPopTranscriptFamily::MlweT1ShortKey);
    /// assert_eq!(alt_d, EvmPopTranscriptFamily::AlternativeDDual);
    /// # Ok::<(), EvmChainFormsDeclarationError>(())
    /// ```
    pub fn resolve_pop_transcript_family(
        &self,
        params: EvmPopTranscriptResolveParams,
    ) -> EvmPopTranscriptResolveReturn {
        match params.pop_form {
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
            | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => Err(
                EvmChainFormsDeclarationError::PairwisePopDisallowedOnChain {
                    pop_form: params.pop_form,
                },
            ),
            PopStatementFormDescriptor::SchnorrBls12_381Pop
            | PopStatementFormDescriptor::SchnorrBn254Pop => {
                Ok(EvmPopTranscriptFamily::ClassicalSchnorr)
            }
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
            | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
                Ok(EvmPopTranscriptFamily::MlweT1ShortKey)
            }
            PopStatementFormDescriptor::AlternativeDDualPop => {
                Ok(EvmPopTranscriptFamily::AlternativeDDual)
            }
        }
    }

    /// Classifies and admits a `(SignatureSchemeId, IntentActionKind)` pair on Stage-1 `Base` EVM, restricting `RotatePqKeyCommitment` strictly to [`protocol_products::key_commitment::SignatureSchemeId::MlDsa87`] (`LC-13`, `X33`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-13, X33, BRANCH-INTENT-SIGNER-ROTATION-ML-DSA-87-ADMITTED, BRANCH-INTENT-SIGNER-ROTATION-NON-ML-DSA-87-REFUSED, BRANCH-INTENT-SIGNER-DEVICE-REGISTRY-ADMITTED
    /// // Contract: admit_intent_signer_scheme admits MlDsa87 alone for RotatePqKeyCommitment, refuses Secp256k1 on RotatePqKeyCommitment, and admits Secp256k1 on non-rotation DeviceRegistryAccount intents.
    /// // Arrange: EvmChainFormsDeclaration and three (scheme_id, action_kind) checks.
    /// // Act: invoke admit_intent_signer_scheme on (MlDsa87, RotatePqKeyCommitment), (Secp256k1, RotatePqKeyCommitment), and (Secp256k1, Lock).
    /// // Assert: MlDsa87 rotation returns Ok(PostQuantumRotationAnchor), Secp256k1 rotation returns Err(IntentSignerSchemeRefused), and Secp256k1 Lock returns Ok(DeviceRegistryAccount).
    /// use concrete_chain_forms_evm::declaration::{
    ///     EvmChainFormsDeclaration, EvmChainFormsDeclarationConstructorParams,
    ///     EvmChainFormsDeclarationError, EvmIntentSignerAuthorityClass, EvmIntentSignerCheckParams,
    /// };
    /// use concrete_chain_forms_evm::settings::{
    ///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
    /// };
    /// use protocol_products::intent_and_voucher_forms::IntentActionKind;
    /// use protocol_products::key_commitment::SignatureSchemeId;
    ///
    /// // Arrange
    /// let declaration = EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
    ///     settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
    /// });
    ///
    /// // Act
    /// let rotation_ok = declaration.admit_intent_signer_scheme(EvmIntentSignerCheckParams {
    ///     scheme_id: SignatureSchemeId::MlDsa87,
    ///     action_kind: IntentActionKind::RotatePqKeyCommitment,
    /// })?;
    /// let rotation_refused = declaration.admit_intent_signer_scheme(EvmIntentSignerCheckParams {
    ///     scheme_id: SignatureSchemeId::Secp256k1,
    ///     action_kind: IntentActionKind::RotatePqKeyCommitment,
    /// });
    /// let device_ok = declaration.admit_intent_signer_scheme(EvmIntentSignerCheckParams {
    ///     scheme_id: SignatureSchemeId::Secp256k1,
    ///     action_kind: IntentActionKind::Lock,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(rotation_ok, EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor);
    /// assert_eq!(
    ///     rotation_refused,
    ///     Err(EvmChainFormsDeclarationError::IntentSignerSchemeRefused {
    ///         scheme_id: SignatureSchemeId::Secp256k1,
    ///         action_kind: IntentActionKind::RotatePqKeyCommitment,
    ///     }),
    /// );
    /// assert_eq!(device_ok, EvmIntentSignerAuthorityClass::DeviceRegistryAccount);
    /// # Ok::<(), EvmChainFormsDeclarationError>(())
    /// ```
    pub fn admit_intent_signer_scheme(
        &self,
        params: EvmIntentSignerCheckParams,
    ) -> EvmIntentSignerAdmissionReturn {
        let authority_class = self.intent_signer_authority_class(params.action_kind);
        if self.admits_intent_signer_scheme(params.scheme_id, params.action_kind) {
            Ok(authority_class)
        } else {
            Err(EvmChainFormsDeclarationError::IntentSignerSchemeRefused {
                scheme_id: params.scheme_id,
                action_kind: params.action_kind,
            })
        }
    }
}
