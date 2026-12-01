#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(test)]
mod mock;
pub(crate) mod provides;
#[cfg(test)]
mod test;

use crate::factory::provides::{
    DeriveKeyIdentifierParams, DeriveKeyIdentifierPayload, DeriveKeyIdentifierReturn,
    DeriveKeyIdentifierSuccessReturn, IChainForms, IIdentityForm, IntentCall,
    SignedIntentErrorReturn, SignedIntentParams, SignedIntentPayload, SignedIntentReturn,
    SignedIntentSuccessReturn,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, EncodingTypeName, FromFieldErrorReturn,
    FromFieldParams, FromFieldReturn, FromFieldSuccessReturn, ICanonicalField, IEncoderAdapter,
    ToFieldParams, ToFieldReturn, ToFieldSuccessReturn, TypeNameParams,
};
use interface::{
    EIP712_DOMAIN_TYPE, EIP712_PREFIX, EVM_FORMS_DECLARATION, EvmChainIdentifierForm,
    EvmChainIdentifierFormConstructorParams, EvmChainIdentifierFormTryNewReturn,
    EvmEntitlementForm, EvmEntitlementFormConstructorParams, EvmEntitlementFormTryNewReturn,
    EvmForms, EvmFormsConstructorParams, EvmFormsTryNewReturn, EvmFormsTypeNames, EvmIdentityForm,
    EvmIdentityFormConstructorParams, EvmIdentityFormTryNewReturn, EvmIntervalForm,
    EvmIntervalFormConstructorParams, EvmIntervalFormTryNewReturn, EvmKeyIdentifierForm,
    EvmKeyIdentifierFormConstructorParams, EvmKeyIdentifierFormTryNewReturn, EvmSignedIntentForm,
    EvmSignedIntentFormConstructorParams, EvmSignedIntentFormTryNewReturn,
};
use sha3::{Digest, Keccak256};

impl EvmForms {
    pub fn try_new<E: IEncoderAdapter>(
        params: EvmFormsConstructorParams<'_, E>,
    ) -> EvmFormsTryNewReturn {
        let encoder = params.encoder;
        let Ok(fixed_bytes_32) =
            encoder.type_name(TypeNameParams, CanonicalFieldKind::FixedBytes32);
        let Ok(unsigned_16) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Unsigned16);
        let Ok(unsigned_32) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Unsigned32);
        let Ok(unsigned_64) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Unsigned64);
        let Ok(text) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Text);
        let Ok(bytes) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Bytes);
        let Ok(fixed_bytes_20) =
            encoder.type_name(TypeNameParams, CanonicalFieldKind::FixedBytes20);
        let Ok(unsigned_256) = encoder.type_name(TypeNameParams, CanonicalFieldKind::Unsigned256);
        Ok(EvmForms {
            type_names: EvmFormsTypeNames {
                fixed_bytes_32: fixed_bytes_32.name,
                unsigned_16: unsigned_16.name,
                unsigned_32: unsigned_32.name,
                unsigned_64: unsigned_64.name,
                text: text.name,
                bytes: bytes.name,
                fixed_bytes_20: fixed_bytes_20.name,
                unsigned_256: unsigned_256.name,
            },
        })
    }

    fn type_name(&self, kind: CanonicalFieldKind) -> EncodingTypeName {
        match kind {
            CanonicalFieldKind::FixedBytes32 => self.type_names.fixed_bytes_32,
            CanonicalFieldKind::Unsigned16 => self.type_names.unsigned_16,
            CanonicalFieldKind::Unsigned32 => self.type_names.unsigned_32,
            CanonicalFieldKind::Unsigned64 => self.type_names.unsigned_64,
            CanonicalFieldKind::Text => self.type_names.text,
            CanonicalFieldKind::Bytes => self.type_names.bytes,
            CanonicalFieldKind::FixedBytes20 => self.type_names.fixed_bytes_20,
            CanonicalFieldKind::Unsigned256 => self.type_names.unsigned_256,
        }
    }

    fn is_identifier(name: &str) -> bool {
        let mut characters = name.chars();
        let Some(first) = characters.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() && first != '_' {
            return false;
        }
        characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
    }

    fn kind_of(value: &CanonicalFieldValue) -> CanonicalFieldKind {
        match value {
            CanonicalFieldValue::FixedBytes32(_) => CanonicalFieldKind::FixedBytes32,
            CanonicalFieldValue::Unsigned16(_) => CanonicalFieldKind::Unsigned16,
            CanonicalFieldValue::Unsigned32(_) => CanonicalFieldKind::Unsigned32,
            CanonicalFieldValue::Unsigned64(_) => CanonicalFieldKind::Unsigned64,
            CanonicalFieldValue::Text(_) => CanonicalFieldKind::Text,
            CanonicalFieldValue::Bytes(_) => CanonicalFieldKind::Bytes,
            CanonicalFieldValue::FixedBytes20(_) => CanonicalFieldKind::FixedBytes20,
            CanonicalFieldValue::Unsigned256(_) => CanonicalFieldKind::Unsigned256,
        }
    }

    fn word(value: &CanonicalFieldValue) -> [u8; 32] {
        match value {
            CanonicalFieldValue::FixedBytes32(bytes) | CanonicalFieldValue::Unsigned256(bytes) => {
                *bytes
            }
            CanonicalFieldValue::Unsigned16(value) => {
                let mut word = [0u8; 32];
                word[30..].copy_from_slice(&value.to_be_bytes());
                word
            }
            CanonicalFieldValue::Unsigned32(value) => {
                let mut word = [0u8; 32];
                word[28..].copy_from_slice(&value.to_be_bytes());
                word
            }
            CanonicalFieldValue::Unsigned64(value) => {
                let mut word = [0u8; 32];
                word[24..].copy_from_slice(&value.to_be_bytes());
                word
            }
            CanonicalFieldValue::Text(text) => {
                let mut word = [0u8; 32];
                word.copy_from_slice(&Keccak256::digest(text.as_bytes()));
                word
            }
            CanonicalFieldValue::Bytes(bytes) => {
                let mut word = [0u8; 32];
                word.copy_from_slice(&Keccak256::digest(bytes));
                word
            }
            CanonicalFieldValue::FixedBytes20(bytes) => {
                let mut word = [0u8; 32];
                word[..20].copy_from_slice(bytes);
                word
            }
        }
    }

    fn intent_type_string(&self, operation: &str) -> String {
        let names = EVM_FORMS_DECLARATION.intent_member_names;
        let members = [
            (
                self.type_name(CanonicalFieldKind::FixedBytes20).name(),
                names.identity,
            ),
            (
                self.type_name(EVM_FORMS_DECLARATION.nonce_kind).name(),
                names.nonce,
            ),
            (
                self.type_name(EVM_FORMS_DECLARATION.expiry_kind).name(),
                names.expiry,
            ),
            (operation, names.call),
        ];
        let joined = members
            .iter()
            .map(|(ty, name)| format!("{ty} {name}"))
            .collect::<Vec<_>>()
            .join(",");
        format!("{}({joined})", EVM_FORMS_DECLARATION.intent_struct_name)
    }

    fn call_type_string(&self, call: &IntentCall) -> String {
        let joined = call
            .fields
            .iter()
            .map(|field| {
                format!(
                    "{} {}",
                    self.type_name(Self::kind_of(&field.value)).name(),
                    field.name
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("{}({joined})", call.operation)
    }
}

impl IChainForms for EvmForms {
    type Identity = EvmIdentityForm;
    type Entitlement = EvmEntitlementForm;
    type Interval = EvmIntervalForm;
    type ChainIdentifier = EvmChainIdentifierForm;
    type SignedIntent = EvmSignedIntentForm;

    fn signed_intent(
        &self,
        _params: SignedIntentParams,
        payload: SignedIntentPayload<'_, Self>,
    ) -> SignedIntentReturn<Self::SignedIntent> {
        if !Self::is_identifier(&payload.call.operation) {
            return Err(SignedIntentErrorReturn::OperationNotIdentifier {
                operation: payload.call.operation.clone(),
            });
        }
        if payload.call.operation == EVM_FORMS_DECLARATION.intent_struct_name {
            return Err(SignedIntentErrorReturn::OperationIsStructName {
                operation: payload.call.operation.clone(),
            });
        }
        for (index, field) in payload.call.fields.iter().enumerate() {
            if !Self::is_identifier(&field.name) {
                return Err(SignedIntentErrorReturn::FieldNotIdentifier {
                    name: field.name.clone(),
                });
            }
            if payload.call.fields[..index]
                .iter()
                .any(|earlier| earlier.name == field.name)
            {
                return Err(SignedIntentErrorReturn::FieldRepeated {
                    name: field.name.clone(),
                });
            }
        }
        let nonce_kind = Self::kind_of(&payload.nonce);
        if nonce_kind != EVM_FORMS_DECLARATION.nonce_kind {
            return Err(SignedIntentErrorReturn::NonceKind {
                expected: EVM_FORMS_DECLARATION.nonce_kind,
                actual: nonce_kind,
            });
        }
        let expiry_kind = Self::kind_of(&payload.expiry);
        if expiry_kind != EVM_FORMS_DECLARATION.expiry_kind {
            return Err(SignedIntentErrorReturn::ExpiryKind {
                expected: EVM_FORMS_DECLARATION.expiry_kind,
                actual: expiry_kind,
            });
        }

        let intent_type = self.intent_type_string(&payload.call.operation);
        let call_type = self.call_type_string(payload.call);
        let mut intent_type_preimage = intent_type.into_bytes();
        intent_type_preimage.extend_from_slice(call_type.as_bytes());
        let mut intent_type_digest = [0u8; 32];
        intent_type_digest.copy_from_slice(&Keccak256::digest(intent_type_preimage));
        let mut call_type_digest = [0u8; 32];
        call_type_digest.copy_from_slice(&Keccak256::digest(call_type));

        let mut call_preimage = Vec::from(call_type_digest);
        for field in &payload.call.fields {
            call_preimage.extend_from_slice(&Self::word(&field.value));
        }
        let mut call_hash = [0u8; 32];
        call_hash.copy_from_slice(&Keccak256::digest(call_preimage));

        let Ok(chain_field) = EvmChainIdentifierForm::to_field(ToFieldParams, payload.chain);
        let Ok(contract_field) = EvmIdentityForm::to_field(ToFieldParams, payload.contract);
        let Ok(identity_field) = EvmIdentityForm::to_field(ToFieldParams, payload.identity);

        let mut intent_preimage = Vec::from(intent_type_digest);
        intent_preimage.extend_from_slice(&Self::word(&identity_field.field));
        intent_preimage.extend_from_slice(&Self::word(&payload.nonce));
        intent_preimage.extend_from_slice(&Self::word(&payload.expiry));
        intent_preimage.extend_from_slice(&call_hash);
        let mut intent_hash = [0u8; 32];
        intent_hash.copy_from_slice(&Keccak256::digest(intent_preimage));

        let mut domain_type_digest = [0u8; 32];
        domain_type_digest.copy_from_slice(&Keccak256::digest(EIP712_DOMAIN_TYPE));
        let mut domain_name_digest = [0u8; 32];
        domain_name_digest
            .copy_from_slice(&Keccak256::digest(EVM_FORMS_DECLARATION.intent_domain_name));
        let mut domain_version_digest = [0u8; 32];
        domain_version_digest.copy_from_slice(&Keccak256::digest(
            EVM_FORMS_DECLARATION.intent_domain_version,
        ));
        let mut contract_word = [0u8; 32];
        contract_word[12..].copy_from_slice(&Self::word(&contract_field.field)[..20]);

        let mut domain_preimage = Vec::from(domain_type_digest);
        domain_preimage.extend_from_slice(&domain_name_digest);
        domain_preimage.extend_from_slice(&domain_version_digest);
        domain_preimage.extend_from_slice(&Self::word(&chain_field.field));
        domain_preimage.extend_from_slice(&contract_word);
        let mut domain_separator = [0u8; 32];
        domain_separator.copy_from_slice(&Keccak256::digest(domain_preimage));

        let mut output_preimage = Vec::from(EIP712_PREFIX);
        output_preimage.extend_from_slice(&domain_separator);
        output_preimage.extend_from_slice(&intent_hash);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&Keccak256::digest(output_preimage));
        let Ok(signed_intent) =
            EvmSignedIntentForm::try_new(EvmSignedIntentFormConstructorParams { bytes });
        Ok(SignedIntentSuccessReturn { signed_intent })
    }
}

impl EvmIdentityForm {
    pub fn try_new(params: EvmIdentityFormConstructorParams) -> EvmIdentityFormTryNewReturn {
        Ok(EvmIdentityForm {
            bytes: params.bytes,
        })
    }
}

impl ICanonicalField for EvmIdentityForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes20;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::FixedBytes20(payload.bytes),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::FixedBytes20(bytes) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes20,
            });
        };
        let Ok(value) = EvmIdentityForm::try_new(EvmIdentityFormConstructorParams { bytes });
        Ok(FromFieldSuccessReturn { value })
    }
}

impl IIdentityForm for EvmIdentityForm {
    type KeyIdentifier = EvmKeyIdentifierForm;

    fn derive_key_identifier(
        _params: DeriveKeyIdentifierParams,
        payload: DeriveKeyIdentifierPayload<'_>,
    ) -> DeriveKeyIdentifierReturn<Self::KeyIdentifier> {
        let mut hasher = Keccak256::new();
        hasher.update(EVM_FORMS_DECLARATION.key_identifier_domain_tag);
        hasher.update([payload.scheme.wire_code()]);
        hasher.update(payload.key);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&hasher.finalize());
        let Ok(key_identifier) =
            EvmKeyIdentifierForm::try_new(EvmKeyIdentifierFormConstructorParams { bytes });
        Ok(DeriveKeyIdentifierSuccessReturn { key_identifier })
    }
}

impl EvmEntitlementForm {
    pub fn try_new(params: EvmEntitlementFormConstructorParams) -> EvmEntitlementFormTryNewReturn {
        Ok(EvmEntitlementForm {
            bytes: params.bytes,
        })
    }
}

impl ICanonicalField for EvmEntitlementForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned256;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::Unsigned256(payload.bytes),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::Unsigned256(bytes) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            });
        };
        let Ok(value) = EvmEntitlementForm::try_new(EvmEntitlementFormConstructorParams { bytes });
        Ok(FromFieldSuccessReturn { value })
    }
}

impl EvmIntervalForm {
    pub fn try_new(params: EvmIntervalFormConstructorParams) -> EvmIntervalFormTryNewReturn {
        Ok(EvmIntervalForm {
            value: params.value,
        })
    }
}

impl ICanonicalField for EvmIntervalForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned64;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::Unsigned64(payload.value),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::Unsigned64(value) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned64,
            });
        };
        let Ok(value) = EvmIntervalForm::try_new(EvmIntervalFormConstructorParams { value });
        Ok(FromFieldSuccessReturn { value })
    }
}

impl EvmChainIdentifierForm {
    pub fn try_new(
        params: EvmChainIdentifierFormConstructorParams,
    ) -> EvmChainIdentifierFormTryNewReturn {
        Ok(EvmChainIdentifierForm {
            bytes: params.bytes,
        })
    }
}

impl ICanonicalField for EvmChainIdentifierForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned256;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::Unsigned256(payload.bytes),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::Unsigned256(bytes) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            });
        };
        let Ok(value) =
            EvmChainIdentifierForm::try_new(EvmChainIdentifierFormConstructorParams { bytes });
        Ok(FromFieldSuccessReturn { value })
    }
}

impl EvmKeyIdentifierForm {
    pub fn try_new(
        params: EvmKeyIdentifierFormConstructorParams,
    ) -> EvmKeyIdentifierFormTryNewReturn {
        Ok(EvmKeyIdentifierForm {
            bytes: params.bytes,
        })
    }
}

impl ICanonicalField for EvmKeyIdentifierForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes32;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::FixedBytes32(payload.bytes),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::FixedBytes32(bytes) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes32,
            });
        };
        let Ok(value) =
            EvmKeyIdentifierForm::try_new(EvmKeyIdentifierFormConstructorParams { bytes });
        Ok(FromFieldSuccessReturn { value })
    }
}

impl EvmSignedIntentForm {
    pub fn try_new(
        params: EvmSignedIntentFormConstructorParams,
    ) -> EvmSignedIntentFormTryNewReturn {
        Ok(EvmSignedIntentForm {
            bytes: params.bytes,
        })
    }
}

impl ICanonicalField for EvmSignedIntentForm {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes32;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(ToFieldSuccessReturn {
            field: CanonicalFieldValue::FixedBytes32(payload.bytes),
        })
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        let CanonicalFieldValue::FixedBytes32(bytes) = payload else {
            return Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes32,
            });
        };
        let Ok(value) =
            EvmSignedIntentForm::try_new(EvmSignedIntentFormConstructorParams { bytes });
        Ok(FromFieldSuccessReturn { value })
    }
}
