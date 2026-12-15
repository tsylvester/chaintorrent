//! Vendor-free RFC 8785 JCS canonical UTF-8 JSON parser and `W3C CID v1.0` / `RFC 9964` `AKP` / `Multikey` / `ChainTorrentModuleLweEnvelopeKey2026` profile claim validator (`IW-03`, `S42`, `XA-01`).

use std::cmp::Ordering;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, InternalAdmissionReturn,
    InternalUnitReturn, MAX_DID_DOCUMENT_JCS_BYTES, MIN_DID_DOCUMENT_JCS_BYTES, SignatureSchemeId,
};
use super::interface_error::KeyCommitmentError;

const MAX_JCS_NESTING_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct JcsMember {
    key: String,
    value: JcsValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JcsValue {
    Null,
    Bool(bool),
    Number,
    Str(String),
    Array(Vec<JcsValue>),
    Object(Vec<JcsMember>),
}

struct JcsCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    brace_depth: usize,
    total_len: usize,
}

impl<'a> JcsCursor<'a> {
    fn non_canonical(&self) -> KeyCommitmentError {
        KeyCommitmentError::NonCanonicalDidDocumentJcs {
            byte_length: self.total_len,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance_one(&mut self) -> InternalUnitReturn {
        self.pos = self
            .pos
            .checked_add(1)
            .ok_or_else(|| self.non_canonical())?;
        Ok(())
    }

    fn enter_container(&mut self) -> InternalUnitReturn {
        let next_depth = self
            .brace_depth
            .checked_add(1)
            .ok_or_else(|| self.non_canonical())?;
        if next_depth > MAX_JCS_NESTING_DEPTH {
            return Err(self.non_canonical());
        }
        self.brace_depth = next_depth;
        Ok(())
    }

    fn exit_container(&mut self) -> InternalUnitReturn {
        self.brace_depth = self
            .brace_depth
            .checked_sub(1)
            .ok_or_else(|| self.non_canonical())?;
        Ok(())
    }

    fn next_byte(&mut self) -> InternalAdmissionReturn<u8> {
        let Some(byte) = self.bytes.get(self.pos).copied() else {
            return Err(self.non_canonical());
        };
        self.advance_one()?;
        Ok(byte)
    }

    fn expect_literal(&mut self, literal: &[u8]) -> InternalUnitReturn {
        for expected in literal {
            let actual = self.next_byte()?;
            if actual != *expected {
                return Err(self.non_canonical());
            }
        }
        Ok(())
    }

    fn parse_string(&mut self) -> InternalAdmissionReturn<String> {
        let open = self.next_byte()?;
        if open != b'"' {
            return Err(self.non_canonical());
        }
        let mut out = String::new();
        let rest_start = self.pos;
        let Ok(rest_str) = std::str::from_utf8(&self.bytes[rest_start..]) else {
            return Err(self.non_canonical());
        };
        let mut chars = rest_str.char_indices();
        while let Some((offset, ch)) = chars.next() {
            if ch == '"' {
                self.pos = rest_start
                    .checked_add(offset)
                    .and_then(|n| n.checked_add(1))
                    .ok_or_else(|| self.non_canonical())?;
                return Ok(out);
            }
            if ch == '\\' {
                let Some((_, esc)) = chars.next() else {
                    return Err(self.non_canonical());
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut code_unit: u16 = 0;
                        for _ in 0..4 {
                            let Some((_, hex_ch)) = chars.next() else {
                                return Err(self.non_canonical());
                            };
                            let nibble: u16 = match hex_ch {
                                '0'..='9' => {
                                    let raw = u8::try_from(hex_ch)
                                        .map_err(|_| self.non_canonical())?
                                        .checked_sub(b'0')
                                        .ok_or_else(|| self.non_canonical())?;
                                    u16::from(raw)
                                }
                                'a'..='f' => {
                                    let raw = u8::try_from(hex_ch)
                                        .map_err(|_| self.non_canonical())?
                                        .checked_sub(b'a')
                                        .and_then(|n| n.checked_add(10))
                                        .ok_or_else(|| self.non_canonical())?;
                                    u16::from(raw)
                                }
                                _ => return Err(self.non_canonical()),
                            };
                            code_unit = (code_unit << 4) | nibble;
                        }
                        let Some(decoded) = char::from_u32(u32::from(code_unit)) else {
                            return Err(self.non_canonical());
                        };
                        out.push(decoded);
                    }
                    _ => return Err(self.non_canonical()),
                }
            } else {
                if u32::from(ch) < 0x20 {
                    return Err(self.non_canonical());
                }
                out.push(ch);
            }
        }
        Err(self.non_canonical())
    }

    fn parse_number(&mut self) -> InternalAdmissionReturn<JcsValue> {
        if self.peek() == Some(b'-') {
            self.advance_one()?;
        }
        match self.next_byte()? {
            b'0' => {
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.non_canonical());
                }
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.advance_one()?;
                }
            }
            _ => return Err(self.non_canonical()),
        }
        if self.peek() == Some(b'.') {
            self.advance_one()?;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.non_canonical());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.advance_one()?;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.advance_one()?;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance_one()?;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.non_canonical());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.advance_one()?;
            }
        }
        Ok(JcsValue::Number)
    }

    fn parse_value(&mut self) -> InternalAdmissionReturn<JcsValue> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(JcsValue::Str(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JcsValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JcsValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JcsValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) | None => Err(self.non_canonical()),
        }
    }

    fn parse_array(&mut self) -> InternalAdmissionReturn<JcsValue> {
        if self.next_byte()? != b'[' {
            return Err(self.non_canonical());
        }
        self.enter_container()?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.advance_one()?;
            self.exit_container()?;
            return Ok(JcsValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.next_byte()? {
                b',' => {}
                b']' => {
                    self.exit_container()?;
                    return Ok(JcsValue::Array(items));
                }
                _ => return Err(self.non_canonical()),
            }
        }
    }

    fn parse_object(&mut self) -> InternalAdmissionReturn<JcsValue> {
        if self.next_byte()? != b'{' {
            return Err(self.non_canonical());
        }
        self.enter_container()?;
        let mut members: Vec<JcsMember> = Vec::new();
        if self.peek() == Some(b'}') {
            self.advance_one()?;
            self.exit_container()?;
            return Ok(JcsValue::Object(members));
        }
        loop {
            let key = self.parse_string()?;
            if let Some(prev) = members.last()
                && prev.key.encode_utf16().cmp(key.encode_utf16()) != Ordering::Less
            {
                return Err(self.non_canonical());
            }
            if self.next_byte()? != b':' {
                return Err(self.non_canonical());
            }
            let value = self.parse_value()?;
            members.push(JcsMember { key, value });
            match self.next_byte()? {
                b',' => {}
                b'}' => {
                    self.exit_container()?;
                    return Ok(JcsValue::Object(members));
                }
                _ => return Err(self.non_canonical()),
            }
        }
    }
}

fn object_field<'a>(members: &'a [JcsMember], key: &str) -> Option<&'a JcsValue> {
    members
        .iter()
        .find(|member| member.key == key)
        .map(|member| &member.value)
}

fn object_str_field<'a>(members: &'a [JcsMember], key: &str) -> Option<&'a str> {
    match object_field(members, key) {
        Some(JcsValue::Str(value)) => Some(value.as_str()),
        Some(
            JcsValue::Null
            | JcsValue::Bool(_)
            | JcsValue::Number
            | JcsValue::Array(_)
            | JcsValue::Object(_),
        )
        | None => None,
    }
}

fn contains_private_key(value: &JcsValue) -> bool {
    match value {
        JcsValue::Object(members) => members
            .iter()
            .any(|member| member.key == "priv" || contains_private_key(&member.value)),
        JcsValue::Array(items) => items.iter().any(contains_private_key),
        JcsValue::Null | JcsValue::Bool(_) | JcsValue::Number | JcsValue::Str(_) => false,
    }
}

fn mixes_representations(
    form_descriptor: DidDocumentAnchorFormDescriptor,
    value: &JcsValue,
) -> bool {
    match value {
        JcsValue::Object(members) => {
            let has_jwk = object_field(members, "publicKeyJwk").is_some();
            let has_multibase = object_field(members, "publicKeyMultibase").is_some();
            let type_str = object_str_field(members, "type");
            let local_mix = (has_jwk && has_multibase)
                || (type_str == Some("JsonWebKey") && has_multibase)
                || (type_str == Some("Multikey") && has_jwk)
                || (form_descriptor == DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
                    && has_jwk);
            local_mix
                || members
                    .iter()
                    .any(|member| mixes_representations(form_descriptor, &member.value))
        }
        JcsValue::Array(items) => items
            .iter()
            .any(|item| mixes_representations(form_descriptor, item)),
        JcsValue::Null | JcsValue::Bool(_) | JcsValue::Number | JcsValue::Str(_) => false,
    }
}

fn is_valid_context_claim(value: &JcsValue) -> bool {
    match value {
        JcsValue::Str(s) => !s.is_empty(),
        JcsValue::Array(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|item| matches!(item, JcsValue::Str(s) if !s.is_empty()))
        }
        JcsValue::Null | JcsValue::Bool(_) | JcsValue::Number | JcsValue::Object(_) => false,
    }
}

fn is_non_empty_array(value: Option<&JcsValue>) -> bool {
    matches!(value, Some(JcsValue::Array(items)) if !items.is_empty())
}

fn collect_objects<'a>(value: &'a JcsValue, out: &mut Vec<&'a [JcsMember]>) {
    match value {
        JcsValue::Object(members) => {
            out.push(members.as_slice());
            for member in members {
                collect_objects(&member.value, out);
            }
        }
        JcsValue::Array(items) => {
            for item in items {
                collect_objects(item, out);
            }
        }
        JcsValue::Null | JcsValue::Bool(_) | JcsValue::Number | JcsValue::Str(_) => {}
    }
}

fn matches_auth_method(
    form_descriptor: DidDocumentAnchorFormDescriptor,
    authentication_scheme: SignatureSchemeId,
    members: &[JcsMember],
) -> bool {
    match form_descriptor {
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest => true,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
            if object_str_field(members, "type") != Some("JsonWebKey") {
                return false;
            }
            let Some(JcsValue::Object(jwk)) = object_field(members, "publicKeyJwk") else {
                return false;
            };
            let expected_alg = match authentication_scheme {
                SignatureSchemeId::MlDsa65 => "ML-DSA-65",
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => "ML-DSA-87",
            };
            object_str_field(jwk, "kty") == Some("AKP")
                && object_str_field(jwk, "alg") == Some(expected_alg)
                && object_str_field(jwk, "pub").is_some_and(|pub_val| !pub_val.is_empty())
        }
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
            object_str_field(members, "type") == Some("Multikey")
                && object_str_field(members, "publicKeyMultibase").is_some_and(|mb| !mb.is_empty())
        }
    }
}

pub(super) fn validate_did_document_jcs(
    form_descriptor: DidDocumentAnchorFormDescriptor,
    authentication_scheme: SignatureSchemeId,
    key_agreement_suite: DidKeyAgreementSuiteIdentifier,
    jcs: &str,
) -> InternalUnitReturn {
    let byte_length = jcs.len();
    if !(MIN_DID_DOCUMENT_JCS_BYTES..=MAX_DID_DOCUMENT_JCS_BYTES).contains(&byte_length) {
        return Err(KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length });
    }
    let mut cursor = JcsCursor {
        bytes: jcs.as_bytes(),
        pos: 0,
        brace_depth: 0,
        total_len: byte_length,
    };
    if cursor.peek() != Some(b'{') {
        return Err(KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length });
    }
    let root_value = cursor.parse_object()?;
    if cursor.pos != byte_length || cursor.brace_depth != 0 {
        return Err(KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length });
    }
    if contains_private_key(&root_value) {
        return Err(KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial);
    }
    if mixes_representations(form_descriptor, &root_value) {
        return Err(KeyCommitmentError::DidVerificationMethodMixesRepresentations);
    }
    let JcsValue::Object(root_members) = &root_value else {
        return Err(KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length });
    };
    let has_context = object_field(root_members, "@context").is_some_and(is_valid_context_claim);
    let has_did_id = object_str_field(root_members, "id")
        .is_some_and(|did| did.starts_with("did:") && did.len() > 4);
    let has_auth_rel = is_non_empty_array(object_field(root_members, "authentication"));
    let has_ka_rel = is_non_empty_array(object_field(root_members, "keyAgreement"));
    if !has_context || !has_did_id || !has_auth_rel || !has_ka_rel {
        return Err(KeyCommitmentError::DidDocumentMissingRequiredProfileClaims);
    }

    let mut method_objects: Vec<&[JcsMember]> = Vec::new();
    for key in ["verificationMethod", "authentication", "keyAgreement"] {
        if let Some(section) = object_field(root_members, key) {
            collect_objects(section, &mut method_objects);
        }
    }
    let has_auth_vm = method_objects
        .iter()
        .any(|obj| matches_auth_method(form_descriptor, authentication_scheme, obj));
    let expected_ka_type = key_agreement_suite.did_type_value();
    let has_ka_vm = method_objects
        .iter()
        .any(|obj| object_str_field(obj, "type") == Some(expected_ka_type));
    if !has_auth_vm || !has_ka_vm {
        return Err(KeyCommitmentError::DidDocumentMissingRequiredProfileClaims);
    }
    Ok(())
}
