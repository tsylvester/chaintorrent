//! Streaming depth- and node-bounded RFC 8259 JSON parser enforcing top-level known-field and duplicate-field refusal for [`super::admit_windows_dpapi_settings_bytes`].

use std::collections::BTreeSet;

use serde_json::{Map, Number, Value};

use super::interface::{
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, WindowsDpapiSettingsError,
    WindowsDpapiSettingsField,
};

struct BoundedJsonParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    cursor: usize,
    nodes: usize,
    depth: usize,
}

impl<'a> BoundedJsonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            cursor: 0,
            nodes: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.cursor).copied()
    }

    fn advance_by(&mut self, count: usize) -> Result<(), WindowsDpapiSettingsError> {
        let Some(next) = self.cursor.checked_add(count) else {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        };
        if next > self.bytes.len() {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        }
        self.cursor = next;
        Ok(())
    }

    fn skip_whitespace(&mut self) -> Result<(), WindowsDpapiSettingsError> {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.advance_by(1)?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn count_node(&mut self) -> Result<(), WindowsDpapiSettingsError> {
        let Some(next_nodes) = self.nodes.checked_add(1) else {
            return Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        };
        if next_nodes > MAX_SETTINGS_JSON_NODES {
            return Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        }
        self.nodes = next_nodes;
        Ok(())
    }

    fn enter_container(&mut self) -> Result<(), WindowsDpapiSettingsError> {
        let Some(next_depth) = self.depth.checked_add(1) else {
            return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        };
        if next_depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        self.depth = next_depth;
        Ok(())
    }

    fn leave_container(&mut self) -> Result<(), WindowsDpapiSettingsError> {
        let Some(prev_depth) = self.depth.checked_sub(1) else {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        };
        self.depth = prev_depth;
        Ok(())
    }

    fn parse_root(mut self) -> Result<Value, WindowsDpapiSettingsError> {
        self.skip_whitespace()?;
        let value = self.parse_value()?;
        self.skip_whitespace()?;
        if self.cursor != self.bytes.len() {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<Value, WindowsDpapiSettingsError> {
        self.skip_whitespace()?;
        let Some(byte) = self.peek() else {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        };
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                self.count_node()?;
                self.parse_string().map(Value::String)
            }
            b't' => {
                self.count_node()?;
                self.consume_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.count_node()?;
                self.consume_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            b'n' => {
                self.count_node()?;
                self.consume_literal(b"null")?;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => {
                self.count_node()?;
                self.parse_number().map(Value::Number)
            }
            _ => Err(WindowsDpapiSettingsError::MalformedJsonDocument),
        }
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), WindowsDpapiSettingsError> {
        let Some(end) = self.cursor.checked_add(literal.len()) else {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        };
        if self.bytes.get(self.cursor..end) != Some(literal) {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        }
        self.cursor = end;
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, WindowsDpapiSettingsError> {
        if self.peek() != Some(b'"') {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        }
        let start = self.cursor;
        self.advance_by(1)?;
        let mut escaped = false;
        while let Some(byte) = self.peek() {
            self.advance_by(1)?;
            if escaped {
                escaped = false;
                continue;
            }
            if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                let Some(slice) = self.source.get(start..self.cursor) else {
                    return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
                };
                return serde_json::from_str::<String>(slice)
                    .map_err(|_| WindowsDpapiSettingsError::MalformedJsonDocument);
            }
        }
        Err(WindowsDpapiSettingsError::MalformedJsonDocument)
    }

    fn parse_number(&mut self) -> Result<Number, WindowsDpapiSettingsError> {
        let start = self.cursor;
        while let Some(byte) = self.peek() {
            if matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                self.advance_by(1)?;
            } else {
                break;
            }
        }
        let Some(slice) = self.source.get(start..self.cursor) else {
            return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
        };
        serde_json::from_str::<Number>(slice)
            .map_err(|_| WindowsDpapiSettingsError::MalformedJsonDocument)
    }

    fn parse_array(&mut self) -> Result<Value, WindowsDpapiSettingsError> {
        self.enter_container()?;
        self.count_node()?;
        self.advance_by(1)?;
        self.skip_whitespace()?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.advance_by(1)?;
            self.leave_container()?;
            return Ok(Value::Array(items));
        }
        loop {
            let element = self.parse_value()?;
            items.push(element);
            self.skip_whitespace()?;
            match self.peek() {
                Some(b',') => {
                    self.advance_by(1)?;
                }
                Some(b']') => {
                    self.advance_by(1)?;
                    self.leave_container()?;
                    return Ok(Value::Array(items));
                }
                _ => return Err(WindowsDpapiSettingsError::MalformedJsonDocument),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Value, WindowsDpapiSettingsError> {
        self.enter_container()?;
        self.count_node()?;
        let is_top_level = self.depth == 1;
        self.advance_by(1)?;
        self.skip_whitespace()?;
        let mut map = Map::new();
        let mut seen_top_level_fields = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.advance_by(1)?;
            self.leave_container()?;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_whitespace()?;
            let key = self.parse_string()?;
            self.skip_whitespace()?;
            if self.peek() != Some(b':') {
                return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
            }
            self.advance_by(1)?;
            if is_top_level {
                let Ok(field) = WindowsDpapiSettingsField::try_from_name(&key) else {
                    return Err(WindowsDpapiSettingsError::UnknownSettingsField);
                };
                if !seen_top_level_fields.insert(field) {
                    return Err(WindowsDpapiSettingsError::DuplicateSettingsField { field });
                }
            }
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_whitespace()?;
            match self.peek() {
                Some(b',') => {
                    self.advance_by(1)?;
                }
                Some(b'}') => {
                    self.advance_by(1)?;
                    self.leave_container()?;
                    return Ok(Value::Object(map));
                }
                _ => return Err(WindowsDpapiSettingsError::MalformedJsonDocument),
            }
        }
    }
}

pub(super) fn parse_bounded_settings_json_bytes(
    payload: &[u8],
) -> Result<Value, WindowsDpapiSettingsError> {
    let Ok(source) = std::str::from_utf8(payload) else {
        return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
    };
    BoundedJsonParser::new(source).parse_root()
}
