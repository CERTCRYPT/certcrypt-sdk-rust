// Copyright © 2025-2026 CERTCRYPT, Inc., its affiliates or licensors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Strict JSON parsing, pinned by the conformance family `strict-json`.
//!
//! The text MUST be RFC 8259 JSON, and no object may carry the same member name
//! twice, at any depth. A parser that keeps the first or the last of two
//! duplicates reads a different value than one that keeps the other, so a
//! duplicate makes the input non-conformant and this parser refuses it.
//!
//! Member names are compared after their escapes are decoded, so `"anchor"` and
//! `"\u0061nchor"` are the same name. Only object members are compared:
//! repeated array elements are ordinary data. A leading byte-order mark is not
//! JSON and is refused.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// The text is not RFC 8259 JSON, or an object repeats a member name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("strict JSON: {0}")]
pub struct StrictJsonError(pub String);

/// Parse `text` as strict JSON.
pub fn strict_json_parse(text: &str) -> Result<Value, StrictJsonError> {
    if text.starts_with('\u{feff}') {
        return Err(StrictJsonError(
            "byte-order mark before the JSON text".into(),
        ));
    }
    let mut de = serde_json::Deserializer::from_str(text);
    let value = StrictValue
        .deserialize(&mut de)
        .map_err(|e| StrictJsonError(e.to_string()))?;
    de.end().map_err(|e| StrictJsonError(e.to_string()))?;
    Ok(value)
}

/// Parse UTF-8 `bytes` as strict JSON. Invalid UTF-8 is refused, never replaced.
pub fn strict_json_parse_bytes(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    let text =
        std::str::from_utf8(bytes).map_err(|e| StrictJsonError(format!("invalid UTF-8: {e}")))?;
    strict_json_parse(text)
}

struct StrictValue;

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number is not JSON"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(StrictValue)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            if out.contains_key(&name) {
                return Err(de::Error::custom(format!("duplicate member name {name:?}")));
            }
            let value = map.next_value_seed(StrictValue)?;
            out.insert(name, value);
        }
        Ok(Value::Object(out))
    }
}
