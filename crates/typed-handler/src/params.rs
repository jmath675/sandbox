//! Merges path, query and body into one serde input.
//!
//! Query strings are untyped and there is no descriptor to consult here, so [`Node`] lets the
//! target type decide: the same `1` is read as a string, a bool, or a one-element list
//! depending on what the message's `Deserialize` implementation asks for.
use std::{borrow::Cow, collections::BTreeMap};

use gateway_core::{MAX_FIELD_DEPTH, Rejection, rules::BodyRule};
use serde::{
    Deserializer,
    de::{
        DeserializeOwned, Error as _, IntoDeserializer, Visitor,
        value::{MapDeserializer, SeqDeserializer},
    },
    forward_to_deserialize_any,
};
use serde_json::{Error, Value};

type Fields = BTreeMap<String, Node>;

pub(crate) struct Message(Fields);

#[derive(Clone)]
enum Node {
    Json(Value),
    Text(Vec<String>),
    Object(Fields),
}

impl Message {
    pub fn from_body(rule: &BodyRule, body: &[u8]) -> Result<Self, Rejection> {
        let mut fields = Fields::new();
        if body.is_empty() || *rule == BodyRule::None {
            return Ok(Self(fields));
        }
        let json: Value = serde_json::from_slice(body).map_err(Rejection::bad_request)?;
        match (rule, json) {
            (BodyRule::Field(name), json) => {
                fields.insert(json_name(name), Node::Json(json));
            }
            (_, Value::Object(object)) => {
                for (name, value) in object {
                    if fields.insert(json_name(&name), Node::Json(value)).is_some() {
                        return Err(Rejection::BadRequest(format!("duplicate field {name:?}")));
                    }
                }
            }
            _ => return Err(Rejection::BadRequest("expected a JSON object".into())),
        }
        Ok(Self(fields))
    }

    /// Sets text parameters, replacing earlier values. Repeats within one call form a list.
    pub fn set_all<'a>(
        &mut self,
        params: impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)>,
    ) -> Result<(), Rejection> {
        let mut grouped = BTreeMap::<Vec<String>, Vec<String>>::new();
        for (name, value) in params {
            let path: Vec<_> = name.split('.').map(json_name).collect();
            if path.len() > MAX_FIELD_DEPTH {
                return Err(Rejection::bad_request("parameter is nested too deeply"));
            }
            grouped.entry(path).or_default().push(value.into_owned());
        }
        for (mut path, values) in grouped {
            let last = path.pop().expect("split yields at least one segment");
            let mut fields = &mut self.0;
            for segment in path {
                let node = fields
                    .entry(segment)
                    .or_insert_with(|| Node::Object(Fields::new()));
                fields = node.make_object()?;
            }
            fields.insert(last, Node::Text(values));
        }
        Ok(())
    }

    pub fn deserialize<T: DeserializeOwned>(self) -> Result<T, Error> {
        T::deserialize(Node::Object(self.0))
    }
}

impl Node {
    fn make_object(&mut self) -> Result<&mut Fields, Rejection> {
        if let Self::Json(Value::Object(object)) = self {
            let fields = std::mem::take(object).into_iter();
            *self = Self::Object(
                fields
                    .map(|(k, v)| (json_name(&k), Self::Json(v)))
                    .collect(),
            );
        }
        match self {
            Self::Object(fields) => Ok(fields),
            _ => Err(Rejection::bad_request(
                "parameter is both a value and an object",
            )),
        }
    }
}

/// protoc's default `json_name`, so `agent_id` and `agentId` are the same field.
fn json_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else {
            out.push(if upper { c.to_ascii_uppercase() } else { c });
            upper = false;
        }
    }
    out
}

impl<'de> IntoDeserializer<'de, Error> for Node {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Node {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Self::Json(json) => json.deserialize_any(visitor),
            Self::Object(fields) => visitor.visit_map(MapDeserializer::new(fields.into_iter())),
            Self::Text(mut values) => visitor.visit_string(values.pop().unwrap_or_default()),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Self::Text(values) => match values.last().map(String::as_str) {
                Some("true") => visitor.visit_bool(true),
                Some("false") => visitor.visit_bool(false),
                other => Err(Error::custom(format!("invalid boolean {other:?}"))),
            },
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Self::Text(values) => {
                let items = values.into_iter().map(|value| Self::Text(vec![value]));
                visitor.visit_seq(SeqDeserializer::new(items))
            }
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Self::Json(json) => json.deserialize_option(visitor),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self {
            Self::Json(json) => json.deserialize_enum(name, variants, visitor),
            Self::Text(mut values) => {
                visitor.visit_enum(values.pop().unwrap_or_default().into_deserializer())
            }
            Self::Object(_) => Err(Error::custom("expected an enum value")),
        }
    }

    forward_to_deserialize_any! {
        i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        unit unit_struct tuple tuple_struct map struct identifier ignored_any
    }
}
