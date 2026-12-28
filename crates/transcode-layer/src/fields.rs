//! Building a request message from the path, query string and body.
use gateway_core::{MAX_FIELD_DEPTH, Rejection, rules::BodyRule};
use prost_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MessageDescriptor, ReflectMessage, Value,
};
use serde_json::value::RawValue;

pub(crate) fn from_body(
    descriptor: MessageDescriptor,
    rule: &BodyRule,
    body: &[u8],
) -> Result<DynamicMessage, Rejection> {
    if body.is_empty() || *rule == BodyRule::None {
        return Ok(DynamicMessage::new(descriptor));
    }
    match rule {
        BodyRule::Field(name) => {
            // Parsing as a single raw value first means the body cannot close the wrapper object
            // and set sibling fields.
            let value: &RawValue = serde_json::from_slice(body).map_err(Rejection::bad_request)?;
            from_json(descriptor, format!("{{\"{name}\":{value}}}").as_bytes())
        }
        _ => from_json(descriptor, body),
    }
}

fn from_json(descriptor: MessageDescriptor, json: &[u8]) -> Result<DynamicMessage, Rejection> {
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    let message = DynamicMessage::deserialize(descriptor, &mut deserializer)
        .map_err(Rejection::bad_request)?;
    deserializer.end().map_err(Rejection::bad_request)?;
    Ok(message)
}

/// Sets `path` (dotted, proto or JSON names) from its text form.
///
/// Because the descriptor gives the field's type, `?ids=1` becomes a list of integers for a
/// `repeated int64 ids` and a list of strings for a `repeated string ids`.
pub(crate) fn set_field(
    message: &mut DynamicMessage,
    path: &str,
    raw: &str,
) -> Result<(), Rejection> {
    if path.split('.').count() > MAX_FIELD_DEPTH {
        return Err(Rejection::bad_request("parameter is nested too deeply"));
    }
    let unknown = || Rejection::bad_request(format!("unknown parameter {path:?}"));
    let mut target = message;
    let mut segments = path.split('.').peekable();
    while let Some(segment) = segments.next() {
        let descriptor = target.descriptor();
        let field = lookup(&descriptor, segment).ok_or_else(unknown)?;
        if segments.peek().is_some() {
            if field.is_list() || field.is_map() {
                return Err(unknown());
            }
            target = target
                .get_field_mut(&field)
                .as_message_mut()
                .ok_or_else(unknown)?;
            continue;
        }
        if field.is_map() {
            return Err(unknown());
        }
        let value = parse_scalar(&field, raw).ok_or_else(|| {
            Rejection::bad_request(format!("invalid value {raw:?} for parameter {path:?}"))
        })?;
        match target.get_field_mut(&field) {
            Value::List(list) if field.is_list() => list.push(value),
            slot => *slot = value,
        }
    }
    Ok(())
}

pub(crate) fn lookup(descriptor: &MessageDescriptor, name: &str) -> Option<FieldDescriptor> {
    descriptor
        .get_field_by_name(name)
        .or_else(|| descriptor.get_field_by_json_name(name))
}

fn parse_scalar(field: &FieldDescriptor, raw: &str) -> Option<Value> {
    Some(match field.kind() {
        Kind::String => Value::String(raw.to_owned()),
        Kind::Bool => Value::Bool(raw.parse().ok()?),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Value::I32(raw.parse().ok()?),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Value::I64(raw.parse().ok()?),
        Kind::Uint32 | Kind::Fixed32 => Value::U32(raw.parse().ok()?),
        Kind::Uint64 | Kind::Fixed64 => Value::U64(raw.parse().ok()?),
        Kind::Float => Value::F32(raw.parse().ok()?),
        Kind::Double => Value::F64(raw.parse().ok()?),
        Kind::Enum(descriptor) => Value::EnumNumber(match descriptor.get_value_by_name(raw) {
            Some(value) => value.number(),
            None => raw.parse().ok()?,
        }),
        // Well-known types such as Timestamp or FieldMask have a JSON string form, as does bytes.
        Kind::Message(descriptor) => {
            let json = serde_json::Value::String(raw.to_owned());
            Value::Message(DynamicMessage::deserialize(descriptor, json).ok()?)
        }
        Kind::Bytes => {
            let wrapper = serde_json::json!({ field.json_name(): if field.is_list() {
                serde_json::json!([raw])
            } else {
                serde_json::json!(raw)
            }});
            let parsed =
                DynamicMessage::deserialize(field.parent_message().clone(), wrapper).ok()?;
            match parsed.get_field(field).into_owned() {
                Value::List(mut list) => list.pop()?,
                value => value,
            }
        }
    })
}
