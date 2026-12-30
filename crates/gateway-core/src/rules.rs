//! Reads `google.api.http` options out of a descriptor pool.
use http::Method;
use prost_reflect::{
    DescriptorPool, DynamicMessage, Kind, MessageDescriptor, MethodDescriptor, Value,
};

/// Which part of the request message the HTTP body fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyRule {
    /// No body; everything comes from the path and query string.
    None,
    /// `body: "*"`: the body is the whole message and query parameters are not allowed.
    Whole,
    /// `body: "field"`: the body is one field, the rest comes from path and query.
    Field(String),
}

impl BodyRule {
    pub fn parse(body: &str) -> Self {
        match body {
            "" => Self::None,
            "*" => Self::Whole,
            field => Self::Field(field.to_owned()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRule {
    pub method: Method,
    /// Path template, e.g. `/v1/{name=agents/*}:run`.
    pub template: String,
    pub body: BodyRule,
    /// When set, only this response field is returned.
    pub response_body: Option<String>,
}

/// Whether a path variable can fill `path` (`a` or `a.b`): one scalar, or a well-known type such as
/// `Timestamp`, which has a text form.
pub fn is_path_field(message: &MessageDescriptor, path: &str) -> bool {
    let (name, rest) = match path.split_once('.') {
        Some((name, rest)) => (name, Some(rest)),
        None => (path, None),
    };
    let field = message
        .get_field_by_name(name)
        .or_else(|| message.get_field_by_json_name(name));
    let Some(field) = field.filter(|f| !f.is_list() && !f.is_map()) else {
        return false;
    };
    match (field.kind(), rest) {
        (Kind::Message(inner), Some(rest)) => is_path_field(&inner, rest),
        (Kind::Message(inner), None) => inner.package_name() == "google.protobuf",
        (_, rest) => rest.is_none(),
    }
}

/// All bindings of a method (`additional_bindings` included). Empty if it is not annotated.
pub fn http_rules(
    pool: &DescriptorPool,
    method: &MethodDescriptor,
) -> Result<Vec<HttpRule>, String> {
    let Some(extension) = pool.get_extension_by_name("google.api.http") else {
        return Ok(Vec::new());
    };
    let options = method.options();
    if !options.has_extension(&extension) {
        return Ok(Vec::new());
    }
    let value = options.get_extension(&extension);
    let rule = value
        .as_message()
        .ok_or("google.api.http is not a message")?;
    let mut rules = vec![parse_rule(rule)?];
    if let Some(Value::List(extra)) = rule.get_field_by_name("additional_bindings").as_deref() {
        for binding in extra.iter().filter_map(Value::as_message) {
            rules.push(parse_rule(binding)?);
        }
    }
    Ok(rules)
}

fn parse_rule(rule: &DynamicMessage) -> Result<HttpRule, String> {
    let text = |message: &DynamicMessage, name: &str| -> String {
        let value = message.get_field_by_name(name);
        value
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    let verbs = [
        ("get", Method::GET),
        ("put", Method::PUT),
        ("post", Method::POST),
        ("delete", Method::DELETE),
        ("patch", Method::PATCH),
    ];
    let simple = verbs
        .into_iter()
        .find(|(name, _)| rule.has_field_by_name(name));
    let (method, template) = if let Some((name, method)) = simple {
        (method, text(rule, name))
    } else {
        let custom = rule.get_field_by_name("custom");
        let custom = custom
            .as_deref()
            .and_then(Value::as_message)
            .filter(|_| rule.has_field_by_name("custom"))
            .ok_or("google.api.http rule has no pattern")?;
        let kind = text(custom, "kind");
        let method = kind
            .parse()
            .map_err(|_| format!("unsupported custom HTTP method {kind:?}"))?;
        (method, text(custom, "path"))
    };
    let response_body = text(rule, "response_body");
    Ok(HttpRule {
        method,
        template,
        body: BodyRule::parse(&text(rule, "body")),
        response_body: (!response_body.is_empty()).then_some(response_body),
    })
}
