use std::path::Path;

use protox::{
    Compiler,
    file::{ChainFileResolver, File, FileResolver, GoogleFileResolver, IncludeFileResolver},
};

use super::*;

struct Inline(String);

impl FileResolver for Inline {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        match name {
            "test.proto" => File::from_source(name, &self.0),
            _ => Err(protox::Error::file_not_found(name)),
        }
    }
}

fn descriptors(body: &str) -> Vec<u8> {
    let source = format!(
        "syntax = \"proto3\"; package t.v1; import \"google/api/annotations.proto\";
         message Inner {{ string id = 1; }}
         message M {{ string a = 1; string b = 2; Inner inner = 3; }}
         {body}"
    );
    let mut resolver = ChainFileResolver::new();
    resolver.add(Inline(source));
    let vendored = Path::new(env!("CARGO_MANIFEST_DIR")).join("../demo-proto/proto");
    resolver.add(IncludeFileResolver::new(vendored));
    resolver.add(GoogleFileResolver::new());
    let mut compiler = Compiler::with_file_resolver(resolver);
    compiler
        .include_imports(true)
        .open_file("test.proto")
        .unwrap();
    compiler.encode_file_descriptor_set()
}

fn run(body: &str, map_unannotated: bool) -> Result<String, Error> {
    generate(&descriptors(body), &[("t.v1", "::p::v1")], map_unannotated)
}

fn rpc(name: &str, rule: &str) -> String {
    format!("rpc {name}(M) returns (M) {{ option (google.api.http) = {{ {rule} }}; }}")
}

fn service(rpcs: &[String]) -> String {
    format!("service S {{ {} }}", rpcs.concat())
}

fn rejects(rpcs: &[String], expected: &str) {
    let error = run(&service(rpcs), false).unwrap_err().to_string();
    assert!(error.contains("t.v1.S."), "no RPC name in {error:?}");
    assert!(error.contains(expected), "{expected:?} not in {error:?}");
}

#[test]
fn routes_every_binding() {
    let out = run(
        &service(&[
            rpc("Get", "get: \"/v1/{a}/x/{inner.id}\""),
            rpc(
                "Make",
                "post: \"/v1/{a=*}/x\" body: \"inner\"
                 additional_bindings { put: \"/v1/things:make\" body: \"*\" }
                 additional_bindings { custom { kind: \"HEAD\" path: \"/v1/all/{b=**}\" } }",
            ),
            "rpc Type(M) returns (stream M) { option (google.api.http) = { get: \"/v1/s\" }; }"
                .into(),
        ]),
        false,
    )
    .unwrap();
    for expected in [
        "pub fn s_router(",
        "::p::v1::s_client::SClient<::tonic::transport::Channel>",
        "\"/v1/{a}/x/{inner.id}\",\n            ::axum::routing::get_service(",
        "\"/v1/{a}/x\",\n            ::axum::routing::post_service(",
        "BodyRule::Field(::std::string::String::from(\"inner\"))",
        "\"/v1/things:make\",\n            ::axum::routing::put_service(",
        "\"/v1/all/{*b}\",\n            ::axum::routing::head_service(",
        "::typed_handler::server_streaming(client.clone(), Client::r#type)",
        "BodyRule::None",
    ] {
        assert!(out.contains(expected), "{expected:?} not in:\n{out}");
    }
    assert_eq!(out.matches(".route(").count(), 5);
}

#[test]
fn unannotated_rpcs_are_opt_in() {
    let proto = "service S { rpc Ping(M) returns (M); rpc Up(stream M) returns (M); }";
    assert!(!run(proto, false).unwrap().contains("fn "));
    let out = run(proto, true).unwrap();
    assert!(out.contains("\"/t.v1.S/Ping\""));
    assert!(out.contains("BodyRule::Whole"));
    assert_eq!(out.matches(".route(").count(), 1);
}

#[test]
fn inexpressible_paths() {
    for (path, expected) in [
        ("/v1/{a=things/*}", "cannot express the pattern"),
        ("/v1/{a=**}/x", "cannot express the pattern"),
        ("/v1/{a}:run", "after a variable"),
        ("/v1/{a}.json", "after a variable"),
        ("/v1/x{a}", "cannot express the segment"),
        ("/v1/*", "cannot express the segment"),
        ("/v1/:x", "cannot express the segment"),
        ("/v1/a?x=1", "cannot express the segment"),
        ("/v1/{a", "unclosed"),
        ("v1", "must start with"),
        ("/v1/{nope}", "not a single-value"),
        ("/v1/{a.id}", "not a single-value"),
        ("/v1/{inner}", "not a single-value"),
        ("/v1/{a}/{a}", "bound twice"),
    ] {
        rejects(&[rpc("Bad", &format!("get: \"{path}\""))], expected);
    }
}

#[test]
fn conflicting_routes() {
    rejects(
        &[
            rpc("One", "get: \"/v1/{a}\""),
            rpc("Two", "delete: \"/v1/{b}\""),
        ],
        "axum rejects path",
    );
    rejects(
        &[
            rpc("One", "get: \"/v1/{a}\""),
            rpc("Two", "get: \"/v1/{a=*}\""),
        ],
        "already bound to t.v1.S.One",
    );
}

#[test]
fn unsupported_rules() {
    rejects(
        &[rpc("R", "get: \"/x\" response_body: \"a\"")],
        "response_body",
    );
    rejects(&[rpc("R", "post: \"/x\" body: \"nope\"")], "unknown field");
    rejects(
        &[rpc("R", "post: \"/x\" body: \"inner.id\"")],
        "unknown field",
    );
    rejects(
        &[rpc("R", "custom { kind: \"PURGE\" path: \"/x\" }")],
        "HTTP method PURGE",
    );
    rejects(&[rpc("R", "body: \"*\"")], "no pattern");
    let upload =
        "rpc Up(stream M) returns (M) { option (google.api.http) = { post: \"/u\" body: \"*\" }; }";
    rejects(&[upload.into()], "client-streaming");
}

#[test]
fn unmapped_package_and_bad_input() {
    let proto = descriptors(&service(&[rpc("R", "get: \"/x\"")]));
    let error = generate(&proto, &[], false).unwrap_err().to_string();
    assert!(
        error.contains("t.v1.S") && error.contains("module_for"),
        "{error}"
    );
    let quiet = descriptors("service S { rpc Ping(M) returns (M); }");
    assert!(!generate(&quiet, &[], true).unwrap().contains("fn "));
    assert!(generate(b"junk", &[], false).is_err());
}

#[test]
fn tonic_spellings() {
    assert_eq!(client_module("AgentService"), "agent_service");
    // tonic-build sees the UpperCamelCase name.
    assert_eq!(client_module(&"HTTPApi".to_upper_camel_case()), "http_api");
    assert_eq!(method_ident("GetHTTPThing"), "get_http_thing");
    assert_eq!(method_ident("Self"), "self_");
}
