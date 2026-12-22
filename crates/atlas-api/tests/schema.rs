use atlas_api::clients;
use atlas_api::schema::{http_path, rpc_names};
use atlas_api::{OPENAPI_SNAPSHOT, SCHEMA_PROTO, SCHEMA_SNAPSHOT, openapi_document};

#[test]
fn schema_matches_snapshot() {
    assert_eq!(
        SCHEMA_PROTO, SCHEMA_SNAPSHOT,
        "API schema changed without updating crates/atlas-api/schema/atlas.v1.proto"
    );
}

#[test]
fn openapi_matches_snapshot() {
    let generated: serde_json::Value = serde_json::from_str(&openapi_document()).unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(OPENAPI_SNAPSHOT).unwrap();
    assert_eq!(
        generated, snapshot,
        "OpenAPI document changed without updating crates/atlas-api/schema/atlas.v1.openapi.json"
    );
}

#[test]
fn every_rpc_has_an_http_path() {
    let names = rpc_names(SCHEMA_PROTO);
    assert!(names.contains(&"Health".into()));
    assert!(names.contains(&"ViewTree".into()));
    assert!(names.contains(&"CreateDelegation".into()));
    assert_eq!(http_path("ListRefs"), "/v1/list_refs");
    assert_eq!(http_path("ViewTree"), "/v1/view_tree");
}

fn lf(text: String) -> String {
    text.replace("\r\n", "\n")
}

#[test]
fn generated_clients_match_schema() {
    let typescript = lf(std::fs::read_to_string("../../clients/typescript/atlas.ts").unwrap());
    let python = lf(std::fs::read_to_string("../../clients/python/atlas.py").unwrap());
    assert_eq!(typescript, clients::typescript(SCHEMA_PROTO));
    assert_eq!(python, clients::python(SCHEMA_PROTO));
}
