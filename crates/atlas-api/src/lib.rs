pub mod clients;
pub mod openapi;
pub mod schema;

tonic::include_proto!("atlas.v1");

pub const SCHEMA_PROTO: &str = include_str!("../proto/atlas/v1/atlas.proto");
pub const SCHEMA_SNAPSHOT: &str = include_str!("../schema/atlas.v1.proto");
pub const OPENAPI_SNAPSHOT: &str = include_str!("../schema/atlas.v1.openapi.json");

pub fn openapi_document() -> String {
    openapi::document(SCHEMA_PROTO)
}
