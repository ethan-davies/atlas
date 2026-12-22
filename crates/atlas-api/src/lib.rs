pub mod json;

tonic::include_proto!("atlas.v1");

pub const SCHEMA_PROTO: &str = include_str!("../proto/atlas/v1/atlas.proto");
pub const SCHEMA_SNAPSHOT: &str = include_str!("../schema/atlas.v1.proto");
