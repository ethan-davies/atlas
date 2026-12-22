use atlas_api::{SCHEMA_PROTO, SCHEMA_SNAPSHOT};

#[test]
fn schema_matches_snapshot() {
    assert_eq!(
        SCHEMA_PROTO, SCHEMA_SNAPSHOT,
        "API schema changed without updating crates/atlas-api/schema/atlas.v1.proto"
    );
}
