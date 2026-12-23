use atlas_core::{
    DISK_FORMAT, FORMAT_VERSION, INDEX_SCHEMA, WIRE_FORMAT, format_bytes, parse_format,
};

#[test]
fn frozen_format_versions_are_one() {
    assert_eq!(FORMAT_VERSION, 1);
    assert_eq!(DISK_FORMAT, 1);
    assert_eq!(INDEX_SCHEMA, 1);
    assert_eq!(WIRE_FORMAT, 1);
}

#[test]
fn format_file_round_trip() {
    let bytes = format_bytes(DISK_FORMAT);
    assert_eq!(parse_format(&bytes).unwrap(), 1);
    assert!(parse_format(b"nope").is_err());
}
