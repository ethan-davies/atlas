pub const DISK_FORMAT: u16 = 1;
pub const INDEX_SCHEMA: u16 = 1;
pub const WIRE_FORMAT: u16 = 1;
pub const FORMAT_FILE: &str = "FORMAT";

pub fn format_bytes(version: u16) -> Vec<u8> {
    format!("{version}\n").into_bytes()
}

pub fn parse_format(bytes: &[u8]) -> Result<u16, crate::error::Error> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| crate::error::Error::Decode("format file is not UTF-8".into()))?;
    let trimmed = text.trim();
    trimmed
        .parse::<u16>()
        .map_err(|_| crate::error::Error::Decode(format!("invalid format version {trimmed}")))
}
