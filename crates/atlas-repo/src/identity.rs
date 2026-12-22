use atlas_accesslog::PrincipalRecord;
use atlas_crypto::{VerifyingKey, decode_ssh_ed25519_public, encode_ssh_ed25519_public};

use crate::access::principal_record_from_verifying;
use crate::error::Error;

pub fn parse_principal_key(text: &str) -> Result<PrincipalRecord, Error> {
    let trimmed = text.trim();
    if let Some(line) = trimmed
        .lines()
        .find(|line| line.starts_with("ssh-ed25519 "))
    {
        let verifying = decode_ssh_ed25519_public(line)?;
        return principal_record_from_verifying(&verifying);
    }
    let first = trimmed.lines().next().unwrap_or(trimmed);
    let parts: Vec<&str> = first.split_whitespace().collect();
    let verifying_hex = match parts.as_slice() {
        [verifying] => *verifying,
        [_id, verifying, _wrapping] => *verifying,
        [_id, verifying] => *verifying,
        _ => {
            return Err(Error::Message(
                "principal key must be ssh-ed25519 or hex verifying key".into(),
            ));
        }
    };
    let bytes = hex::decode(verifying_hex)
        .map_err(|_| Error::Message("invalid principal verifying key".into()))?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Message("principal verifying key must be 32 bytes".into()))?;
    principal_record_from_verifying(&VerifyingKey::from_bytes(array))
}

pub fn format_principal_export(record: &PrincipalRecord) -> Result<String, Error> {
    let verifying: [u8; 32] = record
        .verifying_key
        .as_slice()
        .try_into()
        .map_err(|_| Error::Message("principal verifying key must be 32 bytes".into()))?;
    Ok(format!(
        "{} {} {}\n{}",
        record.id,
        hex::encode(&record.verifying_key),
        hex::encode(&record.wrapping_key),
        encode_ssh_ed25519_public(&VerifyingKey::from_bytes(verifying))
    ))
}
