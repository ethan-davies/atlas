use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::Error;
use crate::keys::SigningSecret;
use crate::sign::VerifyingKey;

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const SSH_ED25519: &[u8] = b"ssh-ed25519";

pub fn encode_ssh_ed25519_public(key: &VerifyingKey) -> String {
    let mut blob = Vec::new();
    write_string(&mut blob, SSH_ED25519);
    write_string(&mut blob, key.as_bytes());
    format!("ssh-ed25519 {}", STANDARD.encode(blob))
}

pub fn decode_ssh_ed25519_public(text: &str) -> Result<VerifyingKey, Error> {
    let mut parts = text.split_whitespace();
    let kind = parts.next().ok_or(Error::InvalidSshKey)?;
    if kind != "ssh-ed25519" {
        return Err(Error::InvalidSshKey);
    }
    let encoded = parts.next().ok_or(Error::InvalidSshKey)?;
    let blob = STANDARD.decode(encoded).map_err(|_| Error::InvalidSshKey)?;
    parse_ed25519_public_blob(&blob)
}

pub fn parse_openssh_ed25519_private(bytes: &[u8]) -> Result<SigningSecret, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidSshKey)?;
    let body = pem_body(text, "OPENSSH PRIVATE KEY")?;
    let decoded = STANDARD.decode(body).map_err(|_| Error::InvalidSshKey)?;
    parse_openssh_private_blob(&decoded)
}

fn parse_openssh_private_blob(bytes: &[u8]) -> Result<SigningSecret, Error> {
    if !bytes.starts_with(OPENSSH_MAGIC) {
        return Err(Error::InvalidSshKey);
    }
    let mut rest = &bytes[OPENSSH_MAGIC.len()..];
    let cipher = read_string(&mut rest)?;
    let kdf = read_string(&mut rest)?;
    let _kdf_options = read_string(&mut rest)?;
    if cipher != b"none" || kdf != b"none" {
        return Err(Error::EncryptedSshKey);
    }
    let nkeys = read_u32(&mut rest)?;
    if nkeys != 1 {
        return Err(Error::InvalidSshKey);
    }
    let public_blob = read_string(&mut rest)?;
    let public = parse_ed25519_public_blob(public_blob)?;
    let private = read_string(&mut rest)?;
    parse_ed25519_private_block(private, &public)
}

fn parse_ed25519_private_block(
    bytes: &[u8],
    expected_public: &VerifyingKey,
) -> Result<SigningSecret, Error> {
    let mut rest = bytes;
    let check1 = read_u32(&mut rest)?;
    let check2 = read_u32(&mut rest)?;
    if check1 != check2 {
        return Err(Error::InvalidSshKey);
    }
    let kind = read_string(&mut rest)?;
    if kind != SSH_ED25519 {
        return Err(Error::InvalidSshKey);
    }
    let public = read_string(&mut rest)?;
    let secret = read_string(&mut rest)?;
    let _comment = read_string(&mut rest)?;
    if public != expected_public.as_bytes() || secret.len() != 64 {
        return Err(Error::InvalidSshKey);
    }
    if &secret[32..] != expected_public.as_bytes() {
        return Err(Error::InvalidSshKey);
    }
    let seed: [u8; 32] = secret[..32].try_into().map_err(|_| Error::InvalidSshKey)?;
    Ok(SigningSecret::from_bytes(seed))
}

fn parse_ed25519_public_blob(blob: &[u8]) -> Result<VerifyingKey, Error> {
    let mut rest = blob;
    let kind = read_string(&mut rest)?;
    let key = read_string(&mut rest)?;
    if kind != SSH_ED25519 || key.len() != 32 || !rest.is_empty() {
        return Err(Error::InvalidSshKey);
    }
    let bytes: [u8; 32] = key.try_into().map_err(|_| Error::InvalidSshKey)?;
    Ok(VerifyingKey::from_bytes(bytes))
}

fn pem_body(text: &str, label: &str) -> Result<String, Error> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).ok_or(Error::InvalidSshKey)? + begin.len();
    let stop = text.find(&end).ok_or(Error::InvalidSshKey)?;
    if stop < start {
        return Err(Error::InvalidSshKey);
    }
    Ok(text[start..stop]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect())
}

fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_u32(input: &mut &[u8]) -> Result<u32, Error> {
    if input.len() < 4 {
        return Err(Error::InvalidSshKey);
    }
    let value = u32::from_be_bytes(input[..4].try_into().map_err(|_| Error::InvalidSshKey)?);
    *input = &input[4..];
    Ok(value)
}

fn read_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let len = read_u32(input)? as usize;
    if input.len() < len {
        return Err(Error::InvalidSshKey);
    }
    let (value, rest) = input.split_at(len);
    *input = rest;
    Ok(value)
}
