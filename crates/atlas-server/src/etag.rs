use atlas_core::PrincipalId;

pub fn etag(secret: &[u8; 32], principal: PrincipalId, resource: &str, body: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(principal.as_bytes());
    hasher.update(resource.as_bytes());
    hasher.update(body);
    hex::encode(hasher.finalize().as_bytes())
}
