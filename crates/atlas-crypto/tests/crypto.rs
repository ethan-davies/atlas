use atlas_crypto::{
    AeadKey, Error, SigningSecret, generate_nonce, open, seal, sign, unwrap_key, verify,
    verifying_key, wrap_aad, wrap_key, wrapping_keys,
};

#[test]
fn sign_and_verify_round_trip() {
    let secret = SigningSecret::from_bytes([7u8; 32]);
    let key = verifying_key(&secret);
    let signature = sign(&secret, b"atlas");
    verify(&key, b"atlas", &signature).unwrap();
    assert!(matches!(
        verify(&key, b"other", &signature),
        Err(Error::Verify)
    ));
}

#[test]
fn seal_and_open_round_trip() {
    let key = AeadKey::from_bytes([9u8; 32]);
    let nonce = [3u8; 24];
    let ciphertext = seal(&key, &nonce, b"secret").unwrap();
    assert_eq!(open(&key, &nonce, &ciphertext).unwrap(), b"secret");
    assert!(matches!(open(&key, &nonce, b"nope"), Err(Error::Open)));
}

#[test]
fn generated_keys_and_nonces_work() {
    let secret = SigningSecret::generate().unwrap();
    let key = verifying_key(&secret);
    let signature = sign(&secret, b"msg");
    verify(&key, b"msg", &signature).unwrap();

    let aead = AeadKey::generate().unwrap();
    let nonce = generate_nonce().unwrap();
    let ciphertext = seal(&aead, &nonce, b"payload").unwrap();
    assert_eq!(open(&aead, &nonce, &ciphertext).unwrap(), b"payload");
}

#[test]
fn wrap_and_unwrap_scope_key() {
    let secret = SigningSecret::from_bytes([4u8; 32]);
    let (wrapping_secret, wrapping_public) = wrapping_keys(&secret).unwrap();
    let scope_key = [9u8; 32];
    let aad = wrap_aad(&[1u8; 16], 1, b"recipient");
    let wrapped = wrap_key(&wrapping_public, &scope_key, &aad).unwrap();
    assert_eq!(
        unwrap_key(&wrapping_secret, &wrapped, &aad).unwrap(),
        scope_key
    );
    assert!(unwrap_key(&wrapping_secret, &wrapped, b"other").is_err());
}

#[test]
fn ssh_ed25519_public_round_trip() {
    let secret = SigningSecret::from_bytes([8u8; 32]);
    let key = verifying_key(&secret);
    let encoded = atlas_crypto::encode_ssh_ed25519_public(&key);
    assert_eq!(
        atlas_crypto::decode_ssh_ed25519_public(&encoded).unwrap(),
        key
    );
}
