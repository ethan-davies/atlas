use atlas_crypto::{AeadKey, SigningSecret, open, seal, sign, verify, verifying_key};
use proptest::prelude::*;

proptest! {
    #[test]
    fn signatures_verify_only_for_original_message(
        secret_bytes in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 0..256),
        tweak in any::<u8>(),
    ) {
        let secret = SigningSecret::from_bytes(secret_bytes);
        let key = verifying_key(&secret);
        let signature = sign(&secret, &message);
        prop_assert!(verify(&key, &message, &signature).is_ok());

        if !message.is_empty() {
            let mut other = message.clone();
            other[0] ^= tweak | 1;
            prop_assert!(verify(&key, &other, &signature).is_err());
        }
    }

    #[test]
    fn aead_round_trip(
        key_bytes in any::<[u8; 32]>(),
        nonce in any::<[u8; 24]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let key = AeadKey::from_bytes(key_bytes);
        let ciphertext = seal(&key, &nonce, &plaintext).unwrap();
        let opened = open(&key, &nonce, &ciphertext).unwrap();
        prop_assert_eq!(opened, plaintext);
    }
}
