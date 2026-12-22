use atlas_accesslog::{AccessEntry, EntryBody, PrincipalRecord, sign_next, verify_and_replay};
use atlas_core::principal_id;
use atlas_crypto::{SigningSecret, verifying_key, wrapping_keys};

fn founder() -> (SigningSecret, PrincipalRecord) {
    let secret = SigningSecret::from_bytes([3u8; 32]);
    let public = verifying_key(&secret);
    let (_, wrapping) = wrapping_keys(&secret).unwrap();
    let id = principal_id(public.as_bytes());
    (
        secret,
        PrincipalRecord {
            id,
            verifying_key: public.as_bytes().to_vec(),
            wrapping_key: wrapping.as_bytes().to_vec(),
        },
    )
}

#[test]
fn genesis_and_grant_replay() {
    let (secret, founder) = founder();
    let mut genesis = AccessEntry::unsigned(
        0,
        [0u8; 32],
        1,
        founder.id,
        EntryBody::Genesis {
            admins: vec![founder.id],
            quorum: 1,
            founder: founder.clone(),
        },
    );
    genesis.sign(&secret).unwrap();
    let state = verify_and_replay(std::slice::from_ref(&genesis)).unwrap();
    assert_eq!(state.next_seq, 1);

    let scope_id = atlas_core::ScopeId::from_bytes([8u8; 16]);
    let create = sign_next(
        &state,
        founder.id,
        &secret,
        2,
        EntryBody::CreateScope {
            scope_id,
            label: "public".into(),
            epoch_key: None,
        },
    )
    .unwrap();
    let mut entries = vec![genesis, create];
    let state = verify_and_replay(&entries).unwrap();
    assert_eq!(state.scope_by_label("public").unwrap().id, scope_id);

    entries[1].signature[0] ^= 1;
    assert!(verify_and_replay(&entries).is_err());
}

#[test]
fn broken_chain_is_rejected() {
    let (secret, founder) = founder();
    let mut genesis = AccessEntry::unsigned(
        0,
        [0u8; 32],
        1,
        founder.id,
        EntryBody::Genesis {
            admins: vec![founder.id],
            quorum: 1,
            founder: founder.clone(),
        },
    );
    genesis.sign(&secret).unwrap();
    let state = verify_and_replay(std::slice::from_ref(&genesis)).unwrap();
    let mut next = sign_next(
        &state,
        founder.id,
        &secret,
        2,
        EntryBody::SetPolicyRef {
            policy_ref: vec![1u8; 32],
        },
    )
    .unwrap();
    next.prev[0] ^= 1;
    next.sign(&secret).unwrap();
    assert!(verify_and_replay(&[genesis, next]).is_err());
}
