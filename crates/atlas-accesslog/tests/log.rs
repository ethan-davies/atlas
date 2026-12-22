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
fn rescope_and_history_cut_replay() {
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
    let mut entries = vec![genesis];
    let from_scope = atlas_core::ScopeId::from_bytes([1u8; 16]);
    let to_scope = atlas_core::ScopeId::from_bytes([2u8; 16]);
    for (label, scope_id) in [("embargo", from_scope), ("public", to_scope)] {
        let create = sign_next(
            &verify_and_replay(&entries).unwrap(),
            founder.id,
            &secret,
            2,
            EntryBody::CreateScope {
                scope_id,
                label: label.into(),
                epoch_key: None,
            },
        )
        .unwrap();
        entries.push(create);
    }
    let commitment = atlas_core::Commitment::from_bytes([9u8; 32]);
    let rescope = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        3,
        EntryBody::RescopeLayer {
            commitment,
            from_scope,
            to_scope,
            blobs: Vec::new(),
        },
    )
    .unwrap();
    entries.push(rescope);
    let cut = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        4,
        EntryBody::HistoryCut {
            scope_id: from_scope,
            commit_id: atlas_core::CommitId::from_bytes([7u8; 32]),
            mode: atlas_accesslog::CUT_FROM_HERE,
        },
    )
    .unwrap();
    entries.push(cut);
    let state = verify_and_replay(&entries).unwrap();
    assert_eq!(state.effective_scope(commitment, from_scope), to_scope);
    assert_eq!(state.history_cuts.len(), 1);
}

#[test]
fn foreign_principal_and_group_replay() {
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
    let mut entries = vec![genesis];

    let guest_secret = SigningSecret::from_bytes([5u8; 32]);
    let guest_public = verifying_key(&guest_secret);
    let (_, guest_wrap) = wrapping_keys(&guest_secret).unwrap();
    let guest = PrincipalRecord {
        id: principal_id(guest_public.as_bytes()),
        verifying_key: guest_public.as_bytes().to_vec(),
        wrapping_key: guest_wrap.as_bytes().to_vec(),
    };
    let add = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        2,
        EntryBody::AddPrincipal {
            principal: guest.clone(),
        },
    )
    .unwrap();
    entries.push(add);

    let mut bad = guest.clone();
    bad.wrapping_key[0] ^= 1;
    let bad_add = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        3,
        EntryBody::AddPrincipal { principal: bad },
    )
    .unwrap();
    assert!(verify_and_replay(&[entries.clone(), vec![bad_add]].concat()).is_err());

    let create = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        3,
        EntryBody::CreateGroup {
            name: "readers".into(),
            members: vec![guest.id],
        },
    )
    .unwrap();
    entries.push(create);
    let add_member = sign_next(
        &verify_and_replay(&entries).unwrap(),
        founder.id,
        &secret,
        4,
        EntryBody::AddGroupMember {
            name: "readers".into(),
            member: founder.id,
        },
    )
    .unwrap();
    entries.push(add_member);
    let state = verify_and_replay(&entries).unwrap();
    assert_eq!(state.group_members("readers").unwrap().len(), 2);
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
