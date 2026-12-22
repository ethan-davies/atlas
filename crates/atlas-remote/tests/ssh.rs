use std::process::Command;

use atlas_remote::{RemoteStore, RemoteUrl, SshStore};

#[test]
fn ssh_backend_round_trip_when_sshd_is_available() {
    if Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=1",
            "localhost",
            "true",
        ])
        .output()
        .ok()
        .is_none_or(|output| !output.status.success())
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = SshStore::open(&RemoteUrl::Ssh {
        user: None,
        host: "localhost".into(),
        port: None,
        path: dir.path().to_string_lossy().replace('\\', "/"),
    })
    .unwrap();
    store.put("access.log", b"log").unwrap();
    assert_eq!(store.get("access.log").unwrap(), b"log");
}
