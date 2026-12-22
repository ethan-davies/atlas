use atlas_remote::{
    FolderStore, RemoteStore, RemoteUrl, parse_remote_url, sftp_get_commands, sftp_put_commands,
};
use tempfile::tempdir;

#[test]
fn parse_remote_urls() {
    assert!(matches!(
        parse_remote_url("s3://atlas-bucket/team/repo").unwrap(),
        RemoteUrl::S3 { bucket, prefix }
            if bucket == "atlas-bucket" && prefix == "team/repo"
    ));
    assert!(matches!(
        parse_remote_url("ssh://git@example.com:2222/srv/atlas").unwrap(),
        RemoteUrl::Ssh { user, host, port, path }
            if user.as_deref() == Some("git")
                && host == "example.com"
                && port == Some(2222)
                && path == "srv/atlas"
    ));
    assert!(matches!(
        parse_remote_url("git@example.com:repos/atlas").unwrap(),
        RemoteUrl::Ssh { user, host, path, .. }
            if user.as_deref() == Some("git") && host == "example.com" && path == "repos/atlas"
    ));
    assert!(matches!(
        parse_remote_url("file:///tmp/atlas-remote").unwrap(),
        RemoteUrl::File(_)
    ));
}

#[test]
fn folder_store_round_trip() {
    let dir = tempdir().unwrap();
    let store = FolderStore::open(dir.path()).unwrap();
    store.put("access.log", b"log").unwrap();
    store.put("refs/main", b"ref").unwrap();
    assert_eq!(store.get("access.log").unwrap(), b"log");
    let keys = store.list("refs/").unwrap();
    assert_eq!(keys, vec!["refs/main".to_string()]);
}

#[test]
fn sftp_command_layout() {
    assert_eq!(
        sftp_get_commands("/srv/atlas/access.log", "/tmp/access.log"),
        "get /srv/atlas/access.log /tmp/access.log\n"
    );
    assert_eq!(
        sftp_put_commands("/tmp/access.log", "/srv/atlas/access.log"),
        "put /tmp/access.log /srv/atlas/access.log\n"
    );
}
