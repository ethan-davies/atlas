use std::path::{Path, PathBuf};

use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteUrl {
    Folder(PathBuf),
    File(PathBuf),
    S3 {
        bucket: String,
        prefix: String,
    },
    Ssh {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
    },
}

pub fn parse_remote_url(url: &str) -> Result<RemoteUrl, Error> {
    if let Some(rest) = url.strip_prefix("s3://") {
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        if bucket.is_empty() {
            return Err(Error::Url(url.into()));
        }
        return Ok(RemoteUrl::S3 {
            bucket: bucket.into(),
            prefix: prefix.trim_matches('/').into(),
        });
    }
    if let Some(rest) = url.strip_prefix("ssh://") {
        return parse_ssh(rest, url);
    }
    if let Some(rest) = url.strip_prefix("file://") {
        return Ok(RemoteUrl::File(PathBuf::from(rest)));
    }
    if looks_like_scp(url) {
        return parse_scp(url);
    }
    Ok(RemoteUrl::Folder(PathBuf::from(url)))
}

fn looks_like_scp(url: &str) -> bool {
    url.contains('@') && url.contains(':') && !url.contains("://") && !Path::new(url).exists()
}

fn parse_scp(url: &str) -> Result<RemoteUrl, Error> {
    let (userhost, path) = url.split_once(':').ok_or_else(|| Error::Url(url.into()))?;
    let (user, host) = userhost
        .split_once('@')
        .ok_or_else(|| Error::Url(url.into()))?;
    if host.is_empty() || path.is_empty() {
        return Err(Error::Url(url.into()));
    }
    Ok(RemoteUrl::Ssh {
        user: Some(user.into()),
        host: host.into(),
        port: None,
        path: path.into(),
    })
}

fn parse_ssh(rest: &str, url: &str) -> Result<RemoteUrl, Error> {
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() || path.is_empty() {
        return Err(Error::Url(url.into()));
    }
    let (user, hostport) = match authority.split_once('@') {
        Some((user, hostport)) => (Some(user.to_string()), hostport),
        None => (None, authority),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|ch| ch.is_ascii_digit()) => {
            let port = port.parse().map_err(|_| Error::Url(url.into()))?;
            (host.to_string(), Some(port))
        }
        _ => (hostport.to_string(), None),
    };
    if host.is_empty() {
        return Err(Error::Url(url.into()));
    }
    Ok(RemoteUrl::Ssh {
        user,
        host,
        port,
        path: path.into(),
    })
}
