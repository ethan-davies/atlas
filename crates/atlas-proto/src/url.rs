use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub repo: String,
}

impl ServerUrl {
    pub fn grpc_endpoint(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}:{}", self.host, self.port)
    }

    pub fn http_endpoint(&self) -> String {
        self.grpc_endpoint()
    }
}

pub fn parse_server_url(url: &str) -> Result<ServerUrl, Error> {
    if let Some(rest) = url.strip_prefix("atlas://") {
        return parse_host_repo(rest, false, 7420);
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return parse_host_repo(rest, true, 443);
    }
    if let Some(rest) = url.strip_prefix("http://") {
        return parse_host_repo(rest, false, 80);
    }
    Err(Error::Message(format!("not a server url {url}")))
}

pub fn is_server_url(url: &str) -> bool {
    url.starts_with("atlas://") || url.starts_with("https://") || url.starts_with("http://")
}

fn parse_host_repo(rest: &str, tls: bool, default_port: u16) -> Result<ServerUrl, Error> {
    let (authority, repo) = rest
        .split_once('/')
        .ok_or_else(|| Error::Message("server url must include a repository name".into()))?;
    if authority.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(Error::Message("invalid server url".into()));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|ch| ch.is_ascii_digit()) => {
            let port = port
                .parse()
                .map_err(|_| Error::Message("invalid server port".into()))?;
            (host.to_string(), port)
        }
        _ => (authority.to_string(), default_port),
    };
    if host.is_empty() {
        return Err(Error::Message("invalid server host".into()));
    }
    Ok(ServerUrl {
        tls,
        host,
        port,
        repo: repo.to_string(),
    })
}
