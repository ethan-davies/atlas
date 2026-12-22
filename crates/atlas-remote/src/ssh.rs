use std::io::Write;
use std::process::{Command, Stdio};

use crate::error::Error;
use crate::store::RemoteStore;
use crate::url::RemoteUrl;

pub struct SshStore {
    target: String,
    port: Option<u16>,
    root: String,
}

impl SshStore {
    pub fn open(url: &RemoteUrl) -> Result<Self, Error> {
        let RemoteUrl::Ssh {
            user,
            host,
            port,
            path,
        } = url
        else {
            return Err(Error::Url("not an ssh remote".into()));
        };
        let target = match user {
            Some(user) => format!("{user}@{host}"),
            None => host.clone(),
        };
        Ok(Self {
            target,
            port: *port,
            root: path.trim_end_matches('/').to_string(),
        })
    }

    pub fn sftp_batch(&self, commands: &str) -> Result<String, Error> {
        let mut command = Command::new("sftp");
        command.arg("-b").arg("-");
        if let Some(port) = self.port {
            command.arg("-P").arg(port.to_string());
        }
        command.arg(&self.target);
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|err| Error::Ssh(err.to_string()))?;
        child
            .stdin
            .as_mut()
            .ok_or_else(|| Error::Ssh("sftp stdin is unavailable".into()))?
            .write_all(commands.as_bytes())
            .map_err(|err| Error::Ssh(err.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|err| Error::Ssh(err.to_string()))?;
        if !output.status.success() {
            return Err(Error::Ssh(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn remote_path(&self, key: &str) -> String {
        format!("{}/{}", self.root, key)
    }
}

pub fn sftp_get_commands(remote: &str, local: &str) -> String {
    format!("get {remote} {local}\n")
}

pub fn sftp_put_commands(local: &str, remote: &str) -> String {
    format!("put {local} {remote}\n")
}

impl RemoteStore for SshStore {
    fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
        let tmp = tempfile_path()?;
        let commands = sftp_get_commands(&self.remote_path(key), &tmp);
        match self.sftp_batch(&commands) {
            Ok(_) => {
                let bytes = std::fs::read(&tmp)?;
                let _ = std::fs::remove_file(&tmp);
                Ok(bytes)
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                if err.to_string().contains("not found") || err.to_string().contains("No such file")
                {
                    Err(Error::Missing(key.into()))
                } else {
                    Err(err)
                }
            }
        }
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let tmp = tempfile_path()?;
        std::fs::write(&tmp, bytes)?;
        let remote = self.remote_path(key);
        if let Some(parent) = PathParent::parent(&remote) {
            let _ = self.sftp_batch(&format!("mkdir {parent}\n"));
        }
        let result = self.sftp_batch(&sftp_put_commands(&tmp, &remote));
        let _ = std::fs::remove_file(&tmp);
        result.map(|_| ())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
        let output = self.ssh_find()?;
        let mut keys = Vec::new();
        for line in output.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let key = line
                .strip_prefix(&self.root)
                .unwrap_or(line)
                .trim_start_matches('/');
            if prefix.is_empty() || key.starts_with(prefix) {
                keys.push(key.to_string());
            }
        }
        keys.sort();
        Ok(keys)
    }

    fn delete(&self, key: &str) -> Result<(), Error> {
        let _ = self.sftp_batch(&format!("rm {}\n", self.remote_path(key)));
        Ok(())
    }
}

impl SshStore {
    fn ssh_find(&self) -> Result<String, Error> {
        let mut command = Command::new("ssh");
        if let Some(port) = self.port {
            command.arg("-p").arg(port.to_string());
        }
        command.arg(&self.target);
        command.arg(format!("find {} -type f", self.root));
        let output = command
            .output()
            .map_err(|err| Error::Ssh(err.to_string()))?;
        if !output.status.success() {
            return Err(Error::Ssh(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

struct PathParent;

impl PathParent {
    fn parent(path: &str) -> Option<&str> {
        path.rsplit_once('/').map(|(parent, _)| parent)
    }
}

fn tempfile_path() -> Result<String, Error> {
    let mut path = std::env::temp_dir();
    let mut bytes = [0u8; 8];
    getrandom_fill(&mut bytes)?;
    path.push(format!("atlas-sftp-{}", hex_bytes(&bytes)));
    Ok(path.to_string_lossy().into_owned())
}

fn getrandom_fill(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(bytes).map_err(|_| Error::Ssh("random generation failed".into()))
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
