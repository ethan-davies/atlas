use std::fs;
use std::io;
use std::path::Path;

pub fn atomic_replace(tmp: &Path, dest: &Path) -> io::Result<()> {
    match fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(_) if dest.exists() => {
            if dest.is_dir() {
                fs::remove_dir_all(dest)?;
            } else {
                fs::remove_file(dest)?;
            }
            fs::rename(tmp, dest)
        }
        Err(err) => Err(err),
    }
}

pub fn restrict_file(path: &Path) -> io::Result<()> {
    restrict(path, false)
}

pub fn restrict_dir(path: &Path) -> io::Result<()> {
    restrict(path, true)
}

fn restrict(path: &Path, directory: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if directory { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(windows)]
    {
        restrict_windows(path, directory)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, directory);
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows(path: &Path, directory: bool) -> io::Result<()> {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .map_err(|_| io::Error::other("cannot determine current user for file restriction"))?;
    let grant = if directory {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let status = std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(grant)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "failed to restrict permissions on {}",
            path.display()
        )))
    }
}
