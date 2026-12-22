use std::fs;
use std::path::Path;

use atlas_repo::Repository;
use tempfile::tempdir;

fn write(root: &Path, path: &str, contents: &str) {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, contents).unwrap();
}

fn read_opt(root: &Path, path: &str) -> Option<String> {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    fs::read_to_string(full).ok()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0
    }

    fn usize(&mut self, max: usize) -> usize {
        (self.next() as usize) % max.max(1)
    }
}

#[test]
fn randomized_multi_principal_simulation() {
    for seed in 1..6 {
        run_seed(seed);
    }
}

fn run_seed(seed: u64) {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.write_policy(
        br#"
[[rule]]
match = "public/**"
scope = "public"

[[rule]]
match = "secret/**"
scope = "restricted"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();
    let founder = repo.principal_id();
    let guest = repo.add_principal().unwrap();
    repo.grant_scope("public", &guest.to_string()).unwrap();

    write(root, "public/readme.txt", "start\n");
    write(root, "secret/token.txt", "token\n");
    repo.commit("seed").unwrap();

    let mut rng = Rng(seed);
    let mut last_public = "start\n".to_string();
    let mut last_secret = "token\n".to_string();

    for step in 0..16 {
        let principal = if rng.usize(2) == 0 { founder } else { guest };
        repo.use_principal(&principal.to_string()).unwrap();
        match rng.usize(5) {
            0 => {
                let value = format!("p{seed}-{step}\n");
                write(root, "public/readme.txt", &value);
                if repo.commit(&format!("public {step}")).is_ok() {
                    last_public = value;
                }
            }
            1 if principal == founder => {
                let value = format!("s{seed}-{step}\n");
                write(root, "secret/token.txt", &value);
                if repo.commit(&format!("secret {step}")).is_ok() {
                    last_secret = value;
                }
            }
            2 => {
                let name = format!("branch-{step}");
                let _ = repo.create_branch(&name);
            }
            3 => {
                let branches = repo.branches().unwrap();
                if let Some(branch) = branches.get(rng.usize(branches.len()))
                    && branch.target.is_some()
                {
                    let _ = repo.checkout(&branch.name);
                }
            }
            _ => {
                let branches = repo.branches().unwrap();
                if let Some(branch) = branches.iter().find(|branch| !branch.current)
                    && branch.target.is_some()
                {
                    let _ = repo.merge(&branch.name);
                }
            }
        }

        repo.verify(false).unwrap();

        repo.use_principal(&founder.to_string()).unwrap();
        let founder_ids: Vec<_> = repo
            .log()
            .unwrap()
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        let founder_public = read_opt(root, "public/readme.txt");
        let founder_secret = read_opt(root, "secret/token.txt");
        assert!(founder_public.is_some(), "seed {seed} lost the public file");
        assert!(founder_secret.is_some(), "seed {seed} lost the secret file");
        if repo.status().unwrap().conflicts.is_empty() {
            if let Some(text) = founder_public.clone()
                && !text.contains("<<<<<<<")
            {
                last_public = text;
            }
            if let Some(text) = founder_secret.clone() {
                last_secret = text;
            }
        }

        repo.use_principal(&guest.to_string()).unwrap();
        assert!(
            read_opt(root, "secret/token.txt").is_none(),
            "seed {seed} leaked restricted content"
        );
        if let Some(text) = read_opt(root, "public/readme.txt") {
            assert!(
                !text.contains("token") && !text.contains(&format!("s{seed}-")),
                "seed {seed} leaked secret bytes into the public view"
            );
        }
        for entry in repo.log().unwrap() {
            assert!(
                founder_ids.contains(&entry.id),
                "guest saw unknown commit {}",
                entry.id
            );
        }
    }

    repo.use_principal(&founder.to_string()).unwrap();
    repo.verify(true).unwrap();
    let public = read_opt(root, "public/readme.txt").unwrap();
    let secret = read_opt(root, "secret/token.txt").unwrap();
    if !public.contains("<<<<<<<") {
        assert_eq!(public, last_public);
    }
    assert_eq!(secret, last_secret);
}
