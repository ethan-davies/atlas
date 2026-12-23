use std::path::Path;

use atlas_testkit::write_file;

#[derive(Clone, Debug)]
pub struct Fixture {
    pub files: usize,
    pub commits: usize,
    pub scopes: usize,
    pub seed: u64,
}

impl Fixture {
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut fixture = Self {
            files: 400,
            commits: 4,
            scopes: 3,
            seed: 1,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {arg}"))?;
            match arg.as_str() {
                "--files" => fixture.files = parse(&value, "--files")?,
                "--commits" => fixture.commits = parse(&value, "--commits")?,
                "--scopes" => fixture.scopes = parse(&value, "--scopes")?,
                "--seed" => fixture.seed = parse(&value, "--seed")?,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        if fixture.files == 0 || fixture.commits == 0 || fixture.scopes == 0 {
            return Err("files, commits, and scopes must be greater than zero".into());
        }
        Ok(fixture)
    }

    pub fn write(&self, root: &Path) -> Result<(), String> {
        write_file(root, "policy-placeholder.txt", "atlas benchmark\n");
        for index in 0..self.files {
            let scope = index % self.scopes;
            let path = format!("scope-{scope}/dir-{}/file-{index}.txt", index % 32);
            write_file(root, &path, &self.contents(index, 0));
        }
        Ok(())
    }

    pub fn touch(&self, root: &Path, commit: usize) -> Result<(), String> {
        let index = (self.seed as usize + commit) % self.files;
        let scope = index % self.scopes;
        let path = format!("scope-{scope}/dir-{}/file-{index}.txt", index % 32);
        write_file(root, &path, &self.contents(index, commit));
        Ok(())
    }

    fn contents(&self, index: usize, commit: usize) -> String {
        format!(
            "seed={} file={} commit={} payload={:08x}\n",
            self.seed,
            index,
            commit,
            mix(self.seed, index as u64, commit as u64)
        )
    }
}

fn parse<T: std::str::FromStr>(value: &str, flag: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("invalid value for {flag}: {value}"))
}

fn mix(seed: u64, index: u64, commit: u64) -> u64 {
    seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ index.wrapping_mul(0xC2B2_AE3D_27D4_EB4F)
        ^ commit.wrapping_mul(0x1656_67B1_9E37_79F9)
}
