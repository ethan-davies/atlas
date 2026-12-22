use std::fs;
use std::path::Path;

pub fn write_file(root: &Path, path: &str, contents: &str) {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(full, contents).expect("write file");
}
