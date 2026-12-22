use std::fs;
use std::path::Path;

pub fn load_token(spec: &str) -> Result<Vec<u8>, String> {
    let path = Path::new(spec);
    if path.exists() {
        return fs::read(path).map_err(|err| err.to_string());
    }
    hex::decode(spec).map_err(|_| format!("invalid token {spec}"))
}
