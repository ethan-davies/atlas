use std::fs;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct VectorFile {
    pub name: String,
    pub object: String,
    pub canonical_hex: String,
    #[serde(default)]
    pub commit_id_hex: Option<String>,
    #[serde(default)]
    pub commitment_hex: Option<String>,
    #[serde(default)]
    pub hash_hex: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub input_hex: Option<String>,
}

pub fn load_vectors(path: impl AsRef<Path>) -> VectorFile {
    let text = fs::read_to_string(path.as_ref()).expect("read vector file");
    serde_json::from_str(&text).expect("parse vector file")
}

pub fn decode_hex(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("vector hex")
}
