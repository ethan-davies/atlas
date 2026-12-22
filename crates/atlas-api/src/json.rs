use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonError {
    pub error: String,
}

pub fn encode_bytes(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn decode_bytes(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|_| "invalid hex bytes".into())
}
