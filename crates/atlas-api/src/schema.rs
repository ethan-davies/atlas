pub use crate::SCHEMA_PROTO;

pub fn rpc_names(proto: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in proto.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("rpc ") else {
            continue;
        };
        if let Some(name) = rest.split('(').next() {
            names.push(name.trim().to_string());
        }
    }
    names
}

pub fn http_path(rpc: &str) -> String {
    format!("/v1/{}", snake_case(rpc))
}

pub fn snake_case(name: &str) -> String {
    let mut out = String::new();
    for (index, ch) in name.chars().enumerate() {
        if ch.is_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn streaming_rpcs() -> &'static [&'static str] {
    &["Subscribe"]
}
