#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = atlas_core::validate_path(text);
        let _ = atlas_core::normalize_path(text);
    }
});
