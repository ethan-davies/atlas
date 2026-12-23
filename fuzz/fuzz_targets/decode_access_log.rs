#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = atlas_accesslog::decode_log(data) {
        let _ = atlas_accesslog::verify_and_replay(&entries);
    }
    let _ = atlas_accesslog::AccessEntry::decode(data);
});
