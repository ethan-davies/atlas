#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = atlas_core::PullRequest::decode(data);
    let _ = atlas_core::PullRequestComment::decode(data);
});
