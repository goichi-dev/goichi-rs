#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| goichi::fuzzing::headers(data));
