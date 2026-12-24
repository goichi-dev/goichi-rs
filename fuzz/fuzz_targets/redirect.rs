#![no_main]

fn resolve(location: &str) -> Option<String> {
    let base = url::Url::parse("https://base.example/dir/page").unwrap();
    base.join(location).ok()?.host_str().map(str::to_owned)
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| goichi::fuzzing::redirect(data, resolve));
