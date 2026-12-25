#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| mailculvert_smtp::fuzzing::line_reader(data));
