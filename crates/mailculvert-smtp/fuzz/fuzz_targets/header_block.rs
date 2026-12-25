#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| mailculvert_smtp::fuzzing::header_block(data));
