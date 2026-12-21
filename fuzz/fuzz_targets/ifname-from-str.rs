#![no_main]
#![allow(missing_docs)]

use libfuzzer_sys::fuzz_target;
use std::str::FromStr;

fuzz_target!(|data: &str| {
    _ = luomu_common::InterfaceName::from_str(data);
});
