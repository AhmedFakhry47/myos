//! Opens each path given on argv and reports the result. Nothing else.
//!
//! Driven by the supervisor tests: this process is the *target*, so it must be
//! a normal dynamically linked program whose every `openat` -- including the
//! dynamic loader's -- passes through the gate.

fn main() {
    for path in std::env::args().skip(1) {
        match std::fs::read(&path) {
            Ok(_) => println!("read {path} OK"),
            Err(e) => println!(
                "read {path} DENIED errno={}",
                e.raw_os_error().unwrap_or(-1)
            ),
        }
    }
}
