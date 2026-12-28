//! Performs the operations given on argv and reports each result.
//!
//! Driven by the supervisor tests: this process is the *target*, so every
//! `openat` it makes -- including the dynamic loader's -- passes through the
//! gate. Deliberately a normal dynamically linked binary rather than a toy.
//!
//! Each argument is `read:PATH` or `write:PATH`.

use std::io::Write;

fn main() {
    for op in std::env::args().skip(1) {
        let (verb, path) = match op.split_once(':') {
            Some(x) => x,
            None => continue,
        };
        let result = match verb {
            "read" => std::fs::read(path).map(|_| ()),
            "write" => std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .and_then(|mut f| f.write_all(b"x")),
            _ => Err(std::io::Error::other("unknown verb")),
        };
        match result {
            Ok(()) => println!("{verb} {path} OK"),
            Err(e) => println!(
                "{verb} {path} DENIED errno={}",
                e.raw_os_error().unwrap_or(-1)
            ),
        }
    }
}
