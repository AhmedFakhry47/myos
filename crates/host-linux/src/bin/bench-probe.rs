//! Times `openat` from the agent's point of view.
//!
//! Deliberately uses raw `libc::open` rather than `std::fs`: we are measuring
//! the cost the gate adds to a syscall, and std's buffering and metadata calls
//! would bury it. Each sample is one open plus one close; the close is
//! ungated, so it appears in both the baseline and the gated run and cancels
//! out of the delta.
//!
//! Usage: bench-probe <path> <iterations>

#[cfg(target_os = "linux")]
fn main() {
    use std::ffi::CString;
    use std::time::Instant;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = CString::new(args[0].clone()).unwrap();
    let n: usize = args[1].parse().unwrap();

    // Preallocate: a reallocation mid-measurement would land in a sample.
    let mut samples: Vec<u64> = Vec::with_capacity(n);

    // Warm up so first-call effects (page faults, dcache misses, the
    // supervisor's first scheduling) are not counted as steady state.
    for _ in 0..64 {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
    }

    for _ in 0..n {
        let t = Instant::now();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
        let elapsed = t.elapsed().as_nanos() as u64;
        if fd < 0 {
            println!(
                "ERROR open failed errno={}",
                std::io::Error::last_os_error()
            );
            return;
        }
        unsafe { libc::close(fd) };
        samples.push(elapsed);
    }

    samples.sort_unstable();
    let pct = |p: f64| samples[((samples.len() - 1) as f64 * p) as usize];
    let mean = samples.iter().sum::<u64>() / samples.len() as u64;
    println!(
        "n={} mean_ns={} p50_ns={} p90_ns={} p99_ns={}",
        samples.len(),
        mean,
        pct(0.50),
        pct(0.90),
        pct(0.99)
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bench-probe requires Linux");
}
