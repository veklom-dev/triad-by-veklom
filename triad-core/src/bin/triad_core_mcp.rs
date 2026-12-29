use std::io::{self, BufReader, BufWriter};
use triad_core::mcp::McpEngine;
use triad_core::win32_job_object::Win32MemoryJob;

fn main() -> io::Result<()> {
    // RCPT-1428: Attach triad-core-mcp to an OS-enforced Win32 Job Object memory cap
    // for its entire lifetime (configurable via TRIAD_MEMORY_CAP_MB, default 256 MB).
    let cap_mb: usize = std::env::var("TRIAD_MEMORY_CAP_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&v| v >= 32)
        .unwrap_or(256);
    let cap_bytes = cap_mb * 1024 * 1024;
    let _job_guard = match Win32MemoryJob::create_with_memory_limit(cap_bytes, cap_bytes, true) {
        Ok(job) => {
            if let Err(err) = job.assign_current_process() {
                eprintln!("[triad-core-mcp] Win32 Job Object self-assign skipped: {err}");
            }
            Some(job)
        }
        Err(err) => {
            eprintln!("[triad-core-mcp] Win32 Job Object init skipped: {err}");
            None
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    let mut engine = McpEngine::new();
    engine.serve_stdio(reader, writer)
}
