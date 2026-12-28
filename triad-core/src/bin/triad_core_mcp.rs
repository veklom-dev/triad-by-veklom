use std::io::{self, BufReader, BufWriter};
use triad_core::mcp::McpEngine;

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    let mut engine = McpEngine::new();
    engine.serve_stdio(reader, writer)
}
