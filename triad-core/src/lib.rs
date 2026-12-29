//! Triad Core — Compiled Rust Physics, Merkle DAG, SEKED Governance Kernel, and MCP Server.

pub mod ffi;
pub mod mcp;
pub mod merkle;
pub mod physics;
pub mod rcpt1330_guard;
pub mod seked;
pub mod shm_ring;
pub mod win32_job_object;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TriadCoreError {
    #[error("invalid physics step input: {0}")]
    InvalidPhysicsInput(String),

    #[error("invalid SEKED parameter: {0}")]
    InvalidSekedInput(String),

    #[error("wire frame decode error: {0}")]
    WireFrameError(String),

    #[error("merkle DAG error: {0}")]
    MerkleError(String),

    #[error("MCP JSON-RPC error ({code}): {message}")]
    McpError { code: i64, message: String },
}
