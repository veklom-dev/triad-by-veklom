use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::merkle::{MerkleUpdateReport, SparseMerkleDag};
use crate::physics::{
    run_priority_dropper, step_node, NodeState, PhysicsThresholds, RingBufferSlot, SensorInput,
    CONFIDENCE_DECAY_MS, DEADBAND_MM, DRIFT_RESET_MM, GAMMA, MASS_KG, RING_BUFFER_CAPACITY,
    SPRING_K,
};
use crate::seked::{
    evaluate_state, run_100k_matrix_verification, DeltaMm, ProductFace, SekedPrimitives,
    SekedRuleProfile,
};

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub id: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, data: Value) -> Self {
        let text = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({
                "content": [{ "type": "text", "text": text }],
                "data": data
            })),
            error: None,
        }
    }

    pub fn ok_raw(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StepTelemetryParams {
    nodes: Vec<SensorInput>,
    #[serde(default = "default_dt")]
    dt_sec: f64,
    #[serde(default)]
    thresholds: Option<PhysicsThresholds>,
}

fn default_dt() -> f64 {
    0.016
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SekedEvalParams {
    e: u8,
    r: u8,
    c: u8,
    d: u8,
    s: u8,
    #[serde(default)]
    profile: Option<SekedRuleProfile>,
    #[serde(default)]
    face: Option<ProductFace>,
    #[serde(default)]
    delta_mm: Option<DeltaMm>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SekedVerify100kParams {
    #[serde(default)]
    profile: Option<SekedRuleProfile>,
}

pub struct McpEngine {
    nodes: BTreeMap<String, NodeState>,
    dag: SparseMerkleDag,
    last_merkle_report: Option<MerkleUpdateReport>,
    last_ring_buffer: Vec<RingBufferSlot>,
    packets_suppressed: usize,
    packets_transmitted: usize,
    dropped_ambient_count: usize,
    reset_events_count: usize,
    decay_lockout_count: usize,
    step_count: u64,
}

impl Default for McpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl McpEngine {
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            dag: SparseMerkleDag::new(),
            last_merkle_report: None,
            last_ring_buffer: Vec::new(),
            packets_suppressed: 0,
            packets_transmitted: 0,
            dropped_ambient_count: 0,
            reset_events_count: 0,
            decay_lockout_count: 0,
            step_count: 0,
        }
    }

    pub fn handle_line(&mut self, line: &str) -> Option<JsonRpcResponse> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("Parse error: {}", e),
                ));
            }
        };
        if req.jsonrpc.as_deref() != Some("2.0") || req.method.trim().is_empty() {
            return Some(JsonRpcResponse::err(
                req.id,
                -32600,
                "Invalid Request: jsonrpc must be '2.0' and method must be non-empty.",
            ));
        }
        Some(self.dispatch(req))
    }

    pub fn dispatch(&mut self, req: JsonRpcRequest) -> JsonRpcResponse {
        match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok_raw(
                req.id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "triad-core-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": { "tools": {} }
                }),
            ),
            "tools/list" => JsonRpcResponse::ok_raw(
                req.id,
                json!({
                    "tools": [
                        {
                            "name": "triad_health",
                            "description": "Reports triad-core engine readiness, physics constants, and Merkle DAG summary.",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "triad_step_telemetry",
                            "description": "Steps Kelvin-Voigt predictive twins on real external sensor inputs, runs 0.8mm deadband + 15mm drift reset + 400ms decay gate + 24-slot priority dropper, and updates Sparse-Dirty BLAKE3 Merkle DAG.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "nodes": { "type": "array" },
                                    "dtSec": { "type": "number" },
                                    "thresholds": { "type": "object" }
                                },
                                "required": ["nodes"]
                            }
                        },
                        {
                            "name": "triad_get_dag_root",
                            "description": "Returns the current Sparse-Dirty BLAKE3 Merkle DAG root hash and hash-skip telemetry.",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "triad_seked_evaluate",
                            "description": "Evaluates 5 SEKED primitives (E,R,C,D,S in 0..9) -> ratios, 1-of-9 directive, and 23-byte Big-Endian Int16 + CRC32C wire frame.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "e": { "type": "integer" },
                                    "r": { "type": "integer" },
                                    "c": { "type": "integer" },
                                    "d": { "type": "integer" },
                                    "s": { "type": "integer" },
                                    "profile": { "type": "string" },
                                    "face": { "type": "string" }
                                },
                                "required": ["e", "r", "c", "d", "s"]
                            }
                        },
                        {
                            "name": "triad_seked_verify_100k",
                            "description": "Executes exhaustive 100,000-state SEKED verification sweep (00000..99999) asserting zero singularities.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "profile": { "type": "string" }
                                }
                            }
                        }
                    ]
                }),
            ),
            "tools/call" => self.handle_tool_call(req.id, req.params),
            other => JsonRpcResponse::err(
                req.id,
                -32601,
                format!("Method not found: {}", other),
            ),
        }
    }

    fn handle_tool_call(&mut self, id: Value, params: Value) -> JsonRpcResponse {
        let name = match params.get("name").and_then(|v| v.as_str()) {
            Some(n) if !n.trim().is_empty() => n,
            _ => return JsonRpcResponse::err(id, -32602, "Invalid params: missing tool 'name'."),
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

        match name {
            "triad_health" => {
                let (exec, skip) = self.dag.cumulative_stats();
                let total = exec + skip;
                let skip_pct = if total > 0 {
                    ((skip as f64 / total as f64) * 10000.0).round() / 100.0
                } else {
                    100.0
                };
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "status": "ok",
                        "engine": "triad-core",
                        "version": env!("CARGO_PKG_VERSION"),
                        "dagRootHash": self.dag.root_hex(),
                        "nodeCount": self.nodes.len(),
                        "stepCount": self.step_count,
                        "hashesExecuted": exec,
                        "hashesSkipped": skip,
                        "hashSkipPct": skip_pct,
                        "constants": {
                            "massKg": MASS_KG,
                            "gamma": GAMMA,
                            "springK": SPRING_K,
                            "deadbandMm": DEADBAND_MM,
                            "driftResetMm": DRIFT_RESET_MM,
                            "confidenceDecayMs": CONFIDENCE_DECAY_MS,
                            "ringBufferCapacity": RING_BUFFER_CAPACITY
                        }
                    }),
                )
            }
            "triad_step_telemetry" => {
                let parsed: StepTelemetryParams = match serde_json::from_value(args) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(
                            id,
                            -32602,
                            format!("Invalid triad_step_telemetry params: {}", e),
                        )
                    }
                };
                if parsed.nodes.is_empty() {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Invalid triad_step_telemetry params: 'nodes' must be non-empty.",
                    );
                }
                let thresholds = parsed.thresholds.unwrap_or_default();
                let mut updated_nodes = Vec::with_capacity(parsed.nodes.len());
                let mut candidates = Vec::new();
                let mut step_suppressed = 0usize;
                let mut step_transmitted = 0usize;
                let mut step_resets = 0usize;
                let mut step_decays = 0usize;

                for input in &parsed.nodes {
                    if input.node_id.trim().is_empty() {
                        return JsonRpcResponse::err(
                            id,
                            -32602,
                            "Invalid triad_step_telemetry params: node_id cannot be empty.",
                        );
                    }
                    let prev = self.nodes.get(&input.node_id).cloned().unwrap_or_else(|| {
                        NodeState::new(
                            input.node_id.clone(),
                            input
                                .label
                                .clone()
                                .unwrap_or_else(|| input.node_id.clone()),
                            input.p_real,
                            input.timestamp_ms,
                        )
                    });
                    let next = match step_node(
                        &prev,
                        input,
                        parsed.dt_sec,
                        input.signal_age_ms,
                        &thresholds,
                    ) {
                        Ok(n) => n,
                        Err(e) => return JsonRpcResponse::err(id, -32602, e.to_string()),
                    };

                    if next.deadband_suppressed {
                        step_suppressed += 1;
                    } else {
                        step_transmitted += 1;
                        candidates.push(RingBufferSlot {
                            slot_index: candidates.len(),
                            node_id: next.id.clone(),
                            kinetic_energy: next.kinetic_energy,
                            deviation_mm: next.deviation_mm,
                            is_impulse: input.is_impulse || next.reset_to_real,
                            accepted: true,
                            timestamp_ms: input.timestamp_ms,
                        });
                    }
                    if next.reset_to_real {
                        step_resets += 1;
                    }
                    if next.confidence_decay_active {
                        step_decays += 1;
                    }

                    self.nodes.insert(next.id.clone(), next.clone());
                    updated_nodes.push(next);
                }

                let dropper = run_priority_dropper(
                    candidates,
                    RING_BUFFER_CAPACITY,
                    thresholds.priority_dropper_enabled,
                );
                let all_nodes: Vec<NodeState> = self.nodes.values().cloned().collect();
                let merkle_report = self.dag.update(&all_nodes);

                self.packets_suppressed += step_suppressed;
                self.packets_transmitted += step_transmitted;
                self.dropped_ambient_count += dropper.dropped_ambient_count;
                self.reset_events_count += step_resets;
                self.decay_lockout_count = step_decays;
                self.last_ring_buffer = dropper.retained.clone();
                self.last_merkle_report = Some(merkle_report.clone());
                self.step_count += 1;

                let (cum_exec, cum_skip) = self.dag.cumulative_stats();
                let cum_eval = cum_exec + cum_skip;
                let hash_skip_pct = if cum_eval > 0 {
                    ((cum_skip as f64 / cum_eval as f64) * 10000.0).round() / 100.0
                } else {
                    100.0
                };
                let total_pkts = self.packets_suppressed + self.packets_transmitted;
                let bw_reduction_pct = if total_pkts > 0 {
                    ((self.packets_suppressed as f64 / total_pkts as f64) * 1000.0).round() / 10.0
                } else {
                    0.0
                };

                JsonRpcResponse::ok(
                    id,
                    json!({
                        "nodes": updated_nodes,
                        "ringBuffer": dropper.retained,
                        "merkle": merkle_report,
                        "metrics": {
                            "dagRootHash": merkle_report.dag_root_hash,
                            "totalHashEvaluations": cum_eval,
                            "hashesExecuted": cum_exec,
                            "hashesSkipped": cum_skip,
                            "hashSkipPct": hash_skip_pct,
                            "bandwidthReductionPct": bw_reduction_pct,
                            "packetsSuppressed": self.packets_suppressed,
                            "packetsTransmitted": self.packets_transmitted,
                            "droppedAmbientCount": self.dropped_ambient_count,
                            "resetEventsCount": self.reset_events_count,
                            "decayLockoutCount": self.decay_lockout_count,
                            "ringBufferCapacity": dropper.ring_buffer_capacity,
                            "ringBufferUsed": dropper.ring_buffer_used
                        }
                    }),
                )
            }
            "triad_get_dag_root" => {
                let (exec, skip) = self.dag.cumulative_stats();
                let total = exec + skip;
                let skip_pct = if total > 0 {
                    ((skip as f64 / total as f64) * 10000.0).round() / 100.0
                } else {
                    100.0
                };
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "dagRootHash": self.dag.root_hex(),
                        "hashAlgorithm": "BLAKE3-Sparse-Dirty-DAG",
                        "leafCount": self.dag.leaf_count(),
                        "hashesExecuted": exec,
                        "hashesSkipped": skip,
                        "hashSkipPct": skip_pct,
                        "lastReport": self.last_merkle_report
                    }),
                )
            }
            "triad_seked_evaluate" => {
                let parsed: SekedEvalParams = match serde_json::from_value(args) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(
                            id,
                            -32602,
                            format!("Invalid triad_seked_evaluate params: {}", e),
                        )
                    }
                };
                let primitives =
                    match SekedPrimitives::new(parsed.e, parsed.r, parsed.c, parsed.d, parsed.s) {
                        Ok(p) => p,
                        Err(e) => return JsonRpcResponse::err(id, -32602, e.to_string()),
                    };
                let eval = evaluate_state(
                    primitives,
                    parsed.profile.unwrap_or_default(),
                    parsed.face.unwrap_or_default(),
                    parsed.delta_mm.unwrap_or_default(),
                );
                JsonRpcResponse::ok(id, serde_json::to_value(eval).unwrap_or(Value::Null))
            }
            "triad_seked_verify_100k" => {
                let parsed: SekedVerify100kParams =
                    serde_json::from_value(args).unwrap_or(SekedVerify100kParams { profile: None });
                let report = run_100k_matrix_verification(parsed.profile.unwrap_or_default());
                JsonRpcResponse::ok(id, serde_json::to_value(report).unwrap_or(Value::Null))
            }
            unknown => JsonRpcResponse::err(
                id,
                -32601,
                format!("Unknown MCP tool: {}", unknown),
            ),
        }
    }

    pub fn serve_stdio<R: BufRead, W: Write>(&mut self, reader: R, mut writer: W) -> std::io::Result<()> {
        for line_res in reader.lines() {
            let line = line_res?;
            if let Some(resp) = self.handle_line(&line) {
                let encoded = serde_json::to_string(&resp)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                writeln!(writer, "{}", encoded)?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_framing_and_error_codes() {
        let mut engine = McpEngine::new();

        // Malformed JSON -> -32700
        let err_parse = engine.handle_line("{bad-json").unwrap();
        assert_eq!(err_parse.error.unwrap().code, -32700);

        // Invalid JSON-RPC version -> -32600
        let err_ver = engine
            .handle_line(r#"{"jsonrpc":"1.0","method":"initialize","id":1}"#)
            .unwrap();
        assert_eq!(err_ver.error.unwrap().code, -32600);

        // Unknown method -> -32601
        let err_method = engine
            .handle_line(r#"{"jsonrpc":"2.0","method":"unknown/op","id":2}"#)
            .unwrap();
        assert_eq!(err_method.error.unwrap().code, -32601);

        // Unknown tool -> -32601
        let err_tool = engine
            .handle_line(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"nope"},"id":3}"#)
            .unwrap();
        assert_eq!(err_tool.error.unwrap().code, -32601);

        // Invalid SEKED primitive -> -32602
        let err_args = engine
            .handle_line(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_seked_evaluate","arguments":{"e":12,"r":1,"c":1,"d":1,"s":1}},"id":4}"#)
            .unwrap();
        assert_eq!(err_args.error.unwrap().code, -32602);
    }

    #[test]
    fn stdio_loop_handles_all_five_tools() {
        let input = [
            r#"{"jsonrpc":"2.0","method":"initialize","params":{},"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"tools/list","params":{},"id":2}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_health","arguments":{}},"id":3}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_step_telemetry","arguments":{"dtSec":0.016,"nodes":[{"nodeId":"n1","pReal":[1.05,0.5,0.0],"isImpulse":true,"signalAgeMs":16,"timestampMs":100}]}},"id":4}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_get_dag_root","arguments":{}},"id":5}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_seked_evaluate","arguments":{"e":7,"r":2,"c":8,"d":6,"s":8}},"id":6}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_seked_verify_100k","arguments":{"profile":"triad_runtime"}},"id":7}"#,
        ]
        .join("\n");

        let mut engine = McpEngine::new();
        let mut output = Vec::new();
        engine
            .serve_stdio(std::io::Cursor::new(input.as_bytes()), &mut output)
            .unwrap();

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 7);
        for (idx, line) in lines.iter().enumerate() {
            assert!(line.get("error").is_none(), "unexpected error at line {}: {}", idx, line);
            assert!(line.get("result").is_some());
        }
        assert_eq!(lines[5]["result"]["data"]["directive"], "EXECUTE");
        assert_eq!(lines[6]["result"]["data"]["totalStatesEvaluated"], 100_000);
        assert_eq!(lines[6]["result"]["data"]["zeroSingularities"], true);
    }
}
