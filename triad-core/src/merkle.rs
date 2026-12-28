use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::physics::NodeState;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleUpdateReport {
    pub dag_root_hash: String,
    pub leaf_count: usize,
    pub hashes_executed: usize,
    pub hashes_skipped: usize,
    pub branch_hashes_executed: usize,
    pub branch_hashes_skipped: usize,
    pub total_evaluations: usize,
    pub hash_skip_pct: f64,
    pub leaf_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct SparseMerkleDag {
    leaves: BTreeMap<String, [u8; 32]>,
    id_to_slot: HashMap<String, usize>,
    cached_levels: Vec<Vec<[u8; 32]>>,
    cached_root: [u8; 32],
    dirty_scratch_a: Vec<usize>,
    dirty_scratch_b: Vec<usize>,
    preimage_scratch: String,
    cumulative_executed: usize,
    cumulative_skipped: usize,
}

impl Default for SparseMerkleDag {
    fn default() -> Self {
        Self::new()
    }
}

impl SparseMerkleDag {
    pub fn empty_root_bytes() -> [u8; 32] {
        *blake3::hash(b"triad:dag:empty:v1").as_bytes()
    }

    pub fn empty_root_hex() -> String {
        to_hex(&Self::empty_root_bytes())
    }

    pub fn new() -> Self {
        Self {
            leaves: BTreeMap::new(),
            id_to_slot: HashMap::new(),
            cached_levels: Vec::new(),
            cached_root: Self::empty_root_bytes(),
            dirty_scratch_a: Vec::new(),
            dirty_scratch_b: Vec::new(),
            preimage_scratch: String::with_capacity(192),
            cumulative_executed: 0,
            cumulative_skipped: 0,
        }
    }

    #[inline]
    pub fn compute_leaf_hash(node: &NodeState) -> [u8; 32] {
        let mut buf = String::with_capacity(160);
        let _ = write!(
            &mut buf,
            "triad:leaf:v1:{}:{:.6}:{:.6}:{:.6}:{:.6}:{:.6}:{:.6}",
            node.id,
            node.p_real[0],
            node.p_real[1],
            node.p_real[2],
            node.vel[0],
            node.vel[1],
            node.vel[2]
        );
        *blake3::hash(buf.as_bytes()).as_bytes()
    }

    #[inline]
    fn compute_leaf_hash_buffered(&mut self, node: &NodeState) -> [u8; 32] {
        self.preimage_scratch.clear();
        let _ = write!(
            &mut self.preimage_scratch,
            "triad:leaf:v1:{}:{:.6}:{:.6}:{:.6}:{:.6}:{:.6}:{:.6}",
            node.id,
            node.p_real[0],
            node.p_real[1],
            node.p_real[2],
            node.vel[0],
            node.vel[1],
            node.vel[2]
        );
        *blake3::hash(self.preimage_scratch.as_bytes()).as_bytes()
    }

    #[inline]
    pub fn compute_branch_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 14 + 32 + 32];
        buf[..14].copy_from_slice(b"triad:node:v1:");
        buf[14..46].copy_from_slice(left);
        buf[46..78].copy_from_slice(right);
        *blake3::hash(&buf).as_bytes()
    }

    pub fn root_hex(&self) -> String {
        to_hex(&self.cached_root)
    }

    pub fn leaf_hex(&self, node_id: &str) -> Option<String> {
        self.leaves.get(node_id).map(to_hex)
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    pub fn cumulative_stats(&self) -> (usize, usize) {
        (self.cumulative_executed, self.cumulative_skipped)
    }

    /// Rebuilds the dense slot index and full binary Merkle tree from `self.leaves`
    /// (invoked only when new node IDs change tree topology).
    fn rebuild_full_tree(&mut self) -> usize {
        let leaf_count = self.leaves.len();
        self.id_to_slot.clear();
        self.id_to_slot.reserve(leaf_count);

        self.cached_levels.clear();
        let mut level0 = Vec::with_capacity(leaf_count);
        for (slot, (id, hash)) in self.leaves.iter().enumerate() {
            self.id_to_slot.insert(id.clone(), slot);
            level0.push(*hash);
        }
        self.cached_levels.push(level0);

        let mut branch_executed = 0usize;
        let mut lvl = 0usize;
        while self.cached_levels[lvl].len() > 1 {
            let cur_len = self.cached_levels[lvl].len();
            let pair_count = (cur_len + 1) / 2;
            let mut next_level = Vec::with_capacity(pair_count);
            for p in 0..pair_count {
                let left_idx = p * 2;
                let right_idx = if left_idx + 1 < cur_len {
                    left_idx + 1
                } else {
                    left_idx
                };
                let h = Self::compute_branch_hash(
                    &self.cached_levels[lvl][left_idx],
                    &self.cached_levels[lvl][right_idx],
                );
                next_level.push(h);
                branch_executed += 1;
            }
            self.cached_levels.push(next_level);
            lvl += 1;
        }

        self.cached_root = if leaf_count == 1 {
            Self::compute_branch_hash(&self.cached_levels[0][0], &self.cached_levels[0][0])
        } else if let Some(top) = self.cached_levels.last().and_then(|l| l.first()) {
            *top
        } else {
            Self::empty_root_bytes()
        };

        branch_executed
    }

    /// Updates the Sparse-Dirty Merkle DAG from the provided node slice.
    /// Steady-state frames run in O(dirty * log N) with zero String/Vec heap allocations.
    pub fn update(&mut self, nodes: &[NodeState]) -> MerkleUpdateReport {
        if nodes.is_empty() && self.leaves.is_empty() {
            self.cached_root = Self::empty_root_bytes();
            self.cached_levels.clear();
            self.id_to_slot.clear();
            return MerkleUpdateReport {
                dag_root_hash: Self::empty_root_hex(),
                leaf_count: 0,
                hashes_executed: 0,
                hashes_skipped: 0,
                branch_hashes_executed: 0,
                branch_hashes_skipped: 0,
                total_evaluations: 0,
                hash_skip_pct: 100.0,
                leaf_hashes: BTreeMap::new(),
            };
        }

        let mut step_executed = 0usize;
        let mut step_skipped = 0usize;
        let mut topology_changed = false;
        self.dirty_scratch_a.clear();

        for node in nodes {
            if let Some(&slot) = self.id_to_slot.get(node.id.as_str()) {
                if node.dirty {
                    let hash = self.compute_leaf_hash_buffered(node);
                    if let Some(entry) = self.leaves.get_mut(node.id.as_str()) {
                        *entry = hash;
                    }
                    if let Some(level0) = self.cached_levels.first_mut() {
                        if slot < level0.len() {
                            level0[slot] = hash;
                        }
                    }
                    self.dirty_scratch_a.push(slot);
                    step_executed += 1;
                } else {
                    step_skipped += 1;
                }
            } else {
                let hash = self.compute_leaf_hash_buffered(node);
                self.leaves.insert(node.id.clone(), hash);
                topology_changed = true;
                step_executed += 1;
            }
        }

        let mut branch_executed = 0usize;
        let mut branch_skipped = 0usize;

        if topology_changed || self.cached_levels.is_empty() {
            branch_executed = self.rebuild_full_tree();
        } else {
            let total_branches: usize = self
                .cached_levels
                .iter()
                .skip(1)
                .map(|lvl| lvl.len())
                .sum();

            if !self.dirty_scratch_a.is_empty() {
                if self.leaves.len() == 1 {
                    self.cached_root = Self::compute_branch_hash(
                        &self.cached_levels[0][0],
                        &self.cached_levels[0][0],
                    );
                } else {
                    self.dirty_scratch_a.sort_unstable();
                    self.dirty_scratch_a.dedup();

                    let num_levels = self.cached_levels.len();
                    for lvl in 0..num_levels.saturating_sub(1) {
                        self.dirty_scratch_b.clear();
                        let cur_len = self.cached_levels[lvl].len();
                        let mut last_parent = usize::MAX;

                        for &child_idx in &self.dirty_scratch_a {
                            let parent_idx = child_idx >> 1;
                            if parent_idx == last_parent {
                                continue;
                            }
                            last_parent = parent_idx;
                            let left_idx = parent_idx << 1;
                            let right_idx = if left_idx + 1 < cur_len {
                                left_idx + 1
                            } else {
                                left_idx
                            };
                            let h = Self::compute_branch_hash(
                                &self.cached_levels[lvl][left_idx],
                                &self.cached_levels[lvl][right_idx],
                            );
                            self.cached_levels[lvl + 1][parent_idx] = h;
                            self.dirty_scratch_b.push(parent_idx);
                            branch_executed += 1;
                        }

                        std::mem::swap(&mut self.dirty_scratch_a, &mut self.dirty_scratch_b);
                        if self.dirty_scratch_a.is_empty() {
                            break;
                        }
                    }

                    if let Some(top) = self.cached_levels.last().and_then(|l| l.first()) {
                        self.cached_root = *top;
                    }
                }
            }
            branch_skipped = total_branches.saturating_sub(branch_executed);
        }

        self.cumulative_executed += step_executed;
        self.cumulative_skipped += step_skipped;

        let total = step_executed + step_skipped;
        let skip_pct = if total > 0 {
            ((step_skipped as f64 / total as f64) * 10000.0).round() / 100.0
        } else {
            100.0
        };

        // Populate full leaf_hashes map for small interactive/MCP batches (<=256 nodes);
        // avoid allocating 10,000+ hex Strings per frame on high-density 5,000-node streams.
        let leaf_hashes = if self.leaves.len() <= 256 {
            self.leaves
                .iter()
                .map(|(k, v)| (k.clone(), to_hex(v)))
                .collect()
        } else {
            BTreeMap::new()
        };

        MerkleUpdateReport {
            dag_root_hash: to_hex(&self.cached_root),
            leaf_count: self.leaves.len(),
            hashes_executed: step_executed,
            hashes_skipped: step_skipped,
            branch_hashes_executed: branch_executed,
            branch_hashes_skipped: branch_skipped,
            total_evaluations: total,
            hash_skip_pct: skip_pct,
            leaf_hashes,
        }
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn to_hex(bytes: &[u8; 32]) -> String {
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_DIGITS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
    }
    // SAFETY: HEX_DIGITS contains strictly ASCII hex bytes.
    unsafe { String::from_utf8_unchecked(out.to_vec()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(id: &str, x: f64, dirty: bool) -> NodeState {
        let mut n = NodeState::new(id, id, [x, 1.0, 0.5], 1000);
        n.dirty = dirty;
        n
    }

    #[test]
    fn empty_dag_matches_domain_root() {
        let mut dag = SparseMerkleDag::new();
        let report = dag.update(&[]);
        assert_eq!(report.dag_root_hash, SparseMerkleDag::empty_root_hex());
        assert_eq!(report.leaf_count, 0);
    }

    #[test]
    fn clean_nodes_skip_leaf_and_branch_hashing() {
        let mut dag = SparseMerkleDag::new();
        let n1 = sample_node("node-01", 1.0, true);
        let n2 = sample_node("node-02", 2.0, true);
        let n3 = sample_node("node-03", 3.0, true);
        let n4 = sample_node("node-04", 4.0, true);

        let r1 = dag.update(&[n1.clone(), n2.clone(), n3.clone(), n4.clone()]);
        assert_eq!(r1.hashes_executed, 4);
        assert_eq!(r1.hashes_skipped, 0);
        assert_eq!(r1.branch_hashes_executed, 3);
        assert_eq!(r1.branch_hashes_skipped, 0);

        // Now all 4 are clean: even if p_real were slightly jittered in memory, dirty=false skips recompute
        let c1 = sample_node("node-01", 1.001, false);
        let c2 = sample_node("node-02", 2.001, false);
        let c3 = sample_node("node-03", 3.001, false);
        let c4 = sample_node("node-04", 4.001, false);

        let r2 = dag.update(&[c1.clone(), c2.clone(), c3.clone(), c4.clone()]);
        assert_eq!(r2.hashes_executed, 0);
        assert_eq!(r2.hashes_skipped, 4);
        assert_eq!(r2.branch_hashes_executed, 0);
        assert_eq!(r2.branch_hashes_skipped, 3);
        assert_eq!(r2.hash_skip_pct, 100.0);
        assert_eq!(r2.dag_root_hash, r1.dag_root_hash);

        // Dirty only node-01: 1 leaf recomputed, 3 skipped; 2 branch hashes recomputed (left child + root), 1 branch skipped (right subtree 03+04)
        let d1 = sample_node("node-01", 1.5, true);
        let r3 = dag.update(&[d1, c2, c3, c4]);
        assert_eq!(r3.hashes_executed, 1);
        assert_eq!(r3.hashes_skipped, 3);
        assert_eq!(r3.branch_hashes_executed, 2);
        assert_eq!(r3.branch_hashes_skipped, 1);
        assert_ne!(r3.dag_root_hash, r1.dag_root_hash);
    }

    #[test]
    fn root_hash_is_deterministic_across_input_order() {
        let a = sample_node("node-a", 1.0, true);
        let b = sample_node("node-b", 2.0, true);
        let c = sample_node("node-c", 3.0, true);

        let mut dag1 = SparseMerkleDag::new();
        let r1 = dag1.update(&[a.clone(), b.clone(), c.clone()]);

        let mut dag2 = SparseMerkleDag::new();
        let r2 = dag2.update(&[c, a, b]);

        assert_eq!(r1.dag_root_hash, r2.dag_root_hash);
    }
}
