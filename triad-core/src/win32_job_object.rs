//! RCPT-1428 — Win32 Job Object Hard Memory-Budget Enforcement &
//! Pre-Indexed Two-Pass Sorted-Range Policy Lookup.
//!
//! - On Windows (`#[cfg(windows)]`), calls `kernel32.dll` directly (`CreateJobObjectW`,
//!   `SetInformationJobObject`, `QueryInformationJobObject`, `AssignProcessToJobObject`,
//!   `CloseHandle`) to enforce real OS-level `JOB_OBJECT_LIMIT_PROCESS_MEMORY` and
//!   `JOB_OBJECT_LIMIT_JOB_MEMORY` caps without external crate dependencies.
//! - Provides `SortedRangePolicyIndex` replacing O(L * R) linear policy scans with
//!   O(log R) binary search plus monotonic versioned churn detection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobMemorySnapshot {
    pub platform: String,
    pub os_enforced: bool,
    pub process_memory_limit_bytes: usize,
    pub job_memory_limit_bytes: usize,
    pub peak_process_memory_used_bytes: usize,
    pub peak_job_memory_used_bytes: usize,
    pub limit_flags: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRangeRule {
    pub start: u64,
    pub end: u64,
    pub action_code: u32,
    pub rule_id: u32,
}

/// Pre-indexed sorted-range policy table (RCPT-1428).
/// Replaces O(L * R) linear scans with O(log R) binary search and tracks
/// monotonic `policy_version` so policy churn is captured deterministically.
#[derive(Debug, Clone)]
pub struct SortedRangePolicyIndex {
    ranges: Vec<PolicyRangeRule>,
    policy_version: u64,
}

impl SortedRangePolicyIndex {
    pub fn build(mut rules: Vec<PolicyRangeRule>, policy_version: u64) -> Self {
        rules.sort_unstable_by_key(|r| (r.start, r.end));
        Self {
            ranges: rules,
            policy_version,
        }
    }

    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// O(log R) binary-search lookup over sorted non-overlapping ranges.
    #[inline]
    pub fn lookup(&self, key: u64) -> Option<PolicyRangeRule> {
        let idx = self.ranges.partition_point(|r| r.start <= key);
        if idx == 0 {
            return None;
        }
        let candidate = self.ranges[idx - 1];
        if key <= candidate.end {
            Some(candidate)
        } else {
            None
        }
    }

    /// Applies an in-place policy churn mutation (updating action_code for a rule_id)
    /// and bumps `policy_version` so callers can detect stale snapshots.
    pub fn apply_churn_update(&mut self, rule_id: u32, new_action_code: u32) -> bool {
        for r in &mut self.ranges {
            if r.rule_id == rule_id {
                r.action_code = new_action_code;
                self.policy_version = self.policy_version.wrapping_add(1);
                return true;
            }
        }
        false
    }

    /// O(R) linear scan baseline for apples-to-apples falsification benchmarking.
    #[inline]
    pub fn linear_scan_baseline(rules: &[PolicyRangeRule], key: u64) -> Option<PolicyRangeRule> {
        for r in rules {
            if key >= r.start && key <= r.end {
                return Some(*r);
            }
        }
        None
    }
}

#[cfg(windows)]
mod win32_ffi {
    use super::JobMemorySnapshot;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::null;

    pub type Handle = isize;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    pub const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn QueryInformationJobObject(
            h_job: Handle,
            job_object_information_class: u32,
            lp_job_object_information: *mut c_void,
            cb_job_object_information_length: u32,
            lp_return_length: *mut u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    /// Real Win32 Job Object enforcing OS-level memory ceilings (`PROCESS_MEMORY` + `JOB_MEMORY`).
    pub struct Win32MemoryJob {
        handle: Handle,
    }

    impl Win32MemoryJob {
        /// Creates a new anonymous Win32 Job Object with hard per-process and per-job memory limits.
        pub fn create_with_memory_limit(
            process_memory_limit_bytes: usize,
            job_memory_limit_bytes: usize,
            kill_on_close: bool,
        ) -> Result<Self, String> {
            if process_memory_limit_bytes == 0 || job_memory_limit_bytes == 0 {
                return Err("memory limits must be > 0 bytes".to_string());
            }
            unsafe {
                let handle = CreateJobObjectW(null(), null());
                if handle == 0 {
                    return Err(format!("CreateJobObjectW failed (GetLastError={})", GetLastError()));
                }

                let mut info: JobObjectExtendedLimitInformation = zeroed();
                let mut flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
                if kill_on_close {
                    flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                }
                info.basic_limit_information.limit_flags = flags;
                info.process_memory_limit = process_memory_limit_bytes;
                info.job_memory_limit = job_memory_limit_bytes;

                let ok = SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &info as *const _ as *const c_void,
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    let err = GetLastError();
                    CloseHandle(handle);
                    return Err(format!(
                        "SetInformationJobObject(ExtendedLimitInformation) failed (GetLastError={err})"
                    ));
                }

                Ok(Self { handle })
            }
        }

        /// Assigns an existing Win32 process handle to this Job Object.
        pub fn assign_process_handle(&self, process_handle: Handle) -> Result<(), String> {
            unsafe {
                let ok = AssignProcessToJobObject(self.handle, process_handle);
                if ok == 0 {
                    return Err(format!(
                        "AssignProcessToJobObject failed (GetLastError={})",
                        GetLastError()
                    ));
                }
                Ok(())
            }
        }

        /// Assigns the current process to this Job Object so the Windows kernel
        /// enforces hard process/job memory limits for this daemon's entire lifetime.
        pub fn assign_current_process(&self) -> Result<(), String> {
            unsafe { self.assign_process_handle(GetCurrentProcess()) }
        }

        /// Queries the Windows kernel for the active Job Object extended limit state.
        pub fn query_snapshot(&self) -> Result<JobMemorySnapshot, String> {
            unsafe {
                let mut info: JobObjectExtendedLimitInformation = zeroed();
                let mut ret_len: u32 = 0;
                let ok = QueryInformationJobObject(
                    self.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &mut info as *mut _ as *mut c_void,
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                    &mut ret_len,
                );
                if ok == 0 {
                    return Err(format!(
                        "QueryInformationJobObject failed (GetLastError={})",
                        GetLastError()
                    ));
                }

                Ok(JobMemorySnapshot {
                    platform: "windows-win32-job-object".to_string(),
                    os_enforced: (info.basic_limit_information.limit_flags
                        & (JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY))
                        != 0,
                    process_memory_limit_bytes: info.process_memory_limit,
                    job_memory_limit_bytes: info.job_memory_limit,
                    peak_process_memory_used_bytes: info.peak_process_memory_used,
                    peak_job_memory_used_bytes: info.peak_job_memory_used,
                    limit_flags: info.basic_limit_information.limit_flags,
                })
            }
        }
    }

    impl Drop for Win32MemoryJob {
        fn drop(&mut self) {
            if self.handle != 0 {
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = 0;
            }
        }
    }
}

#[cfg(not(windows))]
mod win32_ffi {
    use super::JobMemorySnapshot;

    pub struct Win32MemoryJob {
        process_memory_limit_bytes: usize,
        job_memory_limit_bytes: usize,
    }

    impl Win32MemoryJob {
        pub fn create_with_memory_limit(
            process_memory_limit_bytes: usize,
            job_memory_limit_bytes: usize,
            _kill_on_close: bool,
        ) -> Result<Self, String> {
            Ok(Self {
                process_memory_limit_bytes,
                job_memory_limit_bytes,
            })
        }

        pub fn assign_current_process(&self) -> Result<(), String> {
            Ok(())
        }

        pub fn query_snapshot(&self) -> Result<JobMemorySnapshot, String> {
            Ok(JobMemorySnapshot {
                platform: "non-windows-cgroup-target".to_string(),
                os_enforced: false,
                process_memory_limit_bytes: self.process_memory_limit_bytes,
                job_memory_limit_bytes: self.job_memory_limit_bytes,
                peak_process_memory_used_bytes: 0,
                peak_job_memory_used_bytes: 0,
                limit_flags: 0,
            })
        }
    }
}

pub use win32_ffi::Win32MemoryJob;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_range_index_matches_linear_scan_and_tracks_churn() {
        let rules: Vec<PolicyRangeRule> = (0..64u64)
            .map(|i| PolicyRangeRule {
                start: i * 100,
                end: i * 100 + 49,
                action_code: (i % 4) as u32 + 1,
                rule_id: i as u32,
            })
            .collect();
        let mut idx = SortedRangePolicyIndex::build(rules.clone(), 1);
        for key in [0, 25, 49, 50, 99, 100, 6349, 6350, 9999] {
            assert_eq!(
                idx.lookup(key),
                SortedRangePolicyIndex::linear_scan_baseline(&rules, key)
            );
        }
        assert!(idx.apply_churn_update(10, 99));
        assert_eq!(idx.policy_version(), 2);
        assert_eq!(idx.lookup(1025).unwrap().action_code, 99);
    }
}
