//! Control-thread BPF collector invoked through BPF_PROG_TEST_RUN.

use aya::Ebpf;
use aya::maps::{Array, MapData};
use aya::programs::{SocketFilter, TestRun, TestRunOptions};
use flowcone_common::{GC_KEEP, GC_PORT_REMOVED, GC_REMOVED, GC_RETIRED, GC_RETRY, GcRequest};
use std::cell::Cell;

const PROGRAM_NAME: &str = "flowcone_gc";

/// Collector program and allocator wakeup state.
pub struct GcRunner {
    program: SocketFilter,
    allocator_epoch: Array<MapData, u64>,
    batch_failed: Cell<bool>,
    reclaimed_families: Cell<u8>,
}

impl GcRunner {
    /// Loads the collector once and retains an owned program handle.
    pub fn new(bpf: &mut Ebpf) -> Result<Self, String> {
        let program: &mut SocketFilter = bpf
            .program_mut(PROGRAM_NAME)
            .ok_or_else(|| format!("program {PROGRAM_NAME} not found"))?
            .try_into()
            .map_err(|e| format!("collector {PROGRAM_NAME} has unexpected program type: {e}"))?;
        program
            .load()
            .map_err(|e| format!("load {PROGRAM_NAME}: {e}"))?;

        // Retain a program FD independently of the loaded data plane.
        let info = program
            .info()
            .map_err(|e| format!("inspect {PROGRAM_NAME}: {e}"))?;
        let program = SocketFilter::from_program_info(info, PROGRAM_NAME.into())
            .map_err(|e| format!("retain {PROGRAM_NAME}: {e}"))?;
        let allocator_epoch = bpf
            .take_map("ALLOC_RETRY_EPOCH")
            .ok_or("map ALLOC_RETRY_EPOCH not found")?
            .try_into()
            .map_err(|e| format!("open allocator retry epoch: {e}"))?;
        Ok(Self {
            program,
            allocator_epoch,
            batch_failed: Cell::new(false),
            reclaimed_families: Cell::new(0),
        })
    }

    pub(crate) fn begin_batch(&self) {
        self.batch_failed.set(false);
    }

    /// Consume the protocol-family mask of released ports.
    pub(crate) fn take_reclaimed_families(&self) -> u8 {
        self.reclaimed_families.replace(0)
    }

    /// Invalidate allocation backoff after a pool change or port release.
    pub(crate) fn advance_allocator_epoch(&mut self, family: u32) -> Result<(), String> {
        let epoch = self
            .allocator_epoch
            .get(&family, 0)
            .map_err(|e| format!("read allocator retry epoch: {e}"))?;
        self.allocator_epoch
            .set(family, &epoch.wrapping_add(1), 0)
            .map_err(|e| format!("advance allocator retry epoch: {e}"))
    }

    /// Run one operation. A retired token requires a grace period before RELEASE.
    pub fn run(&self, request: &GcRequest) -> Result<u32, String> {
        let result = self
            .execute(request)
            .inspect_err(|_| self.batch_failed.set(true))?;
        self.record_result(request, result)
    }

    fn execute(&self, request: &GcRequest) -> Result<u32, String> {
        // TEST_RUN strips Ethernet; the collector reads the request at skb offset zero.
        // Encode the native-endian ABI explicitly, preserving network-order ports.
        const ETH_HEADER_LEN: usize = 14;
        let mut input = [0u8; ETH_HEADER_LEN + core::mem::size_of::<GcRequest>()];
        input[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        let payload = &mut input[ETH_HEADER_LEN..];
        payload[..16].copy_from_slice(&request.ip);
        payload[16..18].copy_from_slice(&request.port.to_ne_bytes());
        payload[18..20].copy_from_slice(&request.external_port.to_ne_bytes());
        payload[20..24].copy_from_slice(&request.family.to_ne_bytes());
        payload[24..28].copy_from_slice(&request.now.to_ne_bytes());
        payload[28..32].copy_from_slice(&request.timeout.to_ne_bytes());
        payload[32..40].copy_from_slice(&request.token.to_ne_bytes());
        payload[40..44].copy_from_slice(&request.operation.to_ne_bytes());
        payload[44..48].copy_from_slice(&request._pad.to_ne_bytes());

        let result = self
            .program
            .test_run(TestRunOptions {
                data_in: Some(&input),
                repeat: 1,
                ..Default::default()
            })
            .map_err(|e| format!("run {PROGRAM_NAME}: {e}"))?;
        Ok(result.return_value)
    }

    fn record_result(&self, request: &GcRequest, result: u32) -> Result<u32, String> {
        match result {
            GC_PORT_REMOVED => {
                let family = match request.family {
                    4 => 1,
                    6 => 2,
                    _ => 0,
                };
                self.reclaimed_families
                    .set(self.reclaimed_families.get() | family);
                // Only a port release invalidates allocator backoff.
                Ok(GC_REMOVED)
            }
            GC_KEEP | GC_REMOVED | GC_RETIRED => Ok(result),
            GC_RETRY => {
                self.batch_failed.set(true);
                Ok(GC_RETRY)
            }
            other => {
                self.batch_failed.set(true);
                Err(format!("{PROGRAM_NAME} returned unexpected status {other}"))
            }
        }
    }
}
