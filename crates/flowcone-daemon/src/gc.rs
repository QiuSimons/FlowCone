//! Runs the owning BPF collector on the control thread without attaching it.
//!
//! `BPF_PROG_TEST_RUN` supplies one request as synthetic packet data. No packet
//! is sent to a socket, TC hook, or network interface.

use aya::Ebpf;
use aya::programs::{SocketFilter, TestRun, TestRunOptions};
use flowcone_common::{GC_KEEP, GC_REMOVED, GC_RETRY, GcRequest};

const PROGRAM_NAME: &str = "flowcone_gc";

/// An owned handle to the collector, independent of the loaded data-plane object.
pub struct GcRunner {
    program: SocketFilter,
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

        // Aya does not expose take_program. Its public reconstruction API gives
        // this control-plane owner a cloned FD to the same loaded program.
        let info = program
            .info()
            .map_err(|e| format!("inspect {PROGRAM_NAME}: {e}"))?;
        let program = SocketFilter::from_program_info(info, PROGRAM_NAME.into())
            .map_err(|e| format!("retain {PROGRAM_NAME}: {e}"))?;
        Ok(Self { program })
    }

    /// Processes exactly one candidate and returns KEEP, REMOVED, or RETRY.
    pub fn run(&self, request: &GcRequest) -> Result<u32, String> {
        // Keep this native-endian UAPI encoding explicit instead of borrowing
        // the struct's object representation through an unsafe byte slice.
        // The internal port is already in network byte order; copying its
        // native bytes preserves that representation without converting twice.
        // Socket-filter TEST_RUN strips Ethernet before calling the program.
        // Supply a local experimental EtherType and put the request at the
        // resulting skb data offset, where SkBuffContext::load(0) reads it.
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

        let result = self
            .program
            .test_run(TestRunOptions {
                data_in: Some(&input),
                repeat: 1,
                ..Default::default()
            })
            .map_err(|e| format!("run {PROGRAM_NAME}: {e}"))?;
        match result.return_value {
            GC_KEEP | GC_REMOVED | GC_RETRY => Ok(result.return_value),
            other => Err(format!("{PROGRAM_NAME} returned unexpected status {other}")),
        }
    }
}
