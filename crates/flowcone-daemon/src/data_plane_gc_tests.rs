//! Real-kernel game-UDP regressions for the embedded TC programs and collector.
//! Packet clocks come from the kernel. Only pre-packet map snapshots and GC
//! candidate times are synthetic, so expiry boundaries need no sleeps.

use super::DataPlane;
use aya::maps::{Array, HashMap, MapError};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};
use flowcone_common::{
    BINDING_FLAG_SHORT_LIVED, BindingValue4, BindingValue6, EndpointKey4, EndpointKey6, GC_KEEP,
    GC_REMOVED, GC_RETRY, GcRequest, GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING,
    LEASE_PHASE_MASK, LEASE_RETIRED, last_seen_refresh_interval_sec, port_to_bitmap_coords,
};

const INTERNAL_PORT: u16 = 45_001;
const PUBLIC_PORT: u16 = 45_000;
const GAME_PORT: u16 = 27_015;
const TIMEOUT: u32 = 60;

#[derive(Clone, Copy, Debug)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn number(self) -> u32 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    fn internal_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "fd00:1::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        }
    }

    fn public_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [203, 0, 113, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "2001:db8::100"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        }
    }

    fn remote_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [198, 51, 100, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "2001:db8:2::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        }
    }

    fn key4(self) -> EndpointKey4 {
        EndpointKey4 {
            ip: u32::from_ne_bytes(self.internal_ip()[..4].try_into().unwrap()),
            port: INTERNAL_PORT.to_be(),
            _pad: 0,
        }
    }

    fn key6(self) -> EndpointKey6 {
        EndpointKey6 {
            ip: self.internal_ip(),
            port: INTERNAL_PORT.to_be(),
            _pad: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    port: u16,
    meta: u16,
    seen: u32,
    state: u32,
}

macro_rules! binding_view {
    ($ty:ty) => {
        impl From<$ty> for Binding {
            fn from(value: $ty) -> Self {
                Self {
                    port: value.port,
                    meta: value.meta,
                    seen: value.last_seen,
                    state: value.lease_state,
                }
            }
        }
    };
}
binding_view!(BindingValue4);
binding_view!(BindingValue6);

fn get<K: Pod, V: Pod>(bpf: &Ebpf, name: &str, key: &K) -> Option<V> {
    match HashMap::<_, K, V>::try_from(bpf.map(name).expect("binding map"))
        .unwrap()
        .get(key, 0)
    {
        Ok(value) => Some(value),
        Err(MapError::KeyNotFound) => None,
        Err(error) => panic!("read {name}: {error}"),
    }
}

fn insert<K: Pod, V: Pod>(bpf: &mut Ebpf, name: &str, key: K, value: V) {
    HashMap::<_, K, V>::try_from(bpf.map_mut(name).expect("binding map"))
        .unwrap()
        .insert(&key, &value, 0)
        .unwrap();
}

struct GameGc {
    plane: DataPlane,
    collector: crate::gc::GcRunner,
    quiescence: crate::quiescence::BpfQuiescence,
    family: Family,
}

impl GameGc {
    fn new(family: Family) -> Self {
        let mut bpf = crate::load_ebpf_object(None, true, true, aya::VerifierLogLevel::DEBUG)
            .expect("load real embedded BPF with the current lease ABI");
        let collector = crate::gc::GcRunner::new(&mut bpf).expect("load flowcone_gc");
        let mut plane =
            DataPlane::load(bpf, "lo").expect("load real TC dispatchers and tail calls");
        let public4 = Family::V4.public_ip();
        let config = GlobalConfig {
            wan_ip4: u32::from_ne_bytes(public4[..4].try_into().unwrap()),
            wan_ip6: Family::V6.public_ip(),
            l2_len: 14,
            min_port4: PUBLIC_PORT,
            max_port4: PUBLIC_PORT,
            min_port6: PUBLIC_PORT,
            max_port6: PUBLIC_PORT,
            enabled_v4: 1,
            enabled_v6: 1,
            timeout_sec: TIMEOUT,
            ..Default::default()
        };
        let mut map =
            Array::<_, GlobalConfig>::try_from(plane.bpf_mut().map_mut("CONFIG").unwrap()).unwrap();
        map.set(0, &config, 0).unwrap();
        map.set(1, &config, 0).unwrap();
        Self {
            plane,
            collector,
            quiescence: crate::quiescence::BpfQuiescence::new().expect("create GC grace period"),
            family,
        }
    }

    fn map_name(&self, inbound: bool) -> String {
        format!(
            "{}_BINDINGS_V{}",
            if inbound { "INBOUND" } else { "OUTBOUND" },
            self.family.number()
        )
    }

    fn binding(&self, inbound: bool) -> Option<Binding> {
        let name = self.map_name(inbound);
        let bpf = &self.plane.bpf;
        match (self.family, inbound) {
            (Family::V4, true) => get::<_, BindingValue4>(bpf, &name, &PUBLIC_PORT).map(Into::into),
            (Family::V4, false) => {
                get::<_, BindingValue4>(bpf, &name, &self.family.key4()).map(Into::into)
            }
            (Family::V6, true) => get::<_, BindingValue6>(bpf, &name, &PUBLIC_PORT).map(Into::into),
            (Family::V6, false) => {
                get::<_, BindingValue6>(bpf, &name, &self.family.key6()).map(Into::into)
            }
        }
    }

    fn set_binding(&mut self, inbound: bool, next: Binding) {
        let name = self.map_name(inbound);
        let bpf = self.plane.bpf_mut();
        macro_rules! set {
            ($ty:ty, $key:expr) => {{
                let key = $key;
                let mut value = get::<_, $ty>(bpf, &name, &key).expect("existing test binding");
                value.port = next.port;
                value.meta = next.meta;
                value.last_seen = next.seen;
                value.lease_state = next.state;
                insert(bpf, &name, key, value);
            }};
        }
        match (self.family, inbound) {
            (Family::V4, true) => set!(BindingValue4, PUBLIC_PORT),
            (Family::V4, false) => set!(BindingValue4, self.family.key4()),
            (Family::V6, true) => set!(BindingValue6, PUBLIC_PORT),
            (Family::V6, false) => set!(BindingValue6, self.family.key6()),
        }
    }

    fn age(&mut self, inbound: bool, seen: u32) {
        let mut value = self.binding(inbound).expect("live binding to age");
        value.seen = seen;
        self.set_binding(inbound, value);
    }

    fn collect(&mut self, now: u32) -> u32 {
        self.collector
            .close_gate()
            .expect("stop binding allocation");
        self.quiescence.wait().expect("drain admitted allocators");
        let result = self.collect_raw(now);
        self.quiescence.wait().expect("drain unlinked-node readers");
        self.collector
            .open_gate()
            .expect("resume binding allocation");
        result
    }

    fn collect_raw(&self, now: u32) -> u32 {
        self.collect_port_raw(now, PUBLIC_PORT)
    }

    fn collect_port_raw(&self, now: u32, external_port: u16) -> u32 {
        self.collector
            .run(&GcRequest {
                ip: self.family.internal_ip(),
                port: INTERNAL_PORT.to_be(),
                external_port,
                family: self.family.number(),
                now,
                timeout: TIMEOUT,
            })
            .expect("execute real kernel collector")
    }

    fn occupied(&self) -> bool {
        let (even, slot, mask) = port_to_bitmap_coords(PUBLIC_PORT);
        let name = format!(
            "BITMAP_{}_V{}",
            if even { "EVEN" } else { "ODD" },
            self.family.number()
        );
        let map = Array::<_, u64>::try_from(self.plane.bpf.map(&name).unwrap()).unwrap();
        map.get(&slot, 0).unwrap() & mask != 0
    }

    fn run_packet(&self, inbound: bool, remote_port: u16) -> (i32, Vec<u8>) {
        let family = self.family;
        let (source, destination, source_port, destination_port) = if inbound {
            (
                family.remote_ip(),
                family.public_ip(),
                remote_port,
                PUBLIC_PORT,
            )
        } else {
            (
                family.internal_ip(),
                family.remote_ip(),
                INTERNAL_PORT,
                remote_port,
            )
        };
        let input = udp_packet(family, source, destination, source_port, destination_port);
        let name = if inbound {
            "flowcone_tcx_ingress_a"
        } else {
            "flowcone_tcx_egress_a"
        };
        let program: &SchedClassifier = self.plane.bpf.program(name).unwrap().try_into().unwrap();
        let mut output = vec![0u8; input.len() + 64];
        let result = program
            .test_run(TestRunOptions {
                data_in: Some(&input),
                data_out: Some(&mut output),
                ..Default::default()
            })
            .expect("execute real TC packet path");
        output.truncate(result.data_size_out as usize);
        (result.return_value as i32, output)
    }

    fn packet(&self, inbound: bool, remote_port: u16) {
        let family = self.family;
        let (result, output) = self.run_packet(inbound, remote_port);
        assert_eq!(result, -1, "{family:?} TC packet must pass");
        let (address, udp) = match family {
            Family::V4 => (if inbound { 30..34 } else { 26..30 }, 34),
            Family::V6 => (if inbound { 38..54 } else { 22..38 }, 54),
        };
        let expected_ip = if inbound {
            family.internal_ip()
        } else {
            family.public_ip()
        };
        assert_eq!(
            &output[address.clone()],
            &expected_ip[..address.len()],
            "{family:?} translated address"
        );
        let port = if inbound { udp + 2 } else { udp };
        let expected_port = if inbound { INTERNAL_PORT } else { PUBLIC_PORT };
        assert_eq!(
            &output[port..port + 2],
            &expected_port.to_be_bytes(),
            "{family:?} stable NAT port"
        );
        assert!(
            self.occupied(),
            "{family:?} active IB must own a bitmap bit"
        );
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|word| u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    match !(sum as u16) {
        0 => u16::MAX,
        value => value,
    }
}

fn udp_packet(
    family: Family,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let mut udp = vec![0x5a; 32];
    udp[..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&32u16.to_be_bytes());
    udp[6..8].fill(0);
    let mut pseudo = Vec::new();
    match family {
        Family::V4 => {
            pseudo.extend_from_slice(&source[..4]);
            pseudo.extend_from_slice(&destination[..4]);
            pseudo.extend_from_slice(&[0, 17, 0, 32]);
        }
        Family::V6 => {
            pseudo.extend_from_slice(&source);
            pseudo.extend_from_slice(&destination);
            pseudo.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 17]);
        }
    }
    pseudo.extend_from_slice(&udp);
    udp[6..8].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let mut packet = vec![0; 14];
    match family {
        Family::V4 => {
            packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&52u16.to_be_bytes());
            header[8] = 64;
            header[9] = 17;
            header[12..16].copy_from_slice(&source[..4]);
            header[16..20].copy_from_slice(&destination[..4]);
            let sum = checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&header);
        }
        Family::V6 => {
            packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            packet.extend_from_slice(&[0x60, 0, 0, 0, 0, 32, 17, 64]);
            packet.extend_from_slice(&source);
            packet.extend_from_slice(&destination);
        }
    }
    packet.extend_from_slice(&udp);
    packet
}

// Exercise the real allocation gate, including the ordinary fast path while
// allocation is closed. An open gate must never permit physical node deletion.
fn allocation_gate_and_live_packets(test: &mut GameGc) {
    test.collector.close_gate().unwrap();
    test.quiescence.wait().unwrap();
    let family = test.family;
    let (result, _) = test.run_packet(false, GAME_PORT);
    assert_eq!(result, 2, "new mapping must retry while closed");
    assert_eq!(test.binding(false), None);
    assert_eq!(test.binding(true), None);
    assert!(!test.occupied());
    test.quiescence.wait().unwrap();
    test.collector.open_gate().unwrap();
    test.packet(false, GAME_PORT);

    let old = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 1);
    test.age(false, old);
    test.age(true, old);
    let before = (test.binding(false), test.binding(true));
    assert_eq!(test.collect_raw(old.wrapping_add(TIMEOUT + 1)), GC_RETRY);
    assert_eq!((test.binding(false), test.binding(true)), before);
    assert!(
        test.occupied(),
        "open-gate collection cannot release ownership"
    );

    test.collector.close_gate().unwrap();
    test.quiescence.wait().unwrap();
    test.packet(true, GAME_PORT);
    test.packet(false, GAME_PORT);
    assert_ne!(test.binding(true).unwrap().seen, old);
    test.quiescence.wait().unwrap();
    test.collector.open_gate().unwrap();
    eprintln!("PASS {family:?}: allocation gate preserves established bidirectional traffic");
}

fn lazy_refresh_and_old_candidates(test: &mut GameGc) {
    test.packet(false, GAME_PORT);
    let old = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 10);
    test.age(false, old);
    test.age(true, old);
    test.packet(false, GAME_PORT);
    let outbound = test.binding(false).unwrap();
    let inbound = test.binding(true).unwrap();
    assert_ne!(outbound.seen, old, "outbound lazy clock must advance");
    assert_eq!(
        outbound.seen, inbound.seen,
        "outbound must synchronize canonical IB first"
    );
    assert_eq!(
        inbound.state & (LEASE_PHASE_MASK | LEASE_LONG_LIVED),
        LEASE_LONG_LIVED
    );
    test.age(false, old);
    assert_eq!(
        test.collect(inbound.seen),
        GC_KEEP,
        "old OB candidate must not retire a fresh IB"
    );
    assert_eq!(test.binding(false).unwrap().seen, old);
    test.age(true, old);
    test.packet(true, GAME_PORT);
    let refreshed = test.binding(true).unwrap();
    assert_ne!(refreshed.seen, old, "inbound lazy clock must advance");
    assert_eq!(
        test.binding(false).unwrap().seen,
        old,
        "receive-only traffic leaves OB old"
    );
    assert_eq!(test.collect(refreshed.seen), GC_KEEP);
    assert_eq!(test.binding(true).unwrap(), refreshed);
    eprintln!(
        "PASS {:?}: TC lazy clocks and stale GC candidates",
        test.family
    );
}

fn inbound_only_past_original_deadline(test: &mut GameGc) {
    // Model a long-running receive-only game: OB has passed its original
    // deadline, whereas successive inbound packets keep its canonical IB alive.
    let old = crate::get_monotonic_coarse_sec().wrapping_sub(2 * TIMEOUT + 10);
    test.age(false, old);
    for _ in 0..8 {
        let due = crate::get_monotonic_coarse_sec()
            .wrapping_sub(last_seen_refresh_interval_sec(TIMEOUT, false) + 1);
        test.age(true, due);
        test.packet(true, GAME_PORT);
        let inbound = test.binding(true).unwrap();
        assert_ne!(inbound.seen, due);
        let candidate_now = inbound.seen.wrapping_add(TIMEOUT - 1);
        assert!(candidate_now.wrapping_sub(old) > TIMEOUT);
        assert_eq!(
            test.collect(candidate_now),
            GC_KEEP,
            "receive-only game must survive old OB expiry"
        );
        assert_eq!(test.binding(false).unwrap().seen, old);
        assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
        assert_eq!(test.binding(true).unwrap(), inbound);
    }
    test.packet(false, GAME_PORT);
    assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
    eprintln!(
        "PASS {:?}: inbound-only game keeps its public port past the old deadline",
        test.family
    );
}

fn expired_cleanup_and_reuse(test: &mut GameGc) {
    for _ in 0..8 {
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        test.age(false, old);
        test.age(true, old);
        assert_eq!(
            test.collect(old.wrapping_add(TIMEOUT)),
            GC_KEEP,
            "exact expiry boundary stays alive"
        );
        assert_eq!(test.collect(now), GC_REMOVED);
        assert_eq!(
            test.binding(false),
            None,
            "collector must unlink OB before port reuse"
        );
        assert_eq!(test.binding(true), None, "collector must unlink expired IB");
        assert!(!test.occupied(), "quiescent release must clear the bitmap");
        test.packet(false, GAME_PORT);
        assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
        test.packet(true, GAME_PORT);
    }
    eprintln!(
        "PASS {:?}: actual expiry, bitmap release and eight same-port reuses",
        test.family
    );
}

fn drained_partial_publications_are_collected(test: &mut GameGc) {
    for (phase, port) in [
        (LEASE_PENDING, PUBLIC_PORT.to_be()),
        (LEASE_PENDING, 0),
        (LEASE_ACTIVE, 0),
        (LEASE_RETIRED, 0),
    ] {
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        test.age(true, old);
        let inbound = test.binding(true).unwrap();
        let mut pending = test.binding(false).unwrap();
        pending.state = (pending.state & !LEASE_PHASE_MASK) | phase;
        pending.port = port;
        pending.seen = old;
        test.set_binding(false, pending);
        let external_port = if port == 0 { 0 } else { PUBLIC_PORT };
        assert_eq!(test.collect_port_raw(now, external_port), GC_RETRY);
        assert_eq!(test.binding(false), Some(pending));
        assert_eq!(test.binding(true), Some(inbound));
        assert!(test.occupied());

        test.collector.close_gate().unwrap();
        test.quiescence.wait().unwrap();
        // No creator remains after GP1, so a half-published OB is now an orphan.
        assert_eq!(test.collect_port_raw(now, external_port), GC_REMOVED);
        assert_eq!(test.binding(false), None);
        if port == 0 {
            assert_eq!(
                test.binding(true),
                Some(inbound),
                "port-zero request cannot unlink IB"
            );
            assert!(test.occupied());
            assert_eq!(test.collect_raw(now), GC_REMOVED);
        }
        assert_eq!(test.binding(true), None);
        assert!(!test.occupied());
        test.quiescence.wait().unwrap();
        test.collector.open_gate().unwrap();
        test.packet(false, GAME_PORT);
    }
    eprintln!(
        "PASS {:?}: drained Pending/zero-port tombstones are reclaimed",
        test.family
    );
}

fn promotion_without_clock_change_blocks_short_expiry(test: &mut GameGc) {
    // Retire the previous long-lived mapping and create a real DNS-class one.
    let now = crate::get_monotonic_coarse_sec();
    let old = now.wrapping_sub(TIMEOUT + 1);
    test.age(false, old);
    test.age(true, old);
    assert_eq!(test.collect(now), GC_REMOVED);
    test.packet(false, 53);
    assert_eq!(test.binding(true).unwrap().state & LEASE_LONG_LIVED, 0);
    assert_eq!(test.binding(false).unwrap().state & LEASE_LONG_LIVED, 0);

    // A slightly future snapshot makes the timestamp unchanged deterministically,
    // even if test scheduling straddles a coarse-clock second. This isolates the
    // same-second promotion race: only the class bit can invalidate short expiry.
    let stamp = crate::get_monotonic_coarse_sec().wrapping_add(30);
    test.age(false, stamp);
    test.age(true, stamp);
    test.packet(false, GAME_PORT);
    for inbound in [false, true] {
        let mut value = test.binding(inbound).unwrap();
        assert_eq!(
            value.seen, stamp,
            "promotion must work without a clock change"
        );
        assert_eq!(value.state & LEASE_PHASE_MASK, LEASE_ACTIVE);
        assert_ne!(value.state & LEASE_LONG_LIVED, 0);
        // Model a delayed best-effort pm32 flag clear. GC must trust the class
        // atomically paired with the timestamp, even while metadata says short.
        value.meta |= BINDING_FLAG_SHORT_LIVED;
        test.set_binding(inbound, value);
    }
    let before = (test.binding(false), test.binding(true));
    assert_eq!(
        test.collect(stamp.wrapping_add(6)),
        GC_KEEP,
        "same-second promotion must defeat a 5s short-expiry candidate"
    );
    assert_eq!((test.binding(false), test.binding(true)), before);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: unchanged-clock short-to-long promotion is authoritative",
        test.family
    );
}

fn retired_nodes_wait_for_controlled_unlink(test: &mut GameGc) {
    let reserved_name = format!("RESERVED_V{}", test.family.number());
    // A changed reservation epoch invalidates the old binding without blocking
    // this public port forever. This exercises a packet-side retirement.
    {
        let mut reserved =
            Array::<_, u16>::try_from(test.plane.bpf.map_mut(&reserved_name).unwrap()).unwrap();
        reserved.set(u32::from(PUBLIC_PORT), &2, 0).unwrap();
    }
    let (action, output) = test.run_packet(true, GAME_PORT);
    assert_eq!(action, -1);
    let address = match test.family {
        Family::V4 => 30..34,
        Family::V6 => 38..54,
    };
    assert_eq!(
        &output[address.clone()],
        &test.family.public_ip()[..address.len()]
    );
    let retired = test
        .binding(true)
        .expect("packet retirement must retain the node");
    assert_eq!(retired.state & LEASE_PHASE_MASK, LEASE_RETIRED);
    assert!(
        test.occupied(),
        "retired node must retain its port until controlled unlink"
    );
    {
        let mut reserved =
            Array::<_, u16>::try_from(test.plane.bpf.map_mut(&reserved_name).unwrap()).unwrap();
        reserved.set(u32::from(PUBLIC_PORT), &0, 0).unwrap();
    }
    let now = crate::get_monotonic_coarse_sec();
    assert_eq!(test.collect_raw(now), GC_RETRY);
    assert_eq!(test.binding(true), Some(retired));
    assert_eq!(test.collect(now), GC_REMOVED);
    assert_eq!(test.binding(true), None);
    assert_eq!(test.binding(false), None);
    assert!(!test.occupied());
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: packet-side retirement waits for controlled unlink and reuse",
        test.family
    );
}

#[test]
#[ignore = "requires root, disposable network namespace and rebuilt embedded BPF"]
fn embedded_bpf_game_udp_gc_regressions() {
    // No interface is attached and no packet leaves BPF_PROG_TEST_RUN. A network
    // namespace also isolates the allocator local-UDP-socket exclusion checks.
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        allocation_gate_and_live_packets(&mut test);
        lazy_refresh_and_old_candidates(&mut test);
        inbound_only_past_original_deadline(&mut test);
        expired_cleanup_and_reuse(&mut test);
        drained_partial_publications_are_collected(&mut test);
        promotion_without_clock_change_blocks_short_expiry(&mut test);
        retired_nodes_wait_for_controlled_unlink(&mut test);
    }
}
