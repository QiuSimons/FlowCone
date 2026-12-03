//! Owner-only online collection. The daemon supplies candidates, never delete keys.
//! Each IB node is immutable apart from its clock/meta and can retire only once.
//! Keeping that node linked until OB cleanup prevents old GC from deleting a
//! newly published mapping that reuses the same public port.
use aya_ebpf::programs::SkBuffContext;
use flowcone_common::{
    DEFAULT_SHORT_LIVED_TIMEOUT_SEC, EndpointKey4, EndpointKey6, GC_KEEP, GC_REMOVED, GC_RETRY,
    GcRequest, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING, LEASE_RETIRED,
    binding_matches_reserved, lease_phase, lease_seen, lease_state, lease_with_phase,
};

use crate::engine::{
    atomic_cmpxchg_u64, port_reserved_state, release_port_v4, release_port_v6, report_gc_retry,
};
use crate::{
    INBOUND_BINDINGS_V4, INBOUND_BINDINGS_V6, OUTBOUND_BINDINGS_V4, OUTBOUND_BINDINGS_V6,
    RESERVED_V4, RESERVED_V6,
};

/// BPF has no portable acquire-load instruction on older supported kernels.
/// A no-op cmpxchg provides acquired observation only on the cold GC path, so
/// Pending/publication stores cannot be read before a newly installed IB node.
#[inline(always)]
unsafe fn acquire_lease(ptr: *mut u64) -> u64 {
    unsafe { atomic_cmpxchg_u64(ptr, 0, 0) }
}

#[inline(always)]
fn expired(now: u32, seen: u32, timeout: u32) -> bool {
    let age = now.wrapping_sub(seen);
    age > timeout && (age as i32) >= 0
}

macro_rules! family_collector {
    ($collect:ident, $clean_ob:ident, $ob:ident, $ib:ident, $reserved:ident,
     $release:ident, $key:ty, $make_key:expr, $matches:expr) => {
        /// Acquire the phase/class/clock before inspecting publication. Each
        /// OB node publishes its port once and is never reactivated after an
        /// owner claims it; replacements receive a fresh RCU-protected node.
        #[inline(always)]
        fn $clean_ob(key: &$key, port: u16, now: u32, timeout: u32, own_ib: bool) -> u32 {
            let Some(ob) = $ob.get_ptr_mut(key) else {
                return GC_KEEP;
            };
            let lease_ptr = unsafe { core::ptr::addr_of_mut!((*ob).last_seen).cast::<u64>() };
            let snapshot = unsafe { acquire_lease(lease_ptr) };
            let ob_port = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ob).port)) };
            if lease_phase(snapshot) != LEASE_ACTIVE
                || ob_port == 0
                || u16::from_be(ob_port) != port
            {
                return GC_KEEP;
            }
            let limit = if lease_state(snapshot) & LEASE_LONG_LIVED == 0 {
                DEFAULT_SHORT_LIVED_TIMEOUT_SEC
            } else {
                timeout
            };
            if !own_ib && !expired(now, lease_seen(snapshot), limit) {
                return GC_KEEP;
            }
            let retired = lease_with_phase(snapshot, LEASE_RETIRED);
            if unsafe { atomic_cmpxchg_u64(lease_ptr, snapshot, retired) } != snapshot {
                return GC_RETRY;
            }
            if $ob.remove(key).is_ok() {
                GC_REMOVED
            } else {
                report_gc_retry();
                GC_RETRY
            }
        }

        #[inline(never)]
        fn $collect(request: &GcRequest) -> u32 {
            let key: $key = ($make_key)(request);
            let port = request.external_port;
            if port == 0 {
                return GC_KEEP;
            }
            let Some(ib) = $ib.get_ptr_mut(&port) else {
                // No IB barrier exists. An OB Pending owner and this retirement
                // CAS still exclude each other, so key deletion has one owner.
                return $clean_ob(&key, port, request.now, request.timeout, false);
            };
            let ib_lease_ptr = unsafe { core::ptr::addr_of_mut!((*ib).last_seen).cast::<u64>() };
            let snapshot = unsafe { acquire_lease(ib_lease_ptr) };
            if !($matches)(ib, &key) {
                // This port belongs to another endpoint. Never touch its IB.
                return $clean_ob(&key, port, request.now, request.timeout, false);
            }
            if lease_phase(snapshot) != LEASE_ACTIVE {
                // Another claimant owns this exact node. It alone may unlink.
                return GC_RETRY;
            }
            if let Some(ob) = $ob.get_ptr_mut(&key) {
                let ob_lease_ptr =
                    unsafe { core::ptr::addr_of_mut!((*ob).last_seen).cast::<u64>() };
                let ob_snapshot = unsafe { acquire_lease(ob_lease_ptr) };
                let ob_port = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ob).port)) };
                if lease_phase(ob_snapshot) == LEASE_PENDING || ob_port == 0 {
                    // This could be the freshly inserted IB before publication.
                    // Its creator, not GC, cleans any previous IB generation.
                    return GC_KEEP;
                }
            }
            let meta = unsafe { (*ib).reserved_meta() };
            let limit = if lease_state(snapshot) & LEASE_LONG_LIVED == 0 {
                DEFAULT_SHORT_LIVED_TIMEOUT_SEC
            } else {
                request.timeout
            };
            let reserved = port_reserved_state(&$reserved, port);
            if binding_matches_reserved(reserved, meta)
                && !expired(request.now, lease_seen(snapshot), limit)
            {
                return GC_KEEP;
            }
            // The same lease snapshot covers endpoint, classification and age.
            // A winning lazy refresh makes this CAS fail. RETIRED is irreversible.
            let retired = lease_with_phase(snapshot, LEASE_RETIRED);
            if unsafe { atomic_cmpxchg_u64(ib_lease_ptr, snapshot, retired) } != snapshot {
                return GC_RETRY;
            }
            let ob_result = $clean_ob(&key, port, request.now, request.timeout, true);
            // OB first, IB last: NOEXIST continues to bar reuse of this public
            // port until an old collector can no longer delete its paired OB.
            if $ib.remove(&port).is_ok() {
                $release(port);
                if ob_result == GC_RETRY {
                    GC_RETRY
                } else {
                    GC_REMOVED
                }
            } else {
                // Keep the bit conservative on any error. Do not retry a key
                // deletion after the original node may have been unlinked.
                report_gc_retry();
                GC_RETRY
            }
        }
    };
}

family_collector!(
    collect_v4,
    clean_ob_v4,
    OUTBOUND_BINDINGS_V4,
    INBOUND_BINDINGS_V4,
    RESERVED_V4,
    release_port_v4,
    EndpointKey4,
    |r: &GcRequest| EndpointKey4 {
        ip: u32::from_ne_bytes([r.ip[0], r.ip[1], r.ip[2], r.ip[3]]),
        port: r.port,
        _pad: 0,
    },
    |v: *const flowcone_common::BindingValue4, k: &EndpointKey4| unsafe {
        (*v).ip == k.ip && (*v).port == k.port
    }
);
family_collector!(
    collect_v6,
    clean_ob_v6,
    OUTBOUND_BINDINGS_V6,
    INBOUND_BINDINGS_V6,
    RESERVED_V6,
    release_port_v6,
    EndpointKey6,
    |r: &GcRequest| EndpointKey6 {
        ip: r.ip,
        port: r.port,
        _pad: 0
    },
    |v: *const flowcone_common::BindingValue6, k: &EndpointKey6| unsafe {
        crate::parsing::ipv6_eq(&(*v).ip, &k.ip) && (*v).port == k.port
    }
);

#[inline(always)]
pub fn run(ctx: &SkBuffContext) -> i64 {
    let Ok(request) = ctx.load::<GcRequest>(0) else {
        return GC_RETRY as i64;
    };
    match request.family {
        4 => collect_v4(&request) as i64,
        6 => collect_v6(&request) as i64,
        _ => GC_RETRY as i64,
    }
}
