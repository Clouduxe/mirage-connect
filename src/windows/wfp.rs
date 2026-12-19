//! The port lock on Windows (docs/windows-dataplane.md, "The port lock"): persistent WFP filters in Mirage
//! Connect's own provider and sublayer, at the ALE receive/accept layers for IPv4 and IPv6 alike. New flows to a
//! game port are blocked unless they arrived on the Mirage adapter (or are loopback). Mirage is IPv4, so over IPv6
//! the game ports are simply closed: an IPv6 address must never be a way around the tunnel to the server.

use std::io;
use std::mem::zeroed;
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use crate::config::{PortRange, Proto, TunnelConfig};

// GUIDs are written in their usual 8-4-4-4-12 grouping.
#[allow(clippy::unusual_byte_groupings)]
const PROVIDER: GUID = GUID::from_u128(0x4d1ac0de_7a11_4e5b_9c3e_000000000001);
#[allow(clippy::unusual_byte_groupings)]
const SUBLAYER: GUID = GUID::from_u128(0x4d1ac0de_7a11_4e5b_9c3e_000000000002);
#[allow(clippy::unusual_byte_groupings)]
const FILTER_BASE: u128 = 0x4d1ac0de_7a11_4e5b_9c3e_000000010000;
/// Slots per IP version: more than the most filters one version needs (2 permits + 64 ranges on each transport).
const SLOTS_PER_LAYER: u128 = 160;
const FILTER_SLOTS: u128 = 2 * SLOTS_PER_LAYER;
const LAYERS: [(GUID, u128, &str); 2] =
    [(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 0, "IPv4"), (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, SLOTS_PER_LAYER, "IPv6")];
const RPC_C_AUTHN_WINNT: u32 = 10;

const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

/// The (protocol, port range) pairs the lock blocks: every game port range of each transport.
pub fn blocked(cfg: &TunnelConfig) -> Vec<(u8, PortRange)> {
    let mut v = Vec::new();
    for proto in [Proto::Udp, Proto::Tcp] {
        for r in cfg.ranges(proto) {
            v.push((proto.number(), r));
        }
    }
    v
}

fn check(code: u32, ok: &[u32]) -> io::Result<()> {
    if code == 0 || ok.contains(&code) {
        Ok(())
    } else {
        Err(io::Error::other(format!("Windows Filtering Platform error {code:#x}")))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: a non-dynamic session (null), so what this adds outlives the handle; h receives the handle.
        check(unsafe { FwpmEngineOpen0(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null(), ptr::null(), &mut h) }, &[])?;
        Ok(Self(h))
    }

    /// Runs `f` in one transaction: all of it applies, or none of it.
    fn transaction(&self, f: impl FnOnce(HANDLE) -> io::Result<()>) -> io::Result<()> {
        // SAFETY: the engine handle is open.
        check(unsafe { FwpmTransactionBegin0(self.0, 0) }, &[])?;
        match f(self.0) {
            // SAFETY: a transaction is open on this handle.
            Ok(()) => check(unsafe { FwpmTransactionCommit0(self.0) }, &[]),
            Err(e) => {
                // SAFETY: as above.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: closed exactly once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn delete_filters(h: HANDLE) -> io::Result<()> {
    for i in 0..FILTER_SLOTS {
        let key = GUID::from_u128(FILTER_BASE + i);
        // SAFETY: the handle is open inside a transaction; key is valid for the call.
        check(unsafe { FwpmFilterDeleteByKey0(h, &key) }, &[FWP_E_FILTER_NOT_FOUND])?;
    }
    Ok(())
}

enum Cond {
    Arrival(u64),
    Loopback,
    Protocol(u8),
    LocalPort(PortRange),
}

/// Adds one filter. Every pointer it hands WFP points at locals that live until the call returns.
fn add_filter(
    h: HANDLE,
    layer: GUID,
    slot: u128,
    name: &str,
    conds: &[Cond],
    permit: bool,
    weight: u8,
) -> io::Result<()> {
    let mut name_w = wide(name);
    let mut provider = PROVIDER;
    let mut luids: Vec<u64> = Vec::new();
    let mut ranges: Vec<FWP_RANGE0> = Vec::new();
    for c in conds {
        match c {
            Cond::Arrival(l) => luids.push(*l),
            Cond::LocalPort(r) if r.start != r.end => {
                // SAFETY: FWP_RANGE0 is plain data; all-zero is a valid (empty) value.
                let mut v: FWP_RANGE0 = unsafe { zeroed() };
                v.valueLow.r#type = FWP_UINT16;
                v.valueLow.Anonymous.uint16 = r.start;
                v.valueHigh.r#type = FWP_UINT16;
                v.valueHigh.Anonymous.uint16 = r.end;
                ranges.push(v);
            }
            _ => {}
        }
    }
    let (mut li, mut ri) = (0usize, 0usize);
    let mut fc: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(conds.len());
    for c in conds {
        // SAFETY: plain data; all-zero is a valid starting value.
        let mut x: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        match c {
            Cond::Arrival(_) => {
                x.fieldKey = FWPM_CONDITION_IP_ARRIVAL_INTERFACE;
                x.matchType = FWP_MATCH_EQUAL;
                x.conditionValue.r#type = FWP_UINT64;
                x.conditionValue.Anonymous.uint64 = &mut luids[li];
                li += 1;
            }
            Cond::Loopback => {
                x.fieldKey = FWPM_CONDITION_FLAGS;
                x.matchType = FWP_MATCH_FLAGS_ALL_SET;
                x.conditionValue.r#type = FWP_UINT32;
                x.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            }
            Cond::Protocol(p) => {
                x.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                x.matchType = FWP_MATCH_EQUAL;
                x.conditionValue.r#type = FWP_UINT8;
                x.conditionValue.Anonymous.uint8 = *p;
            }
            Cond::LocalPort(r) if r.start == r.end => {
                x.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                x.matchType = FWP_MATCH_EQUAL;
                x.conditionValue.r#type = FWP_UINT16;
                x.conditionValue.Anonymous.uint16 = r.start;
            }
            Cond::LocalPort(_) => {
                x.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                x.matchType = FWP_MATCH_RANGE;
                x.conditionValue.r#type = FWP_RANGE_TYPE;
                x.conditionValue.Anonymous.rangeValue = &mut ranges[ri];
                ri += 1;
            }
        }
        fc.push(x);
    }
    // SAFETY: plain data; all-zero is a valid starting value.
    let mut f: FWPM_FILTER0 = unsafe { zeroed() };
    f.filterKey = GUID::from_u128(FILTER_BASE + slot);
    f.displayData.name = name_w.as_mut_ptr();
    f.flags = FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = &mut provider;
    f.layerKey = layer;
    f.subLayerKey = SUBLAYER;
    f.weight.r#type = FWP_UINT8;
    f.weight.Anonymous.uint8 = weight;
    f.numFilterConditions = fc.len() as u32;
    f.filterCondition = fc.as_mut_ptr();
    f.action.r#type = if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    let mut id = 0u64;
    // SAFETY: f and everything it points at (name, provider key, conditions, LUIDs, ranges) live until return.
    check(unsafe { FwpmFilterAdd0(h, &f, ptr::null_mut(), &mut id) }, &[])
}

/// Turns the lock on for `cfg`, for the adapter `luid`; replaces whatever lock was there.
pub fn apply(cfg: &TunnelConfig, luid: u64) -> io::Result<()> {
    let e = Engine::open()?;
    e.transaction(|h| {
        let mut pname = wide("Mirage Connect");
        // SAFETY: plain data; all-zero is a valid starting value.
        let mut p: FWPM_PROVIDER0 = unsafe { zeroed() };
        p.providerKey = PROVIDER;
        p.displayData.name = pname.as_mut_ptr();
        p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        // SAFETY: p and its name live until return.
        check(unsafe { FwpmProviderAdd0(h, &p, ptr::null_mut()) }, &[FWP_E_ALREADY_EXISTS])?;
        let mut sname = wide("Mirage Connect port lock");
        let mut provider = PROVIDER;
        // SAFETY: plain data; all-zero is a valid starting value.
        let mut s: FWPM_SUBLAYER0 = unsafe { zeroed() };
        s.subLayerKey = SUBLAYER;
        s.displayData.name = sname.as_mut_ptr();
        s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        s.providerKey = &mut provider;
        s.weight = 0x4d1;
        // SAFETY: s and what it points at live until return.
        check(unsafe { FwpmSubLayerAdd0(h, &s, ptr::null_mut()) }, &[FWP_E_ALREADY_EXISTS])?;
        delete_filters(h)?;
        for (layer, base, ip) in LAYERS {
            let through = format!("Mirage Connect: through Mirage ({ip})");
            add_filter(h, layer, base, &through, &[Cond::Arrival(luid)], true, 15)?;
            add_filter(h, layer, base + 1, &format!("Mirage Connect: loopback ({ip})"), &[Cond::Loopback], true, 15)?;
            for (i, (proto, range)) in blocked(cfg).into_iter().enumerate() {
                let conds = [Cond::Protocol(proto), Cond::LocalPort(range)];
                let name = format!("Mirage Connect: game port lock ({ip})");
                add_filter(h, layer, base + 2 + i as u128, &name, &conds, false, 1)?;
            }
        }
        Ok(())
    })
}

/// Whether the lock's filters are still there (the "through Mirage" permit and the first block, on both layers):
/// something with admin rights could have deleted them.
pub fn present() -> io::Result<bool> {
    let e = Engine::open()?;
    for (_, base, _) in LAYERS {
        for slot in [base, base + 2] {
            let key = GUID::from_u128(FILTER_BASE + slot);
            let mut f: *mut FWPM_FILTER0 = ptr::null_mut();
            // SAFETY: the engine is open; f receives memory WFP allocated, freed right below.
            let code = unsafe { FwpmFilterGetByKey0(e.0, &key, &mut f) };
            if !f.is_null() {
                // SAFETY: f came from FwpmFilterGetByKey0 and is freed once.
                unsafe { FwpmFreeMemory0((&mut f as *mut *mut FWPM_FILTER0).cast()) };
            }
            if code == FWP_E_FILTER_NOT_FOUND {
                return Ok(false);
            }
            check(code, &[])?;
        }
    }
    Ok(true)
}

/// Turns the lock off and removes the provider and sublayer.
pub fn remove() -> io::Result<()> {
    let e = Engine::open()?;
    e.transaction(|h| {
        delete_filters(h)?;
        // SAFETY: the handle is open inside a transaction; the keys are valid for the calls.
        check(unsafe { FwpmSubLayerDeleteByKey0(h, &SUBLAYER) }, &[FWP_E_SUBLAYER_NOT_FOUND])?;
        // SAFETY: as above.
        check(unsafe { FwpmProviderDeleteByKey0(h, &PROVIDER) }, &[FWP_E_PROVIDER_NOT_FOUND])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::svc_tunnel;

    #[test]
    fn blocks_every_game_range_per_transport() {
        let b: Vec<(u8, String)> = blocked(&svc_tunnel()).into_iter().map(|(p, r)| (p, r.to_string())).collect();
        assert_eq!(b, [(17, "27015-27020".into()), (17, "28015".into()), (6, "7777".into()), (6, "28015".into())]);
        assert!(2 + 128 < SLOTS_PER_LAYER as usize);
        assert_eq!(LAYERS.len() as u128 * SLOTS_PER_LAYER, FILTER_SLOTS);
    }
}
