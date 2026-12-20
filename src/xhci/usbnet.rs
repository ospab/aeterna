/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
USB network adapters on the xHCI driver: phone tethering and USB Ethernet.

  RNDIS    Android USB tethering (interface E0/01/03, or 02/02/FF on older phones, EF/04/01)
  CDC-NCM  newer Android phones (Pixel), many USB Ethernet adapters (02/0D)
  CDC-ECM  Linux gadgets, some adapters, iPhone-style ECM (02/06)

One adapter at a time. Data moves on one bulk IN and one bulk OUT endpoint:

  receive  RX_N buffers of RX_SZ bytes stay queued on bulk IN. A completed buffer can
           hold several frames (RNDIS packet messages or an NCM transfer block); the
           frames are handed to the stack one at a time, then the buffer is queued again.
  send     the frame is copied into one of TX_N buffers with the protocol header in front
           and queued on bulk OUT. The buffer is free again when the transfer completes.

The network stack calls `receive_packet` / `send_packet` (net/mod.rs, NIC_USB). They take
the controller lock shared with `xhci::poll`. Android re-enumerates the phone when USB
tethering is switched on, so the adapter usually appears after boot: `xhci::poll` handles
the port change, and `take_link_event` tells the stack to run DHCP.
*/

use core::ptr::write_volatile;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{
    delay_ms, dma_alloc, hc, serial, Hc, Ring, Ser, Trb, CC_SHORT, CC_SUCCESS, TRB_IOC, TRB_ISP,
    T_CONFIG_EP, T_NORMAL,
};

pub const PROTO_RNDIS: u8 = 1;
pub const PROTO_ECM: u8 = 2;
pub const PROTO_NCM: u8 = 3;

const RX_N: usize = 8;
const RX_SZ: usize = 16384;
const TX_N: usize = 16;
const TX_SZ: usize = 2048;
const IN_RING_N: usize = 16;
const OUT_RING_N: usize = 32;
const MAX_FRAMES: usize = 48;
/// Largest Ethernet frame the stack sends (no FCS) plus a VLAN tag.
const MAX_FRAME: usize = 1518;

const RNDIS_HDR: usize = 44;
const NCM_NTH16: u32 = 0x484D_434E; // "NCMH"
const NCM_NDP16_0: u32 = 0x304D_434E; // "NCM0"
const NCM_NDP16_1: u32 = 0x314D_434E; // "NCM1"

/// A network function found in a configuration descriptor.
#[derive(Clone, Copy)]
pub struct NetCand {
    pub proto: u8,
    pub ctrl_iface: u8,
    pub data_iface: u8,
    /// Alternate setting of the data interface that has the bulk endpoints (1 for ECM/NCM).
    pub data_alt: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub mps_in: u16,
    pub mps_out: u16,
    /// String descriptor index of the MAC address (ECM/NCM), 0 if none.
    pub mac_idx: u8,
}

/// Small FIFO of buffer numbers.
#[derive(Clone, Copy)]
struct Fifo<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Fifo<N> {
    const fn new() -> Self {
        Fifo { buf: [0; N], head: 0, len: 0 }
    }
    fn push(&mut self, v: u8) -> bool {
        if self.len == N {
            return false;
        }
        self.buf[(self.head + self.len) % N] = v;
        self.len += 1;
        true
    }
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let v = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(v)
    }
    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

struct UsbNet {
    active: bool,
    slot: u8,
    proto: u8,
    dci_in: u8,
    dci_out: u8,
    mps_out: u16,
    in_ring: Ring,
    out_ring: Ring,
    rx_v: u64,
    rx_p: u64,
    tx_v: u64,
    tx_p: u64,
    ring_v: u64,
    ring_p: u64,
    /// Buffers queued on bulk IN, in ring order.
    rx_inflight: Fifo<RX_N>,
    /// Completed buffers waiting to be parsed.
    rx_done: Fifo<RX_N>,
    rx_len: [u32; RX_N],
    /// Buffer being handed out frame by frame, or -1.
    cur: i8,
    frames: [(u16, u16); MAX_FRAMES],
    nframes: u8,
    next_frame: u8,
    tx_inflight: Fifo<TX_N>,
    tx_free: Fifo<TX_N>,
    in_err: bool,
    out_err: bool,
    errors: u32,
    mac: [u8; 6],
    ncm_div: u16,
    ncm_rem: u16,
    ncm_align: u16,
    ncm_seq: u16,
    rndis_req: u32,
}

impl UsbNet {
    const EMPTY: UsbNet = UsbNet {
        active: false, slot: 0, proto: 0, dci_in: 0, dci_out: 0, mps_out: 512,
        in_ring: Ring::EMPTY, out_ring: Ring::EMPTY,
        rx_v: 0, rx_p: 0, tx_v: 0, tx_p: 0, ring_v: 0, ring_p: 0,
        rx_inflight: Fifo::new(), rx_done: Fifo::new(), rx_len: [0; RX_N],
        cur: -1, frames: [(0, 0); MAX_FRAMES], nframes: 0, next_frame: 0,
        tx_inflight: Fifo::new(), tx_free: Fifo::new(),
        in_err: false, out_err: false, errors: 0, mac: [0; 6],
        ncm_div: 4, ncm_rem: 0, ncm_align: 4, ncm_seq: 0, rndis_req: 1,
    };
}

static mut NET: UsbNet = UsbNet::EMPTY;
static mut FRAME: [u8; 2048] = [0; 2048];
/// Set when the adapter comes or goes; the stack reacts in `xhci::poll`.
static LINK_EVENT: AtomicBool = AtomicBool::new(false);
static LINK_UP: AtomicBool = AtomicBool::new(false);
static PROTO: AtomicU32 = AtomicU32::new(0);
static RX_DROP: AtomicU32 = AtomicU32::new(0);
static TX_DROP: AtomicU32 = AtomicU32::new(0);

fn net() -> &'static mut UsbNet {
    // SAFETY: used only with the controller lock held (xhci::POLLING) or during init.
    unsafe { &mut *core::ptr::addr_of_mut!(NET) }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn put32(v: u64, o: usize, x: u32) {
    // SAFETY: callers stay inside their DMA buffer.
    unsafe { write_volatile((v + o as u64) as *mut u32, x) }
}

fn put16(v: u64, o: usize, x: u16) {
    // SAFETY: as above.
    unsafe { write_volatile((v + o as u64) as *mut u16, x) }
}

// ─── descriptor scan ────────────────────────────────────────────────────────

/// Look for a supported network function in a configuration descriptor.
pub fn find(cfg: &[u8]) -> Option<NetCand> {
    // (interface, alt, class, subclass, protocol) of the current interface descriptor
    let mut cur: Option<(u8, u8, u8, u8, u8)> = None;
    let mut ctrl: Option<(u8, u8)> = None; // (iface, proto)
    let mut mac_idx = 0u8;
    let mut data: Option<(u8, u8)> = None;
    let (mut ep_in, mut ep_out, mut mps_in, mut mps_out) = (0u8, 0u8, 0u16, 0u16);
    let mut off = 0usize;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let ty = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            break;
        }
        match ty {
            4 if len >= 9 => {
                let d = (cfg[off + 2], cfg[off + 3], cfg[off + 5], cfg[off + 6], cfg[off + 7]);
                cur = Some(d);
                if ctrl.is_none() {
                    let proto = match (d.2, d.3, d.4) {
                        (0xE0, 0x01, 0x03) | (0x02, 0x02, 0xFF) | (0xEF, 0x04, 0x01) => PROTO_RNDIS,
                        (0x02, 0x0D, _) => PROTO_NCM,
                        (0x02, 0x06, _) => PROTO_ECM,
                        _ => 0,
                    };
                    if proto != 0 {
                        ctrl = Some((d.0, proto));
                    }
                }
            }
            // CDC Ethernet networking functional descriptor: iMACAddress
            0x24 if len >= 13 && cfg[off + 2] == 0x0F => mac_idx = cfg[off + 3],
            5 if len >= 7 => {
                if let (Some((num, alt, 0x0A, _, _)), Some((cnum, _))) = (cur, ctrl) {
                    if num != cnum && (data.is_none() || data == Some((num, alt))) && cfg[off + 3] & 3 == 2 {
                        data = Some((num, alt));
                        let addr = cfg[off + 2];
                        let mps = le16(cfg, off + 4) & 0x7FF;
                        if addr & 0x80 != 0 && ep_in == 0 {
                            ep_in = addr;
                            mps_in = mps;
                        } else if addr & 0x80 == 0 && ep_out == 0 {
                            ep_out = addr;
                            mps_out = mps;
                        }
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    let (ctrl_iface, proto) = ctrl?;
    let (data_iface, data_alt) = data?;
    if ep_in == 0 || ep_out == 0 {
        return None;
    }
    Some(NetCand {
        proto, ctrl_iface, data_iface, data_alt, ep_in, ep_out,
        mps_in: mps_in.max(8), mps_out: mps_out.max(8), mac_idx,
    })
}

pub fn proto_name(p: u8) -> &'static str {
    match p {
        PROTO_RNDIS => "RNDIS",
        PROTO_ECM => "CDC-ECM",
        PROTO_NCM => "CDC-NCM",
        _ => "none",
    }
}

// ─── set-up ─────────────────────────────────────────────────────────────────

fn put_data(h: &Hc, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        // SAFETY: the control data page is 4 KiB; messages are far smaller.
        unsafe { write_volatile((h.data_virt + i as u64) as *mut u8, *b) };
    }
}

/// Send one RNDIS control message and read the reply of type `want`.
fn rndis_cmd(h: &mut Hc, slot: u8, iface: u8, msg: &[u8], want: u32, out: &mut [u8; 128]) -> bool {
    put_data(h, msg);
    if !h.control(slot, 0x21, 0x00, 0, iface as u16, msg.len() as u16) {
        return false;
    }
    let req = le32(msg, 8);
    for _ in 0..60 {
        put_data(h, &[0u8; 16]);
        if h.control(slot, 0xA1, 0x01, 0, iface as u16, 1025) {
            h.data_copy(out);
            if le32(out, 0) == want && le32(out, 8) == req {
                return true;
            }
        }
        delay_ms(10);
    }
    xlog!("[USB-NET] RNDIS: no reply {:#x} to request {}", want, req);
    false
}

fn rndis_next_req(n: &mut UsbNet) -> u32 {
    n.rndis_req = n.rndis_req.wrapping_add(1).max(1);
    n.rndis_req
}

fn msg_bytes(words: &[u32], out: &mut [u8; 128]) -> usize {
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    words.len() * 4
}

/// RNDIS: initialize, read the MAC address.
fn rndis_init(h: &mut Hc, slot: u8, iface: u8) -> Option<[u8; 6]> {
    let mut m = [0u8; 128];
    let mut r = [0u8; 128];
    let id = rndis_next_req(net());
    // REMOTE_NDIS_INITIALIZE_MSG: version 1.0, max transfer = our receive buffer
    let l = msg_bytes(&[2, 24, id, 1, 0, RX_SZ as u32], &mut m);
    if !rndis_cmd(h, slot, iface, &m[..l], 0x8000_0002, &mut r) || le32(&r, 12) != 0 {
        xlog!("[USB-NET] RNDIS initialize failed, status {:#x}", le32(&r, 12));
        return None;
    }
    xlog!("[USB-NET] RNDIS {}.{}, device accepts {} bytes, {} packets per transfer",
        le32(&r, 16), le32(&r, 20), le32(&r, 36), le32(&r, 32));
    // OID_802_3_PERMANENT_ADDRESS, with a 48-byte (zero) information buffer as Linux
    // sends it: some devices reject a query without one.
    let id = rndis_next_req(net());
    let l = msg_bytes(&[4, 28 + 48, id, 0x0101_0101, 48, 20, 0], &mut m) + 48;
    if !rndis_cmd(h, slot, iface, &m[..l], 0x8000_0004, &mut r) || le32(&r, 12) != 0 {
        xlog!("[USB-NET] RNDIS: MAC query failed");
        return None;
    }
    let (ilen, ioff) = (le32(&r, 16) as usize, le32(&r, 20) as usize + 8);
    if ilen < 6 || ioff + 6 > r.len() {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&r[ioff..ioff + 6]);
    Some(mac)
}

/// RNDIS: start the data path (packet filter: directed, multicast, broadcast).
fn rndis_start(h: &mut Hc, slot: u8, iface: u8) -> bool {
    let mut m = [0u8; 128];
    let mut r = [0u8; 128];
    let id = rndis_next_req(net());
    let l = msg_bytes(&[5, 32, id, 0x0001_010E, 4, 20, 0, 0x0D], &mut m);
    rndis_cmd(h, slot, iface, &m[..l], 0x8000_0005, &mut r) && le32(&r, 12) == 0
}

fn hex(c: u16) -> Option<u8> {
    match c {
        0x30..=0x39 => Some((c - 0x30) as u8),
        0x41..=0x46 => Some((c - 0x41 + 10) as u8),
        0x61..=0x66 => Some((c - 0x61 + 10) as u8),
        _ => None,
    }
}

/// ECM/NCM: the MAC address is a string descriptor of 12 hex digits.
fn read_mac_string(h: &mut Hc, slot: u8, idx: u8) -> Option<[u8; 6]> {
    if idx == 0 || !h.control(slot, 0x80, 6, 0x0300 | idx as u16, 0x0409, 255) {
        return None;
    }
    let mut d = [0u8; 26];
    h.data_copy(&mut d);
    if d[1] != 3 || (d[0] as usize) < 26 {
        return None;
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        let hi = hex(le16(&d, 2 + i * 4))?;
        let lo = hex(le16(&d, 4 + i * 4))?;
        mac[i] = hi << 4 | lo;
    }
    Some(mac)
}

/// NCM: read the transfer block parameters, cap the receive block at our buffer size.
fn ncm_params(h: &mut Hc, slot: u8, iface: u8) {
    let n = net();
    n.ncm_div = 4;
    n.ncm_rem = 0;
    n.ncm_align = 4;
    if !h.control(slot, 0xA1, 0x80, 0, iface as u16, 28) {
        xlog!("[USB-NET] NCM: GET_NTB_PARAMETERS failed, using defaults");
        return;
    }
    let mut p = [0u8; 28];
    h.data_copy(&mut p);
    let in_max = le32(&p, 4);
    let n = net();
    n.ncm_div = le16(&p, 20).max(1);
    n.ncm_rem = le16(&p, 22) % n.ncm_div;
    n.ncm_align = le16(&p, 24).clamp(4, 64);
    xlog!("[USB-NET] NCM: formats {:#x}, in max {}, out max {}, out divisor {} remainder {} alignment {}",
        le16(&p, 2), in_max, le32(&p, 16), n.ncm_div, n.ncm_rem, n.ncm_align);
    if in_max as usize > RX_SZ {
        put_data(h, &(RX_SZ as u32).to_le_bytes());
        if !h.control(slot, 0x21, 0x86, 0, iface as u16, 4) {
            xlog!("[USB-NET] NCM: SET_NTB_INPUT_SIZE failed");
        }
    }
}

fn alloc_buffers(n: &mut UsbNet) -> bool {
    if n.rx_v != 0 {
        return true;
    }
    // Receive buffers: 16 KiB aligned so none crosses a 64 KiB boundary (xHCI rule).
    let (rv, rp) = match dma_alloc((RX_N * RX_SZ / 4096) as u64 + 3) { Some(x) => x, None => return false };
    let pad = (RX_SZ as u64 - (rp % RX_SZ as u64)) % RX_SZ as u64;
    let (tv, tp) = match dma_alloc((TX_N * TX_SZ / 4096) as u64) { Some(x) => x, None => return false };
    let (gv, gp) = match dma_alloc(2) { Some(x) => x, None => return false };
    n.rx_v = rv + pad;
    n.rx_p = rp + pad;
    n.tx_v = tv;
    n.tx_p = tp;
    n.ring_v = gv;
    n.ring_p = gp;
    true
}

/// Set up a network function on a configured device. Runs with the controller owned
/// (init, or `xhci::poll` handling a hot-plug).
pub fn setup(h: &mut Hc, slot: u8, c: &NetCand) -> bool {
    if net().active {
        xlog!("[USB-NET] slot {}: a USB network adapter is already in use, ignoring this one", slot);
        return false;
    }
    if !alloc_buffers(net()) {
        xlog!("[USB-NET] out of DMA memory");
        return false;
    }
    xlog!("[USB-NET] slot {}: {} on interfaces {}/{} (alt {}), bulk in {:#x} out {:#x}, mps {}/{}",
        slot, proto_name(c.proto), c.ctrl_iface, c.data_iface, c.data_alt, c.ep_in, c.ep_out, c.mps_in, c.mps_out);

    let mac = match c.proto {
        PROTO_RNDIS => rndis_init(h, slot, c.ctrl_iface),
        _ => {
            if c.proto == PROTO_NCM {
                ncm_params(h, slot, c.ctrl_iface);
            }
            read_mac_string(h, slot, c.mac_idx)
        }
    };
    let mac = match mac {
        Some(m) => m,
        None if c.proto != PROTO_RNDIS => {
            // Locally administered address from the timestamp.
            let t = super::now();
            xlog!("[USB-NET] no MAC address from the device, using a local one");
            [0x02, 0x05, (t >> 24) as u8, (t >> 16) as u8, (t >> 8) as u8, t as u8]
        }
        None => return false,
    };

    // Bulk endpoints in the xHCI slot.
    let dci_in = (c.ep_in & 0x0F) * 2 + 1;
    let dci_out = (c.ep_out & 0x0F) * 2;
    {
        let n = net();
        // The ring pages are reused when an adapter is plugged in again: clear the old
        // TRBs, or the controller would take stale ones with a matching cycle bit.
        for i in 0..(2 * 4096 / 8) {
            // SAFETY: the two ring pages allocated in alloc_buffers.
            unsafe { write_volatile((n.ring_v + i * 8) as *mut u64, 0) };
        }
        n.in_ring.init(n.ring_v, n.ring_p, IN_RING_N);
        n.out_ring.init(n.ring_v + 0x1000, n.ring_p + 0x1000, OUT_RING_N);
    }
    let maxdci = dci_in.max(dci_out);
    h.clear_input();
    super::wr32(h.in_ctx(0) + 4, 1 | 1 << dci_in | 1 << dci_out);
    for i in 0..8u64 {
        super::wr32(h.in_ctx(1) + i * 4, super::rd32(h.dev_ctx(slot, 0) + i * 4));
    }
    let d0 = super::rd32(h.in_ctx(1));
    let ctx_entries = ((d0 >> 27) as u8).max(maxdci);
    super::wr32(h.in_ctx(1), (d0 & 0x07FF_FFFF) | (ctx_entries as u32) << 27);
    let (in_phys, out_phys) = (net().in_ring.phys, net().out_ring.phys);
    for (dci, ty, mps, ring) in [(dci_in, 6u32, c.mps_in, in_phys), (dci_out, 2u32, c.mps_out, out_phys)] {
        let ctx = h.in_ctx(1 + dci as u64);
        super::wr32(ctx, 0);
        super::wr32(ctx + 4, (3 << 1) | (ty << 3) | (mps as u32) << 16); // CErr 3
        super::wr64(ctx + 8, ring | 1);
        super::wr32(ctx + 16, 1024);
    }
    let inp = h.inp_phys;
    if h.cmd_ok(Trb::new(inp, 0, T_CONFIG_EP | (slot as u32) << 24), "Configure Endpoint (network)").is_none() {
        return false;
    }
    if c.data_alt != 0 && !h.control(slot, 0x01, 11, c.data_alt as u16, c.data_iface as u16, 0) {
        xlog!("[USB-NET] slot {}: SET_INTERFACE {} alt {} failed", slot, c.data_iface, c.data_alt);
        return false;
    }
    if c.proto == PROTO_ECM {
        // SET_ETHERNET_PACKET_FILTER: directed, all multicast, broadcast (optional).
        let _ = h.control(slot, 0x21, 0x43, 0x000E, c.ctrl_iface as u16, 0);
    }

    {
        let n = net();
        n.slot = slot;
        n.proto = c.proto;
        n.dci_in = dci_in;
        n.dci_out = dci_out;
        n.mps_out = c.mps_out;
        n.mac = mac;
        n.rx_inflight.clear();
        n.rx_done.clear();
        n.cur = -1;
        n.nframes = 0;
        n.next_frame = 0;
        n.tx_inflight.clear();
        n.tx_free.clear();
        for i in 0..TX_N {
            n.tx_free.push(i as u8);
        }
        n.in_err = false;
        n.out_err = false;
        n.errors = 0;
        n.ncm_seq = 0;
        n.active = true;
        for i in 0..RX_N {
            queue_rx(n, i as u8);
        }
    }
    h.ring_doorbell(slot, dci_in);

    if c.proto == PROTO_RNDIS && !rndis_start(h, slot, c.ctrl_iface) {
        xlog!("[USB-NET] RNDIS: setting the packet filter failed");
        net().active = false;
        return false;
    }
    PROTO.store(c.proto as u32, Ordering::Relaxed);
    LINK_UP.store(true, Ordering::Release);
    LINK_EVENT.store(true, Ordering::Release);
    xlog!("[USB-NET] slot {}: {} ready, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        slot, proto_name(c.proto), mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    true
}

fn queue_rx(n: &mut UsbNet, b: u8) {
    let phys = n.rx_p + b as u64 * RX_SZ as u64;
    n.in_ring.push(Trb::new(phys, RX_SZ as u32, T_NORMAL | TRB_IOC | TRB_ISP));
    n.rx_inflight.push(b);
}

/// The device on `slot` was unplugged.
pub fn slot_gone(slot: u8) {
    let n = net();
    if n.active && n.slot == slot {
        n.active = false;
        LINK_UP.store(false, Ordering::Release);
        LINK_EVENT.store(true, Ordering::Release);
        xlog!("[USB-NET] network adapter on slot {} removed", slot);
    }
}

// ─── transfer events (called from Hc::dispatch) ────────────────────────────

/// Handle a transfer event if it belongs to the network adapter.
pub fn event(slot: u8, dci: u8, cc: u32, residual: u32) -> bool {
    let n = net();
    if !n.active || slot != n.slot {
        return false;
    }
    let ok = cc == CC_SUCCESS || cc == CC_SHORT;
    if dci == n.dci_in {
        if ok {
            if let Some(b) = n.rx_inflight.pop() {
                n.rx_len[b as usize] = (RX_SZ as u32).saturating_sub(residual);
                n.rx_done.push(b);
            }
            n.errors = 0;
        } else {
            n.in_err = true;
            n.errors += 1;
            if n.errors <= 4 {
                xlog!("[USB-NET] receive error cc={}", cc);
            }
        }
        true
    } else if dci == n.dci_out {
        if ok {
            if let Some(b) = n.tx_inflight.pop() {
                n.tx_free.push(b);
            }
        } else {
            n.out_err = true;
            n.errors += 1;
            if n.errors <= 4 {
                xlog!("[USB-NET] send error cc={}", cc);
            }
        }
        true
    } else {
        false
    }
}

/// Restart halted endpoints. Controller owned.
fn service(h: &mut Hc) {
    let n = net();
    if !n.active {
        return;
    }
    if n.errors > 64 {
        xlog!("[USB-NET] too many transfer errors, adapter disabled");
        n.active = false;
        LINK_UP.store(false, Ordering::Release);
        LINK_EVENT.store(true, Ordering::Release);
        return;
    }
    if n.in_err {
        n.in_err = false;
        let (slot, dci, deq) = (n.slot, n.dci_in, n.in_ring.deq_ptr());
        h.recover_ep(slot, dci, deq);
        let n = net();
        let mut lost = n.rx_inflight;
        n.rx_inflight.clear();
        while let Some(b) = lost.pop() {
            queue_rx(n, b);
        }
        h.ring_doorbell(slot, dci);
    }
    let n = net();
    if n.out_err {
        n.out_err = false;
        let (slot, dci, deq) = (n.slot, n.dci_out, n.out_ring.deq_ptr());
        h.recover_ep(slot, dci, deq);
        let n = net();
        while let Some(b) = n.tx_inflight.pop() {
            n.tx_free.push(b);
        }
    }
}

// ─── frame parsing ──────────────────────────────────────────────────────────

fn rx_bytes(n: &UsbNet, b: u8) -> &'static [u8] {
    let len = (n.rx_len[b as usize] as usize).min(RX_SZ);
    // SAFETY: the buffer is complete (not queued on the controller) and inside the DMA area.
    unsafe { core::slice::from_raw_parts((n.rx_v + b as u64 * RX_SZ as u64) as *const u8, len) }
}

fn parse(n: &mut UsbNet, b: u8) {
    let d = rx_bytes(n, b);
    let mut cnt = 0usize;
    let mut add = |off: usize, len: usize, frames: &mut [(u16, u16); MAX_FRAMES]| {
        if cnt < MAX_FRAMES && len >= 14 && len <= MAX_FRAME && off + len <= d.len() {
            frames[cnt] = (off as u16, len as u16);
            cnt += 1;
        }
    };
    match n.proto {
        PROTO_RNDIS => {
            let mut pos = 0usize;
            while pos + 16 <= d.len() {
                let (ty, mlen) = (le32(d, pos), le32(d, pos + 4) as usize);
                if mlen < 16 || pos + mlen > d.len() {
                    break;
                }
                if ty == 1 {
                    let off = pos + 8 + le32(d, pos + 8) as usize;
                    let len = le32(d, pos + 12) as usize;
                    if off + len <= pos + mlen {
                        add(off, len, &mut n.frames);
                    }
                }
                pos += mlen;
            }
        }
        PROTO_NCM => {
            if d.len() >= 12 && le32(d, 0) == NCM_NTH16 {
                let mut ndp = le16(d, 10) as usize;
                let mut guard = 0;
                while ndp != 0 && ndp + 8 <= d.len() && guard < 8 {
                    guard += 1;
                    let sig = le32(d, ndp);
                    if sig != NCM_NDP16_0 && sig != NCM_NDP16_1 {
                        break;
                    }
                    let end = (ndp + le16(d, ndp + 4) as usize).min(d.len());
                    let mut e = ndp + 8;
                    while e + 4 <= end {
                        let (off, len) = (le16(d, e) as usize, le16(d, e + 2) as usize);
                        if off == 0 || len == 0 {
                            break;
                        }
                        add(off, len, &mut n.frames);
                        e += 4;
                    }
                    ndp = le16(d, ndp + 6) as usize;
                }
            }
        }
        _ => add(0, d.len(), &mut n.frames),
    }
    n.nframes = cnt as u8;
    n.next_frame = 0;
}

// ─── stack interface (net/mod.rs, NIC_USB) ─────────────────────────────────

/// True while an adapter is set up.
pub fn link_up() -> bool {
    LINK_UP.load(Ordering::Acquire)
}

/// True once after the adapter appeared or disappeared.
pub fn take_link_event() -> bool {
    LINK_EVENT.swap(false, Ordering::AcqRel)
}

pub fn mac_address() -> [u8; 6] {
    if !super::lock(20_000) {
        return [0; 6];
    }
    let m = net().mac;
    super::unlock();
    m
}

/// "USB RNDIS" etc. for `ip` and the boot log.
pub fn nic_name() -> &'static str {
    match PROTO.load(Ordering::Relaxed) as u8 {
        PROTO_RNDIS => "USB RNDIS",
        PROTO_ECM => "USB CDC-ECM",
        PROTO_NCM => "USB CDC-NCM",
        _ => "USB",
    }
}

pub fn nic_model() -> &'static str {
    match PROTO.load(Ordering::Relaxed) as u8 {
        PROTO_RNDIS => "USB RNDIS (Android USB tethering)",
        PROTO_ECM => "USB CDC-ECM Ethernet",
        PROTO_NCM => "USB CDC-NCM Ethernet (Android USB tethering)",
        _ => "USB network adapter",
    }
}

/// (receive drops, send drops)
pub fn drops() -> (u32, u32) {
    (RX_DROP.load(Ordering::Relaxed), TX_DROP.load(Ordering::Relaxed))
}

/// Next received frame. The slice stays valid until the next call.
pub fn receive_packet() -> Option<(&'static [u8], usize)> {
    if !link_up() || !super::lock(2_000) {
        return None;
    }
    let r = receive_locked();
    super::unlock();
    r
}

fn receive_locked() -> Option<(&'static [u8], usize)> {
    let h = hc();
    h.pump();
    service(h);
    let n = net();
    if !n.active {
        return None;
    }
    let mut requeued = false;
    let r = loop {
        if n.cur >= 0 {
            let b = n.cur as u8;
            if n.next_frame < n.nframes {
                let (off, len) = n.frames[n.next_frame as usize];
                n.next_frame += 1;
                let src = rx_bytes(n, b);
                // SAFETY: FRAME is only touched here, with the controller lock held.
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(FRAME) };
                frame[..len as usize].copy_from_slice(&src[off as usize..off as usize + len as usize]);
                break Some((&frame[..], len as usize));
            }
            n.cur = -1;
            queue_rx(n, b);
            requeued = true;
        }
        match n.rx_done.pop() {
            Some(b) => {
                n.cur = b as i8;
                parse(n, b);
                if n.nframes == 0 {
                    RX_DROP.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => break None,
        }
    };
    if requeued {
        h.ring_doorbell(n.slot, n.dci_in);
    }
    r
}

/// Queue one Ethernet frame. Dropped when the adapter is busy or gone.
pub fn send_packet(buf: &[u8], len: usize) {
    let len = len.min(buf.len());
    if len < 14 || len > MAX_FRAME || !link_up() || !super::lock(2_000) {
        TX_DROP.fetch_add(1, Ordering::Relaxed);
        return;
    }
    send_locked(&buf[..len]);
    super::unlock();
}

fn send_locked(frame: &[u8]) {
    let h = hc();
    h.pump();
    service(h);
    let n = net();
    if !n.active {
        return;
    }
    // All buffers in flight (a burst, e.g. the netconsole backlog): wait up to 20 ms for
    // the device to take one.
    let mut b = n.tx_free.pop();
    if b.is_none() {
        let start = super::now();
        while b.is_none() && super::now().wrapping_sub(start) < 20_000 {
            h.pump();
            b = net().tx_free.pop();
        }
    }
    let n = net();
    let b = match b {
        Some(b) => b,
        None => {
            TX_DROP.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let v = n.tx_v + b as u64 * TX_SZ as u64;
    let len = frame.len();
    let (data_off, mut total) = match n.proto {
        PROTO_RNDIS => {
            // REMOTE_NDIS_PACKET_MSG: data offset counts from byte 8.
            let hdr = [1u32, (RNDIS_HDR + len) as u32, (RNDIS_HDR - 8) as u32, len as u32, 0, 0, 0, 0, 0, 0, 0];
            for (i, w) in hdr.iter().enumerate() {
                put32(v, i * 4, *w);
            }
            (RNDIS_HDR, RNDIS_HDR + len)
        }
        PROTO_NCM => {
            let align = n.ncm_align as usize;
            let ndp = (12 + align - 1) / align * align;
            let mut dg = ndp + 16;
            let div = n.ncm_div as usize;
            while dg % div != n.ncm_rem as usize {
                dg += 1;
            }
            let total = dg + len;
            put32(v, 0, NCM_NTH16);
            put16(v, 4, 12);
            put16(v, 6, n.ncm_seq);
            put16(v, 8, total as u16);
            put16(v, 10, ndp as u16);
            for o in (12..dg).step_by(2) {
                put16(v, o, 0);
            }
            put32(v, ndp, NCM_NDP16_0);
            put16(v, ndp + 4, 16);
            put16(v, ndp + 6, 0);
            put16(v, ndp + 8, dg as u16);
            put16(v, ndp + 10, len as u16);
            n.ncm_seq = n.ncm_seq.wrapping_add(1);
            (dg, total)
        }
        _ => (0, len),
    };
    for (i, byte) in frame.iter().enumerate() {
        // SAFETY: data_off + len <= TX_SZ for every protocol (checked by MAX_FRAME).
        unsafe { write_volatile((v + (data_off + i) as u64) as *mut u8, *byte) };
    }
    // A transfer that is a multiple of the packet size needs an end marker: send one
    // extra byte (allowed by RNDIS, ignored as padding by ECM, inside the block for NCM).
    if total % n.mps_out as usize == 0 {
        // SAFETY: still inside the 2 KiB buffer.
        unsafe { write_volatile((v + total as u64) as *mut u8, 0) };
        total += 1;
        match n.proto {
            PROTO_NCM => put16(v, 8, total as u16),
            // The pad byte belongs to the message: a device that reads messages by
            // MessageLength (QEMU) would otherwise take it as the start of the next one
            // and lose the following frames.
            PROTO_RNDIS => put32(v, 4, total as u32),
            _ => {}
        }
    }
    let phys = n.tx_p + b as u64 * TX_SZ as u64;
    n.out_ring.push(Trb::new(phys, total as u32, T_NORMAL | TRB_IOC));
    n.tx_inflight.push(b);
    h.ring_doorbell(n.slot, n.dci_out);
}
