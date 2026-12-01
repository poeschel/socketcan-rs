// socketcan/src/j1939.rs
//
// Linux SocketCAN J1939 socket implementation.
//
// This file is part of the Rust 'socketcan-rs' library.
//
// Licensed under the MIT license:
//   <LICENSE or http://opensource.org/licenses/MIT>
// This file may not be copied, modified, or distributed except according
// to those terms.

//! SAE J1939 support for Linux SocketCAN.
//!
//! The Linux kernel has built-in support for SAE J1939 via `CAN_J1939` sockets
//! since Linux 5.4. Unlike classic `CAN_RAW` sockets, J1939 sockets carry
//! complete PGN-addressed datagrams. The kernel segments and reassembles
//! them: BAM for broadcasts up to [`J1939_MAX_TP_PACKET_SIZE`] bytes, RTS/CTS
//! (TP) and the extended transport protocol (ETP) for unicast up to
//! [`J1939_MAX_ETP_PACKET_SIZE`] bytes. The kernel keeps the NAME-to-address
//! table, but the application sends its own address claim; see
//! [Address claiming](#address-claiming).
//!
//! # Example
//!
//! ```no_run
//! use socketcan::{
//!     CanAddr,
//!     addr::{J1939_NO_ADDR, J1939_NO_NAME, J1939_NO_PGN},
//!     j1939::{J1939Filter, J1939Socket, J1939_MAX_TP_PACKET_SIZE},
//! };
//!
//! # fn main() -> std::io::Result<()> {
//! // Open an unbound socket
//! let sock = J1939Socket::new()?;
//!
//! // Broadcast is required to send to J1939_NO_ADDR and, unless the socket
//! // is promiscuous, also to receive those datagrams.
//! sock.set_broadcast(true)?;
//!
//! // Set transmit priority (0-7, lower is higher priority).
//! // Priorities 0 and 1 require CAP_NET_ADMIN.
//! sock.set_priority(3)?;
//!
//! // Bind a claimed source address. J1939_NO_NAME together with
//! // J1939_NO_ADDR can receive, but send/send_to then fail with EBADFD.
//! let addr = CanAddr::from_iface_j1939("can0", J1939_NO_NAME, J1939_NO_PGN, 0x80)?;
//! sock.bind(&addr)?;
//!
//! // Filter incoming packets for a specific PGN
//! sock.set_filter(&[J1939Filter::from_pgn(0xFECA)])?;
//!
//! // Send a broadcast datagram to PGN 0xFECA
//! let dest = CanAddr::from_iface_j1939("can0", J1939_NO_NAME, 0xFECA, J1939_NO_ADDR)?;
//! sock.send_to(&[0x01, 0x02, 0x03, 0x04], &dest)?;
//!
//! // Receive incoming datagrams. This buffer fits any broadcast and TP
//! // transfer; a longer ETP unicast sets `truncated` and drops the tail.
//! let mut buf = [0u8; J1939_MAX_TP_PACKET_SIZE];
//! let (msg, peer) = sock.recv_from(&mut buf)?;
//! println!(
//!     "Received {} bytes from SA 0x{:02X} (truncated: {})",
//!     msg.len,
//!     peer.j1939_addr(),
//!     msg.truncated
//! );
//! # Ok(())
//! # }
//! ```
//!
//! # Address claiming
//!
//! A node can use a fixed source address (bind it with
//! [`J1939_NO_NAME`](crate::addr::J1939_NO_NAME) and the address, as above),
//! or claim one for its 64-bit NAME. The kernel keeps the NAME-to-address
//! table and enforces it, but **the application sends the claim**:
//!
//! 1. Bind a socket to the NAME *and* the address to claim, enable
//!    broadcast, and set [`J1939Filter::address_claiming`].
//! 2. Call [`J1939Socket::send_address_claim`].
//! 3. If no other node contests it within 250 ms, every socket bound to the
//!    NAME (with [`J1939_NO_ADDR`](crate::addr::J1939_NO_ADDR)) sends from
//!    that address. Before that, sending fails with `EADDRNOTAVAIL`.
//! 4. Watch the claim socket: answer a Request for PGN 0xEE00 with another
//!    claim, and if a node with a higher-priority NAME claims the address,
//!    bind again with a new address and claim that. The kernel marks the
//!    lost assignment as expired; sockets bound to the NAME cannot send until
//!    a new claim succeeds.
//!
//! ```no_run
//! use socketcan::{
//!     CanAddr, J1939Filter, J1939Socket,
//!     addr::{J1939_NO_ADDR, J1939_NO_PGN},
//! };
//! # fn main() -> std::io::Result<()> {
//! const NAME: u64 = 0x00A0_1234_5678_9ABC;
//!
//! let claimer = J1939Socket::open("can0", NAME, J1939_NO_PGN, 0x80)?;
//! claimer.set_broadcast(true)?;
//! claimer.set_filter(&J1939Filter::address_claiming())?;
//! claimer.send_address_claim()?;
//! std::thread::sleep(std::time::Duration::from_millis(250));
//!
//! // Any socket bound to the NAME now sends from 0x80.
//! let app = J1939Socket::open("can0", NAME, J1939_NO_PGN, J1939_NO_ADDR)?;
//! let dest = CanAddr::from_iface_j1939("can0", 0, 0xEF00, 0x20)?;
//! app.send_to(&[0x01], &dest)?;
//! # Ok(())
//! # }
//! ```
//!
//! The `j1939acd` daemon from can-utils implements the full state machine and
//! can run alongside applications that only bind to the NAME.

use crate::{
    CanAddr, CanTimestamps, IoError, IoResult, SocketOptions, addr::J1939_PGN_MAX,
    socket::parse_timestamp_cmsg,
};
use libc::{
    AF_CAN, CAN_J1939, SCM_J1939_DEST_ADDR, SCM_J1939_DEST_NAME, SCM_J1939_ERRQUEUE,
    SCM_J1939_PRIO, SO_J1939_ERRQUEUE, SO_J1939_FILTER, SO_J1939_PROMISC, SO_J1939_SEND_PRIO,
    SOL_CAN_J1939, socklen_t,
};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket as Sock2, Type};
use std::{
    fmt,
    mem::{size_of, zeroed},
    os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    time::Duration,
};

/// Largest payload of the J1939 transport protocol (BAM and RTS/CTS).
///
/// `7 * 255` bytes (`J1939_MAX_TP_PACKET_SIZE` in the kernel). This is the
/// limit for broadcasts: a larger broadcast `send_to` fails with
/// `EDESTADDRREQ`, because the extended transport protocol is unicast-only.
/// A larger unicast is sent with ETP, up to [`J1939_MAX_ETP_PACKET_SIZE`].
pub const J1939_MAX_TP_PACKET_SIZE: usize = 7 * 0xff;

/// Largest payload of the extended transport protocol (ETP, unicast only).
///
/// `7 * 0xFF_FFFF` bytes (`J1939_MAX_ETP_PACKET_SIZE` in the kernel), about
/// 117 MB. A socket that may receive ETP unicast needs a buffer as large as
/// the largest transfer it expects; a shorter one sets
/// [`J1939Recv::truncated`].
pub const J1939_MAX_ETP_PACKET_SIZE: usize = 7 * 0x00ff_ffff;

/// Most filters [`J1939Socket::set_filter`] accepts (`J1939_FILTER_MAX`).
///
/// A longer list fails with `EINVAL`.
pub const J1939_FILTER_MAX: usize = 512;

/// A validated 18-bit Parameter Group Number.
///
/// The socket API takes PGNs as plain `u32`; this type is an optional helper
/// that checks a PGN the way the kernel does on `bind`/`connect`/`send_to`
/// and splits it into its fields:
///
/// ```text
///  17   16   15 ........ 8   7 ......... 0
/// EDP   DP   PDU format (PF) PDU specific (PS)
/// ```
///
/// For PDU1 (PF < 240) the PS byte is the destination address on the wire,
/// but the kernel carries the destination separately; a PDU1 `Pgn` must have
/// PS = 0, else [`Pgn::new`] returns `None` (the kernel would reject it with
/// `EINVAL`).
///
/// The kernel does *not* reject a PGN above [`J1939_PGN_MAX`] in `send_to`:
/// it ignores it as "no PGN", and the datagram goes out under a different
/// PGN (on Linux 7.1 it arrived as PGN 0, even from a socket bound to
/// another PGN). Use this type to catch that mistake before it reaches the
/// socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Pgn(u32);

impl Pgn {
    /// Request (`J1939_PGN_REQUEST`, PDU1).
    pub const REQUEST: Pgn = Pgn(crate::addr::J1939_PGN_REQUEST);
    /// Address claimed (`J1939_PGN_ADDRESS_CLAIMED`, PDU1).
    pub const ADDRESS_CLAIMED: Pgn = Pgn(crate::addr::J1939_PGN_ADDRESS_CLAIMED);
    /// Commanded address (`J1939_PGN_ADDRESS_COMMANDED`, PDU2).
    pub const ADDRESS_COMMANDED: Pgn = Pgn(crate::addr::J1939_PGN_ADDRESS_COMMANDED);

    /// Validates `raw`: at most [`J1939_PGN_MAX`], and PS = 0 for PDU1.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw > J1939_PGN_MAX {
            return None;
        }
        let pgn = Pgn(raw);
        if pgn.is_pdu1() && pgn.pdu_specific() != 0 {
            return None;
        }
        Some(pgn)
    }

    /// The raw 18-bit value, as taken by [`CanAddr::new_j1939`].
    pub const fn value(self) -> u32 {
        self.0
    }

    /// PDU format (PF), bits 8..=15.
    pub const fn pdu_format(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// PDU specific (PS), bits 0..=7: group extension for PDU2, 0 for PDU1.
    pub const fn pdu_specific(self) -> u8 {
        self.0 as u8
    }

    /// Data page (DP), bit 16.
    pub const fn data_page(self) -> u8 {
        ((self.0 >> 16) & 1) as u8
    }

    /// Extended data page (EDP), bit 17.
    pub const fn extended_data_page(self) -> bool {
        (self.0 >> 17) & 1 != 0
    }

    /// PDU1 (PF < 240): addressable to a single node.
    pub const fn is_pdu1(self) -> bool {
        self.pdu_format() < 240
    }

    /// PDU2 (PF >= 240): always broadcast.
    pub const fn is_pdu2(self) -> bool {
        !self.is_pdu1()
    }
}

impl From<Pgn> for u32 {
    fn from(pgn: Pgn) -> Self {
        pgn.0
    }
}

impl TryFrom<u32> for Pgn {
    type Error = IoError;

    /// Like [`Pgn::new`], with an `InvalidInput` error.
    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        Pgn::new(raw).ok_or_else(|| {
            IoError::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid J1939 PGN 0x{raw:05X}"),
            )
        })
    }
}

impl fmt::Display for Pgn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:05X}", self.0)
    }
}

/// What a [`J1939Errqueue`] message is reporting.
///
/// Transmit aborts are queued whenever [`J1939Socket::set_errqueue`] is on.
/// The receive variants and the timestamping variants also need the matching
/// `SOF_TIMESTAMPING_*` socket flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum J1939ErrqueueKind {
    /// Session aborted while transmitting. `errno` is the session error.
    TxAbort,
    /// Session aborted while receiving. `errno` is the session error.
    RxAbort,
    /// A remote node announced a transport-protocol transfer (`RX_RTS`).
    RxRts,
    /// Data-packet offset notice for an incoming transfer (`RX_DPO`).
    RxDpo,
    /// Transmit timestamp: the session was scheduled.
    TxSched,
    /// Transmit timestamp: the session was acknowledged.
    TxAck,
    /// An origin/info pair this crate does not name.
    Other {
        /// `sock_extended_err::ee_origin`.
        origin: u8,
        /// `sock_extended_err::ee_info`.
        info: u32,
    },
}

/// One message from the J1939 socket error queue.
///
/// The kernel delivers this as `recvmsg(MSG_ERRQUEUE)`: a `sock_extended_err`
/// in `SCM_J1939_ERRQUEUE`, plus a small netlink attribute block as the
/// datagram body. Fields the kernel did not include are `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct J1939Errqueue {
    /// `ee_errno`. `ENOMSG` for progress notices that are not failures.
    pub errno: i32,
    /// Which notice this is.
    pub kind: J1939ErrqueueKind,
    /// Bytes the kernel has acknowledged for this session, when present.
    pub bytes_acked: Option<u32>,
    /// Announced transfer size. Set for [`J1939ErrqueueKind::RxRts`].
    pub total_size: Option<u32>,
    /// PGN of the session. Set for [`J1939ErrqueueKind::RxRts`].
    pub pgn: Option<u32>,
    /// Source NAME, when the kernel included it.
    pub src_name: Option<u64>,
    /// Destination NAME, when the kernel included it.
    pub dest_name: Option<u64>,
    /// Source address, when the kernel included it.
    pub src_addr: Option<u8>,
    /// Destination address, when the kernel included it.
    pub dest_addr: Option<u8>,
    /// `ee_data`. The session timestamp key when `SOF_TIMESTAMPING_OPT_ID` is set.
    pub tskey: u32,
}

/// Netlink attribute types carried in a J1939 error-queue datagram.
const J1939_NLA_BYTES_ACKED: u16 = 1;
const J1939_NLA_TOTAL_SIZE: u16 = 2;
const J1939_NLA_PGN: u16 = 3;
const J1939_NLA_SRC_NAME: u16 = 4;
const J1939_NLA_DEST_NAME: u16 = 5;
const J1939_NLA_SRC_ADDR: u16 = 6;
const J1939_NLA_DEST_ADDR: u16 = 7;

const J1939_EE_INFO_TX_ABORT: u32 = 1;
const J1939_EE_INFO_RX_RTS: u32 = 2;
const J1939_EE_INFO_RX_DPO: u32 = 3;
const J1939_EE_INFO_RX_ABORT: u32 = 4;

/// `SCM_TSTAMP_SCHED` / `SCM_TSTAMP_ACK` from `linux/errqueue.h`.
const SCM_TSTAMP_SCHED: u32 = 1;
const SCM_TSTAMP_ACK: u32 = 2;

/// Size of the `recvmsg()` control buffer.
///
/// Worst case on receive: `SCM_J1939_DEST_ADDR`, `_DEST_NAME` and `_PRIO`
/// (24 bytes each on 64-bit) plus `SO_TIMESTAMPNS` (32) and `SO_TIMESTAMPING`
/// (64) = 168 bytes. On the error queue: `sock_extended_err` plus a
/// timestamping cmsg. 256 leaves headroom.
const CTRL_BUF_SIZE: usize = 256;

/// `cmsghdr`-aligned backing storage for the control buffer.
#[repr(C, align(8))]
struct CtrlBuf([u8; CTRL_BUF_SIZE]);

/// Folds one receive control message into `meta`.
///
/// # Safety
///
/// `cmsg` must point to a valid `cmsghdr` inside a live control buffer, as
/// returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
unsafe fn parse_recv_cmsg(cmsg: *const libc::cmsghdr, meta: &mut J1939RecvMeta) {
    // SAFETY: guaranteed by the caller.
    if unsafe { parse_timestamp_cmsg(cmsg, &mut meta.timestamps) } {
        return;
    }
    // SAFETY: guaranteed by the caller.
    let (level, typ, len) = unsafe {
        (
            (*cmsg).cmsg_level,
            (*cmsg).cmsg_type,
            // usize on glibc, u32 on musl.
            #[allow(clippy::unnecessary_cast)]
            {
                (*cmsg).cmsg_len as usize
            },
        )
    };
    if level != SOL_CAN_J1939 {
        return;
    }
    // SAFETY: CMSG_DATA/CMSG_LEN are pointer/size arithmetic on a valid header.
    let data = unsafe { libc::CMSG_DATA(cmsg) };
    let fits = |n: usize| len >= unsafe { libc::CMSG_LEN(n as u32) } as usize;
    // SAFETY (all reads): `fits` checked that cmsg_len covers the payload;
    // read_unaligned tolerates the cmsg data alignment.
    match typ {
        SCM_J1939_DEST_ADDR if fits(1) => meta.dest_addr = Some(unsafe { *data }),
        SCM_J1939_DEST_NAME if fits(8) => {
            meta.dest_name = Some(unsafe { std::ptr::read_unaligned(data.cast::<u64>()) })
        }
        SCM_J1939_PRIO if fits(1) => meta.priority = Some(unsafe { *data }),
        _ => {}
    }
}

#[derive(Default)]
struct J1939ErrStats {
    bytes_acked: Option<u32>,
    total_size: Option<u32>,
    pgn: Option<u32>,
    src_name: Option<u64>,
    dest_name: Option<u64>,
    src_addr: Option<u8>,
    dest_addr: Option<u8>,
}

impl J1939Errqueue {
    fn from_parts(ee: libc::sock_extended_err, stats: J1939ErrStats) -> Self {
        let kind = if ee.ee_origin == libc::SO_EE_ORIGIN_TIMESTAMPING {
            match ee.ee_info {
                SCM_TSTAMP_SCHED => J1939ErrqueueKind::TxSched,
                SCM_TSTAMP_ACK => J1939ErrqueueKind::TxAck,
                info => J1939ErrqueueKind::Other {
                    origin: ee.ee_origin,
                    info,
                },
            }
        } else {
            match ee.ee_info {
                J1939_EE_INFO_TX_ABORT => J1939ErrqueueKind::TxAbort,
                J1939_EE_INFO_RX_ABORT => J1939ErrqueueKind::RxAbort,
                J1939_EE_INFO_RX_RTS => J1939ErrqueueKind::RxRts,
                J1939_EE_INFO_RX_DPO => J1939ErrqueueKind::RxDpo,
                info => J1939ErrqueueKind::Other {
                    origin: ee.ee_origin,
                    info,
                },
            }
        };
        Self {
            errno: ee.ee_errno as i32,
            kind,
            bytes_acked: stats.bytes_acked,
            total_size: stats.total_size,
            pgn: stats.pgn,
            src_name: stats.src_name,
            dest_name: stats.dest_name,
            src_addr: stats.src_addr,
            dest_addr: stats.dest_addr,
            tskey: ee.ee_data,
        }
    }
}

fn parse_j1939_nla(buf: &[u8]) -> J1939ErrStats {
    let mut stats = J1939ErrStats::default();
    let mut i = 0;
    while i + 4 <= buf.len() {
        let nla_len = u16::from_ne_bytes([buf[i], buf[i + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([buf[i + 2], buf[i + 3]]) & 0x3fff;
        if nla_len < 4 || i + nla_len > buf.len() {
            break;
        }
        let payload = &buf[i + 4..i + nla_len];
        match nla_type {
            J1939_NLA_BYTES_ACKED if payload.len() >= 4 => {
                stats.bytes_acked = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            J1939_NLA_TOTAL_SIZE if payload.len() >= 4 => {
                stats.total_size = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            J1939_NLA_PGN if payload.len() >= 4 => {
                stats.pgn = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            J1939_NLA_SRC_NAME if payload.len() >= 8 => {
                stats.src_name = Some(u64::from_ne_bytes(payload[..8].try_into().unwrap()));
            }
            J1939_NLA_DEST_NAME if payload.len() >= 8 => {
                stats.dest_name = Some(u64::from_ne_bytes(payload[..8].try_into().unwrap()));
            }
            J1939_NLA_SRC_ADDR if !payload.is_empty() => stats.src_addr = Some(payload[0]),
            J1939_NLA_DEST_ADDR if !payload.is_empty() => stats.dest_addr = Some(payload[0]),
            _ => {}
        }
        i = (i + nla_len + 3) & !3;
    }
    stats
}

fn cmsg_extended_err(hdr: &libc::msghdr) -> Option<libc::sock_extended_err> {
    // SAFETY: `hdr` was filled by recvmsg and its control buffer is alive for
    // the borrow; CMSG_FIRSTHDR/CMSG_NXTHDR keep the walk inside
    // msg_controllen and return null at the end.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    let min_len = unsafe { libc::CMSG_LEN(size_of::<libc::sock_extended_err>() as u32) } as usize;
    while !cmsg.is_null() {
        // SAFETY: non-null header from CMSG_FIRSTHDR/CMSG_NXTHDR.
        let h = unsafe { &*cmsg };
        if h.cmsg_level == SOL_CAN_J1939
            && h.cmsg_type == SCM_J1939_ERRQUEUE
            && h.cmsg_len as usize >= min_len
        {
            // SAFETY: cmsg_len covers a whole sock_extended_err, a plain C
            // struct; read_unaligned tolerates the cmsg data alignment.
            return Some(unsafe {
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::sock_extended_err>())
            });
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
    }
    None
}

/// Advances the offset of a looped datagram send by `n` accepted bytes.
///
/// Used by the async wrappers. A zero-byte return with data left would loop
/// forever, so it is reported as `WriteZero`.
#[cfg(any(feature = "tokio", feature = "smol"))]
pub(crate) fn advance_send(off: usize, n: usize, total: usize) -> IoResult<usize> {
    if n == 0 && off < total {
        return Err(IoError::new(
            std::io::ErrorKind::WriteZero,
            "J1939 send accepted no bytes",
        ));
    }
    Ok(off + n)
}

/// Bytes copied from one J1939 datagram.
///
/// `len` is the number of bytes written into the caller-supplied buffer. It is
/// not the original datagram length when [`Self::truncated`] is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct J1939Recv {
    /// Number of bytes written into the caller buffer.
    pub len: usize,
    /// The kernel set `MSG_TRUNC`: the datagram was longer than the buffer
    /// and the unread tail was discarded.
    pub truncated: bool,
}

/// One received J1939 datagram with the kernel's per-message metadata.
///
/// Returned by [`J1939Socket::recv_meta`]. The metadata comes from the
/// `SCM_J1939_*` control messages and, if enabled on the socket, from the
/// `SO_TIMESTAMPNS`/`SO_TIMESTAMPING` ones.
#[derive(Debug, Clone, Copy)]
pub struct J1939RecvMeta {
    /// Number of bytes written into the caller buffer.
    pub len: usize,
    /// The datagram was longer than the buffer; the tail was discarded.
    pub truncated: bool,
    /// Sender: NAME, PGN and source address. See [`J1939Socket::recv_from`]
    /// for why `==` on it does not compare the J1939 fields.
    pub peer: CanAddr,
    /// Destination address (`SCM_J1939_DEST_ADDR`). `None` for a broadcast
    /// (`J1939_NO_ADDR`): the kernel sends this cmsg only for a valid
    /// unicast address.
    pub dest_addr: Option<u8>,
    /// Destination NAME (`SCM_J1939_DEST_NAME`), when the kernel resolved one.
    pub dest_name: Option<u64>,
    /// Priority of the received datagram, 0 (highest) to 7 (`SCM_J1939_PRIO`).
    pub priority: Option<u8>,
    /// Receive timestamps, if enabled with
    /// [`SocketOptions::set_recv_timestamp`] and/or
    /// [`SocketOptions::set_timestamping`]. Fields are `None` otherwise.
    pub timestamps: CanTimestamps,
}

impl J1939RecvMeta {
    /// True if the datagram was addressed to everyone, i.e. carried neither
    /// a destination address nor a destination NAME.
    pub fn is_broadcast(&self) -> bool {
        self.dest_addr.is_none() && self.dest_name.is_none()
    }
}

/// Filter for incoming SAE J1939 messages.
///
/// Wraps the kernel's `struct j1939_filter` and can be applied to a socket
/// using [`J1939Socket::set_filter`]. A datagram passes one filter if
/// `(field & mask) == value` holds for its sender NAME, PGN and source
/// address; it passes a list of filters if it passes any of them.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "J1939FilterRepr", from = "J1939FilterRepr")
)]
#[repr(transparent)]
pub struct J1939Filter(pub libc::j1939_filter);

/// Serialized representation of a [`J1939Filter`].
#[cfg(feature = "serde")]
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct J1939FilterRepr {
    /// 64-bit J1939 device NAME
    pub name: u64,
    /// Bitmask for device NAME
    pub name_mask: u64,
    /// 18-bit Parameter Group Number (PGN)
    pub pgn: u32,
    /// Bitmask for PGN
    pub pgn_mask: u32,
    /// 8-bit source address
    pub addr: u8,
    /// Bitmask for source address
    pub addr_mask: u8,
}

#[cfg(feature = "serde")]
impl From<J1939Filter> for J1939FilterRepr {
    fn from(f: J1939Filter) -> Self {
        Self {
            name: f.0.name,
            name_mask: f.0.name_mask,
            pgn: f.0.pgn,
            pgn_mask: f.0.pgn_mask,
            addr: f.0.addr,
            addr_mask: f.0.addr_mask,
        }
    }
}

#[cfg(feature = "serde")]
impl From<J1939FilterRepr> for J1939Filter {
    fn from(r: J1939FilterRepr) -> Self {
        Self::new(r.name, r.name_mask, r.pgn, r.pgn_mask, r.addr, r.addr_mask)
    }
}

impl J1939Filter {
    /// Creates a new J1939 filter with explicit patterns and bitmasks.
    pub const fn new(
        name: u64,
        name_mask: u64,
        pgn: u32,
        pgn_mask: u32,
        addr: u8,
        addr_mask: u8,
    ) -> Self {
        Self(libc::j1939_filter {
            name,
            name_mask,
            pgn,
            pgn_mask,
            addr,
            addr_mask,
        })
    }

    /// Creates a filter that accepts every message (all masks zero).
    ///
    /// Narrow it with [`Self::with_pgn`], [`Self::with_name`] and
    /// [`Self::with_addr`]; the conditions of one filter are ANDed:
    ///
    /// ```
    /// # use socketcan::J1939Filter;
    /// // PGN 0xFECA, but only from source address 0x80.
    /// let f = J1939Filter::any().with_pgn(0xFECA).with_addr(0x80);
    /// ```
    pub const fn any() -> Self {
        Self::new(0, 0, 0, 0, 0, 0)
    }

    /// Requires an exact PGN match.
    ///
    /// The kernel compares against the PGN with the PDU1 destination byte
    /// already removed, so pass a PDU1 PGN with a zero PS byte.
    pub const fn with_pgn(mut self, pgn: u32) -> Self {
        self.0.pgn = pgn;
        self.0.pgn_mask = J1939_PGN_MAX;
        self
    }

    /// Requires an exact sender NAME match.
    pub const fn with_name(mut self, name: u64) -> Self {
        self.0.name = name;
        self.0.name_mask = !0;
        self
    }

    /// Requires an exact source address match.
    pub const fn with_addr(mut self, addr: u8) -> Self {
        self.0.addr = addr;
        self.0.addr_mask = !0;
        self
    }

    /// Creates a filter that accepts messages matching the specified PGN,
    /// regardless of source address or sender NAME.
    pub const fn from_pgn(pgn: u32) -> Self {
        Self::any().with_pgn(pgn)
    }

    /// Creates a filter that accepts messages matching the specified sender
    /// NAME, regardless of PGN or source address.
    pub const fn from_name(name: u64) -> Self {
        Self::any().with_name(name)
    }

    /// Creates a filter that accepts messages matching the specified source
    /// address, regardless of PGN or sender NAME.
    pub const fn from_addr(addr: u8) -> Self {
        Self::any().with_addr(addr)
    }

    /// The filters an address-claiming socket needs: Address Claimed,
    /// Request and Commanded Address, as in the kernel's J1939 documentation.
    ///
    /// See [Address claiming](crate::j1939#address-claiming).
    pub const fn address_claiming() -> [Self; 3] {
        use crate::addr::{
            J1939_PGN_ADDRESS_CLAIMED, J1939_PGN_ADDRESS_COMMANDED, J1939_PGN_PDU1_MAX,
            J1939_PGN_REQUEST,
        };
        [
            Self::new(0, 0, J1939_PGN_ADDRESS_CLAIMED, J1939_PGN_PDU1_MAX, 0, 0),
            Self::new(0, 0, J1939_PGN_REQUEST, J1939_PGN_PDU1_MAX, 0, 0),
            Self::new(0, 0, J1939_PGN_ADDRESS_COMMANDED, J1939_PGN_MAX, 0, 0),
        ]
    }

    /// Gets the target 64-bit device NAME.
    pub fn name(&self) -> u64 {
        self.0.name
    }

    /// Gets the mask for the 64-bit device NAME.
    pub fn name_mask(&self) -> u64 {
        self.0.name_mask
    }

    /// Gets the target Parameter Group Number (PGN).
    pub fn pgn(&self) -> u32 {
        self.0.pgn
    }

    /// Gets the mask for the Parameter Group Number.
    pub fn pgn_mask(&self) -> u32 {
        self.0.pgn_mask
    }

    /// Gets the target source address.
    pub fn addr(&self) -> u8 {
        self.0.addr
    }

    /// Gets the mask for the source address.
    pub fn addr_mask(&self) -> u8 {
        self.0.addr_mask
    }
}

impl From<libc::j1939_filter> for J1939Filter {
    fn from(filt: libc::j1939_filter) -> Self {
        Self(filt)
    }
}

impl AsRef<libc::j1939_filter> for J1939Filter {
    fn as_ref(&self) -> &libc::j1939_filter {
        &self.0
    }
}

/// Linux SocketCAN J1939 datagram socket.
///
/// Wraps a `CAN_J1939` datagram (`SOCK_DGRAM`) socket. Datagram sockets send
/// and receive discrete payloads with PGN addressing, with packet fragmentation
/// and reassembly (BAM / TP) handled automatically by the Linux kernel.
pub struct J1939Socket(Sock2);

impl fmt::Debug for J1939Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("J1939Socket")
            .field("fd", &self.as_raw_fd())
            .finish()
    }
}

impl J1939Socket {
    /// Creates a new, unbound J1939 datagram socket.
    pub fn new() -> IoResult<Self> {
        let sock = Sock2::new_raw(
            Domain::from(AF_CAN),
            Type::DGRAM,
            Some(Protocol::from(CAN_J1939)),
        )?;
        Ok(Self(sock))
    }

    /// Opens a J1939 socket and binds it to the specified interface, NAME, PGN,
    /// and address.
    pub fn open(ifname: &str, name: u64, pgn: u32, addr: u8) -> IoResult<Self> {
        let can_addr = CanAddr::from_iface_j1939(ifname, name, pgn, addr)?;
        Self::open_addr(&can_addr)
    }

    /// Opens a J1939 socket and binds it to the specified [`CanAddr`].
    pub fn open_addr(addr: &CanAddr) -> IoResult<Self> {
        let sock = Self::new()?;
        sock.bind(addr)?;
        Ok(sock)
    }

    /// Binds the socket to a local address.
    ///
    /// A socket bound with both [`J1939_NO_NAME`](crate::addr::J1939_NO_NAME)
    /// and [`J1939_NO_ADDR`](crate::addr::J1939_NO_ADDR) has no source address.
    /// It can receive (broadcast only if [`Self::set_broadcast`] is set, unless
    /// promiscuous), but [`Self::send`] and [`Self::send_to`] fail with
    /// `EBADFD` until a unicast source address or a NAME is bound.
    ///
    /// A PDU1 PGN (PDU format below 240) must have a zero PS byte. The
    /// destination address is not part of the PGN; the kernel rejects a PGN
    /// that still carries one.
    pub fn bind(&self, addr: &CanAddr) -> IoResult<()> {
        self.0.bind(&SockAddr::from(*addr))
    }

    /// Connects the socket to a remote peer address.
    ///
    /// See [`Self::bind`] for the source-address requirement and for PDU1 PGNs,
    /// which must not include a destination address in the PGN.
    pub fn connect(&self, addr: &CanAddr) -> IoResult<()> {
        self.0.connect(&SockAddr::from(*addr))
    }

    /// Sends a datagram to the connected peer address.
    ///
    /// The kernel queues the whole payload in one call. Up to 8 bytes go out
    /// as one frame; longer payloads use TP/BAM up to
    /// [`J1939_MAX_TP_PACKET_SIZE`] and, for unicast only, ETP up to
    /// [`J1939_MAX_ETP_PACKET_SIZE`]. Segmentation is internal.
    ///
    /// On a blocking socket the call returns once the whole payload is
    /// queued. On a non-blocking socket (`MSG_DONTWAIT`) the kernel takes as
    /// much as the socket send buffer allows (in practice about 85 KiB) and
    /// returns that count: the caller must send the rest of `buf` with
    /// further calls to the same destination, which continue the same
    /// session. The async wrappers do this for you.
    ///
    /// Fails with `EBADFD` if the socket has no source address,
    /// `EDESTADDRREQ` for a broadcast longer than the TP limit, and `EINVAL`
    /// for a PDU1 PGN with a non-zero PS byte. A transfer that the peer
    /// aborts is reported later: on the next `send`/`recv`, or via
    /// [`Self::recv_err`] if [`Self::set_errqueue`] is on.
    ///
    /// See [`Self::bind`] for PDU1 PGNs.
    pub fn send(&self, buf: &[u8]) -> IoResult<usize> {
        // SAFETY: `buf` is a live slice of `buf.len()` readable bytes.
        let ret = unsafe { libc::send(self.as_raw_fd(), buf.as_ptr().cast(), buf.len(), 0) };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    /// Sends a datagram to the specified destination address.
    ///
    /// See [`Self::send`] for the source-address, size, and PDU1 constraints.
    /// Sending to [`J1939_NO_ADDR`](crate::addr::J1939_NO_ADDR) also requires
    /// [`Self::set_broadcast`].
    pub fn send_to(&self, buf: &[u8], addr: &CanAddr) -> IoResult<usize> {
        // SAFETY: `buf` is a live slice of `buf.len()` bytes; `addr` wraps a
        // full sockaddr_can of `CanAddr::len()` bytes.
        let ret = unsafe {
            libc::sendto(
                self.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                0,
                addr.as_sockaddr_ptr(),
                CanAddr::len() as socklen_t,
            )
        };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    /// Receives a datagram from the socket.
    ///
    /// Size `buf` to at least [`J1939_MAX_TP_PACKET_SIZE`], which fits every
    /// broadcast and TP transfer; a socket that receives ETP unicast needs
    /// room for the largest transfer it expects (up to
    /// [`J1939_MAX_ETP_PACKET_SIZE`]). The kernel copies
    /// `min(buf.len(), datagram)` and does not accept `MSG_TRUNC` as an input
    /// flag, so a short buffer cannot be asked to return the real length. This
    /// method uses `recvmsg` and reports that case in [`J1939Recv::truncated`];
    /// the unread tail is discarded.
    pub fn recv(&self, buf: &mut [u8]) -> IoResult<J1939Recv> {
        let m = self.recv_inner(buf, false)?;
        Ok(J1939Recv {
            len: m.len,
            truncated: m.truncated,
        })
    }

    /// Receives a datagram from the socket, returning the bytes read and the
    /// sender's address.
    ///
    /// See [`Self::recv`] for truncation. Compare peers with
    /// [`CanAddr::j1939_name`](crate::CanAddr::j1939_name),
    /// [`CanAddr::j1939_pgn`](crate::CanAddr::j1939_pgn) and
    /// [`CanAddr::j1939_addr`](crate::CanAddr::j1939_addr). [`CanAddr`]'s
    /// `PartialEq` compares only family and `can_ifindex`, so `==` does not
    /// identify the sender. `can_ifindex` is the receiving interface
    /// (`skb_iif`); on a locally echoed datagram (e.g. `vcan`) it can be 0.
    pub fn recv_from(&self, buf: &mut [u8]) -> IoResult<(J1939Recv, CanAddr)> {
        let m = self.recv_inner(buf, false)?;
        Ok((
            J1939Recv {
                len: m.len,
                truncated: m.truncated,
            },
            m.peer,
        ))
    }

    /// Receives a datagram together with its destination, priority and
    /// timestamps.
    ///
    /// Like [`Self::recv_from`], plus the `SCM_J1939_*` control messages, so
    /// a broadcast can be told apart from a datagram addressed to this node
    /// (see [`J1939RecvMeta::is_broadcast`]). See [`Self::recv`] for sizing
    /// `buf`.
    pub fn recv_meta(&self, buf: &mut [u8]) -> IoResult<J1939RecvMeta> {
        self.recv_inner(buf, true)
    }

    /// Shared `recvmsg()` path. The control buffer is only passed when
    /// `want_ctrl` is set, so plain `recv`/`recv_from` cannot fail on
    /// `MSG_CTRUNC`.
    fn recv_inner(&self, buf: &mut [u8], want_ctrl: bool) -> IoResult<J1939RecvMeta> {
        // SAFETY: sockaddr_can and msghdr are plain C structs for which the
        // all-zero bit pattern is valid.
        let mut addr: libc::sockaddr_can = unsafe { zeroed() };
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut ctrl = CtrlBuf([0u8; CTRL_BUF_SIZE]);
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_name = (&mut addr as *mut libc::sockaddr_can).cast();
        hdr.msg_namelen = size_of::<libc::sockaddr_can>() as socklen_t;
        if want_ctrl {
            hdr.msg_control = ctrl.0.as_mut_ptr().cast();
            hdr.msg_controllen = ctrl.0.len() as _;
        }
        // Do not pass MSG_TRUNC: j1939_sk_recvmsg rejects every input flag
        // other than MSG_DONTWAIT and MSG_ERRQUEUE. Truncation is reported
        // only in msg_flags.
        // SAFETY: every pointer in `hdr` (iov -> `buf`, name -> `addr`,
        // control -> `ctrl`) refers to a live buffer of the stated length
        // for the duration of the call.
        let ret = unsafe { libc::recvmsg(self.as_raw_fd(), &mut hdr, 0) };
        if ret < 0 {
            return Err(IoError::last_os_error());
        }
        if want_ctrl && hdr.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(IoError::new(
                std::io::ErrorKind::InvalidData,
                "J1939 control message buffer was truncated (MSG_CTRUNC)",
            ));
        }

        let mut meta = J1939RecvMeta {
            len: ret as usize,
            truncated: hdr.msg_flags & libc::MSG_TRUNC != 0,
            peer: CanAddr::from(addr),
            dest_addr: None,
            dest_name: None,
            priority: None,
            timestamps: CanTimestamps::default(),
        };
        if want_ctrl {
            // SAFETY: `hdr` was filled by recvmsg and its control buffer
            // (`ctrl`) is still alive; the walk stays inside msg_controllen.
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
            while !cmsg.is_null() {
                // SAFETY: non-null header from CMSG_FIRSTHDR/CMSG_NXTHDR.
                unsafe { parse_recv_cmsg(cmsg, &mut meta) };
                cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
            }
        }
        Ok(meta)
    }

    /// Sends an Address Claimed message for the NAME and address this socket
    /// is bound to.
    ///
    /// The payload is the bound NAME, little-endian, broadcast on PGN
    /// 0xEE00 from the bound address. Requires [`Self::set_broadcast`]. If
    /// nobody contests the claim within 250 ms, the kernel resolves the NAME
    /// to that address for every socket bound to it. Binding with
    /// [`J1939_IDLE_ADDR`](crate::addr::J1939_IDLE_ADDR) sends "Cannot Claim
    /// Address" instead.
    ///
    /// See [Address claiming](crate::j1939#address-claiming).
    pub fn send_address_claim(&self) -> IoResult<()> {
        let local = self.local_addr()?;
        let dest = CanAddr::new_j1939(
            local.ifindex(),
            crate::addr::J1939_NO_NAME,
            crate::addr::J1939_PGN_ADDRESS_CLAIMED,
            crate::addr::J1939_NO_ADDR,
        );
        self.send_to(&local.j1939_name().to_le_bytes(), &dest)
            .map(|_| ())
    }

    /// Enables or disables broadcast (`SO_BROADCAST`).
    ///
    /// Required in both directions for traffic addressed to `J1939_NO_ADDR`
    /// (0xFF). Without it, `send_to` of a broadcast destination fails, and the
    /// kernel also drops incoming broadcast datagrams unless the socket is
    /// promiscuous.
    pub fn set_broadcast(&self, broadcast: bool) -> IoResult<()> {
        self.0.set_broadcast(broadcast)
    }

    /// Gets whether broadcast transmission is enabled (`SO_BROADCAST`).
    pub fn broadcast(&self) -> IoResult<bool> {
        self.0.broadcast()
    }

    /// Sets the priority for transmitted packets (`SO_J1939_SEND_PRIO`).
    ///
    /// Valid priorities are 0 to 7, where 0 is highest and 7 is lowest. The
    /// kernel default is 6. Priorities 0 and 1 require `CAP_NET_ADMIN` and
    /// otherwise fail with `EPERM`. A value outside 0–7 fails with `EDOM`.
    pub fn set_priority(&self, priority: u8) -> IoResult<()> {
        let prio = priority as libc::c_int;
        self.set_socket_option_int(SOL_CAN_J1939, SO_J1939_SEND_PRIO, prio)
    }

    /// Gets the transmit priority (`SO_J1939_SEND_PRIO`).
    pub fn priority(&self) -> IoResult<u8> {
        self.get_socket_option_int(SOL_CAN_J1939, SO_J1939_SEND_PRIO)
            .map(|v| v as u8)
    }

    /// Enables or disables promiscuous mode (`SO_J1939_PROMISC`).
    ///
    /// In promiscuous mode, the socket receives all traffic regardless of destination address.
    pub fn set_promiscuous(&self, promisc: bool) -> IoResult<()> {
        self.set_flag(SO_J1939_PROMISC, promisc)
    }

    /// Gets whether promiscuous mode is enabled (`SO_J1939_PROMISC`).
    pub fn promiscuous(&self) -> IoResult<bool> {
        self.get_socket_option_int(SOL_CAN_J1939, SO_J1939_PROMISC)
            .map(|v| v != 0)
    }

    /// Enables or disables extended error queue reporting (`SO_J1939_ERRQUEUE`).
    ///
    /// Off by default. Turning it on makes the kernel skip `sk_err` for session
    /// aborts, so those failures no longer surface as a later `send`/`recv`
    /// error. Read them with [`Self::recv_err`], and keep reading: the kernel
    /// expects the queue to be drained. Turning the option off purges it.
    ///
    /// A transmit abort is queued whenever this option is on. The other
    /// notices need [`SocketOptions::set_timestamping`] flags:
    ///
    /// | Notice | Flag (from [`crate::timestamp`]) |
    /// |---|---|
    /// | `TxSched` | `SOF_TIMESTAMPING_TX_SCHED` |
    /// | `TxAck` | `SOF_TIMESTAMPING_TX_ACK` |
    /// | `RxRts`, `RxDpo`, `RxAbort` | `SOF_TIMESTAMPING_RX_SOFTWARE` |
    /// | session key in [`J1939Errqueue::tskey`] | `SOF_TIMESTAMPING_OPT_ID` |
    ///
    /// The kernel documentation recommends all of them together with
    /// `SOF_TIMESTAMPING_OPT_CMSG`:
    ///
    /// ```no_run
    /// # use socketcan::{J1939Socket, SocketOptions, timestamp::*};
    /// # fn main() -> std::io::Result<()> {
    /// # let sock = J1939Socket::new()?;
    /// sock.set_errqueue(true)?;
    /// sock.set_timestamping(
    ///     SOF_TIMESTAMPING_OPT_ID
    ///         | SOF_TIMESTAMPING_TX_SCHED
    ///         | SOF_TIMESTAMPING_TX_ACK
    ///         | SOF_TIMESTAMPING_RX_SOFTWARE
    ///         | SOF_TIMESTAMPING_OPT_CMSG,
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_errqueue(&self, errqueue: bool) -> IoResult<()> {
        self.set_flag(SO_J1939_ERRQUEUE, errqueue)
    }

    /// Gets whether error queue reporting is enabled (`SO_J1939_ERRQUEUE`).
    pub fn errqueue(&self) -> IoResult<bool> {
        self.get_socket_option_int(SOL_CAN_J1939, SO_J1939_ERRQUEUE)
            .map(|v| v != 0)
    }

    /// Sets the list of J1939 packet filters (`SO_J1939_FILTER`).
    ///
    /// Replaces any previous list. A datagram is delivered if it matches at
    /// least one filter. Passing an empty slice clears all filters, so every
    /// datagram is delivered again. At most [`J1939_FILTER_MAX`] filters are
    /// accepted; more fail with `EINVAL`.
    ///
    /// A bound socket starts queueing traffic at once. To never see an
    /// unfiltered datagram, set the filters on an unbound socket
    /// ([`Self::new`]) and [`bind`](Self::bind) afterwards.
    pub fn set_filter(&self, filters: &[J1939Filter]) -> IoResult<()> {
        let (ptr, len) = if filters.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (
                filters.as_ptr().cast(),
                (filters.len() * size_of::<libc::j1939_filter>()) as socklen_t,
            )
        };
        // SAFETY: `J1939Filter` is `repr(transparent)` over `j1939_filter`, so
        // the slice is `filters.len()` contiguous kernel structs. The kernel
        // copies exactly `len` bytes. (The struct's trailing padding is only
        // copied by the kernel, never read as a Rust value.)
        let ret =
            unsafe { libc::setsockopt(self.as_raw_fd(), SOL_CAN_J1939, SO_J1939_FILTER, ptr, len) };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Clears all J1939 filters on the socket.
    pub fn clear_filter(&self) -> IoResult<()> {
        self.set_filter(&[])
    }

    /// Reads one message from the socket error queue (`MSG_ERRQUEUE`).
    ///
    /// Returns [`std::io::ErrorKind::WouldBlock`] when the queue is empty. The
    /// call does not wait, even on a blocking socket: the kernel dequeues an
    /// error skb or returns `EAGAIN`.
    ///
    /// Enable [`Self::set_errqueue`] first. Without it the kernel reports
    /// session aborts through `sk_err` on a later `send`/`recv` and this
    /// method stays empty.
    pub fn recv_err(&self) -> IoResult<J1939Errqueue> {
        let mut data = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut ctrl = CtrlBuf([0u8; CTRL_BUF_SIZE]);
        // SAFETY: all-zero is a valid msghdr.
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = ctrl.0.as_mut_ptr().cast();
        hdr.msg_controllen = ctrl.0.len() as _;

        // SAFETY: iov -> `data` and control -> `ctrl` are live buffers of the
        // stated lengths for the duration of the call.
        let ret = unsafe { libc::recvmsg(self.as_raw_fd(), &mut hdr, libc::MSG_ERRQUEUE) };
        if ret < 0 {
            return Err(IoError::last_os_error());
        }
        if hdr.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(IoError::new(
                std::io::ErrorKind::InvalidData,
                "J1939 error-queue control message was truncated",
            ));
        }
        let n = ret as usize;
        let stats = parse_j1939_nla(&data[..n.min(data.len())]);
        let ee = cmsg_extended_err(&hdr).ok_or_else(|| {
            IoError::new(
                std::io::ErrorKind::InvalidData,
                "J1939 error queue message had no SCM_J1939_ERRQUEUE",
            )
        })?;
        Ok(J1939Errqueue::from_parts(ee, stats))
    }

    /// Determines if the socket is in non-blocking mode.
    pub fn nonblocking(&self) -> IoResult<bool> {
        self.0.nonblocking()
    }

    /// Sets non-blocking mode on the socket.
    pub fn set_nonblocking(&self, nonblocking: bool) -> IoResult<()> {
        self.0.set_nonblocking(nonblocking)
    }

    /// Gets the read timeout on the socket, if set.
    pub fn read_timeout(&self) -> IoResult<Option<Duration>> {
        self.0.read_timeout()
    }

    /// Sets the read timeout on the socket.
    pub fn set_read_timeout<D>(&self, duration: D) -> IoResult<()>
    where
        D: Into<Option<Duration>>,
    {
        self.0.set_read_timeout(duration.into())
    }

    /// Gets the write timeout on the socket, if set.
    pub fn write_timeout(&self) -> IoResult<Option<Duration>> {
        self.0.write_timeout()
    }

    /// Sets the write timeout on the socket.
    pub fn set_write_timeout<D>(&self, duration: D) -> IoResult<()>
    where
        D: Into<Option<Duration>>,
    {
        self.0.set_write_timeout(duration.into())
    }

    /// Gets the locally bound address of the socket.
    ///
    /// [`CanAddr`]'s `PartialEq` ignores the J1939 NAME, PGN and source
    /// address. Compare those with the `j1939_*` accessors.
    pub fn local_addr(&self) -> IoResult<CanAddr> {
        // SAFETY: all-zero is a valid sockaddr_can.
        let mut addr: libc::sockaddr_can = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_can>() as socklen_t;
        // SAFETY: `addr` is writable for `len` bytes; the kernel writes at
        // most that and updates `len`.
        let ret = unsafe {
            libc::getsockname(
                self.as_raw_fd(),
                (&mut addr as *mut libc::sockaddr_can).cast(),
                &mut len,
            )
        };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(CanAddr::from(addr))
        }
    }

    /// Gets the remote peer address of the socket, if connected.
    ///
    /// See [`Self::local_addr`] for why `==` on the returned [`CanAddr`] does
    /// not compare J1939 fields.
    pub fn peer_addr(&self) -> IoResult<CanAddr> {
        // SAFETY: all-zero is a valid sockaddr_can.
        let mut addr: libc::sockaddr_can = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_can>() as socklen_t;
        // SAFETY: `addr` is writable for `len` bytes; the kernel writes at
        // most that and updates `len`.
        let ret = unsafe {
            libc::getpeername(
                self.as_raw_fd(),
                (&mut addr as *mut libc::sockaddr_can).cast(),
                &mut len,
            )
        };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(CanAddr::from(addr))
        }
    }

    /// Sets a boolean `SOL_CAN_J1939` flag option.
    ///
    /// `j1939_sk_setsockopt_flag()` returns the value it stored, so a
    /// successful enable yields `setsockopt() == 1`. Only a negative return
    /// is an error, which is why [`SocketOptions::set_socket_option_int`]
    /// (strict `== 0`) cannot be used here.
    fn set_flag(&self, name: libc::c_int, on: bool) -> IoResult<()> {
        let val = libc::c_int::from(on);
        // SAFETY: `val` is a live, initialised c_int and its exact size is passed.
        let ret = unsafe {
            libc::setsockopt(
                self.as_raw_fd(),
                SOL_CAN_J1939,
                name,
                (&val as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as socklen_t,
            )
        };
        if ret < 0 {
            Err(IoError::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Gets a reference to the underlying [`socket2::Socket`].
    pub fn as_raw_socket(&self) -> &Sock2 {
        &self.0
    }

    /// Gets a mutable reference to the underlying [`socket2::Socket`].
    pub fn as_raw_socket_mut(&mut self) -> &mut Sock2 {
        &mut self.0
    }

    /// Consumes this wrapper and returns the underlying [`socket2::Socket`].
    pub fn into_raw_socket(self) -> Sock2 {
        self.0
    }
}

impl SocketOptions for J1939Socket {}

impl AsRawFd for J1939Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for J1939Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl From<OwnedFd> for J1939Socket {
    fn from(fd: OwnedFd) -> Self {
        Self(Sock2::from(fd))
    }
}

impl From<J1939Socket> for OwnedFd {
    fn from(sock: J1939Socket) -> Self {
        sock.0.into()
    }
}

impl IntoRawFd for J1939Socket {
    fn into_raw_fd(self) -> RawFd {
        self.0.into_raw_fd()
    }
}

impl FromRawFd for J1939Socket {
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        unsafe { Self(Sock2::from_raw_fd(fd)) }
    }
}

impl From<Sock2> for J1939Socket {
    fn from(sock: Sock2) -> Self {
        Self(sock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `None` when the kernel lacks `can_j1939` (`EPROTONOSUPPORT`).
    fn new_or_skip() -> Option<J1939Socket> {
        match J1939Socket::new() {
            Ok(sock) => Some(sock),
            Err(e) if e.raw_os_error() == Some(libc::EPROTONOSUPPORT) => {
                eprintln!("can_j1939 kernel module not available, skipping");
                None
            }
            Err(e) => panic!("create J1939 socket: {e}"),
        }
    }

    #[test]
    fn test_filter_constructors() {
        let f = J1939Filter::from_pgn(0xFECA);
        assert_eq!(f.pgn(), 0xFECA);
        assert_eq!(f.pgn_mask(), J1939_PGN_MAX);
        assert_eq!(f.name(), 0);
        assert_eq!(f.name_mask(), 0);
        assert_eq!(f.addr(), 0);
        assert_eq!(f.addr_mask(), 0);

        let f = J1939Filter::from_name(0x1122_3344_5566_7788);
        assert_eq!(f.name(), 0x1122_3344_5566_7788);
        assert_eq!(f.name_mask(), !0);
        assert_eq!(f.pgn(), 0);

        let f = J1939Filter::from_addr(0x42);
        assert_eq!(f.addr(), 0x42);
        assert_eq!(f.addr_mask(), !0);
    }

    #[test]
    fn test_pgn() {
        // PDU2: PF >= 240, PS is a group extension.
        let p = Pgn::new(0xFECA).unwrap();
        assert!(p.is_pdu2() && !p.is_pdu1());
        assert_eq!(
            (p.data_page(), p.pdu_format(), p.pdu_specific()),
            (0, 0xFE, 0xCA)
        );
        assert_eq!(u32::from(p), 0xFECA);

        // PDU1: PF < 240, PS must be zero (the kernel carries the DA apart).
        let p = Pgn::new(0xEF00).unwrap();
        assert!(p.is_pdu1());
        assert_eq!(Pgn::new(0xEF12), None);
        assert_eq!(Pgn::new(0x1_EF00).map(|p| p.data_page()), Some(1));
        assert_eq!(
            Pgn::new(0x1_EF00).map(|p| p.extended_data_page()),
            Some(false)
        );
        assert_eq!(
            Pgn::new(0x2_EF00).map(|p| p.extended_data_page()),
            Some(true)
        );

        // Out of range, including J1939_NO_PGN.
        assert_eq!(Pgn::new(J1939_PGN_MAX + 1), None);
        assert_eq!(Pgn::new(crate::addr::J1939_NO_PGN), None);

        assert_eq!(Pgn::REQUEST.value(), crate::addr::J1939_PGN_REQUEST);
        assert_eq!(
            Pgn::ADDRESS_CLAIMED.value(),
            crate::addr::J1939_PGN_ADDRESS_CLAIMED
        );
        assert_eq!(
            Pgn::try_from(0xEF12u32).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn test_filter_builder() {
        let any = J1939Filter::any();
        assert_eq!(
            (any.name_mask(), any.pgn_mask(), any.addr_mask()),
            (0, 0, 0)
        );

        let f = J1939Filter::any().with_pgn(0xFECA).with_addr(0x80);
        assert_eq!((f.pgn(), f.pgn_mask()), (0xFECA, J1939_PGN_MAX));
        assert_eq!((f.addr(), f.addr_mask()), (0x80, 0xFF));
        assert_eq!(f.name_mask(), 0);

        let f = J1939Filter::any().with_name(0x1122_3344_5566_7788);
        assert_eq!((f.name(), f.name_mask()), (0x1122_3344_5566_7788, !0));
        assert_eq!(
            J1939Filter::from_pgn(0xFECA),
            J1939Filter::any().with_pgn(0xFECA)
        );
    }

    #[test]
    fn test_filter_limit() {
        let Some(sock) = new_or_skip() else {
            return;
        };
        let max = vec![J1939Filter::from_pgn(0xFECA); J1939_FILTER_MAX];
        sock.set_filter(&max).unwrap();
        let over = vec![J1939Filter::from_pgn(0xFECA); J1939_FILTER_MAX + 1];
        let err = sock.set_filter(&over).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn test_unbound_socket_options() {
        let Some(sock) = new_or_skip() else {
            return;
        };

        // Broadcast
        assert!(!sock.broadcast().unwrap());
        sock.set_broadcast(true).unwrap();
        assert!(sock.broadcast().unwrap());
        sock.set_broadcast(false).unwrap();
        assert!(!sock.broadcast().unwrap());

        // Priority. The kernel default is 6; 0 and 1 need CAP_NET_ADMIN.
        assert_eq!(sock.priority().unwrap(), 6);
        sock.set_priority(3).unwrap();
        assert_eq!(sock.priority().unwrap(), 3);
        sock.set_priority(6).unwrap();
        assert_eq!(sock.priority().unwrap(), 6);

        // Promiscuous
        sock.set_promiscuous(true).unwrap();
        assert!(sock.promiscuous().unwrap());
        sock.set_promiscuous(false).unwrap();
        assert!(!sock.promiscuous().unwrap());

        // Filters
        let filters = [J1939Filter::from_pgn(0xFECA), J1939Filter::from_addr(0x80)];
        sock.set_filter(&filters).unwrap();
        sock.clear_filter().unwrap();

        // Nonblocking
        assert!(!sock.nonblocking().unwrap());
        sock.set_nonblocking(true).unwrap();
        assert!(sock.nonblocking().unwrap());
        sock.set_nonblocking(false).unwrap();
        assert!(!sock.nonblocking().unwrap());

        // Timeouts
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let timeout = sock.read_timeout().unwrap();
        assert!(timeout.is_some());
        assert!(timeout.unwrap().as_millis() >= 45 && timeout.unwrap().as_millis() <= 55);
        sock.set_read_timeout(None).unwrap();
        assert_eq!(sock.read_timeout().unwrap(), None);
    }

    #[test]
    fn test_errqueue_nla_parser() {
        // RX_RTS shape: u32, u32, pad+u64, pad+u64, u8, u8. Built by hand so
        // the walker is tested without a transport-protocol timeout.
        fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
            let mut raw = Vec::new();
            let len = (4 + payload.len()) as u16;
            raw.extend(len.to_ne_bytes());
            raw.extend(ty.to_ne_bytes());
            raw.extend(payload);
            while raw.len() % 4 != 0 {
                raw.push(0);
            }
            raw
        }
        let mut buf = Vec::new();
        buf.extend(nla(2, &100u32.to_ne_bytes()));
        buf.extend(nla(3, &0xFECAu32.to_ne_bytes()));
        buf.extend(nla(0, &[]));
        buf.extend(nla(4, &0x1122_3344_5566_7788u64.to_ne_bytes()));
        let stats = parse_j1939_nla(&buf);
        assert_eq!(stats.total_size, Some(100));
        assert_eq!(stats.pgn, Some(0xFECA));
        assert_eq!(stats.src_name, Some(0x1122_3344_5566_7788));
    }

    #[test]
    fn test_errqueue_empty_is_would_block() {
        let Some(sock) = new_or_skip() else {
            return;
        };
        sock.set_errqueue(true).unwrap();
        let err = sock.recv_err().expect_err("empty error queue");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }
}
