// socketcan/tests/j1939.rs
//
// Integration tests for SAE J1939 sockets.
//
// This file is part of the Rust 'socketcan-rs' library.
//
// Licensed under the MIT license:
//   <LICENSE or http://opensource.org/licenses/MIT>
// This file may not be copied, modified, or distributed except according
// to those terms.

use socketcan::j1939::{J1939Filter, J1939Socket};
#[cfg(feature = "vcan_tests")]
use socketcan::{
    CanAddr,
    addr::{J1939_NO_ADDR, J1939_NO_NAME, J1939_NO_PGN},
};
use std::time::Duration;

/// Returns `None` (test skipped) when the kernel has no `can_j1939` module.
///
/// Without the module `socket(AF_CAN, SOCK_DGRAM, CAN_J1939)` fails with
/// `EPROTONOSUPPORT`; any other error is a real failure.
fn j1939_or_skip<T>(res: std::io::Result<T>) -> Option<T> {
    match res {
        Ok(v) => Some(v),
        Err(e) if e.raw_os_error() == Some(libc::EPROTONOSUPPORT) => {
            eprintln!("can_j1939 kernel module not available, skipping");
            None
        }
        Err(e) => panic!("Failed to create J1939 socket: {e}"),
    }
}

#[test]
fn test_unbound_j1939_socket_creation() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };
    assert!(sock.nonblocking().is_ok());
}

#[test]
fn test_j1939_socket_priority() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    // Priorities 0 and 1 require CAP_NET_ADMIN in Linux kernel.
    // Unprivileged processes can select priorities 2 to 7.
    for prio in [2, 3, 6, 7] {
        sock.set_priority(prio).expect("Failed to set priority");
        assert_eq!(sock.priority().expect("Failed to get priority"), prio);
    }
}

#[test]
fn test_j1939_socket_broadcast() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    assert!(!sock.broadcast().expect("Failed to get broadcast"));
    sock.set_broadcast(true)
        .expect("Failed to enable broadcast");
    assert!(sock.broadcast().expect("Failed to get broadcast"));
    sock.set_broadcast(false)
        .expect("Failed to disable broadcast");
    assert!(!sock.broadcast().expect("Failed to get broadcast"));
}

#[test]
fn test_j1939_socket_promiscuous() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    assert!(!sock.promiscuous().expect("Failed to get promiscuous mode"));
    sock.set_promiscuous(true)
        .expect("Failed to enable promiscuous mode");
    assert!(sock.promiscuous().expect("Failed to get promiscuous mode"));
    sock.set_promiscuous(false)
        .expect("Failed to disable promiscuous mode");
    assert!(!sock.promiscuous().expect("Failed to get promiscuous mode"));
}

#[test]
fn test_j1939_socket_errqueue() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    assert!(!sock.errqueue().expect("Failed to get errqueue mode"));
    sock.set_errqueue(true)
        .expect("Failed to enable errqueue mode");
    assert!(sock.errqueue().expect("Failed to get errqueue mode"));
    sock.set_errqueue(false)
        .expect("Failed to disable errqueue mode");
    assert!(!sock.errqueue().expect("Failed to get errqueue mode"));
}

#[test]
fn test_j1939_socket_filter() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    let filters = [
        J1939Filter::from_pgn(0xFECA),
        J1939Filter::from_addr(0x80),
        J1939Filter::from_name(0x1122_3344_5566_7788),
        J1939Filter::new(0, 0, 0xFEF1, !0, 0, 0),
    ];

    sock.set_filter(&filters).expect("Failed to set filters");
    sock.clear_filter().expect("Failed to clear filters");
}

#[test]
fn test_j1939_socket_timeouts_and_nonblocking() {
    let Some(sock) = j1939_or_skip(J1939Socket::new()) else {
        return;
    };

    assert!(!sock.nonblocking().expect("Failed to get nonblocking state"));
    sock.set_nonblocking(true)
        .expect("Failed to set nonblocking");
    assert!(sock.nonblocking().expect("Failed to get nonblocking state"));
    sock.set_nonblocking(false).expect("Failed to set blocking");
    assert!(!sock.nonblocking().expect("Failed to get nonblocking state"));

    sock.set_read_timeout(Some(Duration::from_millis(150)))
        .expect("Failed to set read timeout");
    let timeout = sock.read_timeout().expect("Failed to get read timeout");
    assert!(timeout.is_some());
    // Kernel rounds timeval to jiffies; verify it is reasonably close to 150ms
    assert!(timeout.unwrap().as_millis() >= 140 && timeout.unwrap().as_millis() <= 160);
    sock.set_read_timeout(None)
        .expect("Failed to clear read timeout");
    assert_eq!(
        sock.read_timeout().expect("Failed to get read timeout"),
        None
    );
}

#[test]
fn test_j1939_filter_getters() {
    let filt = J1939Filter::new(
        0x0102_0304_0506_0708,
        0xFFFF_FFFF_FFFF_FFFF,
        0x1234,
        0x03FFFF,
        0x2A,
        0xFF,
    );

    assert_eq!(filt.name(), 0x0102_0304_0506_0708);
    assert_eq!(filt.name_mask(), 0xFFFF_FFFF_FFFF_FFFF);
    assert_eq!(filt.pgn(), 0x1234);
    assert_eq!(filt.pgn_mask(), 0x03FFFF);
    assert_eq!(filt.addr(), 0x2A);
    assert_eq!(filt.addr_mask(), 0xFF);
}

#[cfg(feature = "serde")]
#[test]
fn test_j1939_filter_serde() {
    let filt = J1939Filter::from_pgn(0xFECA);
    let serialized = serde_json::to_string(&filt).expect("Failed to serialize J1939Filter");
    let deserialized: J1939Filter =
        serde_json::from_str(&serialized).expect("Failed to deserialize J1939Filter");
    assert_eq!(filt, deserialized);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_async_tokio_j1939_socket() {
    let Some(sock) = j1939_or_skip(socketcan::tokio::J1939Socket::new()) else {
        return;
    };
    assert!(sock.broadcast().is_ok());
}

#[cfg(feature = "smol")]
#[test]
fn test_async_smol_j1939_socket() {
    smol::block_on(async {
        let Some(sock) = j1939_or_skip(socketcan::smol::J1939Socket::new()) else {
            return;
        };
        assert!(sock.broadcast().is_ok());
    });
}

#[cfg(feature = "vcan_tests")]
fn vcan_addr(name: u64, pgn: u32, addr: u8) -> Option<CanAddr> {
    CanAddr::from_iface_j1939("vcan0", name, pgn, addr).ok()
}

/// Opens a receiver on vcan0 that only accepts datagrams from `from_sa`.
///
/// The filter is set *before* `bind`: a bound socket queues matching traffic
/// immediately, and tests on vcan0 run in parallel.
#[cfg(feature = "vcan_tests")]
fn filtered_rx(addr: &CanAddr, from_sa: u8) -> J1939Socket {
    let rx = J1939Socket::new().expect("rx socket");
    rx.set_filter(&[J1939Filter::from_addr(from_sa)])
        .expect("rx filter");
    rx.bind(addr).expect("rx bind");
    rx
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_bind_without_source_cannot_send() {
    let Some(addr) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, J1939_NO_ADDR) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };

    let sock = J1939Socket::open_addr(&addr).expect("Failed to open J1939Socket on vcan0");
    sock.set_broadcast(true).expect("broadcast");
    let dest = vcan_addr(J1939_NO_NAME, 0xFECA, J1939_NO_ADDR).expect("dest");
    let err = sock
        .send_to(&[0x01], &dest)
        .expect_err("send without a source address must fail");
    assert_eq!(err.raw_os_error(), Some(libc::EBADFD));
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_roundtrip() {
    let Some(tx_addr) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x80) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let rx_addr = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x81).expect("rx addr");
    let tx = J1939Socket::open_addr(&tx_addr).expect("tx socket");
    let rx = filtered_rx(&rx_addr, 0x80);
    tx.set_broadcast(true).expect("tx broadcast");
    rx.set_broadcast(true).expect("rx broadcast");
    // Tests run in parallel on vcan0; only accept this test's sender.
    rx.set_filter(&[J1939Filter::from_addr(0x80)])
        .expect("rx filter");
    rx.set_read_timeout(Some(Duration::from_millis(500)))
        .expect("rx timeout");

    let payload = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
    let dest = vcan_addr(J1939_NO_NAME, 0xFECA, J1939_NO_ADDR).expect("dest");
    let sent = tx.send_to(&payload, &dest).expect("send");
    assert_eq!(sent, payload.len());

    let mut buf = [0u8; 4];
    let (msg, peer) = rx.recv_from(&mut buf).expect("recv");
    assert!(msg.truncated, "short buffer must report truncation");
    assert_eq!(msg.len, buf.len());
    assert_eq!(&buf, &payload[..buf.len()]);
    assert_eq!(peer.j1939_addr(), 0x80);
    assert_eq!(peer.j1939_pgn(), 0xFECA);

    let mut full = [0u8; socketcan::J1939_MAX_TP_PACKET_SIZE];
    let sent = tx.send_to(&payload, &dest).expect("send full");
    assert_eq!(sent, payload.len());
    let (msg, peer) = rx.recv_from(&mut full).expect("recv full");
    assert!(!msg.truncated);
    assert_eq!(msg.len, payload.len());
    assert_eq!(&full[..msg.len], &payload);
    assert_eq!(peer.j1939_addr(), 0x80);
    assert_eq!(peer.j1939_pgn(), 0xFECA);
    assert_eq!(peer.j1939_name(), J1939_NO_NAME);
    // CanAddr equality compares only family + ifindex, so it does not
    // identify the sender; use the j1939_* accessors.
    assert_ne!(
        peer.j1939_addr(),
        rx.local_addr().expect("local").j1939_addr()
    );
}

#[cfg(all(feature = "vcan_tests", feature = "tokio"))]
#[tokio::test]
async fn test_vcan_j1939_tokio_recv_err_wakes() {
    let Some(src) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x82) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let sock = socketcan::tokio::J1939Socket::open_addr(&src).expect("socket");
    sock.set_errqueue(true).expect("errqueue");
    // Own SA/DA pair: tests run in parallel and the kernel rejects a
    // second TP session between the same addresses with EBUSY.
    // Unicast longer than one frame, with nobody to answer CTS.
    let dest = vcan_addr(J1939_NO_NAME, 0xFECA, 0x21).expect("dest");
    sock.send_to(&[0u8; 20], &dest).await.expect("send tp");

    // Error-queue entries raise only EPOLLERR; recv_err must wake on it.
    let errq = tokio::time::timeout(Duration::from_secs(8), sock.recv_err())
        .await
        .expect("recv_err did not wake on the error queue")
        .expect("recv_err failed");
    assert_eq!(errq.kind, socketcan::J1939ErrqueueKind::TxAbort);
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_tx_abort_errqueue() {
    let Some(src) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x80) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let sock = J1939Socket::open_addr(&src).expect("socket");
    sock.set_errqueue(true).expect("errqueue");
    // Unicast longer than one frame, with nobody to answer CTS.
    let dest = vcan_addr(J1939_NO_NAME, 0xFECA, 0x20).expect("dest");
    sock.send_to(&[0u8; 20], &dest).expect("send tp");

    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let errq = loop {
        match sock.recv_err() {
            Ok(msg) => break msg,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() > deadline {
                    panic!("timed out waiting for a J1939 TX abort");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => panic!("recv_err failed: {err}"),
        }
    };
    assert_eq!(errq.kind, socketcan::J1939ErrqueueKind::TxAbort);
    assert_ne!(errq.errno, 0);
    assert!(errq.bytes_acked.is_some());
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_recv_meta() {
    use socketcan::SocketOptions;

    let Some(tx_addr) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x90) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let rx_addr = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0x91).expect("rx addr");
    let tx = J1939Socket::open_addr(&tx_addr).expect("tx socket");
    let rx = filtered_rx(&rx_addr, 0x90);
    tx.set_broadcast(true).expect("tx broadcast");
    tx.set_priority(3).expect("tx prio");
    rx.set_broadcast(true).expect("rx broadcast");
    rx.set_filter(&[J1939Filter::from_addr(0x90)])
        .expect("rx filter");
    rx.set_recv_timestamp(true).expect("rx timestamps");
    rx.set_read_timeout(Some(Duration::from_millis(500)))
        .expect("rx timeout");

    // Broadcast: no destination address or NAME cmsg.
    let bcast = vcan_addr(J1939_NO_NAME, 0xFECB, J1939_NO_ADDR).expect("dest");
    tx.send_to(&[1, 2, 3], &bcast).expect("send bcast");
    let mut buf = [0u8; socketcan::J1939_MAX_TP_PACKET_SIZE];
    let meta = rx.recv_meta(&mut buf).expect("recv bcast");
    assert_eq!(&buf[..meta.len], &[1, 2, 3]);
    assert!(!meta.truncated);
    assert_eq!(meta.peer.j1939_addr(), 0x90);
    assert_eq!(meta.peer.j1939_pgn(), 0xFECB);
    assert_eq!(meta.dest_addr, None);
    assert_eq!(meta.dest_name, None);
    assert!(meta.is_broadcast());
    assert_eq!(meta.priority, Some(3));
    assert!(meta.timestamps.socket.is_some());

    // Unicast (PDU1 PGN, PS byte zero) to the receiver's address.
    let ucast = vcan_addr(J1939_NO_NAME, 0xEF00, 0x91).expect("dest");
    tx.send_to(&[4, 5], &ucast).expect("send ucast");
    let meta = rx.recv_meta(&mut buf).expect("recv ucast");
    assert_eq!(&buf[..meta.len], &[4, 5]);
    assert_eq!(meta.peer.j1939_pgn(), 0xEF00);
    assert_eq!(meta.dest_addr, Some(0x91));
    assert!(!meta.is_broadcast());
}

/// Opens a tx/rx pair on vcan0 with unicast source addresses `tx_sa` and
/// `rx_sa`. The receiver only accepts `tx_sa`, since tests run in parallel.
#[cfg(feature = "vcan_tests")]
fn vcan_pair(tx_sa: u8, rx_sa: u8) -> Option<(J1939Socket, J1939Socket)> {
    let Some(tx_addr) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, tx_sa) else {
        eprintln!("vcan0 interface not available, skipping");
        return None;
    };
    let rx_addr = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, rx_sa).expect("rx addr");
    let tx = J1939Socket::open_addr(&tx_addr).expect("tx socket");
    let rx = filtered_rx(&rx_addr, tx_sa);
    tx.set_broadcast(true).expect("tx broadcast");
    rx.set_broadcast(true).expect("rx broadcast");
    rx.set_filter(&[J1939Filter::from_addr(tx_sa)])
        .expect("rx filter");
    rx.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("rx timeout");
    Some((tx, rx))
}

#[cfg(feature = "vcan_tests")]
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// RTS/CTS transport protocol at its maximum, and ETP beyond it: unicast is
/// not limited to J1939_MAX_TP_PACKET_SIZE.
#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_tp_and_etp_unicast() {
    let Some((tx, rx)) = vcan_pair(0xA0, 0xA1) else {
        return;
    };
    let dest = vcan_addr(J1939_NO_NAME, 0xEF00, 0xA1).expect("dest");
    let mut buf = vec![0u8; 8192];
    for len in [socketcan::J1939_MAX_TP_PACKET_SIZE, 5000] {
        let payload = pattern(len);
        assert_eq!(tx.send_to(&payload, &dest).expect("send"), len);
        let meta = rx.recv_meta(&mut buf).expect("recv");
        assert!(!meta.truncated);
        assert_eq!(&buf[..meta.len], &payload[..], "payload of {len} bytes");
        assert_eq!(meta.dest_addr, Some(0xA1));
        assert_eq!(meta.peer.j1939_addr(), 0xA0);
    }
}

/// BAM broadcast is reassembled; above the TP limit the kernel refuses it
/// with EDESTADDRREQ, because ETP is unicast-only.
#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_bam_broadcast() {
    let Some((tx, rx)) = vcan_pair(0xA2, 0xA3) else {
        return;
    };
    let dest = vcan_addr(J1939_NO_NAME, 0xFECC, J1939_NO_ADDR).expect("dest");
    let payload = pattern(100);
    tx.send_to(&payload, &dest).expect("send bam");
    let mut buf = [0u8; socketcan::J1939_MAX_TP_PACKET_SIZE];
    let meta = rx.recv_meta(&mut buf).expect("recv bam");
    assert_eq!(&buf[..meta.len], &payload[..]);
    assert!(meta.is_broadcast());

    let err = tx
        .send_to(&pattern(socketcan::J1939_MAX_TP_PACKET_SIZE + 1), &dest)
        .expect_err("broadcast above the TP limit");
    assert_eq!(err.raw_os_error(), Some(libc::EDESTADDRREQ));
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_filter_drops_other_pgns() {
    let Some((tx, rx)) = vcan_pair(0xA4, 0xA5) else {
        return;
    };
    rx.set_filter(&[J1939Filter::any().with_pgn(0xFECE).with_addr(0xA4)])
        .expect("rx filter");
    let other = vcan_addr(J1939_NO_NAME, 0xFECD, J1939_NO_ADDR).expect("dest");
    let wanted = vcan_addr(J1939_NO_NAME, 0xFECE, J1939_NO_ADDR).expect("dest");
    tx.send_to(&[1], &other).expect("send other");
    tx.send_to(&[2], &wanted).expect("send wanted");
    let mut buf = [0u8; 8];
    let (msg, peer) = rx.recv_from(&mut buf).expect("recv");
    assert_eq!(peer.j1939_pgn(), 0xFECE);
    assert_eq!(&buf[..msg.len], &[2]);
}

#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_connect_send() {
    let Some((tx, rx)) = vcan_pair(0xA6, 0xA7) else {
        return;
    };
    let peer = vcan_addr(J1939_NO_NAME, 0xEF00, 0xA7).expect("peer");
    tx.connect(&peer).expect("connect");
    let connected = tx.peer_addr().expect("peer_addr");
    assert_eq!(connected.j1939_addr(), 0xA7);
    assert_eq!(connected.j1939_pgn(), 0xEF00);
    tx.send(&[9, 8, 7]).expect("send");
    let mut buf = [0u8; 8];
    let meta = rx.recv_meta(&mut buf).expect("recv");
    assert_eq!(&buf[..meta.len], &[9, 8, 7]);
    assert_eq!(meta.dest_addr, Some(0xA7));
}

/// A PDU1 PGN must not carry the destination in its PS byte.
#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_pdu1_with_ps_is_rejected() {
    let Some((tx, _rx)) = vcan_pair(0xA8, 0xA9) else {
        return;
    };
    let dirty = vcan_addr(J1939_NO_NAME, 0xEFA9, 0xA9).expect("dest");
    assert_eq!(socketcan::Pgn::new(0xEFA9), None);
    let err = tx.send_to(&[1], &dirty).expect_err("send_to");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    let err = J1939Socket::open_addr(&vcan_addr(J1939_NO_NAME, 0xEFA9, 0xAA).expect("addr"))
        .expect_err("bind");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
}

/// A non-blocking socket accepts only part of a large ETP payload per call
/// (bounded by the socket send buffer); the async wrappers must hand the
/// kernel the rest, so one `send_to().await` moves the whole datagram.
#[cfg(all(feature = "vcan_tests", feature = "tokio"))]
#[tokio::test]
async fn test_vcan_j1939_tokio_large_etp_send() {
    let Some((tx, rx)) = vcan_pair(0xAC, 0xAD) else {
        return;
    };
    let tx = socketcan::tokio::J1939Socket::from_socket(tx).expect("async tx");
    let payload = pattern(300_000);
    let dest = vcan_addr(J1939_NO_NAME, 0xEF00, 0xAD).expect("dest");
    let rx_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 400_000];
        let msg = rx.recv(&mut buf).expect("recv");
        buf.truncate(msg.len);
        buf
    });
    let sent = tokio::time::timeout(Duration::from_secs(20), tx.send_to(&payload, &dest))
        .await
        .expect("send timed out")
        .expect("send");
    assert_eq!(sent, payload.len());
    assert_eq!(rx_thread.join().unwrap(), payload);
}

#[cfg(all(feature = "vcan_tests", feature = "smol"))]
#[test]
fn test_vcan_j1939_smol_large_etp_send() {
    let Some((tx, rx)) = vcan_pair(0xAE, 0xAF) else {
        return;
    };
    let payload = pattern(300_000);
    let expected = payload.clone();
    let rx_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 400_000];
        let msg = rx.recv(&mut buf).expect("recv");
        buf.truncate(msg.len);
        buf
    });
    smol::block_on(async {
        let tx = socketcan::smol::J1939Socket::from_socket(tx).expect("async tx");
        let dest = vcan_addr(J1939_NO_NAME, 0xEF00, 0xAF).expect("dest");
        assert_eq!(
            tx.send_to(&payload, &dest).await.expect("send"),
            payload.len()
        );
    });
    assert_eq!(rx_thread.join().unwrap(), expected);
}

/// Dynamic addressing, as in the kernel's J1939 documentation: a socket bound
/// to a NAME can only send once that NAME has claimed an address.
#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_address_claim() {
    const NAME: u64 = 0x00A0_1234_5678_C0C0;
    const SA: u8 = 0xC0;
    let Some(claim_addr) = vcan_addr(NAME, J1939_NO_PGN, SA) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let rx = filtered_rx(
        &vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0xC1).expect("rx"),
        SA,
    );
    rx.set_broadcast(true).expect("rx broadcast");
    rx.set_filter(&[J1939Filter::from_addr(SA)])
        .expect("rx filter");
    rx.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("rx timeout");

    // A socket bound to the NAME only; its address comes from the claim.
    let app = J1939Socket::open_addr(&vcan_addr(NAME, J1939_NO_PGN, J1939_NO_ADDR).expect("app"))
        .expect("app socket");
    let dest = vcan_addr(J1939_NO_NAME, 0xEF00, 0xC1).expect("dest");
    let err = app.send_to(&[1], &dest).expect_err("send before claim");
    assert_eq!(err.raw_os_error(), Some(libc::EADDRNOTAVAIL));

    let claimer = J1939Socket::open_addr(&claim_addr).expect("claim socket");
    claimer.set_broadcast(true).expect("broadcast");
    claimer
        .set_filter(&J1939Filter::address_claiming())
        .expect("claim filters");
    claimer.send_address_claim().expect("address claim");

    // The claim goes out from SA with the NAME as little-endian payload.
    let mut buf = [0u8; 8];
    let (msg, peer) = rx.recv_from(&mut buf).expect("recv claim");
    assert_eq!(peer.j1939_pgn(), socketcan::addr::J1939_PGN_ADDRESS_CLAIMED);
    assert_eq!(&buf[..msg.len], &NAME.to_le_bytes());

    // Uncontested for 250 ms: the kernel now resolves NAME -> SA.
    std::thread::sleep(Duration::from_millis(400));
    app.send_to(&[2], &dest).expect("send after claim");
    let (msg, peer) = rx.recv_from(&mut buf).expect("recv data");
    assert_eq!(&buf[..msg.len], &[2]);
    assert_eq!(peer.j1939_addr(), SA);
    assert_eq!(peer.j1939_name(), NAME);
}

/// SO_TIMESTAMPING with TX_ACK and OPT_ID makes the kernel queue a TxAck
/// notice per session, keyed by tskey.
#[cfg(feature = "vcan_tests")]
#[test]
fn test_vcan_j1939_errqueue_tx_ack() {
    use socketcan::{
        SocketOptions,
        timestamp::{SOF_TIMESTAMPING_OPT_CMSG, SOF_TIMESTAMPING_OPT_ID, SOF_TIMESTAMPING_TX_ACK},
    };
    let Some((tx, _rx)) = vcan_pair(0xB4, 0xB5) else {
        return;
    };
    tx.set_errqueue(true).expect("errqueue");
    tx.set_timestamping(
        SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_CMSG,
    )
    .expect("timestamping");
    let dest = vcan_addr(J1939_NO_NAME, 0xEF00, 0xB5).expect("dest");
    tx.send_to(&[1, 2, 3], &dest).expect("send 1");
    tx.send_to(&[4, 5, 6], &dest).expect("send 2");

    let mut keys = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while keys.len() < 2 {
        match tx.recv_err() {
            Ok(e) => {
                assert_eq!(e.kind, socketcan::J1939ErrqueueKind::TxAck);
                assert_eq!(e.errno, libc::ENOMSG);
                keys.push(e.tskey);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "no TxAck");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("recv_err: {e}"),
        }
    }
    assert_eq!(keys[1], keys[0].wrapping_add(1), "tskey counts sessions");
}

#[cfg(all(feature = "vcan_tests", feature = "tokio"))]
#[tokio::test]
async fn test_vcan_j1939_tokio_connect_send() {
    let Some((tx, rx)) = vcan_pair(0xB6, 0xB7) else {
        return;
    };
    let tx = socketcan::tokio::J1939Socket::try_from(tx).expect("async tx");
    tx.connect(&vcan_addr(J1939_NO_NAME, 0xEF00, 0xB7).expect("peer"))
        .expect("connect");
    tx.send(&[3, 2, 1]).await.expect("send");
    let mut buf = [0u8; 8];
    let msg = rx.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..msg.len], &[3, 2, 1]);
}

#[cfg(all(feature = "vcan_tests", feature = "smol"))]
#[test]
fn test_vcan_j1939_smol_bind_connect_send() {
    let Some(_) = vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0xB8) else {
        eprintln!("vcan0 interface not available, skipping");
        return;
    };
    let rx = filtered_rx(
        &vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0xB9).expect("rx"),
        0xB8,
    );
    rx.set_filter(&[J1939Filter::from_addr(0xB8)])
        .expect("rx filter");
    rx.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("rx timeout");
    smol::block_on(async {
        let tx = socketcan::smol::J1939Socket::new().expect("async tx");
        tx.bind(&vcan_addr(J1939_NO_NAME, J1939_NO_PGN, 0xB8).expect("src"))
            .expect("bind");
        tx.connect(&vcan_addr(J1939_NO_NAME, 0xEF00, 0xB9).expect("peer"))
            .expect("connect");
        tx.send(&[6, 6]).await.expect("send");
    });
    let mut buf = [0u8; 8];
    let msg = rx.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..msg.len], &[6, 6]);
}
