// socketcan/examples/j1939.rs
//
// This file is part of the Rust 'socketcan-rs' library.
//
// Licensed under the MIT license:
//   <LICENSE or http://opensource.org/licenses/MIT>
// This file may not be copied, modified, or distributed except according
// to those terms.
//
//! Send one J1939 broadcast datagram and print the next one received.
//!
//! Requires a CAN interface with the `can_j1939` module loaded. The process
//! binds source address `0x80`. Priorities 0 and 1 need `CAP_NET_ADMIN`.
//!
//! ```text
//! $ cargo run --example j1939 -- can0
//! ```

use socketcan::{
    CanAddr, J1939_MAX_TP_PACKET_SIZE, J1939Socket,
    addr::{J1939_NO_ADDR, J1939_NO_NAME, J1939_NO_PGN},
};
use std::{env, process};

fn main() -> std::io::Result<()> {
    let iface = env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: j1939 <iface>");
        process::exit(2);
    });

    let sock = J1939Socket::open(&iface, J1939_NO_NAME, J1939_NO_PGN, 0x80)?;
    sock.set_broadcast(true)?;
    sock.set_priority(6)?;

    let dest = CanAddr::from_iface_j1939(&iface, J1939_NO_NAME, 0xFECA, J1939_NO_ADDR)?;
    sock.send_to(&[0x01, 0x02, 0x03, 0x04], &dest)?;

    let mut buf = [0u8; J1939_MAX_TP_PACKET_SIZE];
    let (msg, peer) = sock.recv_from(&mut buf)?;
    println!(
        "PGN 0x{:05X} from SA 0x{:02X}: {:02X?} truncated={}",
        peer.j1939_pgn(),
        peer.j1939_addr(),
        &buf[..msg.len],
        msg.truncated
    );
    Ok(())
}
