// socketcan/src/socket/smol.rs
//
// Implements sockets for CANbus 2.0 and FD for SocketCAN on Linux for the
// `smol` async runtime.
//
// This file is part of the Rust 'socketcan-rs' library.
//
// Licensed under the MIT license:
//   <LICENSE or http://opensource.org/licenses/MIT>
// This file may not be copied, modified, or distributed except according
// to those terms.

//! Bindings to `smol` for CANbus 2.0 and FD sockets using SocketCAN on Linux.

use crate::{
    CanAddr, CanAnyFrame, CanFrame, Error, Socket, SocketOptions, frame::AsPtr,
    timestamp::CanTimestamps,
};
use futures::{ready, sink::Sink, stream::Stream};
use std::{
    io,
    os::unix::io::{AsRawFd, RawFd},
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use smol::Async;

/////////////////////////////////////////////////////////////////////////////

/// An asynchronous CAN socket for use with `smol`.
#[derive(Debug)]
pub struct CanSocket(Async<crate::CanSocket>);

impl CanSocket {
    /// Open a named CAN device.
    ///
    /// Usually the more common case, opens a socket can device by name, such
    /// as "can0", "vcan0", or "socan0".
    pub fn open(ifname: &str) -> io::Result<Self> {
        crate::CanSocket::open(ifname)?.try_into()
    }

    /// Open a CAN device by kernel interface number.
    pub fn open_if(ifindex: u32) -> io::Result<Self> {
        crate::CanSocket::open_iface(ifindex)?.try_into()
    }

    /// Open a CAN socket bound to a specific address.
    ///
    /// Useful for J1939 / ISO-TP variants of [`CanAddr`].
    pub fn open_addr(addr: &CanAddr) -> io::Result<Self> {
        crate::CanSocket::open_addr(addr)?.try_into()
    }

    /// Writes a frame to the socket asynchronously.
    pub async fn write_frame<F>(&self, frame: &F) -> io::Result<()>
    where
        F: Into<CanFrame> + AsPtr,
    {
        self.0.write_with(|fd| fd.write_frame(frame)).await
    }

    /// Attempt to write a CAN frame to the socket without blocking.
    ///
    /// Returns `WouldBlock` if the send buffer is full.
    ///
    /// Bypasses the `smol`/`async-io` readiness reactor: this call goes
    /// straight to the underlying non-blocking fd, so no reactor readiness
    /// event is consumed. Mixing with [`write_frame`](Self::write_frame) on
    /// the same socket is safe — the async path will simply re-check
    /// OS-level readiness on its next poll and may briefly round-trip through
    /// `WouldBlock` before re-arming.
    pub fn try_write_frame<F>(&self, frame: &F) -> io::Result<()>
    where
        F: Into<CanFrame> + AsPtr,
    {
        self.0.get_ref().write_frame(frame)
    }

    /// Reads a frame from the socket asynchronously.
    pub async fn read_frame(&self) -> io::Result<CanFrame> {
        self.0.read_with(|fd| fd.read_frame()).await
    }

    /// Attempt to read a CAN frame from the socket without blocking.
    ///
    /// Returns `WouldBlock` if no frame is immediately available.
    ///
    /// Bypasses the `smol`/`async-io` readiness reactor: this call goes
    /// straight to the underlying non-blocking fd, so no reactor readiness
    /// event is consumed. Mixing with [`read_frame`](Self::read_frame) on
    /// the same socket is safe — the async path will simply re-check
    /// OS-level readiness on its next poll and may briefly round-trip through
    /// `WouldBlock` before re-arming.
    pub fn try_read_frame(&self) -> io::Result<CanFrame> {
        self.0.get_ref().read_frame()
    }

    /// Returns `true` if the bound interface supports hardware receive timestamps.
    pub fn has_hw_timestamps(&self) -> bool {
        self.0.get_ref().has_hw_timestamps()
    }

    /// Read a CAN frame and its socket-layer arrival timestamp asynchronously.
    ///
    /// Requires [`SocketOptions::set_recv_timestamp`] to be called first.
    pub async fn read_frame_with_timestamp(&self) -> io::Result<(CanFrame, SystemTime)> {
        self.0.read_with(|fd| fd.read_frame_with_timestamp()).await
    }

    /// Read a CAN frame and all available timestamps asynchronously.
    ///
    /// Timestamp fields are `None` for modes not enabled on the socket.
    pub async fn read_frame_with_timestamps(&self) -> io::Result<(CanFrame, CanTimestamps)> {
        self.0.read_with(|fd| fd.read_frame_with_timestamps()).await
    }

    /// Read a CAN frame and its raw hardware clock timestamp asynchronously.
    ///
    /// Requires [`SocketOptions::set_timestamping`] with
    /// `SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_OPT_CMSG` to be called first.
    pub async fn read_frame_with_hw_timestamp(&self) -> io::Result<(CanFrame, Duration)> {
        self.0
            .read_with(|fd| fd.read_frame_with_hw_timestamp())
            .await
    }
}

impl SocketOptions for CanSocket {}

impl TryFrom<crate::CanSocket> for CanSocket {
    type Error = io::Error;

    fn try_from(sock: crate::CanSocket) -> Result<Self, Self::Error> {
        Ok(Self(Async::new(sock)?))
    }
}

impl AsRawFd for CanSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Stream for CanSocket {
    type Item = crate::Result<CanFrame>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Loop because `poll_readable` can spuriously report readiness without
        // a frame actually being available (e.g. after a sibling reader
        // consumed the queued frame); in that case the inner `read_frame`
        // returns `WouldBlock` and we re-arm by polling again.
        loop {
            ready!(self.0.poll_readable(cx))?;
            match self.0.get_ref().read_frame() {
                Ok(frame) => return Poll::Ready(Some(Ok(frame))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Some(Err(e.into()))),
            }
        }
    }
}

impl Sink<CanFrame> for CanSocket {
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        ready!(self.0.poll_writable(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        // Nothing to flush; the underlying fd closes on drop.
        Poll::Ready(Ok(()))
    }

    /// Writes the frame with a single non-blocking write, since `poll_ready()`
    /// has already established that the socket will accept one.
    ///
    /// There is one case the `Sink` contract does not cover: if another task
    /// or thread sharing this socket fills the send buffer between that
    /// `poll_ready()` and this call, the readiness relied on here is stale,
    /// and the frame comes back as an `Io` error of kind `WouldBlock` rather
    /// than being queued or retried. A single task driving the sink the way
    /// `Sink` intends — one `poll_ready()` per `start_send()` — never sees it.
    fn start_send(self: Pin<&mut Self>, item: CanFrame) -> crate::Result<()> {
        self.0.get_ref().write_frame(&item)?;
        Ok(())
    }
}

/////////////////////////////////////////////////////////////////////////////

/// An asynchronous CAN socket for use with `smol`.
#[derive(Debug)]
pub struct CanFdSocket(Async<crate::CanFdSocket>);

impl CanFdSocket {
    /// Open a named CAN device.
    ///
    /// Usually the more common case, opens a socket can device by name, such
    /// as "can0", "vcan0", or "socan0".
    pub fn open(ifname: &str) -> io::Result<Self> {
        crate::CanFdSocket::open(ifname)?.try_into()
    }

    /// Open a CAN device by kernel interface number.
    pub fn open_if(ifindex: u32) -> io::Result<Self> {
        crate::CanFdSocket::open_iface(ifindex)?.try_into()
    }

    /// Open a CAN socket bound to a specific address.
    ///
    /// Useful for J1939 / ISO-TP variants of [`CanAddr`].
    pub fn open_addr(addr: &CanAddr) -> io::Result<Self> {
        crate::CanFdSocket::open_addr(addr)?.try_into()
    }

    /// Writes a frame to the socket asynchronously.
    pub async fn write_frame<F>(&self, frame: &F) -> io::Result<()>
    where
        F: Into<CanAnyFrame> + AsPtr,
    {
        self.0.write_with(|fd| fd.write_frame(frame)).await
    }

    /// Attempt to write a CAN frame to the socket without blocking.
    ///
    /// Returns `WouldBlock` if the send buffer is full.
    ///
    /// Bypasses the `smol`/`async-io` readiness reactor: this call goes
    /// straight to the underlying non-blocking fd, so no reactor readiness
    /// event is consumed. Mixing with [`write_frame`](Self::write_frame) on
    /// the same socket is safe — the async path will simply re-check
    /// OS-level readiness on its next poll and may briefly round-trip through
    /// `WouldBlock` before re-arming.
    pub fn try_write_frame<F>(&self, frame: &F) -> io::Result<()>
    where
        F: Into<CanAnyFrame> + AsPtr,
    {
        self.0.get_ref().write_frame(frame)
    }

    /// Reads a frame from the socket asynchronously.
    pub async fn read_frame(&self) -> io::Result<CanAnyFrame> {
        self.0.read_with(|fd| fd.read_frame()).await
    }

    /// Attempt to read a CAN frame from the socket without blocking.
    ///
    /// Returns `WouldBlock` if no frame is immediately available.
    ///
    /// Bypasses the `smol`/`async-io` readiness reactor: this call goes
    /// straight to the underlying non-blocking fd, so no reactor readiness
    /// event is consumed. Mixing with [`read_frame`](Self::read_frame) on
    /// the same socket is safe — the async path will simply re-check
    /// OS-level readiness on its next poll and may briefly round-trip through
    /// `WouldBlock` before re-arming.
    pub fn try_read_frame(&self) -> io::Result<CanAnyFrame> {
        self.0.get_ref().read_frame()
    }

    /// Returns `true` if the bound interface supports hardware receive timestamps.
    pub fn has_hw_timestamps(&self) -> bool {
        self.0.get_ref().has_hw_timestamps()
    }

    /// Read a CAN frame and its socket-layer arrival timestamp asynchronously.
    ///
    /// Requires [`SocketOptions::set_recv_timestamp`] to be called first.
    pub async fn read_frame_with_timestamp(&self) -> io::Result<(CanAnyFrame, SystemTime)> {
        self.0.read_with(|fd| fd.read_frame_with_timestamp()).await
    }

    /// Read a CAN frame and all available timestamps asynchronously.
    ///
    /// Timestamp fields are `None` for modes not enabled on the socket.
    pub async fn read_frame_with_timestamps(&self) -> io::Result<(CanAnyFrame, CanTimestamps)> {
        self.0.read_with(|fd| fd.read_frame_with_timestamps()).await
    }

    /// Read a CAN frame and its raw hardware clock timestamp asynchronously.
    ///
    /// Requires [`SocketOptions::set_timestamping`] with
    /// `SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_OPT_CMSG` to be called first.
    pub async fn read_frame_with_hw_timestamp(&self) -> io::Result<(CanAnyFrame, Duration)> {
        self.0
            .read_with(|fd| fd.read_frame_with_hw_timestamp())
            .await
    }
}

impl SocketOptions for CanFdSocket {}

impl TryFrom<crate::CanFdSocket> for CanFdSocket {
    type Error = io::Error;

    fn try_from(sock: crate::CanFdSocket) -> Result<Self, Self::Error> {
        Ok(Self(Async::new(sock)?))
    }
}

impl AsRawFd for CanFdSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Stream for CanFdSocket {
    type Item = crate::Result<CanAnyFrame>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            ready!(self.0.poll_readable(cx))?;
            match self.0.get_ref().read_frame() {
                Ok(frame) => return Poll::Ready(Some(Ok(frame))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Some(Err(e.into()))),
            }
        }
    }
}

impl Sink<CanAnyFrame> for CanFdSocket {
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        ready!(self.0.poll_writable(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        // Nothing to flush; the underlying fd closes on drop.
        Poll::Ready(Ok(()))
    }

    /// Writes the frame with a single non-blocking write, since `poll_ready()`
    /// has already established that the socket will accept one.
    ///
    /// There is one case the `Sink` contract does not cover: if another task
    /// or thread sharing this socket fills the send buffer between that
    /// `poll_ready()` and this call, the readiness relied on here is stale,
    /// and the frame comes back as an `Io` error of kind `WouldBlock` rather
    /// than being queued or retried. A single task driving the sink the way
    /// `Sink` intends — one `poll_ready()` per `start_send()` — never sees it.
    fn start_send(self: Pin<&mut Self>, item: CanAnyFrame) -> crate::Result<()> {
        self.0.get_ref().write_frame(&item)?;
        Ok(())
    }
}

/////////////////////////////////////////////////////////////////////////////

#[cfg(feature = "j1939")]
pub use self::j1939_socket::J1939Socket;

/// smol wrapper for [`crate::j1939::J1939Socket`] (feature `j1939`).
#[cfg(feature = "j1939")]
mod j1939_socket {
    use super::*;
    use std::os::unix::io::{AsFd, BorrowedFd};

    /// An asynchronous J1939 socket for use with `smol`.
    ///
    /// [`send`](Self::send) and [`send_to`](Self::send_to) always hand the whole
    /// datagram to the kernel. On a non-blocking socket the kernel may accept a
    /// large (ETP) payload only in parts; the wrapper sends the rest itself and
    /// serializes concurrent sends, so parts of two datagrams never interleave.
    #[derive(Debug)]
    pub struct J1939Socket {
        io: Async<crate::j1939::J1939Socket>,
        send_lock: smol::lock::Mutex<()>,
    }

    impl J1939Socket {
        /// Opens an unbound asynchronous J1939 socket.
        pub fn new() -> io::Result<Self> {
            let sock = crate::j1939::J1939Socket::new()?;
            sock.set_nonblocking(true)?;
            Self::wrap(sock)
        }

        /// Opens an asynchronous J1939 socket bound to the specified interface,
        /// NAME, PGN, and address.
        pub fn open(ifname: &str, name: u64, pgn: u32, addr: u8) -> io::Result<Self> {
            let sock = crate::j1939::J1939Socket::open(ifname, name, pgn, addr)?;
            sock.set_nonblocking(true)?;
            Self::wrap(sock)
        }

        /// Opens an asynchronous J1939 socket bound to the specified address.
        pub fn open_addr(addr: &CanAddr) -> io::Result<Self> {
            let sock = crate::j1939::J1939Socket::open_addr(addr)?;
            sock.set_nonblocking(true)?;
            Self::wrap(sock)
        }

        /// Creates an asynchronous J1939 socket from a synchronous socket.
        pub fn from_socket(sock: crate::j1939::J1939Socket) -> io::Result<Self> {
            sock.set_nonblocking(true)?;
            Self::wrap(sock)
        }

        fn wrap(sock: crate::j1939::J1939Socket) -> io::Result<Self> {
            Ok(Self {
                io: Async::new(sock)?,
                send_lock: smol::lock::Mutex::new(()),
            })
        }

        /// Binds the socket to a local address.
        ///
        /// Not async: binding a CAN socket does not block. See
        /// [`crate::j1939::J1939Socket::bind`].
        pub fn bind(&self, addr: &CanAddr) -> io::Result<()> {
            self.io.get_ref().bind(addr)
        }

        /// Sets the default destination for [`Self::send`].
        ///
        /// Not async: connecting a J1939 socket only records the peer. See
        /// [`crate::j1939::J1939Socket::connect`].
        pub fn connect(&self, addr: &CanAddr) -> io::Result<()> {
            self.io.get_ref().connect(addr)
        }

        /// Asynchronously sends a datagram to the connected peer address.
        ///
        /// Returns once the kernel has taken the whole of `buf`; see the type
        /// docs for large payloads.
        pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
            let _guard = self.send_lock.lock().await;
            let mut off = 0;
            loop {
                let n = self.io.write_with(|inner| inner.send(&buf[off..])).await?;
                off = crate::j1939::advance_send(off, n, buf.len())?;
                if off == buf.len() {
                    return Ok(off);
                }
            }
        }

        /// Asynchronously sends a datagram to the specified destination address.
        ///
        /// Returns once the kernel has taken the whole of `buf`; see the type
        /// docs for large payloads.
        pub async fn send_to(&self, buf: &[u8], addr: &CanAddr) -> io::Result<usize> {
            let _guard = self.send_lock.lock().await;
            let mut off = 0;
            loop {
                let n = self
                    .io
                    .write_with(|inner| inner.send_to(&buf[off..], addr))
                    .await?;
                off = crate::j1939::advance_send(off, n, buf.len())?;
                if off == buf.len() {
                    return Ok(off);
                }
            }
        }

        /// Asynchronously receives a datagram from the socket.
        ///
        /// See [`crate::j1939::J1939Socket::recv`] for truncation.
        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<crate::j1939::J1939Recv> {
            self.io.read_with(|inner| inner.recv(buf)).await
        }

        /// Asynchronously receives a datagram from the socket, returning the
        /// bytes received and the sender's address.
        ///
        /// See [`crate::j1939::J1939Socket::recv_from`] for truncation and for why
        /// `CanAddr` equality does not compare J1939 fields.
        pub async fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> io::Result<(crate::j1939::J1939Recv, CanAddr)> {
            self.io.read_with(|inner| inner.recv_from(buf)).await
        }

        /// Asynchronously receives a datagram with destination, priority and
        /// timestamps.
        ///
        /// See [`crate::j1939::J1939Socket::recv_meta`].
        pub async fn recv_meta(&self, buf: &mut [u8]) -> io::Result<crate::j1939::J1939RecvMeta> {
            self.io.read_with(|inner| inner.recv_meta(buf)).await
        }

        /// Attempts to send a datagram without blocking.
        ///
        /// Unlike [`Self::send`] this is a single `send()`: a large payload may
        /// be taken only in part, and the caller must send the remainder (see
        /// [`crate::j1939::J1939Socket::send`]).
        pub fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
            self.io.get_ref().send(buf)
        }

        /// Attempts to send a datagram to a destination without blocking.
        ///
        /// A single `sendto()`; see [`Self::try_send`] for partial sends.
        pub fn try_send_to(&self, buf: &[u8], addr: &CanAddr) -> io::Result<usize> {
            self.io.get_ref().send_to(buf, addr)
        }

        /// Attempts to receive a datagram without blocking.
        pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<crate::j1939::J1939Recv> {
            self.io.get_ref().recv(buf)
        }

        /// Attempts to receive a datagram and address without blocking.
        pub fn try_recv_from(
            &self,
            buf: &mut [u8],
        ) -> io::Result<(crate::j1939::J1939Recv, CanAddr)> {
            self.io.get_ref().recv_from(buf)
        }

        /// Enables or disables broadcast transmission.
        pub fn set_broadcast(&self, broadcast: bool) -> io::Result<()> {
            self.io.get_ref().set_broadcast(broadcast)
        }

        /// Gets whether broadcast transmission is enabled.
        pub fn broadcast(&self) -> io::Result<bool> {
            self.io.get_ref().broadcast()
        }

        /// Sets the priority for transmitted packets.
        pub fn set_priority(&self, priority: u8) -> io::Result<()> {
            self.io.get_ref().set_priority(priority)
        }

        /// Gets the transmit priority.
        pub fn priority(&self) -> io::Result<u8> {
            self.io.get_ref().priority()
        }

        /// Enables or disables promiscuous mode.
        pub fn set_promiscuous(&self, promisc: bool) -> io::Result<()> {
            self.io.get_ref().set_promiscuous(promisc)
        }

        /// Gets whether promiscuous mode is enabled.
        pub fn promiscuous(&self) -> io::Result<bool> {
            self.io.get_ref().promiscuous()
        }

        /// Enables or disables extended error queue reporting.
        ///
        /// See [`crate::j1939::J1939Socket::set_errqueue`].
        pub fn set_errqueue(&self, errqueue: bool) -> io::Result<()> {
            self.io.get_ref().set_errqueue(errqueue)
        }

        /// Gets whether error queue reporting is enabled.
        pub fn errqueue(&self) -> io::Result<bool> {
            self.io.get_ref().errqueue()
        }

        /// Reads one message from the socket error queue.
        ///
        /// See [`crate::j1939::J1939Socket::recv_err`]. The kernel signals a
        /// queued error with `EPOLLERR`, which `async-io` reports as readable.
        /// While the error queue is not drained, [`Self::recv`] is therefore
        /// woken spuriously; drain it with this method.
        pub async fn recv_err(&self) -> io::Result<crate::j1939::J1939Errqueue> {
            self.io.read_with(|inner| inner.recv_err()).await
        }

        /// Gets the read timeout, if set.
        pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
            self.io.get_ref().read_timeout()
        }

        /// Sets the read timeout.
        pub fn set_read_timeout<D>(&self, duration: D) -> io::Result<()>
        where
            D: Into<Option<Duration>>,
        {
            self.io.get_ref().set_read_timeout(duration)
        }

        /// Gets the write timeout, if set.
        pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
            self.io.get_ref().write_timeout()
        }

        /// Sets the write timeout.
        pub fn set_write_timeout<D>(&self, duration: D) -> io::Result<()>
        where
            D: Into<Option<Duration>>,
        {
            self.io.get_ref().set_write_timeout(duration)
        }

        /// Sets packet filters.
        pub fn set_filter(&self, filters: &[crate::j1939::J1939Filter]) -> io::Result<()> {
            self.io.get_ref().set_filter(filters)
        }

        /// Clears packet filters.
        pub fn clear_filter(&self) -> io::Result<()> {
            self.io.get_ref().clear_filter()
        }

        /// Gets the locally bound address.
        pub fn local_addr(&self) -> io::Result<CanAddr> {
            self.io.get_ref().local_addr()
        }

        /// Gets the remote peer address, if connected.
        pub fn peer_addr(&self) -> io::Result<CanAddr> {
            self.io.get_ref().peer_addr()
        }

        /// Gets a reference to the inner synchronous socket.
        ///
        /// There is no `get_mut`: `async_io::Async::get_mut` is `unsafe`, since
        /// replacing the descriptor would break the reactor registration.
        pub fn get_ref(&self) -> &crate::j1939::J1939Socket {
            self.io.get_ref()
        }

        /// Consumes the asynchronous wrapper and returns the inner socket.
        pub fn into_inner(self) -> io::Result<crate::j1939::J1939Socket> {
            self.io.into_inner()
        }
    }

    impl SocketOptions for J1939Socket {}

    impl TryFrom<crate::j1939::J1939Socket> for J1939Socket {
        type Error = io::Error;

        fn try_from(sock: crate::j1939::J1939Socket) -> Result<Self, Self::Error> {
            Self::from_socket(sock)
        }
    }

    impl AsRawFd for J1939Socket {
        fn as_raw_fd(&self) -> RawFd {
            self.io.as_raw_fd()
        }
    }

    impl AsFd for J1939Socket {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.io.as_fd()
        }
    }
}
