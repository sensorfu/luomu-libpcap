//! Tokio support for libpcap

use std::mem::DropGuard;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures_core::stream::Stream;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::task;

use crate::{Error, OwnedPacket};
use crate::{Pcap, functions as libpcap};

/// This holds the `pcap_t` pointer to be able to call `pcap_breakloop()` from
/// [AsyncCapture]'s Drop or when [capture_loop()] exits.
///
/// Thread safety is documented in
/// [pcap_breakloop()](https://www.tcpdump.org/manpages/pcap_breakloop.3pcap.html):
///
/// > This routine is safe to use inside a signal handler on UNIX or a console
/// > control handler on Windows, or in a thread other than the one in which the
/// > loop is running, as it merely sets a flag that is checked within the loop
/// > and, on some platforms, performs a signal-safe and thread-safe API call.
///
/// Notice that this call must happen before `pcap_close()`.
#[derive(Debug)]
struct Breaker {
    pcap_t: *mut luomu_libpcap_sys::pcap_t,
    broken: Mutex<bool>,
}
unsafe impl Send for Breaker {}
unsafe impl Sync for Breaker {}

impl Breaker {
    fn break_loop(&self) {
        let mut broken = self.broken.lock().expect("mutex lock");
        if !(*broken) {
            unsafe { luomu_libpcap_sys::pcap_breakloop(self.pcap_t) };
            *broken = true;
        }
    }
}

/// Asynchronous Capture
///
/// This type uses Tokio's blocking task to run a libpcap capture loop.
#[derive(Debug)]
pub struct AsyncCapture {
    rx: mpsc::UnboundedReceiver<crate::Result<OwnedPacket>>,
    breaker: Arc<Breaker>,
}

impl AsyncCapture {
    /// Construct new packet capture instance.
    ///
    /// # Panics
    /// If called outside tokio [tokio::runtime::Runtime].
    pub fn new(pcap: crate::Pcap) -> crate::Result<Self> {
        let breaker = Arc::new(Breaker {
            pcap_t: pcap.pcap_t.pcap_t,
            broken: Mutex::new(false),
        });

        let breaker2 = Arc::clone(&breaker);
        let pcap = DropGuard::new(pcap, move |pcap| {
            breaker2.break_loop();
            drop(pcap);
        });

        let (tx, rx) = mpsc::unbounded_channel();
        task::spawn_blocking(move || capture_loop(pcap, &tx));
        Ok(Self { rx, breaker })
    }

    /// Receive the next packet.
    ///
    /// Returns the next packet or `None` if the capture has ended: the end of a
    /// savefile, or after an error was returned.
    pub async fn recv(&mut self) -> Option<crate::Result<OwnedPacket>> {
        self.rx.recv().await
    }
}

impl Drop for AsyncCapture {
    fn drop(&mut self) {
        self.breaker.break_loop();
    }
}

impl Stream for AsyncCapture {
    type Item = crate::Result<OwnedPacket>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn capture_loop(
    mut pcap: DropGuard<Pcap, impl FnOnce(Pcap)>,
    tx: &UnboundedSender<crate::Result<OwnedPacket>>,
) {
    while !tx.is_closed() {
        match next_packet(&mut pcap) {
            Poll::Pending => (),
            Poll::Ready(Err(Error::Break)) => return,
            Poll::Ready(ret) => {
                let is_err = ret.is_err();
                if tx.send(ret).is_err() || is_err {
                    return;
                }
            }
        }
    }
}

fn next_packet(pcap: &mut crate::Pcap) -> Poll<crate::Result<OwnedPacket>> {
    match libpcap::pcap_next_ex(&mut pcap.pcap_t) {
        Ok(p) => Poll::Ready(Ok(p.to_owned())),
        Err(Error::Timeout) => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}
