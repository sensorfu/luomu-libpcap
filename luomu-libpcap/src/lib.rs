#![doc = include_str!("../README.md")]
#![allow(unsafe_code)]

use std::collections::{BTreeSet, HashSet};
use std::convert::TryFrom;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::path::Path;
use std::result;
use std::time::Duration;
use std::{default, io};

use luomu_common::{Address, MacAddr};
pub use luomu_common::{InterfaceName, InvalidInterfaceName};
use luomu_libpcap_sys as libpcap;

pub mod functions;
#[allow(clippy::wildcard_imports)]
use functions::*;

mod error;
pub use error::Error;

mod packet;
pub use packet::{BorrowedPacket, OwnedPacket, Packet};

#[cfg(feature = "async-tokio")]
pub mod tokio;

/// A `Result` wrapping luomu-libpcap's errors in `Err` side
pub type Result<T> = result::Result<T, Error>;

/// Keeper of the `libpcap`'s `pcap_t`.
pub struct PcapT {
    #[allow(clippy::struct_field_names)]
    pcap_t: *mut libpcap::pcap_t,
    #[allow(dead_code)]
    errbuf: Errbuf,
    interface: Option<InterfaceName>,
}

// I assume the pcap_t pointer is safe to move between threads, but it can only
// be used from one thread. libpcap documentation is vague about thread safety,
// so we try this.
unsafe impl Send for PcapT {}

impl PcapT {
    /// get interface name
    ///
    /// Returns the interface name if known or `None` when name is not known
    /// (e.g. when using [Pcap::offline()] and [PcapFilter::compile()]).
    pub fn get_interface(&self) -> Option<InterfaceName> {
        self.interface
    }

    /// get libpcap error message text
    ///
    /// `get_error()` returns the error pertaining to the last pcap library error.
    ///
    /// This function can also fail, how awesome is that? The `Result` of
    /// `Ok(Error)` contains the error from libpcap as intended. `Err(Error)`
    /// contains the error happened while calling this function.
    pub fn get_error(&self) -> Result<Error> {
        get_error(self)
    }
}

impl Drop for PcapT {
    fn drop(&mut self) {
        tracing::trace!("PcapT::drop({:p})", self.pcap_t);
        unsafe { luomu_libpcap_sys::pcap_close(self.pcap_t) }
    }
}

/// Pcap capture
///
/// This contains everything needed to capture the packets from network.
///
/// To get started use [Pcap::builder()] to start a new Pcap capture builder.
/// Use it to set required options for the capture and then call
/// [PcapBuilder::activate_with_timeout()] or
/// [PcapBuilder::activate_with_immediate()] to activate the capture.
///
/// [Pcap::capture()] or [Pcap::capture_nonblocking()] can be used to start a
/// capture.
pub struct Pcap {
    pcap_t: PcapT,
}

impl Pcap {
    /// Create a live capture handle
    ///
    /// This is used to create a packet capture handle to look at packets on the
    /// network. `source` is an [InterfaceName] that specifies the network
    /// device to open.
    pub fn new(source: InterfaceName) -> Result<Pcap> {
        pcap_init()?;
        let pcap_t = pcap_create(source)?;
        Ok(Pcap { pcap_t })
    }

    /// Create a capture handle for reading packets from given savefile.
    ///
    /// This function can be used to create handle to read packes from saved
    /// pcap -file. Use [Pcap::next_packet()] to get packets from the file.
    pub fn offline<P: AsRef<Path>>(savefile: P) -> Result<Pcap> {
        pcap_init()?;
        Ok(Pcap {
            pcap_t: pcap_open_offline(savefile)?,
        })
    }

    /// Use builder to create a live capture handle
    ///
    /// This is used to create a packet capture handle to look at packets on the
    /// network. `source` is an [InterfaceName] that specifies the network
    /// device to open.
    pub fn builder(source: InterfaceName) -> Result<PcapBuilder> {
        pcap_init()?;
        let pcap_t = pcap_create(source)?;
        Ok(PcapBuilder { pcap_t })
    }

    /// set a filter expression
    ///
    /// `Set a filter for capture. See
    /// [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html)
    /// for the syntax of that string.
    pub fn set_filter(&self, filter: &str) -> Result<()> {
        let mut bpf_program = PcapFilter::compile_with_pcap_t(&self.pcap_t, filter)?;
        pcap_setfilter(&self.pcap_t, &mut bpf_program)
    }

    /// Sets the capture handle non-blocking mode.
    ///
    /// The handle stays in non-blocking mode until it's turned off again.
    pub fn set_nonblock(&self, nonblock: bool) -> Result<()> {
        pcap_set_nonblock(&self.pcap_t, nonblock)
    }

    /// Start capturing packets
    ///
    /// This returns [BlockingCapture] which can be used to get captured
    /// packets. Use [BlockingCapture::next_packet()] to get packets.
    pub fn capture(&mut self) -> BlockingCapture<'_> {
        BlockingCapture::new(&mut self.pcap_t)
    }

    /// Start capturing packet in non-blocking mode.
    ///
    /// This returns [NonBlockingCapture] which can be used to get captured
    /// packets. Use [NonBlockingCapture::next_packet()] to get packets.
    ///
    /// Note that captures opened with [Self::offline()] can not be put on
    /// non-blocking mode and calling this method will return error.
    pub fn capture_nonblocking(&mut self, wait_time: Duration) -> Result<NonBlockingCapture<'_>> {
        NonBlockingCapture::new(&mut self.pcap_t, wait_time)
    }

    /// Transmit a packet
    ///
    /// Returns the number of bytes written on success.
    pub fn inject(&self, buf: &[u8]) -> Result<usize> {
        pcap_inject(&self.pcap_t, buf)
    }

    /// activate a capture
    ///
    /// This is used to activate a packet capture to look at packets on the
    /// network, with the options that were set on the handle being in effect.
    pub fn activate(&self) -> Result<()> {
        pcap_activate(&self.pcap_t)
    }

    /// get capture statistics
    ///
    /// Returns statistics from current capture. The values represent packet
    /// statistics from the start of the run to the time of the call.
    pub fn stats(&self) -> Result<PcapStat> {
        let mut stats: PcapStat = PcapStat::default();
        match pcap_stats(&self.pcap_t, &mut stats) {
            Ok(()) => Ok(stats),
            Err(e) => Err(e),
        }
    }

    /// Get next packet without copying it.
    ///
    /// The packet is valid only until the next call. Use
    /// [BorrowedPacket::to_owned()] to keep it longer.
    ///
    /// # Returns
    ///  * `Ok(_)` with new packet
    ///  * `Err(Error::Timeout)` if no packet is currently available. Try again.
    ///  * `Err(Error::Break)` at the end of a save file.
    ///  * `Err(err)` for non-recoverable errors. Stop trying again.
    pub fn next_packet(&mut self) -> Result<BorrowedPacket<'_>> {
        pcap_next_ex(&mut self.pcap_t)
    }

    /// Returns file descriptor number for file descriptor where `select()` etc. can
    /// be done to read packets without blocking.
    ///
    /// See [functions::pcap_get_selectable_fd] for more information.
    pub fn selectable_fd(&self) -> Result<RawFd> {
        pcap_get_selectable_fd(&self.pcap_t)
    }

    /// Borrow [PcapT].
    pub fn pcap_t(&self) -> &PcapT {
        &self.pcap_t
    }
}

/// Libpcap's buffer to hold possible error messages. Buffer is large enough to
/// hold at least [libpcap::PCAP_ERRBUF_SIZE] bytes.
struct Errbuf(Box<[u8]>);

impl Errbuf {
    /// Initialize new memory buffer to hold libpcap's error messages.
    fn new() -> Errbuf {
        let buf: Box<[u8]> = Box::new([0u8; libpcap::PCAP_ERRBUF_SIZE as usize]);
        Self(buf)
    }

    /// Return libpcap's error message as borrowed string.
    fn as_str(&self) -> Result<&str> {
        use std::ffi::CStr;
        let cstr = CStr::from_bytes_until_nul(&self.0).map_err(|_| {
            Error::IO(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing null from errbuf",
            ))
        })?;
        Ok(cstr.to_str()?)
    }

    /// Return libpcap's error message as string.
    fn as_string(&self) -> Result<Box<str>> {
        Ok(self.as_str()?.into())
    }

    /// Return libcap's error as [Error] type.
    fn as_error<T>(&self) -> Result<T> {
        Err(Error::PcapError(self.as_string()?))
    }

    fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr().cast::<T>()
    }
}

/// Builder for a [Pcap]. Call [Pcap::builder()] to get started.
pub struct PcapBuilder {
    pcap_t: PcapT,
}

impl PcapBuilder {
    /// set the buffer size for a capture
    ///
    /// `set_buffer_size()` sets the buffer size that will be used on a capture
    /// handle when the handle is activated to buffer_size, which is in units of
    /// bytes.
    pub fn set_buffer_size(self, buffer_size: usize) -> Result<PcapBuilder> {
        pcap_set_buffer_size(&self.pcap_t, buffer_size)?;
        Ok(self)
    }

    /// set promiscuous mode for a capture
    ///
    /// `set_promisc()` sets whether promiscuous mode should be set on a capture
    /// handle when the handle is activated.
    pub fn set_promiscuous(self, promiscuous: bool) -> Result<PcapBuilder> {
        pcap_set_promisc(&self.pcap_t, promiscuous)?;
        Ok(self)
    }

    /// set the snapshot length for a capture
    ///
    /// `set_snaplen()` sets the snapshot length to be used on a capture handle
    /// when the handle is activated to snaplen.
    ///
    /// `libpcap` says 65535 bytes should be enough for everyone.
    pub fn set_snaplen(self, snaplen: usize) -> Result<PcapBuilder> {
        pcap_set_snaplen(&self.pcap_t, snaplen)?;
        Ok(self)
    }

    /// activate a capture in immediate mode
    ///
    /// `activate_with_immediate()` is used to activate a packet capture to look
    /// at packets on the network, with the options that were set on the handle
    /// being in effect.
    ///
    /// In immediate mode, packets are always delivered as soon as they arrive,
    /// with no buffering.
    pub fn activate_with_immediate(self) -> Result<Pcap> {
        pcap_set_immediate_mode(&self.pcap_t, true)?;

        // On macOS `pcap_next_ex()` doesn't return from read without timeout.
        #[cfg(target_os = "macos")]
        pcap_set_timeout(&self.pcap_t, 100)?;

        pcap_activate(&self.pcap_t)?;
        Ok(Pcap { pcap_t: self.pcap_t })
    }

    /// activate a capture with timeout
    ///
    /// `activate_with_timeout()` is used to activate a packet capture to look
    /// at packets on the network, with the options that were set on the handle
    /// being in effect.
    ///
    /// If the given `timeout` is not between 1 — 2,147,483 milliseconds then
    /// it's clamped to the respective end. To get packets as fast as they
    /// arrive use [PcapBuilder::activate_with_immediate] instead.
    pub fn activate_with_timeout(self, timeout: Duration) -> Result<Pcap> {
        // Explicitly disable immediate just to be sure.
        pcap_set_immediate_mode(&self.pcap_t, false)?;
        let timeout = usize::try_from(timeout.as_millis().clamp(1, 2_147_483)).unwrap_or(usize::MAX);
        pcap_set_timeout(&self.pcap_t, timeout)?;
        pcap_activate(&self.pcap_t)?;
        Ok(Pcap { pcap_t: self.pcap_t })
    }
}

/// A BPF filter program for Pcap.
pub struct PcapFilter {
    bpf_program: libpcap::bpf_program,
}

impl PcapFilter {
    /// compile a filter expression
    ///
    /// `compile()` is used to compile the filter into a filter program. See
    /// [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html)
    /// for the syntax of that string.
    ///
    /// This defaults to opening `LINKTYPE_ETHERNET` (IEEE 802.3 Ethernet (10Mb,
    /// 100Mb, 1000Mb, and up)) link-layer with snapshot length of 65535.
    pub fn compile(filter: &str) -> Result<PcapFilter> {
        let pcap = pcap_open_dead()?;
        pcap_compile(&pcap, filter)
    }

    /// compile a filter expression with [PcapT]
    ///
    /// `compile_with_pcap_t()` is used to compile the filter into a filter
    /// program. See
    /// [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html)
    /// for the syntax of that string.
    pub fn compile_with_pcap_t(pcap_t: &PcapT, filter_str: &str) -> Result<PcapFilter> {
        pcap_compile(pcap_t, filter_str)
    }

    /// Get length of the compiled filter
    pub const fn get_raw_filter_len(&self) -> u32 {
        self.bpf_program.bf_len
    }

    /// Get pointer to the raw compiled filter program.
    ///
    /// Raw filter may be used when attaching filter to socket outside libpcap.
    ///
    /// # Safety
    /// Note that the pointer is valid only as long as this filter is valid.
    /// The returned pointer will be cast as *void since there is no common
    /// structure to which export the program.
    pub const fn get_raw_filter(&self) -> *const std::ffi::c_void {
        self.bpf_program.bf_insns as *const std::ffi::c_void
    }
}

impl Drop for PcapFilter {
    fn drop(&mut self) {
        tracing::trace!("PcapFilter::drop({:p})", &self.bpf_program);
        unsafe { luomu_libpcap_sys::pcap_freecode(&raw mut self.bpf_program) }
    }
}

/// A PcapDumper
pub struct PcapDumper {
    pcap_dumper_t: *mut libpcap::pcap_dumper_t,
}

impl PcapDumper {
    /// Dump (save) a [Packet] to a savefile.
    pub fn dump<P: Packet>(&mut self, packet: &P) {
        self.dump_raw(packet.pkthdr(), packet.packet());
    }

    /// Dump (save) a header and bytes to a savefile.
    pub fn dump_raw(&mut self, pkthdr: &luomu_libpcap_sys::pcap_pkthdr, bytes: &[u8]) {
        pcap_dump(self, pkthdr, bytes);
    }
}

impl Drop for PcapDumper {
    fn drop(&mut self) {
        tracing::trace!("PcapDumper::drop({:p})", self.pcap_dumper_t);
        let _res = pcap_dump_flush(self);
        unsafe { luomu_libpcap_sys::pcap_dump_close(self.pcap_dumper_t) }
    }
}

/// Pcap capture for reading packets in blocking mode.
pub struct BlockingCapture<'p> {
    pcap_t: &'p mut PcapT,
}

impl<'p> BlockingCapture<'p> {
    /// Creates new instance of blocking capture.
    fn new(pcap_t: &'p mut PcapT) -> BlockingCapture<'p> {
        Self { pcap_t }
    }

    /// Get next packet without copying it.
    ///
    /// The packet is valid only until the next call. Use
    /// [BorrowedPacket::to_owned()] to keep it longer.
    ///
    /// # Returns
    ///  * `Ok(_)` with new packet
    ///  * `Err(Error::Timeout)` if no packet is currently available. Try again.
    ///  * `Err(Error::Break)` at the end of a save file.
    ///  * `Err(err)` for non-recoverable errors. Stop trying again.
    pub fn next_packet(&mut self) -> Result<BorrowedPacket<'_>> {
        pcap_next_ex(self.pcap_t)
    }

    /// Return [PcapStat]s during iterating packets.
    pub fn stats(&self) -> Result<PcapStat> {
        let mut stats = PcapStat::default();
        pcap_stats(self.pcap_t, &mut stats)?;
        Ok(stats)
    }
}

/// Pcap capture for reading packets in nonblocking mode.
pub struct NonBlockingCapture<'p> {
    /// Pcap handle
    pcap_t: &'p mut PcapT,
    /// Selectable file descriptor to use when waiting for packet
    fd: RawFd,
    /// how long to wait for packet to be available
    wait_time: Duration,
    /// Holds the error string for non-recoverable error cases.
    error: Option<Box<str>>,
    /// The non-blocking mode before starting non-blocking capture.
    old_mode: bool,
}

impl<'p> NonBlockingCapture<'p> {
    /// Creates new instance of nonblocking capture with `wait_times` as the
    /// timeout for how long to wait for packets.
    fn new(pcap_t: &'p mut PcapT, wait_time: Duration) -> Result<Self> {
        let fd = pcap_get_selectable_fd(pcap_t)?;
        let old_mode = pcap_get_nonblock(pcap_t)?;
        if !old_mode {
            pcap_set_nonblock(pcap_t, true)?;
        }
        Ok(Self {
            pcap_t,
            fd,
            wait_time,
            error: None,
            old_mode,
        })
    }

    /// Get next packet without copying it.
    ///
    /// The packet is valid only until the next call. Use
    /// [BorrowedPacket::to_owned()] to keep it longer.
    ///
    /// # Returns
    ///  * `Ok(_)` with new packet
    ///  * `Err(Error::Timeout)` if no packet is currently available. Try again.
    ///  * `Err(err)` for non-recoverable errors. Stop trying again.
    pub fn next_packet(&mut self) -> Result<BorrowedPacket<'_>> {
        if let Some(err) = &self.error {
            // Error has been thrown. Don't call pcap_next_ex or poll_fd_in any longer.
            return Err(Error::IO(io::Error::new(
                io::ErrorKind::BrokenPipe,
                err.to_string(),
            )));
        }

        let timeout = match pcap_get_required_select_timeout(self.pcap_t) {
            Some(min_tv) => min_tv.min(self.wait_time),
            None => self.wait_time,
        };

        let pcap_t = &raw mut self.pcap_t;
        loop {
            // First check if there is already packet available.
            match pcap_next_ex(unsafe { *pcap_t }) {
                Ok(pkt) => return Ok(pkt),
                Err(Error::Timeout) => (),
                Err(err) => {
                    self.error = Some(err.to_string().into_boxed_str());
                    return Err(err);
                }
            }

            // Check if fd has something for us. Continue reading next packet if it does.
            match poll_fd_in(self.fd, timeout) {
                Ok(true) => (),
                Ok(false) => return Err(Error::Timeout),
                Err(err) => {
                    tracing::trace!("Error while polling: {err}");
                    self.error = Some(err.to_string().into_boxed_str());
                    return Err(Error::IO(err));
                }
            }
        }
    }

    /// get capture statistics
    ///
    /// Returns statistics from current capture. The values represent packet
    /// statistics from the start of the run to the time of the call.
    pub fn stats(&self) -> Result<PcapStat> {
        let mut stats: PcapStat = PcapStat::default();
        match pcap_stats(self.pcap_t, &mut stats) {
            Ok(()) => Ok(stats),
            Err(e) => Err(e),
        }
    }
}

impl Drop for NonBlockingCapture<'_> {
    fn drop(&mut self) {
        if !self.old_mode {
            let _ret = pcap_set_nonblock(self.pcap_t, false);
        }
    }
}

/// Pcap capture statistics
pub struct PcapStat {
    stats: libpcap::pcap_stat,
}

impl default::Default for PcapStat {
    fn default() -> Self {
        PcapStat {
            stats: libpcap::pcap_stat {
                ps_recv: 0,
                ps_drop: 0,
                ps_ifdrop: 0,
            },
        }
    }
}

impl PcapStat {
    /// Return number of packets received.
    pub const fn packets_received(&self) -> u32 {
        self.stats.ps_recv
    }

    /// Return number of packets dropped because there was no room in the
    /// operating system's buffer when they arrived, because packets weren't
    /// being read fast enough.
    pub const fn packets_dropped(&self) -> u32 {
        self.stats.ps_drop
    }

    /// Return number of packets dropped by the network interface or its driver.
    pub const fn packets_dropped_interface(&self) -> u32 {
        self.stats.ps_ifdrop
    }
}

/// Keeper of the `libpcap`'s `pcap_if_t`.
pub struct PcapIfT {
    pcap_if_t: *mut libpcap::pcap_if_t,
}

impl PcapIfT {
    /// get a list of capture devices
    ///
    /// Constructs a list of network devices that can be opened with
    /// [Pcap::new()] and [Pcap::builder()]. Note that there may be network
    /// devices that cannot be opened by the process calling, because, for
    /// example, that process does not have sufficient privileges to open them
    /// for capturing; if so, those devices will not appear on the list.
    pub fn new() -> Result<Self> {
        pcap_findalldevs()
    }

    /// Return iterator for iterating capture devices.
    pub const fn iter(&self) -> InterfaceIter<'_> {
        let pcap_if_t = unsafe { self.pcap_if_t.as_ref() };
        InterfaceIter { next: pcap_if_t }
    }

    /// Get all capture devices.
    pub fn get_interfaces(&self) -> HashSet<Interface> {
        self.iter().collect()
    }

    /// Find capture device with interface name `name`.
    pub fn find_interface_with_name(&self, name: &str) -> Option<Interface> {
        for interface in self.get_interfaces() {
            if interface.has_name(name) {
                tracing::trace!("find_interface_with_name({name}) = {interface:?}");
                return Some(interface);
            }
        }
        None
    }

    /// Find capture device which have IP address `ip`.
    pub fn find_interface_with_ip(&self, ip: &IpAddr) -> Option<InterfaceName> {
        for interface in self.get_interfaces() {
            if interface.has_address(ip) {
                tracing::trace!("find_interface_with_ip({ip}) = {interface:?}");
                return Some(interface.name);
            }
        }
        None
    }
}

impl<'a> IntoIterator for &'a PcapIfT {
    type Item = Interface;
    type IntoIter = InterfaceIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Drop for PcapIfT {
    fn drop(&mut self) {
        tracing::trace!("PcapIfT::drop({:?})", self.pcap_if_t);
        unsafe { luomu_libpcap_sys::pcap_freealldevs(self.pcap_if_t) }
    }
}

/// A network device that can be opened with [Pcap::new()] and
/// [Pcap::builder()].
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Interface {
    /// Devices name
    pub name: InterfaceName,
    /// Devices description
    pub description: Option<Box<str>>,
    /// All addresses found from device
    pub addresses: BTreeSet<InterfaceAddress>,
    /// Flags set for device
    pub flags: BTreeSet<InterfaceFlag>,
}

impl Interface {
    /// True if interface is up
    pub fn is_up(&self) -> bool {
        self.flags.contains(&InterfaceFlag::Up)
    }

    /// True if interface is running
    pub fn is_running(&self) -> bool {
        self.flags.contains(&InterfaceFlag::Running)
    }

    /// True if interface is loopback
    pub fn is_loopback(&self) -> bool {
        self.flags.contains(&InterfaceFlag::Loopback)
    }

    /// True if interface is has name `name`
    pub fn has_name(&self, name: &str) -> bool {
        self.name.as_ref() == name
    }

    /// Return MAC aka Ethernet address of the interface
    pub fn get_ether_address(&self) -> Option<MacAddr> {
        for ia in &self.addresses {
            if let Address::Mac(addr) = ia.addr {
                return Some(addr);
            }
        }
        None
    }

    /// Return IP addresses of interface
    pub fn get_ip_addresses(&self) -> HashSet<IpAddr> {
        self.addresses
            .iter()
            .filter_map(|i| IpAddr::try_from(&i.addr).ok())
            .collect()
    }

    /// True if interface is has IP address `ip`
    pub fn has_address(&self, ip: &IpAddr) -> bool {
        self.get_ip_addresses().contains(ip)
    }
}

/// Interface iterator
///
/// Iterates all capture interfaces.
pub struct InterfaceIter<'a> {
    next: Option<&'a libpcap::pcap_if_t>,
}

impl Iterator for InterfaceIter<'_> {
    type Item = Interface;

    fn next(&mut self) -> Option<Interface> {
        // Looping over invalid interfaces we might encounter.
        while let Some(pcap_if_t) = self.next {
            self.next = unsafe { pcap_if_t.next.as_ref() };

            match unsafe { try_interface_from(pcap_if_t) } {
                Ok(dev) => return Some(dev),
                Err(err) => tracing::error!("try_interface_from{:p}: {err}", pcap_if_t),
            }
        }

        None
    }
}

/// Collection of addresses for network interface.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceAddress {
    /// Network interface's address
    addr: Address,
    /// The netmask corresponding to the address pointed to by addr.
    netmask: Option<Address>,
    /// The broadcast address corresponding to the address pointed to by addr;
    /// may be `None` if the device doesn't support broadcasts.
    broadaddr: Option<Address>,
    /// The destination address corresponding to the address pointed to by addr;
    /// may be `None` if the device isn't a point-to-point interface.
    dstaddr: Option<Address>,
}

/// Iterator for network device's addresses.
pub struct AddressIter<'a> {
    next: Option<&'a libpcap::pcap_addr_t>,
}

impl AddressIter<'_> {
    unsafe fn new(ptr: *const libpcap::pcap_addr_t) -> Self {
        Self {
            next: unsafe { ptr.as_ref() },
        }
    }
}

impl Iterator for AddressIter<'_> {
    type Item = InterfaceAddress;

    fn next(&mut self) -> Option<InterfaceAddress> {
        // Looping over invalid addresses we might encounter.
        while let Some(pcap_addr_t) = self.next {
            self.next = unsafe { pcap_addr_t.next.as_ref() };

            if let Some(dev) = unsafe { try_address_from(pcap_addr_t) } {
                return Some(dev);
            }
        }

        None
    }
}

/// Various flags which can be set on network interface
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterfaceFlag {
    /// set if the interface is a loopback interface
    Loopback,
    /// set if the interface is up
    Up,
    /// set if the interface is running
    Running,
}
