#![doc = include_str!("../README.md")]
#![allow(missing_docs, unsafe_code)]
#![cfg(target_os = "linux")]

use std::error::Error;
use std::ffi::CString;
use std::fmt::{self, Display};
use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, Instant, SystemTime};

use luomu_libpcap::PcapFilter;

pub use crate::ringbuf::Block;
pub use crate::ringbuf::PacketIter;
use crate::socket::PollError;

mod ringbuf;
mod socket;

/// Raw BPF program which rejects every packet.
///
/// We need to load this program while starting up the capture to ensure
/// packets are stored into the ringbuffer only after we have properly set
/// up everything after we bind the socket.
#[allow(clippy::cast_possible_truncation)]
const REJECT_ALL: [libc::sock_filter; 1] = [libc::sock_filter {
    code: (libc::BPF_RET | libc::BPF_K) as u16,
    jt: 0,
    jf: 0,
    k: 0,
}];

// This is only to catch cases where we are compiling on platforms where
// usize is not at least 32 bits.
const _: () = assert!(usize::BITS >= 32, "Expecting usize to be at least 32 bits");
/// Converts `v` to [`usize`].
///
/// # Note
/// We expect this is run only on platforms where usize is at least 32 bits.
/// This function can be changed on platforms where usize is less than 32
/// bits. This is the only place where such assumption is made.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn usize_from_u32(value: u32) -> usize {
    value as usize
}

/// Returns index for interface `ifname`.
///
/// # Errors
///
/// Returns [`io::Error`] if interface name is invalid or if
/// interface with `ifname` does not exist.
fn ifindex_for(ifname: &str) -> Result<libc::c_uint, io::Error> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid length ({}) for interface name", ifname.len()),
        ));
    }
    let Ok(ifname_c) = CString::new(ifname) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL character not allowed in interface name",
        ));
    };
    // SAFETY: name pointer lives for duration of the call and interface name
    // is well-formed, NUL-terminated and does not contain NUL
    let index = unsafe { libc::if_nametoindex(ifname_c.as_ptr()) };
    if index == 0 {
        // No interface with this name exists
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

/// Fanout mode to use for spreading traffic across sockets. Requires as a
/// parameter the fanout group ID. See packet(7) for description of different
/// fanout modes.
///
/// # Note
///
/// When creating multiple readers with a fanout mode, there is a brief time
/// window during reader creation when kernel assigns packets to the new
/// reader in fanout group, but the reader is not yet ready to receive packets
/// and that results in packet loss. The time window should be small (<1ms).
/// Those packets are not counted as dropped in stats.
#[derive(Copy, Clone, Debug)]
pub enum FanoutMode {
    None,
    HASH(u16),
    LB(u16),
    ROLLOVER(u16),
    RND(u16),
    QM(u16),
    CBPF(u16),
    EBPF(u16),
    CPU(u16),
}

impl FanoutMode {
    // Get the actual numeric code for this fanout mode
    fn val(self) -> u32 {
        match self {
            FanoutMode::HASH(_) => libc::PACKET_FANOUT_HASH,
            FanoutMode::LB(_) => libc::PACKET_FANOUT_LB,
            FanoutMode::ROLLOVER(_) => libc::PACKET_FANOUT_ROLLOVER,
            FanoutMode::RND(_) => libc::PACKET_FANOUT_RND,
            FanoutMode::QM(_) => libc::PACKET_FANOUT_QM,
            FanoutMode::CBPF(_) => libc::PACKET_FANOUT_CBPF,
            FanoutMode::EBPF(_) => libc::PACKET_FANOUT_EBPF,
            FanoutMode::CPU(_) => libc::PACKET_FANOUT_CPU,
            FanoutMode::None => {
                debug_assert!(false, "should not call val() for None fanout mode");
                0
            }
        }
    }

    fn arg(self) -> u32 {
        let group_id = match self {
            FanoutMode::HASH(v)
            | FanoutMode::LB(v)
            | FanoutMode::ROLLOVER(v)
            | FanoutMode::RND(v)
            | FanoutMode::QM(v)
            | FanoutMode::CBPF(v)
            | FanoutMode::EBPF(v)
            | FanoutMode::CPU(v) => v,
            FanoutMode::None => {
                debug_assert!(false, "should not call arg() for None fanout mode");
                0
            }
        };

        u32::from(group_id) | (self.val() << 16)
    }
}

/// Error returned by [ParameterBuilder::build] if parameters are invalid
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ParameterError {
    /// Block size is invalid
    InvalidBlockSize,
    /// Block count is invalid
    InvalidBlockCount,
    /// Block timeout is invalid
    InvalidBlockTimeout,
}

impl Display for ParameterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBlockSize => {
                f.write_str("block size must be non-zero, multiple of page size and below 2GiB")
            }
            Self::InvalidBlockCount => f.write_str("invalid block count, need non-zero integer"),
            Self::InvalidBlockTimeout => {
                f.write_str("block timeout needs to be at least 1ms and at most 65535 milliseconds")
            }
        }
    }
}

impl Error for ParameterError {}

/// Default size for a block
const DEFAULT_BLOCK_SIZE: u32 = 1024 * 1024 * 2;
/// Default number of blocks to allocate
const DEFAULT_BLOCK_COUNT: u32 = 32;

/// Parameters for tpacket reader.
///
/// Use [ReaderParameters::builder()] to get a builder which can be used to
/// build parameters for Reeader. [ReaderParameters::default()] will  return
/// default parameters which can be used.
///
/// These parameters are used to configure the memory allocated for packet
/// receive ringbuffer and fanout mode to use. See
/// <https://www.kernel.org/doc/Documentation/networking/packet_mmap.txt> for
/// detailed information about the configuration.
#[derive(Copy, Clone, Debug)]
pub struct ReaderParameters {
    /// Size for a single block. Needs to be a multiple of pagesize
    block_size: u32,
    /// Number of blocks to allocate.
    block_count: u32,
    /// Fanout mode to set, None for no fanout mode.
    fanout: FanoutMode,
    /// True to set interface to promiscuous mode
    promisc: bool,
    /// Block timeout the kernel uses for retiring blocks.
    block_timeout: Duration,
}

impl Default for ReaderParameters {
    fn default() -> Self {
        ReaderParameters {
            block_count: DEFAULT_BLOCK_COUNT,
            block_size: DEFAULT_BLOCK_SIZE,
            fanout: FanoutMode::None,
            promisc: true,
            block_timeout: Duration::from_millis(100),
        }
    }
}

/// Builder for creating [ReaderParameters]
///
/// Use [ReaderParameters::builder()] to get instance of builder and
/// [ParameterBuilder::build()] to create parameters.
pub struct ParameterBuilder(ReaderParameters);

impl ParameterBuilder {
    /// Creates [ReaderParameters] according to values given to builder. Returns
    /// error if parameters are invalid.
    pub fn build(self) -> Result<ReaderParameters, ParameterError> {
        // SAFETY: we are using the correct constant, no pointers
        let psize = u32::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
        if self.0.block_size == 0
            || self.0.block_size > i32::MAX.cast_unsigned()
            || !self.0.block_size.is_multiple_of(psize)
        {
            return Err(ParameterError::InvalidBlockSize);
        }
        if self.0.block_count == 0 {
            return Err(ParameterError::InvalidBlockCount);
        }
        if usize_from_u32(self.0.block_size)
            .checked_mul(usize_from_u32(self.0.block_count))
            .is_none()
        {
            return Err(ParameterError::InvalidBlockCount);
        }
        if self.0.block_timeout < Duration::from_millis(1)
            || self.0.block_timeout.as_millis() > u128::from(u16::MAX)
        {
            return Err(ParameterError::InvalidBlockTimeout);
        }
        Ok(self.0)
    }

    /// Sets block size
    ///
    /// This is the size of a single block to allocate, it needs to be a
    /// multiple of systems page size.
    ///
    /// # Note on maximum packet size
    ///
    /// Block size also defines the maximum size for single captured packet.
    /// Packets longer than block size minus ~130 bytes (packet metadata)
    /// will be truncated. Use [`Packet::is_truncated`] to check is
    /// complete packet was captured.
    #[must_use]
    pub fn with_block_size(mut self, block_size: u32) -> Self {
        self.0.block_size = block_size;
        self
    }

    /// Sets block count
    ///
    /// This is the number of blocks to allocate. The total size for packet
    /// ringbuffer is block_count * block_size
    ///
    /// More than 1 block is recommended.
    #[must_use]
    pub fn with_block_count(mut self, block_count: u32) -> Self {
        self.0.block_count = block_count;
        self
    }

    /// Sets fanout mode, [None] for no fanout mode.
    #[must_use]
    pub fn with_fanout_mode(mut self, fanout: FanoutMode) -> Self {
        self.0.fanout = fanout;
        self
    }

    /// Sets the timeout value for blocks.
    ///
    /// This is the timeout kernel uses to fill and move to next block.
    /// Timeout needs to be between 1 and 65535 milliseconds, older
    /// kernels use 16bit field to store this value.
    #[must_use]
    pub fn with_block_timeout(mut self, timeout: Duration) -> Self {
        self.0.block_timeout = timeout;
        self
    }

    /// Sets promiscuous mode. If `promisc` is false, then interface is not
    /// set to promiscuous mode when starting capture.
    #[must_use]
    pub fn with_promiscuous_mode(mut self, promisc: bool) -> Self {
        self.0.promisc = promisc;
        self
    }
}

impl ReaderParameters {
    /// Returns a [ParameterBuilder] instance that can be used to create set
    /// of parameters.
    pub fn builder() -> ParameterBuilder {
        ParameterBuilder(Self::default())
    }
}

/// Error returned by [`reader()`] function
///
/// Use [`std::error::Error::source`] to get the error containing details.
#[derive(Debug)]
pub enum ReaderError {
    /// Error looking up the interface
    Interface(io::Error),
    /// Error while creating BPF filter
    Filter(luomu_libpcap::Error),
    /// Error while setting up the reader
    ///
    /// `step` indicates which part of the setup failed with `source`.
    Setup { step: &'static str, source: io::Error },
    /// Unexpected error occurred, indicates a bug.
    Unexpected(&'static str),
}

impl ReaderError {
    fn setup(s: &'static str, err: io::Error) -> Self {
        Self::Setup { step: s, source: err }
    }

    fn unexpected(c: &'static str) -> Self {
        debug_assert!(false, "Unexpected error in {c}");
        Self::Unexpected(c)
    }
}

impl Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReaderError::Interface(_) => f.write_str("invalid interface"),
            ReaderError::Filter(_) => f.write_str("invalid BPF filter"),
            Self::Setup { step, source: _ } => write!(f, "{step} failed"),
            Self::Unexpected(component) => write!(f, "unexpected error with {component}"),
        }
    }
}

impl Error for ReaderError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Interface(e) => Some(e),
            Self::Filter(e) => Some(e),
            Self::Setup { step: _, source } => Some(source),
            Self::Unexpected(_) => None,
        }
    }
}

/// Reader instance to use for reading captured packets.
///
/// Packets are captured in ringbuffer divided into blocks containing multiple
/// packets. Reader provides access to the blocks in ringbuffer.
///
/// Use [`Self::wait_block()`] to get access to [`Block`] containing a
/// block of packets. Dropping the [`Block`] will return the block back
/// into kernel where it will be filled with packets.
pub struct Reader {
    // do not reorder these, we want the map to be dropped first and then
    // the socket. This ensures the socket is open while mapping is unmapped
    /// Ringbuffer for packets
    map: ringbuf::Map,
    /// Open AF_PACKET socket.
    /// Socket will be closed when this reader is dropped.
    sock: socket::Fd,
    /// Index for the interface we are bound to
    ifindex: libc::c_int,
    /// Last observed status of the interface
    ///
    /// This is needed because we can not deduce from error if interface
    /// went down or was removed. If interface just went down, we can wait
    /// and recover capturing once it is back up, but interface being removed
    /// is unrecoverable. We need to keep the status here since the socket
    /// will report it only once and after that poll() will just timeout
    ifstatus: socket::InterfaceStatus,
    /// Configured block timeout.
    block_timeout: Duration,
    /// Deadline when the grace period for last block after interface was
    /// removed ends.
    interface_removed_grace_deadline: Option<Instant>,
}

/// Returns new reader instance allowing to read raw packets from `interface`
///
/// `pcap_filter` should contain "libpcap filter string" that can be used to
/// filter incoming traffic or None to indicate that no filtering should be
/// done. The `parameters` are used to configure the ringbuffer used for
/// capturing. On success returns `Reader` instance to use to read captured
/// packets.
pub fn reader(
    interface: &str,
    pcap_filter: Option<&str>,
    parameters: ReaderParameters,
) -> Result<Reader, ReaderError> {
    let index = ifindex_for(interface).map_err(ReaderError::Interface)?;
    // the sockopt calls need this to be int, convert here
    let if_index = libc::c_int::try_from(index).map_err(|_| ReaderError::unexpected("interface index"))?;

    tracing::trace!("Index for interface {interface} is {index}");

    // try to compile the filter, if one is set, first
    let filter = match pcap_filter {
        Some(f) => Some(PcapFilter::compile(f).map_err(ReaderError::Filter)?),
        None => None,
    };
    let retire_timeout = u32::try_from(parameters.block_timeout.as_millis())
        .map_err(|_| ReaderError::unexpected("retire_timeout"))?;
    let sock = socket::Fd::create().map_err(|e| ReaderError::setup("creating socket", e))?;
    // set version to tpacket_v3
    let opt = socket::OptValue {
        val: libc::tpacket_versions::TPACKET_V3,
    };
    tracing::trace!("Setting packet version");
    sock.setopt(&socket::Option::PacketVersion(opt))
        .map_err(|e| ReaderError::setup("setting packet version", e))?;

    let req = libc::tpacket_req3 {
        tp_block_size: parameters.block_size,
        tp_block_nr: parameters.block_count,
        // The kernel does not obey this, block size is the real limit.
        // This has to be right, though and setting it to block_size is ok.
        tp_frame_size: parameters.block_size,
        tp_frame_nr: parameters.block_count,
        tp_retire_blk_tov: retire_timeout,
        tp_feature_req_word: 0,
        tp_sizeof_priv: 0,
    };

    tracing::trace!("setting RX_PACKET request");
    sock.setopt(&socket::Option::PacketRxRing(socket::OptValue { val: req }))
        .map_err(|e| ReaderError::setup("setting up RX ring", e))?;

    tracing::trace!("Mapping ring");
    let map = ringbuf::Map::create(parameters.block_size, parameters.block_count, sock.as_fd())
        .map_err(|e| ReaderError::setup("allocating memory for ringbuffer", e))?;

    tracing::trace!("setting reject-all filter");
    sock.set_raw_filter(&REJECT_ALL)
        .map_err(|e| ReaderError::setup("setting reject-all filter", e))?;

    tracing::trace!("binding to interface");
    let ll = libc::sockaddr_ll {
        #[allow(clippy::cast_possible_truncation)]
        sll_family: libc::AF_PACKET as u16,
        #[allow(clippy::cast_possible_truncation)]
        sll_protocol: socket::htons(libc::ETH_P_ALL as u16),
        sll_ifindex: if_index,
        sll_hatype: 0, // the rest of the struct is not used when binding according to man packet(7)
        sll_pkttype: 0, // but we need to fill them to keep compiler happy
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    sock.bind(&ll)
        .map_err(|e| ReaderError::setup("binding to interface", e))?;

    //
    // Data capture starts after bind succeeded
    // ... but the reject-all filter makes sure we do not get packets before
    // we have set promisc and fanout mode.
    //

    if parameters.promisc {
        tracing::trace!("Setting PROMISC mode");
        let mr = libc::packet_mreq {
            mr_ifindex: if_index,
            #[allow(clippy::cast_possible_truncation)]
            mr_type: libc::PACKET_MR_PROMISC as u16,
            mr_alen: 0,
            mr_address: [0; 8],
        };
        sock.setopt(&socket::Option::PacketAddMembership(socket::OptValue { val: mr }))
            .map_err(|e| ReaderError::setup("enabling promiscuous mode", e))?;
    }

    if !matches!(parameters.fanout, FanoutMode::None) {
        tracing::trace!("Setting fanout mode {:0X}", parameters.fanout.arg());
        sock.setopt(&socket::Option::PacketFanout(socket::OptValue {
            val: parameters.fanout.arg(),
        }))
        .map_err(|e| ReaderError::setup("setting fanout mode", e))?;
    }

    if let Some(f) = filter {
        tracing::trace!("setting user-provided filter");
        sock.set_filter(&f)
            .map_err(|e| ReaderError::setup("setting BPF filter", e))?;
    } else {
        tracing::trace!("detaching reject-all filter");
        sock.detach_filter()
            .map_err(|e| ReaderError::setup("detaching reject all filter", e))?;
    }

    Ok(Reader {
        map,
        sock,
        ifindex: if_index,
        ifstatus: socket::InterfaceStatus::Up,
        block_timeout: parameters.block_timeout,
        interface_removed_grace_deadline: None,
    })
}

/// Error returned by `Reader::wait_block()` to indicate that no packets
/// are available at this time.
#[derive(Debug)]
pub enum WaitError {
    /// Timed out waiting for block to be ready or interface
    /// just went down. Try again.
    Timeout,
    /// I/O error occurered with socket.
    IoError(io::Error),
    /// Socket was signalled to be ready for reading, but current block
    /// is not ready. Operation can be retried.
    BlockNotReady,
    /// Network device we were capturing on was removed.
    /// This is different from network interface just being down.
    ///
    /// This error is returned when interface was removed and we have
    /// waited for all the packets to have been drained.
    InterfaceRemoved,
}

impl fmt::Display for WaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WaitError::Timeout => write!(f, "Timed out waiting for block"),
            WaitError::BlockNotReady => write!(f, "Block not ready"),
            WaitError::IoError(e) => write!(f, "Error while polling: {e}"),
            WaitError::InterfaceRemoved => write!(f, "Interface removed"),
        }
    }
}

impl Error for WaitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            WaitError::IoError(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for WaitError {
    fn from(e: io::Error) -> Self {
        WaitError::IoError(e)
    }
}

impl Reader {
    /// Get statistics for this reader, returns Result with tuple containing
    /// packets captured (first element) and dropped (second element) or
    /// Err if stats could not be read.
    pub fn stats(&self) -> Result<(u32, u32), io::Error> {
        let t_stats = libc::tpacket_stats_v3 {
            tp_packets: 0,
            tp_drops: 0,
            tp_freeze_q_cnt: 0,
        };

        let ret = self
            .sock
            .getopt(socket::Option::PacketStatistics(socket::OptValue {
                val: t_stats,
            }))?;

        Ok((ret.tp_packets, ret.tp_drops))
    }

    /// Returns remaining time for interface removed grace period.
    ///
    /// Returns [None] if grace period has been expired (or if no
    /// grace period was set).
    fn removed_interface_grace_left(&self) -> Option<Duration> {
        let grace = self
            .interface_removed_grace_deadline?
            .saturating_duration_since(Instant::now());
        // treat timeouts less than 1 ms as already expired,
        // sub-ms timeouts returned immediately by poll().
        if grace < Duration::from_millis(1) {
            None
        } else {
            Some(grace)
        }
    }

    /// Updates the status of the interface we are capturing on.
    ///
    /// Returns status of the interface and updates the internal state, if
    /// error occurs, status is not changed.
    fn update_interface_status(&mut self) -> Result<socket::InterfaceStatus, io::Error> {
        let status = self.sock.interface_status(self.ifindex)?;
        if self.ifstatus != status {
            tracing::debug!(
                ifindex = self.ifindex,
                old = ?self.ifstatus,
                new = ?status,
                "Interface status updated"
            );
            if status == socket::InterfaceStatus::Removed {
                // interface was removed, we need to wait for one block timeout
                // and then some to ensure kernel has returned the last block,
                // only after this grace period, indicate user the interface
                // is removed.
                debug_assert!(
                    self.interface_removed_grace_deadline.is_none(),
                    "grace period already set, interface removed!"
                );
                self.interface_removed_grace_deadline =
                    Some(Instant::now() + self.block_timeout + Duration::from_millis(100));
            }
            self.ifstatus = status;
        }
        Ok(status)
    }

    /// Waits up to `timeout` for a block to be ready from kernel and returns a
    /// [`Block`] containing received packets on success or [`WaitError`]
    /// if no block is available. Dropping returned [`Block`] will return
    /// it to kernel to be refilled.
    ///
    /// Timeouts longer than 24.8 days (`i32::MAX` milliseconds) will be
    /// treated as infinity.
    ///
    /// # Errors
    ///
    /// [`WaitError::Timeout`] is returned if no packets are available
    /// after waiting up to `timeout`. Note that timeout can be reported
    /// earlier than `timeout` value. It is always safe to retry after
    /// timeout. Timeout is also returned when interface is down or
    /// interface was removed and we are waiting for remaining packets to be
    /// drained.
    ///
    /// [`WaitError::InterfaceRemoved`] is returned when network interface has been
    /// removed and all packets have been drained. This is unrecoverable error,
    /// no more packets can be read.
    ///
    /// [`WaitError::IoError`] is returned when generic I/O error occurs
    /// during operation or interface status could not be queried.
    ///
    /// [`WaitError::BlockNotReady`] indicates that block was not available
    /// from kernel even if we were indicated that it would be. Operation
    /// should be retried.
    ///
    pub fn wait_block(&mut self, mut timeout: Duration) -> Result<Block<'_>, WaitError> {
        // Check if block is ready before going to poll()
        // This saves us a syscall if there already is a ready block.
        // poll() is level-triggered, thus we can skip it.
        if !self.map.is_next_block_ready() {
            if self.ifstatus == socket::InterfaceStatus::Removed {
                match self.removed_interface_grace_left() {
                    None => {
                        // interface was removed and we have waited for the
                        // grace period
                        return Err(WaitError::InterfaceRemoved);
                    }
                    Some(grace) => {
                        // Interface has been removed, but some time remains
                        // for the grace period. Adjust timeout to reflect that
                        timeout = timeout.min(grace);
                    }
                }
            }
            match self.sock.poll(timeout) {
                Ok(()) => {
                    // socket ready
                    if self.ifstatus == socket::InterfaceStatus::Down {
                        // update the interface status, but return ok even if
                        // the interface has been removed since there is data
                        // available.
                        let _err = self.update_interface_status();
                    }
                }
                Err(PollError::Timeout) => {
                    match self.ifstatus {
                        socket::InterfaceStatus::Down => {
                            // interface was down, check to see if its back up
                            // or removed.
                            // If we can not determine interface state, return error since
                            // this error really should not be transient.
                            self.update_interface_status().map_err(WaitError::from)?;
                        }
                        socket::InterfaceStatus::Removed if self.removed_interface_grace_left().is_none() => {
                            // grace period has expired, inform user
                            return Err(WaitError::InterfaceRemoved);
                        }
                        _ => (),
                    }

                    return Err(WaitError::Timeout);
                }
                Err(PollError::IoError(e)) => {
                    if e.kind() == io::ErrorKind::NetworkDown {
                        // network down, check if the interface still exists
                        // We have cleared the error from socket, so next
                        // calls will not be returning any error, hence
                        // we need to track the interface status here to be
                        // able to recover from interface going down and back
                        // up.
                        // If we can not get interface state, return the original
                        // error and let user handle it.
                        let Ok(status) = self.update_interface_status() else {
                            self.ifstatus = socket::InterfaceStatus::Down;
                            return Err(WaitError::from(e));
                        };
                        tracing::debug!(?status, "initial network down");
                        // if interface went down, but still exists, it can
                        // either come back up or be removed. Mark
                        // interface down, if interface is removed, we will
                        // not be notified by socket anymore.
                        //
                        // if interface went down and came back up again,
                        // just return timeout and let user poll again
                        //
                        // if the interface was removed, we'll need to wait
                        // remaining packets for the grace period. Return
                        // timeout
                        return Err(WaitError::Timeout);
                    }
                    return Err(WaitError::from(e));
                }
            }
        }
        match self.map.poll_next_block() {
            Some(block) => Ok(block),
            None => Err(WaitError::BlockNotReady),
        }
    }
}

/// Packet read from network.
pub struct Packet<'a> {
    /// Captured packet data.
    ///
    /// This is a reference to the packet data on ringbuffer and is valid
    /// only for the lifetime of this packet.
    buf: &'a [u8],
    /// Timestamp when packet was captured.
    timestamp: SystemTime,
    /// Vlan Tag Control Information if one is available
    vlan_tci: Option<u32>,
    /// Vlan Tag Protocol Identifier if one is available
    vlan_tpid: Option<u16>,
    /// Original length of the packet.
    ///
    /// This may be larger than the captured data in `buf` if kernel
    /// truncated the packet.
    original_length: usize,
}

impl<'a> Packet<'a> {
    /// Get timestamp when this packet was captured.
    pub fn timestamp(&self) -> SystemTime {
        self.timestamp
    }

    /// Returns reference to packet contents.
    ///
    /// Copy the contents if you want to keep them after [`Block`] this
    /// packet belongs to is dropped.
    pub fn packet(&self) -> &'a [u8] {
        self.buf
    }

    /// Get vlan Tag Protocol Identifier field if one was provided by the tpacket
    /// interface. Sometimes the vlan information is stripped from the
    /// returned packet, in that case vlan information can be read using
    /// this method. See also `vlan_tci()`.
    pub fn vlan_tpid(&self) -> Option<u16> {
        self.vlan_tpid
    }

    /// Get vlan Tag Control Information field if one was provided by the tpacket
    /// interface. Sometimes the vlan information is stripped from the
    /// returned packet, in that case vlan information can be read using
    /// this method. See also `vlan_tpid()`.
    pub fn vlan_tci(&self) -> Option<u32> {
        self.vlan_tci
    }

    /// Returns true if packet data was truncated.
    ///
    /// The kernel truncates packet if it does not fit into block or if filter
    /// set a snap length.
    pub fn is_truncated(&self) -> bool {
        self.original_length > self.buf.len()
    }

    /// Returns the original length of the packet.
    ///
    /// This can be larger than the actual captured length if packet data
    /// was truncated.
    pub fn original_len(&self) -> usize {
        self.original_length
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use io::{Error, ErrorKind};

    fn assert_error_kind(result: Result<libc::c_uint, Error>, kind: ErrorKind, context: &str) {
        let Err(err) = result else {
            panic!("{context}: expected Err, not Ok");
        };
        assert_eq!(
            err.kind(),
            kind,
            "{context}: error is not expected kind: {}, expected {kind}",
            err.kind()
        );
    }
    fn assert_raw_error(result: Result<libc::c_uint, Error>, expected: i32, context: &str) {
        let Err(err) = result else {
            panic!("{context}: expected Err, not Ok");
        };
        assert!(
            err.raw_os_error() == Some(expected),
            "{context}: unexpected raw OS error {err}"
        );
    }

    #[test]
    fn test_to_ifindex_invalid() {
        assert_error_kind(ifindex_for(""), ErrorKind::InvalidInput, "empty name");
        assert_error_kind(ifindex_for("foo\0bar"), ErrorKind::InvalidInput, "NUL in name");
    }

    #[test]
    fn test_to_ifindex_long_name() {
        assert_error_kind(
            ifindex_for("waytoolongnameforinterfaceshouldnotbe"),
            ErrorKind::InvalidInput,
            "way too long name",
        );

        assert_error_kind(
            ifindex_for("16charsofinterfa"),
            ErrorKind::InvalidInput,
            "a bit too long",
        );

        // we trust the system does not have interface named like this
        // as this name is just long enough, but should not exist.
        assert_raw_error(
            ifindex_for("15charsofinterf"),
            libc::ENODEV,
            "just enough of name",
        );

        // another non-existent, this time well within the length requirement
        assert_raw_error(ifindex_for("no-such-if0"), libc::ENODEV, "non-existent name");
    }

    #[test]
    fn test_to_ifindex_valid() {
        // this test expects loopback device to be available. It should be
        assert!(
            ifindex_for("lo").unwrap() > 0,
            "did not get valid index for loopback"
        );
    }

    #[test]
    fn test_reader_with_invalid_interface() {
        use std::error::Error;

        let params = ReaderParameters::builder().build().expect("default parameters");
        for n in &["", "eth\0"] {
            let Err(err) = reader(n, None, params) else {
                panic!("Reader created with invalid interface name");
            };
            assert!(matches!(err, ReaderError::Interface(_)) && err.source().is_some());
        }

        let Err(err) = reader("no-such-if0", None, params) else {
            panic!("Reader created with nonexistent interface");
        };
        match err {
            ReaderError::Interface(ioerr) => assert_eq!(ioerr.raw_os_error(), Some(libc::ENODEV)),
            _ => panic!("unexpected error"),
        }
    }

    #[test]
    fn test_param_builder_invalid_block_size() {
        assert_eq!(
            ReaderParameters::builder()
                .with_block_size(0)
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockSize
        );
        assert_eq!(
            ReaderParameters::builder()
                .with_block_size(4097)
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockSize
        );
        assert_eq!(
            ReaderParameters::builder()
                .with_block_size(1024 * 1024 * 1024 * 2)
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockSize
        );
    }

    #[test]
    fn test_param_builder_invalid_block_count() {
        assert_eq!(
            ReaderParameters::builder()
                .with_block_count(0)
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockCount
        );
    }

    #[test]
    fn test_param_builder_timeout() {
        assert_eq!(
            ReaderParameters::builder()
                .with_block_timeout(Duration::from_millis(0))
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockTimeout
        );
        assert_eq!(
            ReaderParameters::builder()
                .with_block_timeout(Duration::from_micros(500))
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockTimeout
        );
        assert_eq!(
            ReaderParameters::builder()
                .with_block_timeout(Duration::from_millis(u64::from(u16::MAX) + 1))
                .build()
                .unwrap_err(),
            ParameterError::InvalidBlockTimeout
        );
    }

    #[test]
    fn test_param_builder_timeout_boundary() {
        assert!(
            ReaderParameters::builder()
                .with_block_timeout(Duration::from_millis(u64::from(u16::MAX)))
                .build()
                .is_ok()
        );
    }

    #[test]
    fn test_param_builder_defaults() {
        assert!(ReaderParameters::builder().build().is_ok());
    }
}
