//! Safe wrappers for `libpcap` functions.
//!
//! The functions in this module call the libpcap functions of the same name,
//! but provide safe (as opposite of unsafe) and Rust'y interface to them.
//! Functions handle libpcap errors and use `Result` to return either `Ok` on
//! success or `Err` on failure.
//!
//! Documentation for functions is copied from
//! <https://www.tcpdump.org/manpages/> and modified as needed to fit the
//! implementations.
//!
//! Log level of "trace" (see <https://docs.rs/log/>) is used to log invocations
//! of these functions.

#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_void};
use std::io;
use std::mem::{DropGuard, MaybeUninit};
use std::os::fd::{FromRawFd, IntoRawFd, RawFd};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use crate::{
    AddressIter, BorrowedPacket, Errbuf, Error, Interface, InterfaceAddress, InterfaceFlag, InterfaceName,
    PcapDumper, PcapFilter, PcapIfT, PcapStat, PcapT, Result,
};

use luomu_common::sockaddr::from_sockaddr;
use luomu_libpcap_sys as libpcap;

// libpcap doesn't have constant for success, but man pages state 0 is success.
// For symmetry define it here together with PCAP_ERROR.
const PCAP_SUCCESS: i32 = 0;
const PCAP_ERROR: i32 = libpcap::PCAP_ERROR;

/// Initialize the library
///
/// This sets all libpcap string handling to be UTF-8.
///
/// `pcap_init` is called inside [OnceLock] so it's safe to be called multiple
/// times, even from different threads.
///
/// <https://www.tcpdump.org/manpages/pcap_init.3pcap.html>
pub fn pcap_init() -> Result<()> {
    static INIT: OnceLock<std::result::Result<(), Box<str>>> = OnceLock::new();
    const OPTS: u32 = libpcap::PCAP_CHAR_ENC_UTF_8;

    tracing::trace!("pcap_init()");
    INIT.get_or_init(|| {
        let mut errbuf = Errbuf::new();
        let ret = unsafe { libpcap::pcap_init(OPTS, errbuf.as_mut_ptr()) };
        if ret == PCAP_SUCCESS {
            Ok(())
        } else {
            Err(errbuf.as_string().unwrap_or_else(|_| "pcap_init failed".into()))
        }
    })
    .clone()
    .map_err(Error::PcapError)
}

/// Create a live capture handle
///
/// `pcap_create()` is used to create a packet capture handle to look at packets
/// on the network. `source` is an [InterfaceName] that specifies the network
/// device to open.
///
/// <https://www.tcpdump.org/manpages/pcap_create.3pcap.html>
pub fn pcap_create(source: InterfaceName) -> Result<PcapT> {
    let mut errbuf = Errbuf::new();

    let pcap_t = unsafe { libpcap::pcap_create(source.as_c_str().as_ptr(), errbuf.as_mut_ptr()) };

    tracing::trace!("pcap_create({source}) => {pcap_t:p}");
    if pcap_t.is_null() {
        errbuf.as_error()?;
    }
    Ok(PcapT {
        pcap_t,
        errbuf,
        interface: Some(source),
    })
}

/// Create a capture handle for reading data from savefile
///
/// `pcap_open_offline()` is used to open given savefile for reading.
///
/// <https://www.tcpdump.org/manpages/pcap_open_offline.3pcap.html>
pub fn pcap_open_offline<P: AsRef<Path>>(savefile: P) -> Result<PcapT> {
    let mut errbuf = Errbuf::new();
    let fname = CString::new(savefile.as_ref().to_string_lossy().as_ref())?;

    let pcap_t = unsafe { libpcap::pcap_open_offline(fname.as_ptr(), errbuf.as_mut_ptr()) };

    tracing::trace!("pcap_open_offline({fname:?}) => {pcap_t:p}");
    if pcap_t.is_null() {
        errbuf.as_error()?;
    }
    Ok(PcapT {
        pcap_t,
        errbuf,
        interface: None,
    })
}

/// Close a capture device or savefile
///
/// `pcap_close()` closes the files associated with `PcapT` and deallocates
/// resources.
///
/// <https://www.tcpdump.org/manpages/pcap_close.3pcap.html>
pub fn pcap_close(pcap_t: PcapT) {
    tracing::trace!("pcap_close({:p})", pcap_t.pcap_t);
    drop(pcap_t);
}

/// set the buffer size for a not-yet-activated capture handle
///
/// `pcap_set_buffer_size()` sets the buffer size that will be used on a capture
/// handle when the handle is activated to buffer_size, which is in units of
/// bytes.
///
/// <https://www.tcpdump.org/manpages/pcap_set_buffer_size.3pcap.html>
pub fn pcap_set_buffer_size(pcap_t: &PcapT, buffer_size: usize) -> Result<()> {
    tracing::trace!("pcap_set_buffer_size({:p}, {})", pcap_t.pcap_t, buffer_size);
    let buffer_size = libc::c_int::try_from(buffer_size).unwrap_or(libc::c_int::MAX);
    let ret = unsafe { libpcap::pcap_set_buffer_size(pcap_t.pcap_t, buffer_size) };
    check_pcap_error(pcap_t, ret)
}

/// set promiscuous mode for a not-yet-activated capture handle
///
/// `pcap_set_promisc()` sets whether promiscuous mode should be set on a
/// capture handle when the handle is activated.
///
/// <https://www.tcpdump.org/manpages/pcap_set_promisc.3pcap.html>
pub fn pcap_set_promisc(pcap_t: &PcapT, promiscuous: bool) -> Result<()> {
    tracing::trace!("pcap_set_promisc({:p}, {promiscuous})", pcap_t.pcap_t);
    let ret = unsafe { libpcap::pcap_set_promisc(pcap_t.pcap_t, promiscuous.into()) };
    check_pcap_error(pcap_t, ret)
}

/// set the snapshot length for a not-yet-activated capture handle
///
/// `pcap_set_snaplen()` sets the snapshot length to be used on a capture handle
/// when the handle is activated to snaplen.
///
/// <https://www.tcpdump.org/manpages/pcap_set_snaplen.3pcap.html>
pub fn pcap_set_snaplen(pcap_t: &PcapT, snaplen: usize) -> Result<()> {
    tracing::trace!("pcap_set_snaplen({:p}, {})", pcap_t.pcap_t, snaplen);
    let snaplen = libc::c_int::try_from(snaplen).unwrap_or(libc::c_int::MAX);
    let ret = unsafe { libpcap::pcap_set_snaplen(pcap_t.pcap_t, snaplen) };
    check_pcap_error(pcap_t, ret)
}

/// set immediate mode for a not-yet-activated capture handle
///
/// `pcap_set_immediate_mode()` sets whether immediate mode should be set on a
/// capture handle when the handle is activated. In immediate mode, packets are
/// always delivered as soon as they arrive, with no buffering.
///
/// <https://www.tcpdump.org/manpages/pcap_set_immediate_mode.3pcap.html>
pub fn pcap_set_immediate_mode(pcap_t: &PcapT, immediate: bool) -> Result<()> {
    tracing::trace!("pcap_set_immediate_mode({:p}, {immediate})", pcap_t.pcap_t,);
    let ret = unsafe { libpcap::pcap_set_immediate_mode(pcap_t.pcap_t, immediate.into()) };
    check_pcap_error(pcap_t, ret)
}

/// set the packet buffer timeout for a not-yet-activated capture handle
///
/// `pcap_set_timeout()` sets the packet buffer timeout that will be used on a
/// capture handle when the handle is activated to to_ms, which is in units of
/// milliseconds.
///
/// The behavior, if the timeout isn't specified, is undefined, as is the
/// behavior if the timeout is set to zero. We recommend always setting the
/// timeout to a non-zero value unless immediate mode is set, in which case the
/// timeout has no effect.
///
/// <https://www.tcpdump.org/manpages/pcap_set_timeout.3pcap.html>
pub fn pcap_set_timeout(pcap_t: &PcapT, to_ms: usize) -> Result<()> {
    tracing::trace!("pcap_set_timeout({:p}, {to_ms})", pcap_t.pcap_t);
    let timeout = libc::c_int::try_from(to_ms).unwrap_or(libc::c_int::MAX);
    let ret = unsafe { libpcap::pcap_set_timeout(pcap_t.pcap_t, timeout) };
    check_pcap_error(pcap_t, ret)
}

/// Sets the capture handle non-blocking mode.
///
/// <https://www.tcpdump.org/manpages/pcap_setnonblock.3pcap.html>
pub fn pcap_set_nonblock(pcap_t: &PcapT, nonblock: bool) -> Result<()> {
    let mut errbuf = Errbuf::new();

    let arg = libc::c_int::from(nonblock);

    let ret = unsafe { libpcap::pcap_setnonblock(pcap_t.pcap_t, arg, errbuf.as_mut_ptr()) };
    match ret {
        PCAP_SUCCESS => Ok(()),
        PCAP_ERROR => errbuf.as_error(),
        libpcap::PCAP_ERROR_NOT_ACTIVATED => Err(Error::NotActivated(pcap_t.get_interface())),
        n => Err(Error::PcapErrorCode(n)),
    }
}

/// Returns file descriptor number for file descriptor where `select()` etc. can
/// be done to read packets without blocking.
///
/// The returned file descriptor must only be used for detecting whether reading
/// or injecting packets can be done without blocking. No other operations,
/// including `close()`, should be performed on the file descriptor.
///
/// If no selectable file descriptor exists then returns [Error::PcapError].
///
/// <https://www.tcpdump.org/manpages/pcap_get_selectable_fd.3pcap.html>
pub fn pcap_get_selectable_fd(pcap_t: &PcapT) -> Result<RawFd> {
    let ret = unsafe { libpcap::pcap_get_selectable_fd(pcap_t.pcap_t) };
    if ret < 0 {
        return Err(Error::PcapError(
            "pcap_get_selectable_fd() failed: no selectable file descriptor exists".into(),
        ));
    }

    Ok(ret)
}

/// Returns minimum timeout values that should be used for select() etc.
///
/// <https://www.tcpdump.org/manpages/pcap_get_required_select_timeout.3pcap.html>
pub fn pcap_get_required_select_timeout(pcap_t: &PcapT) -> Option<Duration> {
    let tv = unsafe { libpcap::pcap_get_required_select_timeout(pcap_t.pcap_t) };
    if tv.is_null() {
        None
    } else {
        let secs: u64 = u64::try_from(unsafe { (*tv).tv_sec }).unwrap_or_default();
        let usecs: u64 = u64::try_from(unsafe { (*tv).tv_usec }).unwrap_or_default();
        Duration::from_secs(secs).checked_add(Duration::from_micros(usecs))
    }
}

/// Get the state of non-blocking mode on a capture device
///
/// <https://www.tcpdump.org/manpages/pcap_setnonblock.3pcap.html>
pub fn pcap_get_nonblock(pcap_t: &PcapT) -> Result<bool> {
    let mut errbuf = Errbuf::new();
    let ret = unsafe { libpcap::pcap_getnonblock(pcap_t.pcap_t, errbuf.as_mut_ptr()) };

    match ret {
        1 => Ok(true),
        0 => Ok(false),
        PCAP_ERROR => errbuf.as_error(),
        libpcap::PCAP_ERROR_NOT_ACTIVATED => Err(Error::NotActivated(pcap_t.get_interface())),
        n => Err(Error::PcapErrorCode(n)),
    }
}

/// activate a capture handle
///
/// `pcap_activate()` is used to activate a packet capture handle to look at
/// packets on the network, with the options that were set on the handle being
/// in effect.
///
/// <https://www.tcpdump.org/manpages/pcap_activate.3pcap.html>
pub fn pcap_activate(pcap_t: &PcapT) -> Result<()> {
    tracing::trace!("pcap_activate({:p})", pcap_t.pcap_t);
    let ret = unsafe { libpcap::pcap_activate(pcap_t.pcap_t) };
    check_pcap_error(pcap_t, ret)?;

    // pcap_activate() returns 0 on success without warnings, a non-zero
    // positive value on success with warnings, and a negative value on error. A
    // non-zero return value indicates what warning or error condition occurred.
    if ret > 0 {
        return Err(Error::PcapWarning(status_to_str(ret)?.into()));
    }

    Ok(())
}

/// get libpcap error message text
///
/// `pcap_geterr()` returns the error pertaining to the last pcap library error.
///
/// This function can also fail, how awesome is that? The `Result` of
/// `Ok(Error)` contains the error from libpcap as intended. `Err(Error)`
/// contains the error happened while calling this function.
///
/// <https://www.tcpdump.org/manpages/pcap_geterr.3pcap.html>
pub fn get_error(pcap_t: &PcapT) -> Result<Error> {
    tracing::trace!("get_error({:p})", pcap_t.pcap_t);
    let ptr = unsafe { libpcap::pcap_geterr(pcap_t.pcap_t) };
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let err = cstr.to_str()?.into();
    Ok(Error::PcapError(err))
}

/// get capture statistics
///
///  `pcap_stats()` fills in the struct `PcapStat` pointed to by its second
///  argument. The values represent packet statistics from the start of the run
///  to the time of the call.
///
/// <https://www.tcpdump.org/manpages/pcap_stats.3pcap.html>
pub fn pcap_stats(pcap_t: &PcapT, stat: &mut PcapStat) -> Result<()> {
    let ret = unsafe { libpcap::pcap_stats(pcap_t.pcap_t, &raw mut stat.stats) };
    check_pcap_error(pcap_t, ret)
}

/// transmit a packet
///
/// `pcap_inject()` sends a raw packet through the network interface; buf points
/// to the data of the packet, including the link-layer header.
///
/// `pcap_inject()` returns the number of bytes written on success.
///
/// <https://www.tcpdump.org/manpages/pcap_inject.3pcap.html>
pub fn pcap_inject(pcap_t: &PcapT, buf: &[u8]) -> Result<usize> {
    let ptr = buf.as_ptr();
    let len = buf.len();
    tracing::trace!("pcap_inject({:p}, {ptr:?}, {len})", pcap_t.pcap_t,);
    let ret = unsafe { libpcap::pcap_inject(pcap_t.pcap_t, ptr.cast::<c_void>(), len) };

    if ret < 0 {
        check_pcap_error(pcap_t, ret)?;
    }

    Ok(usize::try_from(ret).unwrap_or_default())
}

/// compile a filter expression
///
/// `pcap_compile()` is used to compile the filter into a filter program. See
/// [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html) for
/// the syntax of that string.
///
/// Optimization of the filter turned on by default.
///
/// C library's `pcap_compile()` supports specifying IPv4 netmask, but we use
/// `PCAP_NETMASK_UNKNOWN` by default.
///
/// <https://www.tcpdump.org/manpages/pcap_compile.3pcap.html>
pub fn pcap_compile(pcap_t: &PcapT, filter: &str) -> Result<PcapFilter> {
    tracing::trace!("pcap_compile({:p}, {filter})", pcap_t.pcap_t);
    let mut bpf_program: MaybeUninit<libpcap::bpf_program> = MaybeUninit::zeroed();
    let filter = CString::new(filter)?;
    let optimize = 1;
    let netmask = libpcap::PCAP_NETMASK_UNKNOWN;

    let ret = unsafe {
        libpcap::pcap_compile(
            pcap_t.pcap_t,
            bpf_program.as_mut_ptr(),
            filter.as_ptr(),
            optimize,
            netmask,
        )
    };

    check_pcap_error(pcap_t, ret)?;

    // pcap_compile() has been succesfully compiled so contents of bpf_program
    // can be assumed to be valid.
    let bpf_program = unsafe { bpf_program.assume_init() };
    Ok(PcapFilter { bpf_program })
}

/// set the filter
///
/// `pcap_setfilter()` is used to specify a filter program. pcap_filter is a
/// reference  to a `PcapFilter`, usually the result of a call to
/// `pcap_compile()`.
///
/// <https://www.tcpdump.org/manpages/pcap_setfilter.3pcap.html>
pub fn pcap_setfilter(pcap_t: &PcapT, pcap_filter: &mut PcapFilter) -> Result<()> {
    tracing::trace!(
        "pcap_setfilter({:p}, {:p})",
        pcap_t.pcap_t,
        &pcap_filter.bpf_program
    );

    let ret = unsafe { libpcap::pcap_setfilter(pcap_t.pcap_t, &raw mut pcap_filter.bpf_program) };
    check_pcap_error(pcap_t, ret)
}

/// free a BPF program
///
/// `pcap_freecode()` is used to free up allocated memory pointed to by a
/// bpf_program struct generated by `pcap_compile()` when that BPF program is no
/// longer needed, for example after it has been made the filter program for a
/// pcap structure by a call to `pcap_setfilter()`.
///
/// <https://www.tcpdump.org/manpages/pcap_freecode.3pcap.html>
pub fn pcap_freecode(pcap_filter: PcapFilter) {
    tracing::trace!("pcap_freecode({:p})", &pcap_filter.bpf_program);
    drop(pcap_filter);
}

/// read the next packet from a `PcapT`
///
/// If data is needed, copy it before calling this again.
///
/// <https://www.tcpdump.org/manpages/pcap_next_ex.3pcap.html>
///
/// # Panics
///
/// This function will panic if libpcap returns invalid pointers.
pub fn pcap_next_ex(pcap_t: &mut PcapT) -> Result<BorrowedPacket<'_>> {
    tracing::trace!("pcap_next_ex({:p})", pcap_t.pcap_t);
    let mut header: *mut libpcap::pcap_pkthdr = std::ptr::null_mut();
    let mut packet: *const libc::c_uchar = std::ptr::null();

    let ret = unsafe { libpcap::pcap_next_ex(pcap_t.pcap_t, &raw mut header, &raw mut packet) };

    // pcap_next_ex() returns 1 if the packet was read without problems, 0 if
    // packets are being read from a live capture and the packet buffer timeout
    // expired.
    match ret {
        1 => (),
        0 => return Err(Error::Timeout),
        n => check_pcap_error(pcap_t, n)?,
    }

    let Some(pkthdr) = (unsafe { header.as_ref() }) else {
        panic!("pcap_next_ex succeeded but pkthdr is null");
    };

    assert!(!packet.is_null(), "pcap_next_ex succeeded but packet is null");

    // we can assume usize is at least u32.
    let len = usize::try_from(pkthdr.caplen).expect("caplen fits in usize");

    let packet: &[u8] = unsafe { std::slice::from_raw_parts(packet, len) };

    Ok(BorrowedPacket::new(pkthdr, packet))
}

/// open a fake `PcapT` for compiling filters
///
/// `pcap_open_dead()` is used for creating a `PcapT` structure to use when
/// calling the other functions in libpcap. It is typically used when just using
/// libpcap for compiling BPF code.
///
/// This function defaults to opening `LINKTYPE_ETHERNET` (IEEE 802.3 Ethernet
/// (10Mb, 100Mb, 1000Mb, and up)) link-layer with snapshot length of 65535.
///
/// <https://www.tcpdump.org/manpages/pcap_open_dead.3pcap.html>
pub fn pcap_open_dead() -> Result<PcapT> {
    #[allow(clippy::cast_possible_wrap)]
    let pcap_t = unsafe { libpcap::pcap_open_dead(libpcap::DLT_EN10MB as libc::c_int, 65535) };

    // pcap_open_dead() return value is not documented. However, code shows that
    // in case of malloc() failure pcap_open_dead() returns NULL. Source:
    // <https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.11.1/pcap.c#L4684-L4686>
    if pcap_t.is_null() {
        return Err(Error::IO(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "pcap_open_dead failed",
        )));
    }

    Ok(PcapT {
        pcap_t,
        errbuf: Errbuf::new(),
        interface: None,
    })
}

/// open a file to which to write packets
///
/// `pcap_dump_fopen()` is called to write data to an existing open file; The
/// stream is assumed to be at the beginning of a file that has been newly
/// created or truncated, so that writes will start at the beginning of the
/// file.
///
/// Returns [Error::NotActivated] if given [PcapT] handle is not yet activated.
///
/// <https://www.tcpdump.org/manpages/pcap_dump_open.3pcap.html>
pub fn pcap_dump_fopen(pcap_t: &PcapT, file: std::fs::File) -> Result<PcapDumper> {
    const MODE: &[u8] = b"wb\0";
    tracing::trace!("pcap_dump_fopen({:p}, {file:?})", pcap_t.pcap_t);

    let ret = unsafe { libpcap::pcap_datalink(pcap_t.pcap_t) };
    if ret == libpcap::PCAP_ERROR_NOT_ACTIVATED {
        return Err(Error::NotActivated(pcap_t.get_interface()));
    }

    let raw_fd = DropGuard::new(file.into_raw_fd(), |raw_fd: RawFd| {
        drop(unsafe { std::fs::File::from_raw_fd(raw_fd) });
    });

    let filedesc = unsafe { libc::fdopen(*raw_fd, MODE.as_ptr().cast()) };
    if filedesc.is_null() {
        return Err(Error::IO(io::Error::last_os_error()));
    }

    // raw_fd's ownership moved into filedesc. filedesc's DropGuard takes over.
    DropGuard::dismiss(raw_fd);
    let filedesc = DropGuard::new(filedesc, |fd| unsafe {
        libc::fclose(fd);
    });

    let pcap_dumper = unsafe { libpcap::pcap_dump_fopen(pcap_t.pcap_t, *filedesc) };
    if pcap_dumper.is_null() {
        return Err(get_error(pcap_t)?);
    }

    // filedesc's ownership moved into pcap_dumper.
    DropGuard::dismiss(filedesc);

    Ok(PcapDumper {
        pcap_dumper_t: pcap_dumper,
    })
}

/// flush to a savefile packets dumped
///
/// `pcap_dump_flush()` flushes the output buffer to the savefile, so that
/// any packets written with pcap_dump(3PCAP) but not yet written to the
/// savefile will be written.
///
/// <https://www.tcpdump.org/manpages/pcap_dump_flush.3pcap.html>
//
// Rust compiler doesn't require it, but we want to take `&mut PcapDumper`
// because we write into a file pointed by `PcapDumper`.
#[allow(clippy::needless_pass_by_value)]
pub fn pcap_dump_flush(dumper: &mut PcapDumper) -> Result<()> {
    tracing::trace!("pcap_dump_flush({:p})", dumper.pcap_dumper_t);
    let ret = unsafe { libpcap::pcap_dump_flush(dumper.pcap_dumper_t) };
    if ret == 0 {
        Ok(())
    } else {
        // https://github.com/the-tcpdump-group/libpcap/blob/f828383609906455b9369b1ae86a75f0bd4ba374/sf-pcap.c#L1171C1-L1179
        //
        // pcap_dump_flush calls fflush() which sets errno so we can probably
        // dig that error out.
        Err(Error::IO(std::io::Error::last_os_error()))
    }
}

/// write a packet to a capture file
///
/// `pcap_dump()` outputs a packet to the savefile opened with
/// `pcap_dump_open()`. Note that its calling arguments are suitable for use
/// with `pcap_dispatch()` or `pcap_loop`. If called directly, the user
/// parameter is of type `pcap_dumper_t` as returned by `pcap_dump_open()`.
///
/// <https://www.tcpdump.org/manpages/pcap_dump.3pcap.html>
///
/// # Panics
/// If `pkthdr.caplen` is larger than `bytes.len()`.
//
// Rust compiler doesn't require it, but we want to take `&mut PcapDumper`
// because we write into a file pointed by `PcapDumper`.
#[allow(clippy::needless_pass_by_value)]
pub fn pcap_dump(dumper: &mut PcapDumper, pkthdr: &libpcap::pcap_pkthdr, bytes: &[u8]) {
    tracing::trace!("pcap_dump({:p}, {:?})", dumper.pcap_dumper_t, pkthdr);
    assert!(
        usize::try_from(pkthdr.caplen).expect("caplen to fit usize") <= bytes.len(),
        "pkthdr.caplen and bytes.len() disagree about bytes size."
    );
    unsafe {
        libpcap::pcap_dump(
            dumper.pcap_dumper_t.cast::<libc::c_uchar>(),
            pkthdr,
            bytes.as_ptr(),
        );
    }
}

/// get a list of capture devices
///
/// `pcap_findalldevs()` constructs a list of network devices that can be opened
/// with `pcap_create()` and `pcap_activate()` or with `pcap_open_live()`. Note
/// that there may be network devices that cannot be opened by the process
/// calling `pcap_findalldevs()`, because, for example, that process does not
/// have sufficient privileges to open them for capturing; if so, those devices
/// will not appear on the list.
///
/// <https://www.tcpdump.org/manpages/pcap_findalldevs.3pcap.html>
pub fn pcap_findalldevs() -> Result<PcapIfT> {
    let mut pcap_if_t: *mut libpcap::pcap_if_t = std::ptr::null_mut();
    let mut errbuf = Errbuf::new();

    let ret = unsafe { libpcap::pcap_findalldevs(&raw mut pcap_if_t, errbuf.as_mut_ptr()) };

    match ret {
        PCAP_SUCCESS => {
            tracing::trace!("pcap_findalldevs() => {pcap_if_t:p}");
            Ok(PcapIfT { pcap_if_t })
        }
        PCAP_ERROR => errbuf.as_error(),
        n => Err(Error::PcapErrorCode(n)),
    }
}

/// free a list of capture devices
///
/// Free a list of network devices produced by `pcap_findalldevs()`.
///
/// <https://www.tcpdump.org/manpages/pcap_findalldevs.3pcap.html>
pub fn pcap_freealldevs(pcap_if_t: PcapIfT) {
    tracing::trace!("pcap_freealldevs({:p})", pcap_if_t.pcap_if_t);
    drop(pcap_if_t);
}

pub(crate) unsafe fn try_interface_from(pcap_if_t: &libpcap::pcap_if_t) -> Result<Interface> {
    tracing::trace!("try_interface_from({pcap_if_t:?})");

    let name: InterfaceName = {
        let name = pcap_if_t.name;
        if name.is_null() {
            return Err(Error::IO(io::Error::new(
                io::ErrorKind::InvalidData,
                "null pointer in pcap_if_t.name",
            )));
        }
        InterfaceName::from_c_str(unsafe { CStr::from_ptr(name) })?
    };

    let description: Option<Box<str>> = {
        let descr = pcap_if_t.description;
        if descr.is_null() {
            None
        } else {
            let s = unsafe { CStr::from_ptr(descr) };
            Some(s.to_str()?.into())
        }
    };

    let addresses = unsafe { AddressIter::new(pcap_if_t.addresses) }.collect();

    let flags = get_interface_flags(pcap_if_t.flags);

    Ok(Interface {
        name,
        description,
        addresses,
        flags,
    })
}

/// # Safety
/// Safe if caller provides properly constructed [libpcap::pcap_addr_t].
pub(crate) unsafe fn try_address_from(pcap_addr_t: &libpcap::pcap_addr_t) -> Option<InterfaceAddress> {
    tracing::trace!("try_address_from({pcap_addr_t:?})");

    let addr = unsafe { from_sockaddr(pcap_addr_t.addr) }?;
    let netmask = unsafe { from_sockaddr(pcap_addr_t.netmask) };
    let broadaddr = unsafe { from_sockaddr(pcap_addr_t.broadaddr) };
    let dstaddr = unsafe { from_sockaddr(pcap_addr_t.dstaddr) };

    Some(InterfaceAddress {
        addr,
        netmask,
        broadaddr,
        dstaddr,
    })
}

fn get_interface_flags(val: u32) -> BTreeSet<InterfaceFlag> {
    tracing::trace!("get_interface_flags({val})");
    let mut flags = BTreeSet::new();
    for flag in &[
        libpcap::PCAP_IF_LOOPBACK,
        libpcap::PCAP_IF_UP,
        libpcap::PCAP_IF_RUNNING,
    ] {
        if (val & flag) > 0 {
            match *flag {
                libpcap::PCAP_IF_LOOPBACK => flags.insert(InterfaceFlag::Loopback),
                libpcap::PCAP_IF_UP => flags.insert(InterfaceFlag::Up),
                libpcap::PCAP_IF_RUNNING => flags.insert(InterfaceFlag::Running),
                _ => panic!("Unsupported InterfaceFlag field: {flag:b}"),
            };
        }
    }
    flags
}

fn status_to_str<'a>(error: libc::c_int) -> Result<&'a str> {
    tracing::trace!("status_to_str({error})");
    let ptr = unsafe { libpcap::pcap_statustostr(error) };
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Ok(cstr.to_str()?)
}

/// Check for `libpcap` error.
fn check_pcap_error(pcap_t: &PcapT, ret: i32) -> Result<()> {
    if tracing::event_enabled!(tracing::Level::TRACE) {
        let status = match ret {
            0 => "ok",
            n => status_to_str(n)?,
        };
        tracing::trace!("check_pcap_error({:p}, {ret}) = {status}", pcap_t.pcap_t);
    }

    match ret {
        PCAP_SUCCESS => Ok(()),
        PCAP_ERROR => Err(get_error(pcap_t)?),
        libpcap::PCAP_ERROR_BREAK => Err(Error::Break),
        libpcap::PCAP_ERROR_NOT_ACTIVATED => Err(Error::NotActivated(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_ACTIVATED => Err(Error::AlreadyActivated(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_NO_SUCH_DEVICE => Err(Error::NoSuchDevice(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_RFMON_NOTSUP => Err(Error::MonitorModeNotSupported(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_NOT_RFMON => Err(Error::OnlySupportedInMonitorMode),
        libpcap::PCAP_ERROR_PERM_DENIED => Err(Error::PermissionDenied(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_IFACE_NOT_UP => Err(Error::InterfaceNotUp(pcap_t.get_interface())),
        libpcap::PCAP_ERROR_CANTSET_TSTAMP_TYPE => {
            Err(Error::TimestampTypeNotSupported(pcap_t.get_interface()))
        }
        libpcap::PCAP_ERROR_PROMISC_PERM_DENIED => {
            Err(Error::PromiscuousPermissionDenied(pcap_t.get_interface()))
        }
        libpcap::PCAP_ERROR_TSTAMP_PRECISION_NOTSUP => Err(Error::TimestampPrecisionNotSupported),
        n if n < 0 => Err(Error::PcapErrorCode(n)),
        _ => Ok(()),
    }
}

/// Polls for given `fd` for `timeout` to become readable returning `true` if
/// `fd` is readable.
///
/// If `timeout` is more than 0 and less than 1 millisecond then it's converted
/// to 1 millisecond.
pub(crate) fn poll_fd_in(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };

    // poll(2):
    //
    //   If timeout is greater than zero, it specifies a maximum interval (in
    //   milliseconds) to wait for any file descriptor to become ready.  If
    //   timeout is zero, then poll() will return without blocking.
    let timeout = match timeout {
        Duration::ZERO => 0,
        t => libc::c_int::try_from(t.as_millis().max(1)).unwrap_or(libc::c_int::MAX),
    };

    let ret = unsafe { libc::poll(&raw mut pfd, 1, timeout) };
    match ret {
        0 => Ok(false),
        -1 => {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => Ok(false),
                _ => Err(err),
            }
        }
        _ if pfd.revents & libc::POLLIN == libc::POLLIN => Ok(true),
        _ if pfd.revents & libc::POLLERR == libc::POLLERR => Err(io::Error::other(
            "An exceptional condition has occurred on the device or socket",
        )),
        _ if pfd.revents & libc::POLLHUP == libc::POLLHUP => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "The device or socket has been disconnected",
        )),
        _ if pfd.revents & libc::POLLNVAL == libc::POLLNVAL => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The file descriptor is not open",
        )),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test for https://github.com/sensorfu/luomu-libpcap/pull/10
    //
    // Alone this is trivial and doesn't do much, but combine it with Clang's
    // LeakSanitizer:
    //
    //   $ RUSTFLAGS="-Z sanitizer=leak" cargo +nightly test
    //
    // and it reproduces issue described in above pull request.
    #[test]
    fn test_pcap_t_drop() {
        let nonexistent0 = "nonexistent0".parse().expect("valid interface name");
        let _pcap_t: PcapT = pcap_create(nonexistent0).expect("pcap_create");
    }

    #[test]
    fn test_pcap_if_t() {
        let _pcap_if_t: PcapIfT = pcap_findalldevs().expect("pcap_findalldevs");
    }

    #[test]
    fn test_if_t_lifetime() {
        let devs = pcap_findalldevs().expect("pcap_findalldevs");
        for dev in &devs {
            assert_ne!(format!("{dev:?}"), "");
        }
    }

    #[test]
    fn test_pcap_dump_fopen_not_activated() {
        let nonexistent0 = "nonexistent0".parse().expect("valid interface name");
        let pcap = crate::Pcap::new(nonexistent0).unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null for writing");
        assert!(pcap_dump_fopen(pcap.pcap_t(), file).is_err());
    }
}
