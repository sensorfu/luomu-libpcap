use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Duration;

use luomu_libpcap::PcapFilter;

pub fn htons(val: u16) -> u16 {
    val.to_be()
}

pub struct OptValue<T> {
    pub val: T,
}

impl<T> OptValue<T> {
    fn ptr(&self) -> *const libc::c_void {
        (&raw const self.val).cast::<libc::c_void>()
    }

    fn mut_ptr(&mut self) -> *mut libc::c_void {
        (&raw mut self.val).cast::<libc::c_void>()
    }

    #[allow(clippy::unused_self)]
    fn optlen(&self) -> libc::socklen_t {
        libc::socklen_t::try_from(mem::size_of::<T>()).unwrap_or(libc::socklen_t::MAX)
    }
}

pub enum Option<T> {
    PacketVersion(OptValue<T>),
    PacketRxRing(OptValue<T>),
    PacketAddMembership(OptValue<T>),
    PacketStatistics(OptValue<T>),
    PacketFanout(OptValue<T>),
    SocketAttachFilter(OptValue<T>),
    SocketDetachFilter(OptValue<T>),
    SocketError(OptValue<T>),
}

impl<T> Option<T> {
    fn level(&self) -> libc::c_int {
        match self {
            Option::SocketAttachFilter(_) | Option::SocketDetachFilter(_) | Option::SocketError(_) => {
                libc::SOL_SOCKET
            }
            _ => libc::SOL_PACKET,
        }
    }

    fn name(&self) -> libc::c_int {
        match self {
            Option::PacketVersion(_) => libc::PACKET_VERSION,
            Option::PacketRxRing(_) => libc::PACKET_RX_RING,
            Option::PacketAddMembership(_) => libc::PACKET_ADD_MEMBERSHIP,
            Option::PacketStatistics(_) => libc::PACKET_STATISTICS,
            Option::PacketFanout(_) => libc::PACKET_FANOUT,
            Option::SocketAttachFilter(_) => libc::SO_ATTACH_FILTER,
            Option::SocketDetachFilter(_) => libc::SO_DETACH_FILTER,
            Option::SocketError(_) => libc::SO_ERROR,
        }
    }

    fn val(&self) -> &OptValue<T> {
        match self {
            Option::PacketAddMembership(v)
            | Option::PacketFanout(v)
            | Option::PacketRxRing(v)
            | Option::PacketStatistics(v)
            | Option::PacketVersion(v)
            | Option::SocketAttachFilter(v)
            | Option::SocketDetachFilter(v)
            | Option::SocketError(v) => v,
        }
    }

    fn mut_val(&mut self) -> &mut OptValue<T> {
        match self {
            Option::PacketAddMembership(v)
            | Option::PacketFanout(v)
            | Option::PacketRxRing(v)
            | Option::PacketStatistics(v)
            | Option::PacketVersion(v)
            | Option::SocketAttachFilter(v)
            | Option::SocketDetachFilter(v)
            | Option::SocketError(v) => v,
        }
    }
}
/// Error returned by [`Fd::poll()`] in case operation fails.
#[derive(Debug)]
pub enum PollError {
    /// Operation timed out
    Timeout,
    /// I/O error occurred while polling
    IoError(io::Error),
}

/// Status of the network interface
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InterfaceStatus {
    /// Interface is available and up
    Up,
    /// Interface exists, but is down
    /// we need to check if it still exists on timeouts.
    Down,
    /// Interface no longer exists
    Removed,
}

/// Socket file descriptor, represents open `AF_PACKET` socket. Socket is
/// closed on drop.
pub struct Fd {
    /// The actual file descriptor for the socket.
    inner: OwnedFd,
}

impl Fd {
    /// Creates new AF_PACKET socket and returns open file descriptor to it or
    /// returns error if the socket could not be created.
    ///
    /// Once created, the socket does not yet capture any traffic. Call
    /// [`Self::bind`] with proper `sll_protocol` to start capturing.
    pub fn create() -> Result<Fd, io::Error> {
        // SAFETY: we control all parameters, no pointers, thus safe to call.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            tracing::warn!("Unable to create socket");
            return Err(io::Error::last_os_error());
        }
        tracing::trace!("Created socket with fd={fd}");
        // SAFETY: we just opened the socket, can not be owned anywhere else
        Ok(Self {
            inner: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Sets socket option `opt` to this socket.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if socket option could not be set.
    pub fn setopt<T>(&self, opt: &Option<T>) -> Result<(), io::Error> {
        tracing::trace!(
            "option value ptr={:?} oplen={}",
            opt.val().ptr(),
            opt.val().optlen()
        );
        // SAFETY: option value pointer lives for the duration of this call
        // and length matches the value length
        let ret = unsafe {
            libc::setsockopt(
                self.inner.as_raw_fd(),
                opt.level(),
                opt.name(),
                opt.val().ptr(),
                opt.val().optlen(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    /// Returns value of socket option `opt`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if socket option value could not be read.
    pub fn getopt<T: Copy>(&self, mut opt: Option<T>) -> Result<T, io::Error> {
        let mut l = opt.val().optlen();

        // SAFETY: value pointer points to valid memory area of l bytes,
        // pointer is valid for the duration of this call.
        let ret = unsafe {
            libc::getsockopt(
                self.inner.as_raw_fd(),
                opt.level(),
                opt.name(),
                opt.mut_val().mut_ptr(),
                (&raw mut l).cast::<u32>(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(opt.val().val)
    }

    /// Binds socket to `sll`
    ///
    /// # Errors
    ///
    /// Returns error if `sll` is invalid and socket can not be bound
    pub fn bind(&self, sll: &libc::sockaddr_ll) -> Result<(), io::Error> {
        let address_len = u32::try_from(mem::size_of::<libc::sockaddr_ll>())
            .map_err(|_| io::Error::other("sockaddr_ll is of unexpected length"))?;

        // SAFETY: sll is valid sockaddr and we calculated its length
        let ret = unsafe {
            libc::bind(
                self.inner.as_raw_fd(),
                (std::ptr::from_ref(sll).cast::<libc::c_void>()).cast::<libc::sockaddr>(),
                address_len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Calls `ioctl()` with `request` and gives `ifreq` as parameter for the
    /// call.
    ///
    /// # Safety
    ///
    /// `ifreq` needs to be well-formed and it should not be changed during
    /// this call. `request` must be one that expects `ifreq` as parameter.
    unsafe fn do_ifreq_ioctl(
        &self,
        request: libc::c_ulong,
        ifreq: &mut libc::ifreq,
    ) -> Result<(), io::Error> {
        // at least on musl, the request constans are `c_ulong` while the
        // libc::Ioctl is i32. This makes this compile on all archs.
        let req = libc::Ioctl::try_from(request)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid request value"))?;

        // SAFETY: socket is valid, we have mutable reference to ifreq, it
        // can not change during the call. Caller is responsible for the
        // request to take ifreq
        let ret = unsafe {
            libc::ioctl(
                self.inner.as_raw_fd(),
                req,
                std::ptr::from_mut(ifreq).cast::<libc::c_void>(),
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Returns status for interface with index `ifindex`.
    ///
    /// Checks if interface exists, and if it is up. Returned status reflects
    /// the interface state.
    ///
    /// # Errors
    ///
    /// [io::Error] is returned if interface status could not be checked.
    pub(crate) fn interface_status(&self, ifindex: libc::c_int) -> Result<InterfaceStatus, io::Error> {
        // SAFETY: all-zeroes is valid value for this type
        let mut ifreq: libc::ifreq = unsafe { mem::zeroed() };
        ifreq.ifr_ifru.ifru_ifindex = ifindex;

        // SAFETY: ifreq is properly set up, we own it and it can not be
        // changed during this call.
        if let Err(err) = unsafe { self.do_ifreq_ioctl(libc::SIOCGIFNAME, &mut ifreq) } {
            if let Some(libc::ENODEV) = err.raw_os_error() {
                // device does not exist anymore
                return Ok(InterfaceStatus::Removed);
            }
            return Err(err);
        }

        // interface exists and we have its name. Check its status
        //
        // Note that there exists a small window for a race. If the interface
        // we have checked the status for has been removed and a new one with
        // the same name has been created, we check the status of invalid
        // device.
        //
        // If the original device has been removed, we will get ENODEV from
        // SIOCGIFNAME next time.
        //
        // SAFETY: ifreq is properly set up, we own it and it can not be
        // changed during this call.
        if let Err(err) = unsafe { self.do_ifreq_ioctl(libc::SIOCGIFFLAGS, &mut ifreq) } {
            if let Some(libc::ENODEV) = err.raw_os_error() {
                // interface has been removed.
                return Ok(InterfaceStatus::Removed);
            }
            return Err(err);
        }

        // SAFETY: kernel has filled the struct and we have asked it to provide
        // interface flags
        let flags = unsafe { ifreq.ifr_ifru.ifru_flags };
        if libc::c_int::from(flags) & libc::IFF_UP != 0 {
            Ok(InterfaceStatus::Up)
        } else {
            Ok(InterfaceStatus::Down)
        }
    }

    /// Converts any error events in `revents` returned by `poll()`. The
    /// caller should handle the `POLLIN` case.
    ///
    /// Returns appropriate [`PollError`] for the error.
    fn error_from_poll_events(&self, revents: i16) -> PollError {
        debug_assert!(revents & libc::POLLIN == 0, "POLLIN should have been handled");
        let _span = tracing::info_span!("poll_error", fd = self.inner.as_raw_fd(), revents).entered();
        if revents & libc::POLLERR != 0 {
            tracing::info!("poll() error");
            // pending error is set on socket, read it.
            // Note that this also clears the error status and next
            // call will not necessarily return error
            let errno = match self.getopt(Option::SocketError(OptValue {
                val: 0 as libc::c_int,
            })) {
                Ok(errno) => errno,
                Err(err) => {
                    tracing::warn!(?err, "can not read SO_ERROR");
                    return PollError::IoError(err);
                }
            };
            if errno == 0 {
                // no error on socket
                tracing::info!(?errno, "POLLERR, but socket returned no error");
                PollError::IoError(io::Error::other("POLLERR but no error set on socket"))
            } else {
                let ioerr = io::Error::from_raw_os_error(errno);
                tracing::info!(?ioerr, "socket I/O error");
                PollError::IoError(ioerr)
            }
        } else if revents & libc::POLLHUP != 0 {
            // This really should not happen, there is no
            // remote end to close
            tracing::warn!("POLLHUP from socket");
            PollError::IoError(io::Error::other("unexpected hangup from socket"))
        } else if revents & libc::POLLNVAL != 0 {
            // we should never be here if the socket is closed
            tracing::warn!("polling on a closed socket");
            PollError::IoError(io::Error::other("socket unexpectedly closed"))
        } else {
            tracing::warn!("poll() returned no events");
            PollError::IoError(io::Error::other("no return events from poll()"))
        }
    }

    /// Polls this socket for availability of data returning `Ok(())` if
    /// there is data available and `Err(PollError::Timeout)` if no data was
    /// available within timeout.
    ///
    /// `Err(PollError::Timeout)` is also returned if signal interrupts the
    /// wait. Timeout longer than `i32::MAX` milliseconds will be treated as
    /// infinity.
    ///
    /// # Errors
    ///
    /// On timeout [`PollError::Timeout`] is returned, [`PollError::IoError`]
    /// if polling failed.
    pub fn poll(&self, timeout: Duration) -> Result<(), PollError> {
        let mut pfd = libc::pollfd {
            fd: self.inner.as_raw_fd(),
            events: libc::POLLIN | libc::POLLERR,
            revents: 0,
        };

        // treat large enough timeout values as "wait infinitely"
        let timeout = i32::try_from(timeout.as_millis()).unwrap_or(-1);
        // SAFETY: we have created the pfd, it contains our fd
        let ret = unsafe { libc::poll(&raw mut pfd, 1, timeout) };
        match ret {
            0 => Err(PollError::Timeout),
            -1 => {
                let ioerr = io::Error::last_os_error();
                if ioerr.kind() == io::ErrorKind::Interrupted {
                    // operation was interrupted, report this as timeout
                    // the user can restart the poll() and continue
                    Err(PollError::Timeout)
                } else {
                    tracing::info!(?ioerr, "Error in poll()");
                    Err(PollError::IoError(ioerr))
                }
            }
            _ => {
                // First, check if there is any data available. We can handle
                // any errors on next call as they are not going away
                if pfd.revents & libc::POLLIN != 0 {
                    Ok(())
                } else {
                    Err(self.error_from_poll_events(pfd.revents))
                }
            }
        }
    }

    /// Attaches BPF filter `filt` to this socket.
    ///
    /// # Errors
    ///
    /// Return [`io::Error`] if filter could not be attached to this
    /// socket or filter is invalid.
    pub fn set_filter(&self, filt: &PcapFilter) -> Result<(), io::Error> {
        let len = crate::usize_from_u32(filt.get_raw_filter_len());
        let ptr = filt.get_raw_filter().cast::<libc::sock_filter>().cast_mut();
        if len == 0 || ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to set filter with zero instructions",
            ));
        }
        // SAFETY: ptr is not NULL, the pointer comes from libpcap and its
        // layout matches the sock_filter, libpcap does the same cast when
        // it attaches the program. Length of array comes from libpcap and
        // we have borroed the filt for the duration of this call.
        let raw = unsafe { std::slice::from_raw_parts(ptr, len) };
        self.set_raw_filter(raw)
    }

    /// Attaches raw BPF filter `filter` to this socket
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if filter could not be attached to this socket
    /// or if filter is invalid
    pub fn set_raw_filter(&self, filter: &[libc::sock_filter]) -> Result<(), io::Error> {
        let len = u16::try_from(filter.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filter program too long"))?;
        let prog = libc::sock_fprog {
            len,
            // attaching filter, the kernel only reads this, does not
            // change. The struct wants mut pointer.
            filter: filter.as_ptr().cast_mut(),
        };

        self.setopt(&Option::SocketAttachFilter(OptValue { val: prog }))
    }

    /// Detaches BPF program attached to the socket.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if filter could not be detached
    pub fn detach_filter(&self) -> Result<(), io::Error> {
        // dummy value for the socket option. Needs to be at least 4 bytes
        // because kernel expects that even if it ignores the value.
        let dummy: libc::c_int = 0;
        self.setopt(&Option::SocketDetachFilter(OptValue { val: dummy }))
    }
}

impl AsFd for Fd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        tracing::trace!(fd = self.inner.as_raw_fd(), "closing socket");
    }
}
