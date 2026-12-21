use std::error;
use std::fmt;
use std::io;

use crate::{InterfaceName, InvalidInterfaceName};

/// Errors produced by luomu-libpcap.
#[derive(Debug)]
pub enum Error {
    /// Loop terminated by pcap_breakloop (PCAP_ERROR_BREAK).
    Break,
    /// The capture needs to be activated (PCAP_ERROR_NOT_ACTIVATED).
    NotActivated(Option<InterfaceName>),
    /// Capture handle already activated (PCAP_ERROR_ACTIVATED).
    AlreadyActivated(Option<InterfaceName>),
    /// The capture source specified when the handle was created doesn't exist
    /// (PCAP_ERROR_NO_SUCH_DEVICE).
    NoSuchDevice(Option<InterfaceName>),
    /// Monitor mode was specified but the capture source doesn't support
    /// monitor mode (PCAP_ERROR_RFMON_NOTSUP).
    MonitorModeNotSupported(Option<InterfaceName>),
    /// The operation is supported only in monitor mode (PCAP_ERROR_NOT_RFMON).
    OnlySupportedInMonitorMode,
    /// The process doesn't have permission to open the capture source
    /// (PCAP_ERROR_PERM_DENIED).
    PermissionDenied(Option<InterfaceName>),
    /// The capture source device is not up (PCAP_ERROR_IFACE_NOT_UP).
    InterfaceNotUp(Option<InterfaceName>),
    /// This device doesn't support setting the time stamp type
    /// (PCAP_ERROR_CANTSET_TSTAMP_TYPE).
    TimestampTypeNotSupported(Option<InterfaceName>),
    /// The process has permission to open the capture source but doesn't have
    /// permission to put it into promiscuous mode
    /// (PCAP_ERROR_PROMISC_PERM_DENIED).
    PromiscuousPermissionDenied(Option<InterfaceName>),
    /// The requested time stamp precision is not supported
    /// (PCAP_ERROR_TSTAMP_PRECISION_NOTSUP).
    TimestampPrecisionNotSupported,

    /// Error from `libpcap`
    PcapError(Box<str>),
    /// Warning from `libpcap`
    PcapWarning(Box<str>),
    /// Unknown error code from `libpcap`.
    PcapErrorCode(i32),

    /// Timeout happened (maybe during live capture)
    Timeout,
    /// Error from Rust <-> C String conversion
    CStringError(CStringError),
    /// IO error
    IO(io::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub enum CStringError {
    Utf8(std::str::Utf8Error),
    Nul(std::ffi::NulError),
    FromBytesWithNul(std::ffi::FromBytesWithNulError),
}

impl error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Break => write!(
                f,
                "libpcap: Loop terminated by pcap_breakloop (PCAP_ERROR_BREAK)."
            ),
            Error::NotActivated(interface) => {
                write!(
                    f,
                    "libpcap: Capture handle for interface {} needs to be activated (PCAP_ERROR_NOT_ACTIVATED).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::AlreadyActivated(interface) => {
                write!(
                    f,
                    "libpcap: Capture handle for interface {} is already activated (PCAP_ERROR_ACTIVATED).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::NoSuchDevice(interface) => {
                write!(
                    f,
                    "libpcap: Capture interface {} doesn't exist (PCAP_ERROR_NO_SUCH_DEVICE).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::MonitorModeNotSupported(interface) => {
                write!(
                    f,
                    "libpcap: Capture interface {} doesn't support monitor mode (PCAP_ERROR_RFMON_NOTSUP).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::OnlySupportedInMonitorMode => {
                f.write_str("libpcap: Operation is supported only in monitor mode (PCAP_ERROR_NOT_RFMON).")
            }
            Error::PermissionDenied(interface) => {
                write!(
                    f,
                    "libpcap: Process doesn't have permission to open the capture interface {} (PCAP_ERROR_PERM_DENIED).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::InterfaceNotUp(interface) => {
                write!(
                    f,
                    "libpcap: Capture interface {} is not up (PCAP_ERROR_IFACE_NOT_UP).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::TimestampTypeNotSupported(interface) => {
                write!(
                    f,
                    "libpcap: Capture interface {} doesn't support setting the time stamp type (PCAP_ERROR_CANTSET_TSTAMP_TYPE).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::PromiscuousPermissionDenied(interface) => {
                write!(
                    f,
                    "libpcap: Process has permission to open the capture interface {} but doesn't have permission to put it into promiscuous mode (PCAP_ERROR_PROMISC_PERM_DENIED).",
                    name_or_unknown(interface.as_ref())
                )
            }
            Error::TimestampPrecisionNotSupported => f.write_str(
                "libpcap: Time stamp precision is not supported (PCAP_ERROR_TSTAMP_PRECISION_NOTSUP).",
            ),
            Error::PcapError(err) => write!(f, "libpcap error: {err}"),
            Error::PcapWarning(warn) => write!(f, "libpcap warning: {warn}"),
            Error::PcapErrorCode(code) => write!(f, "libpcap unknown error code: {code}"),

            Error::Timeout => write!(f, "timeout"),
            Error::CStringError(CStringError::FromBytesWithNul(err)) => err.fmt(f),
            Error::CStringError(CStringError::Nul(err)) => err.fmt(f),
            Error::CStringError(CStringError::Utf8(err)) => err.fmt(f),
            Error::IO(err) => err.fmt(f),
        }
    }
}

impl From<std::str::Utf8Error> for Error {
    fn from(err: std::str::Utf8Error) -> Self {
        Error::CStringError(CStringError::Utf8(err))
    }
}

impl From<std::ffi::NulError> for Error {
    fn from(err: std::ffi::NulError) -> Self {
        Error::CStringError(CStringError::Nul(err))
    }
}

impl From<std::ffi::FromBytesWithNulError> for Error {
    fn from(err: std::ffi::FromBytesWithNulError) -> Self {
        Error::CStringError(CStringError::FromBytesWithNul(err))
    }
}

impl From<InvalidInterfaceName> for Error {
    fn from(err: InvalidInterfaceName) -> Self {
        Error::IO(io::Error::from(err))
    }
}

impl From<Error> for io::Error {
    fn from(err: Error) -> io::Error {
        match err {
            Error::NoSuchDevice(interface) => io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", name_or_unknown(interface.as_ref())),
            ),
            Error::MonitorModeNotSupported(interface) => io::Error::other(format!(
                "interface {} doesn't support monitor mode",
                name_or_unknown(interface.as_ref())
            )),
            Error::PermissionDenied(interface) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "could not open {}, permission denied",
                    name_or_unknown(interface.as_ref())
                ),
            ),
            Error::InterfaceNotUp(interface) => io::Error::other(format!(
                "could not open {}, interface not up",
                name_or_unknown(interface.as_ref())
            )),
            Error::PromiscuousPermissionDenied(interface) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "could not set interface {} to promiscuous mode, permission denied",
                    name_or_unknown(interface.as_ref())
                ),
            ),
            err => io::Error::other(err.to_string()),
        }
    }
}

fn name_or_unknown(ifname: Option<&InterfaceName>) -> &str {
    ifname.map_or("<unknown>", InterfaceName::as_str)
}
