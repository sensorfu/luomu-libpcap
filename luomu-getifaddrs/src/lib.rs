#![doc = include_str!("../README.md")]
#![cfg(unix)]
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fmt::Debug;
use std::io;
use std::mem::{DropGuard, MaybeUninit};
use std::net::IpAddr;

use luomu_common::sockaddr::from_sockaddr;
use luomu_common::{Address, MacAddr};

pub use luomu_common::{InterfaceName, InvalidInterfaceName};

mod flags;
pub use flags::Flags;

mod stats;
pub use stats::IfStats;
use stats::LinkStats;

/// Returns a list describing the network interfaces of the local system.
pub fn getifaddrs() -> io::Result<IfAddrs> {
    let mut base_ptr = MaybeUninit::uninit();

    let ret = unsafe { libc::getifaddrs(base_ptr.as_mut_ptr()) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // NOTICE: Do not add code here between getifaddrs() and DropGuard::new() calls.
    let base_ptr = DropGuard::new(unsafe { base_ptr.assume_init() }, |ptr| unsafe {
        libc::freeifaddrs(ptr);
    });

    let mut next_ptr = *base_ptr;
    let mut ifaddrs = Vec::new();

    while let Some(ifa) = unsafe { next_ptr.as_ref() } {
        next_ptr = ifa.ifa_next;
        if let Some(if_addr) = unsafe { read_ifa(ifa) } {
            ifaddrs.push(if_addr);
        }
    }

    Ok(IfAddrs(ifaddrs))
}

unsafe fn read_ifa(ifa: &libc::ifaddrs) -> Option<IfAddr> {
    if ifa.ifa_name.is_null() {
        return None;
    }
    let c_name = unsafe { CStr::from_ptr(ifa.ifa_name) };
    let name = InterfaceName::from_c_str(c_name).ok()?;

    let addr = unsafe { from_sockaddr(ifa.ifa_addr) };
    let netmask = unsafe { from_sockaddr(ifa.ifa_netmask) }.and_then(|addr| addr.as_ip());

    cfg_if::cfg_if! {
        if #[cfg(target_os = "macos")] {
            let dstaddr = unsafe { from_sockaddr(ifa.ifa_dstaddr) }.and_then(|addr| addr.as_ip());
        } else if #[cfg(target_os = "linux")] {
            let dstaddr = unsafe { from_sockaddr(ifa.ifa_ifu) }.and_then(|addr| addr.as_ip());
        }
    }

    let flags: Flags = Flags::from_bits_truncate(ifa.ifa_flags.cast_signed());

    let data: Option<LinkStats> = {
        let mut ret = None;

        #[cfg(target_os = "linux")]
        if !ifa.ifa_data.is_null() {
            ret = Some(unsafe { ifa.ifa_data.cast::<LinkStats>().read_unaligned() });
        }

        #[cfg(target_os = "macos")]
        if !ifa.ifa_data.is_null() && !ifa.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });

            if family == libc::AF_LINK {
                ret = Some(unsafe { ifa.ifa_data.cast::<LinkStats>().read_unaligned() });
            }
        }

        ret
    };

    Some(IfAddr {
        name,
        addr,
        netmask,
        dstaddr,
        flags,
        data,
    })
}

/// A list of interface addresses from `getifaddrs()` call.
pub struct IfAddrs(Vec<IfAddr>);

impl IfAddrs {
    /// Iterate over all interfaces.
    pub fn iter(&self) -> impl Iterator<Item = IfAddr> {
        self.0.iter().copied()
    }

    /// Returns all IP addresses of network interface with given name.
    ///
    /// Returned [Iterator] yields no values if interface with given name
    /// does not exist.
    pub fn ip_addresses(&self, interface: &str) -> impl Iterator<Item = IpAddr> {
        self.iter_interface(interface)
            .filter_map(|ifa| ifa.addr.and_then(|a| a.as_ip()))
    }

    /// Returns MAC address of interface with given name
    ///
    /// Returns [None] if no interface with given name does not exist
    pub fn mac_address(&self, interface: &str) -> Option<MacAddr> {
        // there should be only one MAC address for interface thus it is
        // ok to return the first mac address we get for given interface
        self.iter_interface(interface)
            .find_map(|ifa| ifa.addr.and_then(|a| a.as_mac()))
    }

    /// Returns statistics for interface with given name
    ///
    /// Returns [None] if no interface with given name does not exist
    pub fn if_stats(&self, interface: &str) -> Option<impl IfStats + Copy + Debug> {
        self.iter_interface(interface).find_map(|ifa| ifa.data)
    }

    fn iter_interface(&self, interface: &str) -> impl Iterator<Item = IfAddr> {
        self.iter().filter(move |ifa| ifa.name.as_str() == interface)
    }
}

impl IntoIterator for IfAddrs {
    type Item = IfAddr;
    type IntoIter = std::vec::IntoIter<Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Information about network interface.
#[derive(Clone, Copy, Debug, Hash)]
pub struct IfAddr {
    name: InterfaceName,
    addr: Option<Address>,
    netmask: Option<IpAddr>,
    dstaddr: Option<IpAddr>,
    flags: Flags,
    data: Option<LinkStats>,
}

impl IfAddr {
    /// Interface name
    pub fn name(&self) -> InterfaceName {
        self.name
    }

    /// Interface flags
    pub const fn flags(&self) -> Flags {
        self.flags
    }

    /// Interface address
    pub fn addr(&self) -> Option<Address> {
        self.addr
    }

    /// Interface netmask
    pub fn netmask(&self) -> Option<IpAddr> {
        self.netmask
    }

    /// Destination address
    ///
    /// In Linux this can be the broadcast address. Check Flags::POINTOPOINT if
    /// `dstaddr` points to other end of point-to-point link.
    pub fn dstaddr(&self) -> Option<IpAddr> {
        self.dstaddr
    }

    /// Returns link statistics data, if available.
    pub fn data(&self) -> Option<impl IfStats + Copy + Debug> {
        self.data
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use crate::{IfAddr, getifaddrs};

    #[test]
    fn test_getifaddrs() -> io::Result<()> {
        let _ifaddrs = getifaddrs()?;
        Ok(())
    }

    #[test]
    fn test_getifaddrs_iterator() -> io::Result<()> {
        let ifaddrs = getifaddrs()?;
        for ifaddr in ifaddrs {
            let _addrs = ifaddr.addr();
        }
        Ok(())
    }

    #[test]
    fn test_ifaddrs_collect() {
        let ifaddrs = getifaddrs().unwrap();
        let ifaddrs: Vec<IfAddr> = ifaddrs.iter().collect();
        if let Some(first) = ifaddrs.first() {
            first.name();
        }
    }
}
