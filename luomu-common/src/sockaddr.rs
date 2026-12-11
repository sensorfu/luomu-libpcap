#![allow(unsafe_code)]
//! Utilities to handle [libc::sockaddr] and related structs.

use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "macos")]
use std::mem::offset_of;

use crate::Address;

/// Length of MAC address in bytes
const MAC_ADDR_LEN: usize = 6;

/// Reads address information from given socket address pointer.
///
/// Address may contain IP address or Link address, the returned [Address]
/// reflects which one was read. [None] is returned if no address was available,
/// or it could not be read.
///
/// # Safety
/// Properly constructed [libc::sockaddr] provided by either operating system or
/// libpcap.
pub unsafe fn from_sockaddr(ifa_addr: *const libc::sockaddr) -> Option<Address> {
    if ifa_addr.is_null() {
        return None;
    }

    let family = i32::from(unsafe { (*ifa_addr).sa_family });

    #[cfg(target_os = "macos")]
    let sa_len = usize::from(unsafe { (*ifa_addr).sa_len });

    match family {
        #[cfg(target_os = "linux")]
        libc::AF_INET => {
            let a: libc::sockaddr_in = unsafe { *(ifa_addr.cast()) };
            Some(Address::from(Ipv4Addr::from_octets(
                a.sin_addr.s_addr.to_ne_bytes(),
            )))
        }

        #[cfg(target_os = "linux")]
        libc::AF_INET6 => {
            let a: libc::sockaddr_in6 = unsafe { *(ifa_addr.cast()) };
            Some(Address::from(Ipv6Addr::from_octets(a.sin6_addr.s6_addr)))
        }

        #[cfg(target_os = "macos")]
        libc::AF_INET => {
            // macOS might truncate the sockaddr it gives us. So we keep
            // ifa_addr as sockaddr, but read it like it's sockaddr_in:
            //
            //   pub struct sockaddr_in {
            //       pub sin_len: u8,
            //       pub sin_family: u8,
            //       pub sin_port: u16,
            //       pub sin_addr: u32,
            //       pub sin_zero: [c_char; 8],
            //   }
            //
            // We want to read the partial bytes from sin_addr, the length is
            // dictated by sa_len.
            const ADDR_LEN: usize = 4;
            let sa_bytes: &[u8] = unsafe { std::slice::from_raw_parts(ifa_addr.cast(), sa_len) };
            let offset = offset_of!(libc::sockaddr_in, sin_addr);
            let addr_bytes = sa_bytes.get(offset..).unwrap_or_default();
            let n = addr_bytes.len().min(ADDR_LEN);
            let mut octets = [0u8; ADDR_LEN];
            octets[..n].copy_from_slice(&addr_bytes[..n]);
            Some(Address::from(Ipv4Addr::from_octets(octets)))
        }

        #[cfg(target_os = "macos")]
        libc::AF_INET6 => {
            // See macOS' AF_INET for description what we have to deal with here.
            //
            //  pub struct sockaddr_in6 {
            //      pub sin6_len: u8,
            //      pub sin6_family: u8,
            //      pub sin6_port: u16,
            //      pub sin6_flowinfo: u32,
            //      pub sin6_addr: [u8; 16],
            //      pub sin6_scope_id: u32,
            //  }
            const ADDR_LEN: usize = 16;
            let sa_bytes: &[u8] = unsafe { std::slice::from_raw_parts(ifa_addr.cast(), sa_len) };
            let offset = offset_of!(libc::sockaddr_in6, sin6_addr);
            let addr_bytes = sa_bytes.get(offset..).unwrap_or_default();
            let n = addr_bytes.len().min(ADDR_LEN);
            let mut octets = [0u8; ADDR_LEN];
            octets[..n].copy_from_slice(&addr_bytes[..n]);
            Some(Address::from(Ipv6Addr::from_octets(octets)))
        }

        #[cfg(target_os = "macos")]
        libc::AF_LINK => {
            // pub struct sockaddr_dl {
            //     pub sdl_len: u8,
            //     pub sdl_family: u8,
            //     pub sdl_index: u16,
            //     pub sdl_type: u8,
            //     pub sdl_nlen: u8, // len of name
            //     pub sdl_alen: u8, // len of address
            //     pub sdl_slen: u8,
            //     pub sdl_data: [i8; 12],
            // }
            let sa_bytes: &[u8] = unsafe { std::slice::from_raw_parts(ifa_addr.cast(), sa_len) };
            let nlen = sa_bytes
                .get(offset_of!(libc::sockaddr_dl, sdl_nlen))
                .map(|i| usize::from(*i))?;
            let alen = sa_bytes
                .get(offset_of!(libc::sockaddr_dl, sdl_alen))
                .map(|i| usize::from(*i))?;
            if alen != MAC_ADDR_LEN {
                return None;
            }
            let start = offset_of!(libc::sockaddr_dl, sdl_data) + nlen;
            let mac: [u8; MAC_ADDR_LEN] = *sa_bytes
                .get(start..start + MAC_ADDR_LEN)
                .and_then(|a| a.as_array())?;
            Some(Address::from(mac))
        }

        #[cfg(target_os = "linux")]
        libc::AF_PACKET => {
            // Mac address of the interface
            let a: libc::sockaddr_ll = unsafe { *(ifa_addr.cast::<libc::sockaddr_ll>()) };
            let a_len = usize::from(a.sll_halen);
            // We only support MAC addresses for now.
            if a_len != MAC_ADDR_LEN {
                return None;
            }
            let mut address = [0u8; MAC_ADDR_LEN];
            address[..MAC_ADDR_LEN].copy_from_slice(&a.sll_addr[..MAC_ADDR_LEN]);
            Some(Address::from(address))
        }

        _ => None,
    }
}
