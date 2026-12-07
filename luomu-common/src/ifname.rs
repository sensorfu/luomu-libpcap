use std::ffi::CStr;
use std::ops::Deref;
use std::str::FromStr;
use std::{fmt, io};

/// A stack allocated interface name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceName {
    name: [u8; libc::IF_NAMESIZE],
    len: u8,
}

impl InterfaceName {
    /// Returns interface name.
    #[allow(clippy::missing_panics_doc)]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.name[..self.len()]).expect("built from &str")
    }

    /// Returns interface name as nul terminated string.
    #[allow(clippy::missing_panics_doc)]
    pub fn as_c_str(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.name).expect("valid nul terminated interface name")
    }

    /// Reads name from nul terminated string.
    pub fn from_c_str(input: &CStr) -> Result<Self, InvalidInterfaceName> {
        input
            .to_str()
            .map_err(|_| InvalidInterfaceName)
            .and_then(Self::from_str)
    }

    fn len(&self) -> usize {
        usize::from(self.len)
    }
}

impl AsRef<str> for InterfaceName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for InterfaceName {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Debug for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterfaceName")
            .field("name", &self.as_str())
            .finish()
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InterfaceName {
    type Err = InvalidInterfaceName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        let len = u8::try_from(bytes.len()).map_err(|_| InvalidInterfaceName)?;

        if bytes.is_empty() || bytes.len() >= libc::IF_NAMESIZE || bytes.contains(&0) {
            return Err(InvalidInterfaceName);
        }

        let mut name = [0; libc::IF_NAMESIZE];
        name[..bytes.len()].copy_from_slice(bytes);

        Ok(Self { name, len })
    }
}

/// Invalid interface name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidInterfaceName;

impl std::error::Error for InvalidInterfaceName {}

impl fmt::Display for InvalidInterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid interface name")
    }
}

impl From<InvalidInterfaceName> for io::Error {
    fn from(_: InvalidInterfaceName) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, "invalid interface name")
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use crate::InterfaceName;

    #[test]
    fn test_valid_interface_name() {
        const NAME: &str = "eth0";
        let ifname: InterfaceName = NAME.parse().expect("valid interface name to parse");
        assert_eq!(NAME, ifname.as_str());
    }

    #[test]
    fn test_valid_interface_name_as_c_str() {
        let ifname: InterfaceName = "eth0".parse().expect("valid interface name to parse");
        assert_eq!(c"eth0", ifname.as_c_str());
    }

    #[test]
    fn test_invalid_interface_name() {
        const INVALID_NAMES: &[&[u8]] = &[b"", b"\0", b"eth0\0eth1", &[b'a'; libc::IF_NAMESIZE]];

        for buf in INVALID_NAMES {
            let name = std::str::from_utf8(buf).expect("valid UTF-8");
            assert!(InterfaceName::from_str(name).is_err());
        }
    }
}
