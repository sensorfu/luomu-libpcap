use std::borrow::Borrow;
use std::ffi::CStr;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::str::FromStr;
use std::{fmt, io};

#[cfg(feature = "serde")]
use serde_core::{self as serde, Deserialize, Deserializer, Serialize};

#[cfg(not(windows))]
const IF_NAMESIZE: usize = libc::IF_NAMESIZE;

// Ref.
//  * <https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-if_indextoname>
//  * <https://github.com/microsoft/windows-rs/blob/5abd961240e9125e1c1fdfae63e3afeffbb3b386/metadata/win32/netioapi.rdl#L288>
#[cfg(windows)]
const IF_NAMESIZE: usize = 256;

/// An array backed interface name.
///
/// The name must be valid UTF-8, 1 to `IF_NAMESIZE` - 1 bytes long (15 on Linux
/// and macOS, 255 on Windows), and contain no NUL bytes. Nothing else is
/// checked: the operating system may accept fewer names, or names this type
/// can't hold.
///
/// [InterfaceName] can be looked up by `&str` in `HashMap`, BTreeMap, etc.
///
/// ```rust
/// use luomu_common::InterfaceName;
/// let ifname: InterfaceName = "en0".parse().expect("valid interface name");
/// assert_eq!(ifname.as_str(), "en0");
/// ```
#[derive(Clone, Copy, Eq)]
pub struct InterfaceName {
    name: [u8; IF_NAMESIZE],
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
        write!(f, "InterfaceName({:?})", self.as_str())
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

        if bytes.is_empty() || bytes.len() >= IF_NAMESIZE || bytes.contains(&0) {
            return Err(InvalidInterfaceName);
        }

        let mut name = [0; IF_NAMESIZE];
        name[..bytes.len()].copy_from_slice(bytes);

        Ok(Self { name, len })
    }
}

impl PartialEq for InterfaceName {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<&str> for InterfaceName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<InterfaceName> for &str {
    fn eq(&self, other: &InterfaceName) -> bool {
        *self == other.as_str()
    }
}

impl Ord for InterfaceName {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for InterfaceName {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Borrow<str> for InterfaceName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl Hash for InterfaceName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

#[cfg(feature = "serde")]
impl Serialize for InterfaceName {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for InterfaceName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use std::borrow::Cow;
        let s: Cow<'de, str> = serde::de::Deserialize::deserialize(deserializer)?;
        let ifname: InterfaceName = s.parse().map_err(serde::de::Error::custom)?;
        Ok(ifname)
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
        io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    use std::str::FromStr as _;

    use super::IF_NAMESIZE;
    use crate::InterfaceName;

    const NAMES: &[&str] = &["1", "lo", "eth0", "r2-d2", "3cpo", "this_is_15chars"];

    #[test]
    fn test_valid_interface_name() {
        for name in NAMES {
            let ifname: InterfaceName = name.parse().expect("valid interface name to parse");
            assert_eq!(ifname, *name);
            assert_eq!(*name, ifname);
            assert_eq!(*name, ifname.as_str());
        }
    }

    #[test]
    fn test_valid_interface_name_as_c_str() {
        let ifname: InterfaceName = "eth0".parse().expect("valid interface name to parse");
        assert_eq!(c"eth0", ifname.as_c_str());
    }

    #[test]
    fn test_invalid_interface_name() {
        const INVALID_NAMES: &[&[u8]] = &[b"", b"\0", b"eth0\0eth1", &[b'a'; IF_NAMESIZE]];

        for buf in INVALID_NAMES {
            let name = std::str::from_utf8(buf).expect("valid UTF-8");
            assert!(InterfaceName::from_str(name).is_err());
        }
    }

    #[test]
    fn test_interface_name_hash_eq_str() {
        for name in NAMES {
            let ifname: InterfaceName = name.parse().expect("valid interface name to parse");

            let ifname_hash = {
                let mut hasher = DefaultHasher::new();
                ifname.hash(&mut hasher);
                hasher.finish()
            };

            let str_hash = {
                let mut hasher = DefaultHasher::new();
                name.hash(&mut hasher);
                hasher.finish()
            };

            assert_eq!(ifname_hash, str_hash);
        }
    }

    #[test]
    fn test_containers() {
        let hash_set: HashSet<InterfaceName> = NAMES
            .iter()
            .map(|s| InterfaceName::from_str(s))
            .collect::<Result<_, _>>()
            .expect("valid interface names");
        assert!(hash_set.contains("r2-d2"));

        let btree_set: BTreeSet<InterfaceName> = hash_set.iter().copied().collect();
        assert!(btree_set.contains("3cpo"));
    }
}
