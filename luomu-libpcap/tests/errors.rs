#![allow(missing_docs)]

use luomu_common::InterfaceName;

#[test]
fn test_anyhow_error() {
    fn do_stuff() -> anyhow::Result<()> {
        let lo: InterfaceName = "lo0".parse().expect("valid interface name");
        let _pcap = luomu_libpcap::Pcap::new(lo)?;
        Ok(())
    }
    let _stuff = do_stuff();
}
