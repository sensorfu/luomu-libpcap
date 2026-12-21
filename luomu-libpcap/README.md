# luomu-libpcap

Safe and mostly sane Rust bindings for [libpcap](https://www.tcpdump.org/).
We are split in two different crates:

  * `luomu-libpcap-sys` for unsafe Rust bindings generated directly from
    `libpcap`.
  * `luomu-libpcap` for safe and sane libpcap interface.

`luomu-libpcap` crate is split into two parts itself:

  * `functions` module contains safe wrappers and sane return values for
    libpcap functions.
  * the root of the project contains `Pcap` struct et al. for more Rusty API
    to interact with libpcap.

You probably want to use the `Pcap` struct and other things from root of
this crate.

### Example

```rust,no_run
use luomu_libpcap::{Error, Packet, Pcap, Result};

fn main() -> Result<()> {
    let interface = "en0".parse()?;
    let mut pcap = Pcap::builder(interface)?
        .set_promiscuous(true)?
        .set_snaplen(65535)?
        .set_buffer_size(512 * 1024)?
        .activate_with_immediate()?;

    pcap.set_filter("udp")?;

    let mut capture = pcap.capture();
    loop {
        let packet = match capture.next_packet() {
            Ok(packet) => packet,
            Err(Error::Timeout) => continue,
            Err(Error::Break) => break,
            Err(err) => return Err(err),
        };

        let mut hex = String::new();
        for i in 0..packet.len() {
            if i % 4 == 0 {
                hex.push(' ');
            }
            if i % 32 == 0 {
                hex.push('\n');
            }
            hex.push_str(&format!("{:02x}", packet.packet()[i]));
        }
        println!("{}", hex);
    }

    Ok(())
}
```
