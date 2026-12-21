#![allow(missing_docs)]
use luomu_libpcap::{Error, Packet, Pcap, Result};
use std::fmt::Write;
use std::time::Duration;

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let interface = "en0".parse()?;
    let mut pcap = Pcap::builder(interface)?
        .set_promiscuous(true)?
        .set_snaplen(65535)?
        .set_buffer_size(512 * 1024)?
        .activate_with_immediate()?;

    pcap.set_filter("udp")?;

    let mut capture = pcap.capture_nonblocking(Duration::from_millis(100))?;
    let mut count: usize = 0;
    let mut hex = String::new();
    loop {
        let packet = match capture.next_packet() {
            Ok(packet) => packet,
            Err(Error::Timeout) => continue,
            Err(err) => return Err(err),
        };

        let packet = packet.packet();
        for (i, _) in packet.iter().enumerate() {
            if i.is_multiple_of(4) {
                hex.push(' ');
            }
            if i.is_multiple_of(32) {
                hex.push('\n');
            }
            let _ = write!(hex, "{:02x}", packet[i]);
        }
        count += 1;
        println!("{hex}");
        hex.clear();
        if count.is_multiple_of(100)
            && let Ok(stats) = capture.stats()
        {
            println!(
                "\nStats: received: {} packets, dropped: {} packets, dropped on interface {} packets",
                stats.packets_received(),
                stats.packets_dropped(),
                stats.packets_dropped_interface()
            );
        }
    }
}
