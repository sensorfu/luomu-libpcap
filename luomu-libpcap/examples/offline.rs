#![allow(missing_docs)]

use std::env;
use std::fmt::Write;

use luomu_libpcap::{Error, Packet, Pcap};

fn main() {
    tracing_subscriber::fmt::init();

    let Some(fname) = env::args().nth(1) else {
        tracing::error!("No PCAP file name given");
        return;
    };

    let mut pcap = Pcap::offline(&fname).unwrap();
    let mut capture = pcap.capture();
    let mut count = 0;
    loop {
        let packet = match capture.next_packet() {
            Ok(packet) => packet,
            Err(Error::Timeout) => continue,
            Err(Error::Break) => break,
            Err(err) => {
                eprintln!("Error: {err}");
                return;
            }
        };

        let packet = packet.packet();
        count += 1;
        let mut hex = String::new();
        for (i, _) in packet.iter().enumerate() {
            if i % 4 == 0 {
                hex.push(' ');
            }
            if i % 32 == 0 {
                hex.push('\n');
            }
            let _ = write!(hex, "{:02x}", packet[i]);
        }
        println!("Packet {} ({} bytes): {}", count, packet.len(), hex);
    }
}
