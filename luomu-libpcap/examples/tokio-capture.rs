#![allow(missing_docs)]

use anyhow::Result;
use std::time::Duration;

use futures_util::TryStreamExt;

use luomu_libpcap::tokio as tokio_capture;
use luomu_libpcap::{InterfaceName, Packet, Pcap};

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let runtime = tokio::runtime::Runtime::new()?;
    let interface = "en0".parse()?;
    runtime.block_on(async { capture(interface).await })
}

async fn capture(interface: InterfaceName) -> Result<()> {
    let pcap = Pcap::builder(interface)?
        .set_promiscuous(true)?
        .set_snaplen(65535)?
        .activate_with_timeout(Duration::from_millis(1000))?;

    tokio::task::spawn(async { ticker().await });

    let mut pcap = tokio_capture::AsyncCapture::new(pcap)?;

    while let Some(packet) = pcap.try_next().await? {
        println!("{:?}", packet.timestamp());
    }

    Ok(())
}

async fn ticker() {
    let mut counter = 0;
    loop {
        println!("tick {counter}");
        counter += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
