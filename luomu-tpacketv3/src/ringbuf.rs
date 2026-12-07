use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, io};

/// Descriptor for single packet within a block in mmapped ringbuffer
pub struct PacketDescriptor<'a> {
    ptr: *mut u8,
    hdr: &'a libc::tpacket3_hdr,
}

impl<'a> PacketDescriptor<'a> {
    #[allow(clippy::cast_ptr_alignment)]
    pub fn get_next(self) -> PacketDescriptor<'a> {
        let next_offset = isize::try_from(self.hdr.tp_next_offset).unwrap_or(isize::MAX);
        let next_ptr = unsafe { self.ptr.offset(next_offset) };
        let next_hdr_ptr = next_ptr as *const libc::tpacket3_hdr;
        PacketDescriptor {
            ptr: next_ptr,
            hdr: unsafe { next_hdr_ptr.as_ref().unwrap() },
        }
    }

    pub fn get_timestamp(&self) -> SystemTime {
        UNIX_EPOCH + Duration::new(u64::from(self.hdr.tp_sec), self.hdr.tp_nsec)
    }

    pub fn get_packet_data(&self) -> &'a [u8] {
        let tp_mac = isize::try_from(self.hdr.tp_mac).unwrap_or(isize::MAX);
        let data_ptr = unsafe { self.ptr.offset(tp_mac) };
        let snaplen = usize::try_from(self.hdr.tp_snaplen).unwrap_or(usize::MAX);
        unsafe { std::slice::from_raw_parts(data_ptr, snaplen) }
    }

    pub fn has_vlan_tci(&self) -> bool {
        (self.hdr.tp_status & libc::TP_STATUS_VLAN_VALID) == libc::TP_STATUS_VLAN_VALID
    }

    pub fn has_vlan_tpid(&self) -> bool {
        (self.hdr.tp_status & libc::TP_STATUS_VLAN_TPID_VALID) == libc::TP_STATUS_VLAN_TPID_VALID
    }

    pub fn get_vlan_tci(&self) -> u32 {
        self.hdr.hv1.tp_vlan_tci
    }

    pub fn get_vlan_tpid(&self) -> u16 {
        self.hdr.hv1.tp_vlan_tpid
    }
}

impl From<*mut u8> for PacketDescriptor<'_> {
    #[allow(clippy::cast_ptr_alignment)]
    fn from(ptr: *mut u8) -> Self {
        let hdr_ptr = ptr as *const libc::tpacket3_hdr;
        let hdr = unsafe { hdr_ptr.as_ref().unwrap() };
        PacketDescriptor { ptr, hdr }
    }
}

/// Descriptor for a block inside the mmapped ringbuffer.
///
/// Block is either owned by kernel or ready. Ready block contains 1 or more
/// packets which can be read. When this descriptor is dropped, the block is
/// returned to kernel.
struct BlockDescriptor<'a> {
    ptr: *mut u8,                           // pointer to the start of the data
    desc: &'a mut libc::tpacket_block_desc, // the actual block descriptor
}

impl<'a> BlockDescriptor<'a> {
    // Returns reference to block header
    fn block_header(&self) -> &libc::tpacket_hdr_v1 {
        unsafe { &self.desc.hdr.bh1 }
    }

    fn flush(&mut self) {
        self.desc.hdr.bh1.block_status = libc::TP_STATUS_KERNEL;
    }

    fn is_ready(&self) -> bool {
        self.block_header().block_status & libc::TP_STATUS_USER != 0
    }

    fn get_number_of_packets(&self) -> u32 {
        self.block_header().num_pkts
    }

    fn get_first_packet(&self) -> PacketDescriptor<'a> {
        let offset = isize::try_from(self.block_header().offset_to_first_pkt).unwrap_or(isize::MAX);
        unsafe { self.ptr.offset(offset) }.into()
    }
}

impl From<*mut u8> for BlockDescriptor<'_> {
    #[allow(clippy::cast_ptr_alignment)]
    fn from(ptr: *mut u8) -> Self {
        let desc_ptr = ptr.cast::<libc::tpacket_block_desc>();

        let bd = BlockDescriptor {
            ptr,
            desc: unsafe { desc_ptr.as_mut().unwrap() },
        };
        debug_assert!(
            bd.is_ready(),
            "Constructing Block Descriptor when block is not ready"
        );
        bd
    }
}

/// Returns true if a block whose descriptors raw pointer is `ptr` is ready.
///
/// This function can be used to check the status of block descriptor without
/// needing to construct a [`BlockDescriptor`] instance (its drop will return
/// the block to kernel and can thus race with kernel marking it ready)
fn is_block_ready(ptr: *const u8) -> bool {
    let desc_ptr = ptr.cast::<libc::tpacket_block_desc>();
    unsafe {
        desc_ptr
            .as_ref()
            .is_some_and(|d| d.hdr.bh1.block_status & libc::TP_STATUS_USER != 0)
    }
}

impl fmt::Display for BlockDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "block@{:?} ready:{}, num_packets: {}",
            self.ptr,
            self.is_ready(),
            self.get_number_of_packets()
        )
    }
}

impl Drop for BlockDescriptor<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// mmapped ringbuffer. Contains blocks of packet data, each block will be filled
/// with packets by the kernel
#[allow(clippy::struct_field_names)]
pub struct Map {
    ptr: *mut libc::c_void,
    map_size: libc::size_t,
    #[allow(dead_code)]
    block_size: usize,
    block_count: usize,
    block_index: usize,
}

unsafe impl Send for Map {}

impl Map {
    /// Create new ringbuffer.
    /// Buffer will contain given number of blocks of given size.
    pub fn create(block_size: u32, block_count: u32, fd: libc::c_int) -> Result<Map, std::io::Error> {
        let block_sz = usize::try_from(block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Unexpected block size"))?;
        let block_cnt = usize::try_from(block_count)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Unexpected block count"))?;
        let size = block_sz * block_cnt;

        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_LOCKED | libc::MAP_NORESERVE,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Map {
            ptr: p,
            map_size: size,
            block_size: block_sz,
            block_count: block_cnt,
            block_index: 0,
        })
    }

    /// Returns next block if it is ready or [`None`] if block is not ready.
    pub fn poll_next_block(&mut self) -> Option<Block<'_>> {
        // check if block is ready without making the descriptor, otherwise
        // the drop() might race with kernel marking block ready just before
        // we drop it.
        if !is_block_ready(self.get_descriptor_ptr_for(isize::try_from(self.block_index).unwrap_or(0))) {
            return None;
        }

        let desc: BlockDescriptor<'_> = self
            .get_descriptor_ptr_for(isize::try_from(self.block_index).unwrap_or(0))
            .into();
        self.block_index = (self.block_index + 1) % self.block_count;
        Some(Block { descriptor: desc })
    }

    /// get pointer for descriptor block with given index.
    fn get_descriptor_ptr_for(&self, index: isize) -> *mut u8 {
        assert!(
            index < isize::try_from(self.block_count).unwrap_or(isize::MAX),
            "Trying to read block {index}, but only {} blocks available",
            self.block_count
        );
        let my_ptr = self.ptr;
        let buf_ptr = my_ptr.cast::<u8>();
        let block_size = isize::try_from(self.block_size).unwrap_or(isize::MAX);
        let offset = index * block_size;
        unsafe { buf_ptr.offset(offset) }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        tracing::trace!("Dropping mapping @{:?}", self.ptr);
        unsafe { libc::munmap(self.ptr, self.map_size) };
    }
}

/// Instance of [`Block`] represents a ready block containing packets
/// captured. Use [`Self::packets()`] to get an iterator to iterate over
/// the packets on this block. Dropping a [`Block`] will return it back to
/// kernel to be refilled.
///
/// [`Block`] holds data for packets received from network and once [`Block`]
/// is dropped that data is returned to kernel to be reused. Thus any references
/// to that data can not outlive [`Block`], we ensure this by making sure the
/// iterator (and any packets and references to packet data) returned by
/// [`Self::packets()`] can not outlive [`Block`] they originate from.
pub struct Block<'a> {
    descriptor: BlockDescriptor<'a>,
}

impl Block<'_> {
    /// Returns iterator iterating over all packets in this block
    pub fn packets(&self) -> PacketIter<'_> {
        let next_packet = if self.descriptor.get_number_of_packets() == 0 {
            None
        } else {
            Some(self.descriptor.get_first_packet())
        };

        PacketIter {
            descriptor: &self.descriptor,
            next_packet,
            packet_idx: 0,
        }
    }

    /// Returns number of packets available on this block
    pub fn get_number_of_packets(&self) -> u32 {
        self.descriptor.get_number_of_packets()
    }
}

/// This iterator can be used to iterate all packets in a block.
pub struct PacketIter<'a> {
    /// Descriptor for block we are iterating over
    descriptor: &'a BlockDescriptor<'a>,
    /// Next packet to return
    next_packet: Option<PacketDescriptor<'a>>,
    /// number of packets we have consumed from this block
    packet_idx: usize,
}

impl<'a> Iterator for PacketIter<'a> {
    type Item = crate::Packet<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let pkt = self.next_packet.take()?;

        tracing::trace!(
            "Consuming packet {}/{}",
            self.packet_idx,
            self.descriptor.get_number_of_packets()
        );
        let vlan_tci = if pkt.has_vlan_tci() {
            Some(pkt.get_vlan_tci())
        } else {
            None
        };
        let vlan_tpid = if pkt.has_vlan_tpid() {
            Some(pkt.get_vlan_tpid())
        } else {
            None
        };
        let ret = crate::Packet {
            buf: pkt.get_packet_data(),
            timestamp: pkt.get_timestamp(),
            vlan_tci,
            vlan_tpid,
        };
        self.packet_idx += 1;
        if self.packet_idx >= usize::try_from(self.descriptor.get_number_of_packets()).unwrap_or(0) {
            self.next_packet = None;
        } else {
            self.next_packet = Some(pkt.get_next());
        }
        Some(ret)
    }
}
