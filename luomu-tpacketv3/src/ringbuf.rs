//! Ringbuffer for receiving packets from tpacketv3 socket.
//!
//! This module defines a ringbuffer [`Map`] that can be used to receive data using
//! tpacketv3 AF_PACKET socket on Linux.
//!
//! # Tests for ensuring certain lifetime boundaries hold.
//!
//! These are in a form of doctests to allow us to ensure some code is
//! failing:
//!
//! Packet can not outlive Block that contains it.
//!
//! ```compile_fail,E0505
//!    fn keep_packet(rd: &mut luomu_tpacketv3::Reader) -> Option<Vec<u8>> {
//!        let block= rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        let pkt = block.packets().next()?;
//!        drop(block);
//!        let ret = pkt.packet().to_vec();
//!        Some(ret)
//!    }
//! ```
//!
//! Instead, contents of a packet should be copied:
//!
//! ```no_run
//!    fn copy_packet(rd: &mut luomu_tpacketv3::Reader) -> Option<Vec<u8>> {
//!        let block= rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        let pkt = block.packets().next()?;
//!        let ret = pkt.packet().to_vec();
//!        drop(block);
//!        Some(ret)
//!    }
//! ```
//!
//! Also, block can not outlive the reader.
//! ```compile_fail,E0505
//!    fn block_outlives_reader(mut rd: luomu_tpacketv3::Reader) -> Option<()> {
//!        let block = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        drop(rd);
//!        let _ = block.get_number_of_packets();
//!        None
//!    }
//! ```
//!
//! Block needs to be dropped before the reader.
//!
//! ```no_run
//!    fn block_does_not_outlive_reader(mut rd: luomu_tpacketv3::Reader) -> Option<()> {
//!        let block = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        drop(block);
//!        drop(rd);
//!        None
//!    }
//! ```
//!
//! Finally, only one block can be active at a time:
//! ```compile_fail,E0499
//!    fn more_than_one_block(mut rd: luomu_tpacketv3::Reader) -> Option<()> {
//!        let block1 = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        let block2 = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        let _ = block1.get_number_of_packets();
//!        None
//!    }
//! ```
//! Drop first block to be able to wait for next
//! ```no_run
//!    fn no_more_than_one_block(mut rd: luomu_tpacketv3::Reader) -> Option<()> {
//!        let block1 = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        drop(block1);
//!        let block2 = rd.wait_block(std::time::Duration::from_millis(1)).ok()?;
//!        None
//!    }
//! ```
//!
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// This is only to catch cases where we are compiling on platforms where
// usize is not at least 32 bits.
const _: () = assert!(usize::BITS >= 32, "Expecting usize to be at least 32 bits");
/// Converts `v` to [`usize`].
///
/// # Note
/// We expect this is run only on platforms where usize is at least 32 bits.
/// This function can be changed on platforms where usize is less than 32
/// bits. This is the only place where such assumption is made.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn usize_from_u32(value: u32) -> usize {
    // TODO: move to lib
    value as usize
}

/// Descriptor for single packet within a block in mmapped ringbuffer. This
/// descriptor offers only immutable view into the packet.
///
/// # Note on lifetime
/// Packet descriptor holds a pointer into the ringbuffer containing
/// the packet contents. The pointer is valid as long as the [`Block`] holding
/// this packet is not dropped. Only way to get this descriptor is by using
/// [`PacketIter`] and lifetime of this descriptor is tied to the lifetime
/// of the [`Block`] through the iterator.
///
///
pub struct PacketDescriptor<'a> {
    /// Pointer to the start of packet descriptor in the block
    ptr: NonNull<u8>,
    /// This keeps our lifetime tied to the block containing this packet.
    _block: PhantomData<&'a [u8]>,
}

impl<'a> PacketDescriptor<'a> {
    /// Returns new packet descriptor for packet starting from `ptr` in
    /// the ringbuffer.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// 1)  `ptr` points to the start of packet descriptor in the ringbuffer.
    /// 2) Block this packet is on must be marked as ready
    /// 3) The lifetime `'a` must not exceed the lifetime of the block this packet is in.
    unsafe fn new(ptr: NonNull<u8>) -> Self {
        Self {
            ptr,
            _block: PhantomData,
        }
    }

    /// Returns the packet header for the packet this descriptor contains.
    fn hdr(&self) -> &libc::tpacket3_hdr {
        // SAFETY: pointer points to packet header.
        unsafe { self.ptr.cast::<libc::tpacket3_hdr>().as_ref() }
    }

    /// Consumes this descriptor and returns next packet on this block.
    ///
    /// # Safety
    ///
    /// This method should be called only when caller knows that there are
    /// more packets available on this buffer. This is done by checking the
    /// number of packets read against the number of packets block holds.
    unsafe fn get_next(self) -> PacketDescriptor<'a> {
        // SAFETY: tp_next_offset is set by kernel. Caller knows next packet
        // exists
        let next_ptr = unsafe { self.ptr.add(usize_from_u32(self.hdr().tp_next_offset)) };
        PacketDescriptor {
            ptr: next_ptr,
            _block: PhantomData,
        }
    }

    /// Returns the timestamp when this packet was received.
    pub fn get_timestamp(&self) -> SystemTime {
        UNIX_EPOCH + Duration::new(u64::from(self.hdr().tp_sec), self.hdr().tp_nsec)
    }

    /// Returns reference to the packet data starting from Mac (Ethernet) header.
    pub fn get_packet_data(&self) -> &'a [u8] {
        // SAFETY: the pointer points to the packet header, tp_mac offset is set
        // by kernel.
        let data_ptr = unsafe { self.ptr.add(usize::from(self.hdr().tp_mac)) };
        // SAFETY: we hold the data for 'a, tp_snaplen comes from kernel and the pointer points to packet
        // header.
        unsafe { std::slice::from_raw_parts(data_ptr.as_ptr(), usize_from_u32(self.hdr().tp_snaplen)) }
    }

    /// Returns true if VLAN TCI data is available for this packet
    ///
    /// Use [`Self::get_vlan_tci()`] to get the data.
    pub fn has_vlan_tci(&self) -> bool {
        (self.hdr().tp_status & libc::TP_STATUS_VLAN_VALID) == libc::TP_STATUS_VLAN_VALID
    }

    /// Returns true if VLAN TPID data is available for this packet.
    ///
    /// Use [`Self::get_vlan_tpid()`] to get the data.
    pub fn has_vlan_tpid(&self) -> bool {
        (self.hdr().tp_status & libc::TP_STATUS_VLAN_TPID_VALID) == libc::TP_STATUS_VLAN_TPID_VALID
    }

    // TODO: change this to return Option and check for existence of this data
    pub fn get_vlan_tci(&self) -> u32 {
        self.hdr().hv1.tp_vlan_tci
    }

    // TODO: change this to return Option and check for existence of this data
    pub fn get_vlan_tpid(&self) -> u16 {
        self.hdr().hv1.tp_vlan_tpid
    }
}

/// Descriptor for a block inside the mmapped ringbuffer.
///
/// Block is either owned by kernel or ready. Ready block contains 1 or more
/// packets which can be read. When this descriptor is dropped, the block is
/// returned to kernel.
struct BlockDescriptor<'a> {
    /// Pointer to the start of the block.
    ptr: NonNull<u8>,
    /// This keeps our lifetime tied to the underlying ringbuffer
    _ring: PhantomData<&'a mut [u8]>,
}

/// Returns the status field of this block descriptor wrapped into [`AtomicU32`]
/// allowing atomic read/write of the status.
///
/// # Safety
///
/// The caller must ensure that `ptr` points to the start of block descriptor.
///
/// Since the lifetime of returned pointer is unbounded, the caller must not
/// keep the returned reference.
///
/// We are relying on the alignment of the underlying C data structure for
/// alignment of the status field. Should the structure change, the alignment
/// might change. The structures are part of Linux kernel API, not expecting
/// too many changes. The blocks are page-aligned and block status is at
/// offset 8.
unsafe fn atomic_block_status<'a>(ptr: NonNull<u8>) -> &'a AtomicU32 {
    // SAFETY: caller knows pointer points to start of descriptor
    unsafe {
        AtomicU32::from_ptr(
            &raw mut (*ptr.as_ptr().cast::<libc::tpacket_block_desc>())
                .hdr
                .bh1
                .block_status,
        )
    }
}

impl<'a> BlockDescriptor<'a> {
    /// Returns new block descriptor for a block starting from `ptr`
    ///
    /// # Safety
    ///
    /// The caller must ensure that
    ///  1) Block is ready and thus not owned by kernel
    ///  2) No other descriptor for this block exists
    ///  3) Lifetime `'a` does not outlive the mapping this block is on
    ///
    unsafe fn new(ptr: NonNull<u8>) -> Self {
        debug_assert!(
            is_block_ready(ptr),
            "constructing block descriptor when it is not ready"
        );
        BlockDescriptor {
            ptr,
            _ring: PhantomData,
        }
    }

    /// Helper to return pointer to the block descriptor
    fn descr_ptr(&self) -> *mut libc::tpacket_block_desc {
        self.ptr.as_ptr().cast()
    }

    /// Returns the number of packets this block holds.
    fn get_number_of_packets(&self) -> u32 {
        // SAFETY: we own the pointer to the start of descriptor.
        // This block is owned by us and kernel can not be changing it.
        unsafe { (*self.descr_ptr()).hdr.bh1.num_pkts }
    }

    /// Returns descriptor for the first packet in this block.
    fn get_first_packet(&self) -> PacketDescriptor<'a> {
        // SAFETY: we own the pointer to the start of descriptor. Offset to
        // the packet is set by kernel. The block containing this packet
        // is ready and lifetime of the packet is tied to the block.
        unsafe {
            PacketDescriptor::new(
                self.ptr
                    .add(usize_from_u32((*self.descr_ptr()).hdr.bh1.offset_to_first_pkt)),
            )
        }
    }
}

/// Returns true if a block whose descriptors pointer is `ptr` is ready.
///
/// This function can be used to check the status of block descriptor without
/// needing to construct a [`BlockDescriptor`] instance (its drop will return
/// the block to kernel and can thus race with kernel marking it ready)
fn is_block_ready(ptr: NonNull<u8>) -> bool {
    // SAFETY: caller should ensure this is only called for valid pointer.
    // For alignment, we need to trust the C structures are properly aligned.
    unsafe { atomic_block_status(ptr).load(Ordering::Acquire) & libc::TP_STATUS_USER != 0 }
}

impl Drop for BlockDescriptor<'_> {
    fn drop(&mut self) {
        // SAFETY: we own the pointer. For alignment, we trust the C structures
        // are properly aligned.
        unsafe {
            atomic_block_status(self.ptr).store(libc::TP_STATUS_KERNEL, Ordering::Release);
        }
    }
}

/// Ringbuffer for receiving packets from kernel.
///
/// Ringbuffer is divided into fixed-size blocks which the kernel fills with
/// packets. Blocks are filled in round-robin fashion, [`Self::poll_next_block()`]
/// can be used to check if block is ready (in typical use case, kernel uses
/// a socket to signal that data is available, do not busy-poll for block).
pub struct Map {
    /// Pointer to the start of the ringbuffer.
    ptr: NonNull<u8>,
    /// Allocated size for the ringbuffer
    total_size: libc::size_t,
    /// Size of single block
    block_size: usize,
    /// Number of blocks allocated
    block_count: usize,
    /// Index into the block that we are currently waiting to be ready next
    block_index: usize,
}

unsafe impl Send for Map {}

impl Map {
    /// Returns new ringbuffer containing `block_count` blocks of `block_size`
    /// bytes, `fd` should be the AF_PACKET socket this mapping will be
    /// attached.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if parameters are invalid or if memory
    /// could not be allocated.
    pub fn create(block_size: u32, block_count: u32, fd: BorrowedFd<'_>) -> Result<Map, std::io::Error> {
        let block_sz = usize_from_u32(block_size);
        let block_cnt = usize_from_u32(block_count);
        let Some(size) = block_sz.checked_mul(block_cnt) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid block count/size",
            ));
        };

        // SAFETY: we have verified the parameters are ok for mmap and fd
        // must be from open socket
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_LOCKED | libc::MAP_NORESERVE,
                fd.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        let Some(ptr) = NonNull::new(p.cast::<u8>()) else {
            return Err(io::Error::other("unable to create mapping pointer"));
        };
        Ok(Map {
            ptr,
            total_size: size,
            block_size: block_sz,
            block_count: block_cnt,
            block_index: 0,
        })
    }

    /// Returns next block if it is ready or [`None`] if block is not ready.
    pub fn poll_next_block(&mut self) -> Option<Block<'_>> {
        let raw_descriptor = self.get_descriptor_ptr_for(self.block_index);
        // check if block is ready without making the descriptor, otherwise
        // the drop() might race with kernel marking block ready just before
        // we drop it.
        if !is_block_ready(raw_descriptor) {
            return None;
        }

        // SAFETY: we have checked for block to be ready, we advance the index
        // once this block is returned and lifetime is tied to lifetime of
        // this mapping.
        let desc: BlockDescriptor<'_> = unsafe { BlockDescriptor::new(raw_descriptor) };
        tracing::trace!(
            index = self.block_index,
            pkt_count = desc.get_number_of_packets(),
            "Returning block"
        );
        self.block_index = (self.block_index + 1) % self.block_count;
        Some(Block { descriptor: desc })
    }

    /// Returns pointer to the start of a block descriptor of index `index`
    /// in the ringbuffer.
    fn get_descriptor_ptr_for(&self, index: usize) -> NonNull<u8> {
        assert!(
            index < self.block_count,
            "Trying to read block {index}, but only {} blocks available",
            self.block_count
        );
        // SAFETY: the pointer points to the start of ringbuffer and index
        // is within bounds
        unsafe { self.ptr.add(index * self.block_size) }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        tracing::trace!("Dropping mapping @{:?}", self.ptr);
        // SAFETY: the pointer points to the start of mapping
        unsafe { libc::munmap(self.ptr.cast::<libc::c_void>().as_ptr(), self.total_size) };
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
    /// Block descriptor for this block.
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
    ///
    /// This also ties the lifetime of the iterator (and the packets returned)
    /// to the lifetime of the block.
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
        if self.packet_idx >= usize_from_u32(self.descriptor.get_number_of_packets()) {
            self.next_packet = None;
        } else {
            // SAFETY: we have just checked that packet should be available
            self.next_packet = Some(unsafe { pkt.get_next() });
        }
        Some(ret)
    }
}
