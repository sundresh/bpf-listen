use std::fmt::Debug;
use std::slice;

use itertools::Itertools;
use zerocopy::byteorder::network_endian::U16;

use crate::cast_packet_from_bytes;
use crate::ethernet_frame::{EthernetFrameRef, EtherType};

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct IpV4Address {
    bytes: [u8; 4],
}

impl Debug for IpV4Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.bytes.iter().map(|b| format!("{}", b)).intersperse(".".to_string()).collect::<String>())
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct IpV4PacketHeader {
    version_ihl: u8,
    type_of_service: u8,
    total_length: U16,
    identification: U16,
    flags_fragment_offset: U16,
    time_to_live: u8,
    protocol: u8,
    header_checksum: U16,
    source_address: IpV4Address,
    destination_address: IpV4Address,
    options: u32, // TODO
}

#[derive(Debug)]
#[repr(C)]
pub struct IpV4Packet {
    header: IpV4PacketHeader,
    payload: [u8],
}

#[derive(Clone, Copy, Debug)]
pub enum IpV4PacketRef<'a> {
    IpV4Packet(&'a IpV4Packet),
}

impl<'a> IpV4PacketRef<'a> {
    pub fn get_payload(&self) -> &'a [u8] {
        match self {
            Self::IpV4Packet(packet) => &packet.payload,
        }
    }

    // TODO: make this a TryFrom implementation.
    pub fn new_from_ethernet_frame(ethernet_frame_ref: EthernetFrameRef<'a>) -> Option<Self> {
        if ethernet_frame_ref.ether_type() == EtherType::IPV4 {
            Self::new_from_bytes(ethernet_frame_ref.payload())
        } else {
            None
        }
    }

    // TODO: make this a TryFrom implementation.
    pub fn new_from_bytes(bytes: &'a [u8]) -> Option<Self> {
        Some(IpV4PacketRef::IpV4Packet(unsafe { cast_packet_from_bytes!(IpV4Packet, IpV4PacketHeader, bytes)? }))
    }
}
