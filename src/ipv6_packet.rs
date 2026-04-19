use std::fmt::Debug;
use std::slice;

use bytemuck::cast_slice;
use itertools::Itertools;
use zerocopy::byteorder::network_endian::{U16, U32};

use crate::cast_packet_from_bytes;
use crate::ethernet_frame::{EthernetFrameRef, EtherType};

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct IpV6Address {
    bytes: [u8; 16],
}

impl Debug for IpV6Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shorts = cast_slice::<u8, u16>(&self.bytes);
        f.write_str(&shorts.iter().map(|s| format!("{:04x}", s)).intersperse(":".to_string()).collect::<String>())
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct IpV6PacketHeader {
    version_traffic_class_flow_label: U32,
    payload_length: U16,
    next_header: u8,
    hop_limit: u8,
    source_address: IpV6Address,
    destination_address: IpV6Address
}

#[derive(Debug)]
#[repr(C)]
pub struct IpV6Packet {
    header: IpV6PacketHeader,
    payload: [u8],
}

#[derive(Clone, Copy, Debug)]
pub enum IpV6PacketRef<'a> {
    IpV6Packet(&'a IpV6Packet),
}

impl<'a> IpV6PacketRef<'a> {
    pub fn get_payload(&self) -> &'a [u8] {
        match self {
            Self::IpV6Packet(packet) => &packet.payload,
        }
    }

    // TODO: make this a TryFrom implementation.
    pub fn new_from_ethernet_frame(ethernet_frame_ref: EthernetFrameRef<'a>) -> Option<Self> {
        if ethernet_frame_ref.ether_type() == EtherType::IPV6 {
            Self::new_from_bytes(ethernet_frame_ref.payload())
        } else {
            None
        }
    }

    // TODO: make this a TryFrom implementation.
    pub fn new_from_bytes(bytes: &'a [u8]) -> Option<Self> {
        Some(IpV6PacketRef::IpV6Packet(unsafe { cast_packet_from_bytes!(IpV6Packet, IpV6PacketHeader, bytes)? }))
    }
}
