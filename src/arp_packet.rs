use std::fmt::Debug;

use zerocopy::byteorder::network_endian::U16;

use crate::ethernet_frame::{EtherType, EthernetFrameRef, MacAddress};
use crate::ipv4_packet::IpV4Address;

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct ArpPacket<HA, PA> where HA: Clone + Copy + Debug, PA: Clone + Copy + Debug {
    hardware_address_space: U16,
    protocol_address_space: U16,
    hardware_length: u8,
    protocol_length: u8,
    operation: U16,
    sender_hardware_address: HA,
    sender_protocol_address: PA,
    target_hardware_address: HA,
    target_protocol_address: PA,
}

#[derive(Clone, Copy, Debug)]
pub enum ArpPacketRef<'a, HA, PA> where HA: Clone + Copy + Debug, PA: Clone + Copy + Debug {
    ArpPacket(&'a ArpPacket<HA, PA>)
}

impl<'a, HA, PA> ArpPacketRef<'a, HA, PA> where HA: Clone + Copy + Debug, PA: Clone + Copy + Debug {
    // TODO: make this a TryFrom implementation.
    pub fn new_from_bytes(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len()  < size_of::<Self>() {
            return None;
        }
        Some(ArpPacketRef::ArpPacket(unsafe { &*(bytes.as_ptr() as *const ArpPacket<HA, PA>) }))
    }
}

impl<'a> ArpPacketRef<'a, MacAddress, IpV4Address> {
    // TODO: make this a TryFrom implementation.
    pub fn new_from_ethernet_frame(ethernet_frame_ref: EthernetFrameRef<'a>) -> Option<Self> {
        if ethernet_frame_ref.ether_type() == EtherType::ARP {
            Self::new_from_bytes(ethernet_frame_ref.payload())
        } else {
            None
        }
    }
}

pub type IpV4ArpPacketRef<'a> = ArpPacketRef<'a, MacAddress, IpV4Address>;
