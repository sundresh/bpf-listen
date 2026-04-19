use std::fmt::Debug;
use std::slice;

use itertools::Itertools;
use zerocopy::byteorder::network_endian::U16;

use crate::cast_packet_from_bytes;

////////////////////////////////////////////////////////////////////////////////////////////////////
// Ethernet MAC address

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct MacAddress {
    bytes: [u8; 6],
}

impl Debug for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.bytes.iter().map(|b| format!("{:02x}", b)).intersperse(":".to_string()).collect::<String>())
    }
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Ethernet frame type

pub struct EtherType;

impl EtherType {
    pub const ARP:  u16 = 0x0806;
    pub const IPV4: u16 = 0x0800;
    pub const IPV6: u16 = 0x86dd;
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Non-VLAN (normal) ethernet frame

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct NonVlanEthernetFrameHeader {
    destination_mac_address: MacAddress,
    source_mac_address: MacAddress,
    ether_type: U16,
}

#[derive(Debug)]
#[repr(C)]
pub struct NonVlanEthernetFrame {
    header: NonVlanEthernetFrameHeader,
    payload: [u8],
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// VLAN tags

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct VlanTagHeader {
    tpid: U16,
    tci: U16,
}

pub struct VlanTpid;

impl VlanTpid {
    pub const CUSTOMER: u16 = 0x8100;
    pub const SERVICE:  u16 = 0x88a8;
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Single-tagged ethernet frame

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct SingleTaggedVlanEthernetFrameHeader {
    destination_mac_address: MacAddress,
    source_mac_address: MacAddress,
    vlan_customer_tag: VlanTagHeader,
    ether_type: U16,
}

#[derive(Debug)]
#[repr(C)]
pub struct SingleTaggedVlanEthernetFrame {
    header: SingleTaggedVlanEthernetFrameHeader,
    payload: [u8],
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Double-tagged ethernet frame

#[derive(Clone, Copy, Debug)]
#[repr(C, packed)]
pub struct DoubleTaggedVlanEthernetFrameHeader {
    destination_mac_address: MacAddress,
    source_mac_address: MacAddress,
    vlan_service_tag: VlanTagHeader,
    vlan_customer_tag: VlanTagHeader,
    ether_type: U16,
}

#[derive(Debug)]
#[repr(C)]
pub struct DoubleTaggedVlanEthernetFrame {
    header: DoubleTaggedVlanEthernetFrameHeader,
    payload: [u8],
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Ethernet frame

#[derive(Clone, Copy, Debug)]
pub enum EthernetFrameRef<'a> {
    NonVlanEthernetFrame(&'a NonVlanEthernetFrame),
    SingleTaggedVlanEthernetFrame(&'a SingleTaggedVlanEthernetFrame),
    DoubleTaggedVlanEthernetFrame(&'a DoubleTaggedVlanEthernetFrame),
}

impl<'a> EthernetFrameRef<'a> {
    pub fn ether_type(&self) -> u16 {
        match self {
            Self::NonVlanEthernetFrame(frame) => frame.header.ether_type.get(),
            Self::SingleTaggedVlanEthernetFrame(frame) => frame.header.ether_type.get(),
            Self::DoubleTaggedVlanEthernetFrame(frame) => frame.header.ether_type.get(),
        }
    }

    pub fn payload(&self) -> &'a [u8] {
        match self {
            Self::NonVlanEthernetFrame(frame) => &frame.payload,
            Self::SingleTaggedVlanEthernetFrame(frame) => &frame.payload,
            Self::DoubleTaggedVlanEthernetFrame(frame) => &frame.payload,
        }
    }

    // TODO: make this a TryFrom implementation.
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let non_vlan_ethernet_frame = unsafe { cast_packet_from_bytes!(NonVlanEthernetFrame, NonVlanEthernetFrameHeader, bytes)? };
        match non_vlan_ethernet_frame.header.ether_type.get() {
            VlanTpid::CUSTOMER => Some(EthernetFrameRef::SingleTaggedVlanEthernetFrame(
                unsafe { cast_packet_from_bytes!(SingleTaggedVlanEthernetFrame, SingleTaggedVlanEthernetFrameHeader, bytes)? })),
            VlanTpid::SERVICE => Some(EthernetFrameRef::DoubleTaggedVlanEthernetFrame(
                unsafe { cast_packet_from_bytes!(DoubleTaggedVlanEthernetFrame, DoubleTaggedVlanEthernetFrameHeader, bytes)? })),
            _ => Some(EthernetFrameRef::NonVlanEthernetFrame(non_vlan_ethernet_frame)),
        }
    }
}
