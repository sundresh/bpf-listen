mod arp_packet;
mod ethernet_frame;
mod ipv4_packet;
mod ipv6_packet;
mod util;

use std::ffi::CString;
use std::io;
use std::mem;
use std::os::unix::io::RawFd;

use libc::{BIOCGBLEN, BIOCIMMEDIATE, BIOCSETIF, bpf_hdr, ifreq};

use crate::arp_packet::IpV4ArpPacketRef;
use crate::ethernet_frame::EthernetFrameRef;
use crate::ipv4_packet::IpV4PacketRef;
use crate::ipv6_packet::IpV6PacketRef;

fn open_bpf() -> io::Result<RawFd> {
    for i in 0..255 {
        let path = format!("/dev/bpf{}", i);
        let cpath = CString::new(path.clone()).unwrap();
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY) };
        if fd >= 0 {
            println!("Opened BPF device {}", path);
            return Ok(fd);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no available BPF device",
    ))
}

fn bind_interface(fd: RawFd, ifname: &str) ->io::Result<()> {
    let mut ifr: ifreq = unsafe { mem::zeroed() };
    let name_bytes = ifname.as_bytes();
    let len = name_bytes.len().min(15);
    ifr.ifr_name[..len].copy_from_slice(unsafe {
        &*(&name_bytes[..len] as *const [u8] as *const [i8])
    });

    if unsafe { libc::ioctl(fd, BIOCSETIF, &ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let ifname = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "en1".to_string());

    let fd = open_bpf()?;

    bind_interface(fd, &ifname)?;
    println!("Bound to interface {}", ifname);

    // Enable immediate mode
    let enable: libc::c_int = 1;
    if unsafe { libc::ioctl(fd, BIOCIMMEDIATE, &enable) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // Get buffer length
    let mut buf_len: libc::c_int = 0;
    if unsafe { libc::ioctl(fd, BIOCGBLEN, &mut buf_len) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let buf_len = buf_len as usize;
    let mut buf = vec![0u8; buf_len];

    println!("Listening for packets (buffer size {})...\n", buf_len);

    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf_len) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;

        let mut offset = 0;
        while offset < n {
            if offset + mem::size_of::<bpf_hdr>() > n {
                break;
            }

            let hdr: &bpf_hdr = unsafe { &*(buf.as_ptr().add(offset) as *const bpf_hdr) };
            let pkt_start = offset + hdr.bh_hdrlen as usize;
            let pkt_len = hdr.bh_caplen as usize;

            if pkt_start + pkt_len <= n {
                let display_len = pkt_len.min(64);
                let pkt_data = &buf[pkt_start..pkt_start + display_len];

                print!("{:4} bytes | first {}: ", hdr.bh_caplen, display_len);
                if let Some(ethernet_frame_ref) = EthernetFrameRef::new(pkt_data) {
                    if let Some(ipv4_packet_ref) = IpV4PacketRef::new_from_ethernet_frame(ethernet_frame_ref) {
                        println!("{:?}", ipv4_packet_ref);
                    } else if let Some(ipv6_packet_ref) = IpV6PacketRef::new_from_ethernet_frame(ethernet_frame_ref) {
                        println!("{:?}", ipv6_packet_ref);
                    } else if let Some(ipv4_arp_packet_ref) = IpV4ArpPacketRef::new_from_ethernet_frame(ethernet_frame_ref) {
                        println!("{:?}", ipv4_arp_packet_ref);
                    } else {
                        println!("{:?}", ethernet_frame_ref);
                    }
                }
            }

            offset = (pkt_start + pkt_len).next_multiple_of(mem::size_of::<libc::c_long>());
        }
    }
}
