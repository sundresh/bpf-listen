#[macro_export]
macro_rules! cast_packet_from_bytes {
    ($packet:ty, $header:ty, $bytes:expr) => {
        {
            let _ = |p: &$packet| (|_: &$header| ())(&p.header);
            let _ = |p: &$packet| (|_: &[u8]| ())(&p.payload);
            if $bytes.len() >= size_of::<$header>() {
                let payload_len = $bytes.len() - size_of::<$header>();
                Some(unsafe { &*(&raw const *slice::from_raw_parts($bytes.as_ptr(), payload_len) as *const $packet) })
            } else {
                None
            }
        }
    }
}
