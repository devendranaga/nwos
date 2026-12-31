#![allow(non_camel_case_types)]

use crate::pkt_buffer;

pub struct netos_checksum {
    start_off : usize,
    end_off : usize,
}

impl netos_checksum {
    pub fn new() -> netos_checksum {
        Self {
            start_off : 0,
            end_off : 0
        }
    }

    pub fn checksum(&mut self, buf : &mut pkt_buffer::netos_pkt_buffer) -> u16 {
        let mut chksum : u32 = 0;
        let mut i : usize = self.start_off;

        if self.start_off >= self.end_off {
            return 0;
        }

        while i + 1 < self.end_off {
            chksum += ((buf.buffer[buf.offset + i + 1] as u32) << 8) | (buf.buffer[buf.offset + i] as u32);
            i += 2;
        }

        while (chksum >> 16) != 0 {
            chksum = (chksum & 0xFFFF) + (chksum >> 16);
        }

        !chksum as u16
    }
}

