#![allow(non_camel_case_types)]

use crate::pkt_buffer;

pub const NETOS_ICMP_TYPE_ECHO_REQ      : u8 = 8;
pub const NETOS_ICMP_TYPE_ECHO_REPLY    : u8 = 0;

pub const NETOS_ICMP_CODE_ECHO_REQ      : u8 = 0;
pub const NETOS_ICMP_CODE_ECHO_REPLY    : u8 = 0;

const NETOS_ICMP_HDR_MIN_LEN            : usize = 4;
const NETOS_ICMP_ECHO_REQ_MIN_LEN       : usize = 4;

#[derive(Copy, Clone)]
struct icmp_echo {
    id          : u16,
    seq         : u16,
    data_off    : usize,
    data_len    : usize,
}

impl icmp_echo {
    pub fn new() -> icmp_echo {
        Self {
            id          : 0,
            seq         : 0,
            data_off    : 0,
            data_len    : 0,
        }
    }

    pub fn decode(&mut self, buf : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        if buf.has_min_len(NETOS_ICMP_ECHO_REQ_MIN_LEN) {
            self.id         = buf.decode_2_bytes();
            self.seq        = buf.decode_2_bytes();
        } else {
            return -1;
        }
        self.data_off   = buf.offset as usize;
        self.data_len   = buf.remaining_rx_len();

        0
    }
}

#[derive(Copy, Clone)]
union icmp_typecode {
    echo_req    : icmp_echo,
    echo_reply  : icmp_echo,
}

impl icmp_typecode {
    fn new_echo_req() -> icmp_typecode {
        Self {
            echo_req : icmp_echo::new(),
        }
    }

    fn new_echo_reply() -> icmp_typecode {
        Self {
            echo_reply : icmp_echo::new(),
        }
    }
}

pub struct icmp_hdr {
    icmp_type   : u8,
    icmp_code   : u8,
    checksum    : u16,
    typecode    : icmp_typecode,
}

impl icmp_hdr {
    pub fn new() -> icmp_hdr {
        Self {
            icmp_type   : 0,
            icmp_code   : 0,
            checksum    : 0,
            typecode    : icmp_typecode::new_echo_req(),
        }
    }

    pub fn encode(&mut self, buf : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        0
    }

    pub fn decode(&mut self, buf : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        let ret : i32;

        if buf.has_short_len() || !buf.has_min_len(NETOS_ICMP_HDR_MIN_LEN) {
            return -1;
        }

        self.icmp_type  = buf.decode_byte();
        self.icmp_code  = buf.decode_byte();
        self.checksum   = buf.decode_2_bytes();

        if buf.offset == buf.rx_len {
            return -1;
        }

        match self.icmp_type {
            NETOS_ICMP_TYPE_ECHO_REQ => {
                unsafe {
                    ret = self.typecode.echo_req.decode(buf);
                }
                if ret != 0 { return -1; }
            },
            NETOS_ICMP_TYPE_ECHO_REPLY => {
                unsafe {
                    ret = self.typecode.echo_reply.decode(buf);
                }
                if ret != 0 { return -1; }
            },
            _ => { return -1; }
        }

        0
    }
}

