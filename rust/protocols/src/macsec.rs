#![allow(non_camel_case_types)]
#![allow(dead_code)]

use crate::pkt_buffer;

pub struct macsec_tci_an {
    pub v   : bool,
    pub es  : bool,
    pub sc  : bool,
    pub scb : bool,
    pub e   : bool,
    pub c   : bool,
    pub an  : u8,
}

impl macsec_tci_an {
    pub fn new() -> macsec_tci_an {
        Self {
            v   : false,
            es  : false,
            sc  : false,
            scb : false,
            e   : false,
            c   : false,
            an  : 0,
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.buffer[pkt.offset] = 0;

        if self.es {
            pkt.encode_set_bit(6);
        }
        if self.sc {
            pkt.encode_set_bit(5);
        }
        if self.scb {
            pkt.encode_set_bit(4);
        }
        if self.e {
            pkt.encode_set_bit(3);
        }
        if self.c {
            pkt.encode_set_bit(2);
        }
        pkt.encode_set_bits(self.an, 0);
        pkt.offset += 1;
    }
}

pub struct macsec_hdr {
    pub tci_an      : macsec_tci_an,
    pub sl          : u8,
    pub sci         : [u8; 8],
    pub pn          : u32,
    pub ethertype   : u16,
    pub data_len    : u16,
    pub data_offset : usize,
    pub hdr_len     : usize,
    pub icv         : [u8; 16],
}

impl macsec_hdr {
    pub fn new() -> macsec_hdr {
        Self {
            tci_an      : macsec_tci_an::new(),
            sl          : 0,
            sci         : [0; 8],
            pn          : 0,
            ethertype   : 0,
            data_len    : 0,
            data_offset : 0,
            hdr_len     : 0,
            icv         : [0; 16]
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        self.tci_an.encode(pkt);
        if self.sl <= 48 {
            pkt.encode_byte(self.sl);
        } else {
            pkt.encode_byte(0);
        }
        if self.tci_an.sc {
            pkt.encode_bytes(&self.sci, 8);
        }
        pkt.encode_4_bytes(self.pn);
    }
}

