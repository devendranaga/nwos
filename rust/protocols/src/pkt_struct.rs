#![allow(non_camel_case_types)]

use crate::pkt_buffer::netos_pkt_buffer;
use crate::eth;
use crate::arp;
use crate::ipv4;
use crate::icmp;
use crate::protocols;

pub struct valid_bits {
    pub eth     : bool,
    pub arp     : bool,
    pub ipv4    : bool,
    pub icmp    : bool,
}

impl valid_bits {
    pub fn new() -> valid_bits {
        Self {
            eth     : false,
            arp     : false,
            ipv4    : false,
            icmp    : false,
        }
    }
}

pub struct packet {
    pub eth_hdr     : eth::eth_hdr,
    pub arp_hdr     : arp::arp_hdr,
    pub ipv4_hdr    : ipv4::ipv4_hdr,
    pub icmp_hdr    : icmp::icmp_hdr,
    pub valid       : valid_bits,
}

impl packet {
    pub fn new() -> packet {
        Self {
            eth_hdr     : eth::eth_hdr::new(),
            arp_hdr     : arp::arp_hdr::new(),
            ipv4_hdr    : ipv4::ipv4_hdr::new(),
            icmp_hdr    : icmp::icmp_hdr::new(),
            valid       : valid_bits::new(),
        }
    }

    fn parse_protocol(&mut self, protocol : u8, pkt : &mut netos_pkt_buffer) -> i32 {
        let mut ret : i32;

        match protocol {
            protocols::NETOS_PROTOCOL_ICMP => {
                ret = self.icmp_hdr.decode(pkt);
                if ret != 0 {
                    return ret;
                }

                self.valid.icmp = true;
            },
            _=> { return -1; }
        }
        0
    }

    pub fn parse(&mut self, pkt : &mut netos_pkt_buffer) -> i32 {
        let mut ret = self.eth_hdr.decode(pkt);
        if ret != 0 {
            return ret;
        }

        self.valid.eth = true;

        match self.eth_hdr.ethertype {
            eth::NETOS_ETHERTYPE_IPV4 => {
                ret = self.ipv4_hdr.decode(pkt);
                if ret != 0 {
                    return ret;
                }
                self.valid.ipv4 = true;

                ret = self.parse_protocol(self.ipv4_hdr.protocol, pkt);
                if ret != 0 {
                    return ret;
                }
            },
            eth::NETOS_ETHERTYPE_ARP => {
                ret = self.arp_hdr.decode(pkt);
                if ret != 0 {
                    return ret;
                }
                self.valid.arp = true;
            },
            _ => { return -1; }
        }
        0
    }
}

