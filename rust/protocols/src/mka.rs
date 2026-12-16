#![allow(non_camel_case_types)]
#![allow(dead_code)]

use crate::pkt_buffer;

pub const MKA_LIVE_PEER_TYPE        : u8 = 1;
pub const MKA_POTENTIAL_PEER_TYPE   : u8 = 2;
pub const MKA_MACSEC_PARAM_TYPE     : u8 = 3;
pub const MKA_DIST_PARAM_TYPE       : u8 = 4;
pub const MKA_ICV_TYPE              : u8 = 255;

pub const MKA_VERSION               : u8 = 3;

const MKA_GCM_AES_128 : [u8; 8] = [
    0x00, 0x80, 0xC2, 0x00, 0x01, 0x00, 0x00, 0x01,
];
const MKA_GCM_AES_256 : [u8; 8] = [
    0x00, 0x80, 0xC2, 0x00, 0x01, 0x00, 0x00, 0x02,
];
const MKA_GCM_AES_XPN_128 : [u8; 8] = [
    0x00, 0x80, 0xC2, 0x00, 0x01, 0x00, 0x00, 0x03,
];
const MKA_GCM_AES_XPN_256 : [u8; 8] = [
    0x00, 0x80, 0xC2, 0x00, 0x01, 0x00, 0x00, 0x04,
];

pub const MKA_CIPHER_GCM_AES_128        : u8 = 1;
pub const MKA_CIPHER_GCM_AES_256        : u8 = 2;
pub const MKA_CIPHER_GCM_XPN_AES_128    : u8 = 3;
pub const MKA_CIPHER_GCM_XPN_AES_256    : u8 = 4;

pub struct mka_basic_params {
    version             : u8,
    priority            : u8,
    key_server          : bool,
    macsec_desired      : bool,
    macsec_capability   : u8,
    sci                 : [u8; 8],
    mi                  : [u8; 12],
    mn                  : u32,
    alg_agility         : [u8; 4],
    ckn                 : [u8; 16],
    ckn_len             : u16,
}

fn set_paramset_len(pkt : &mut pkt_buffer::netos_pkt_buffer, val : u16) {
    pkt.buffer[pkt.offset]      |= ((val & 0x0F00) >> 8) as u8;
    pkt.buffer[pkt.offset + 1]   = (val & 0xFF) as u8;
    pkt.offset += 2;
}

impl mka_basic_params {
    pub fn new() -> mka_basic_params {
        Self {
            version             : 0,
            priority            : 0,
            key_server          : false,
            macsec_desired      : false,
            macsec_capability   : 0,
            sci                 : [0; 8],
            mi                  : [0; 12],
            mn                  : 0,
            alg_agility         : [0; 4],
            ckn                 : [0; 16],
            ckn_len             : 0,
        }
    }

    /// encode basic parameter set
    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(self.version);
        pkt.encode_byte(self.priority);

        pkt.buffer[pkt.offset] =  0;
        if self.key_server {
            pkt.encode_set_bit(7);
        }
        if self.macsec_desired {
            pkt.encode_set_bit(6);
        }
        pkt.encode_set_bits(self.macsec_capability, 4);
        let paramset_len : u16 = self.sci.len() as u16 +
                                 self.mi.len() as u16 +
                                 4 +
                                 self.alg_agility.len() as u16 +
                                 self.ckn_len;
        set_paramset_len(pkt, paramset_len);

        pkt.encode_bytes(&self.sci, self.sci.len());
        pkt.encode_bytes(&self.mi, self.mi.len());
        pkt.encode_4_bytes(self.mn);
        pkt.encode_bytes(&self.alg_agility, self.alg_agility.len());
        pkt.encode_bytes(&self.ckn, self.ckn_len as usize);
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        self.version = pkt.decode_byte();
        self.priority = pkt.decode_byte();

        self.key_server = false;
        if pkt.buffer[pkt.offset] & 0x80 == 0x80 {
            self.key_server = true;
        }

        self.macsec_desired = false;
        if pkt.buffer[pkt.offset] & 0x40 == 0x40 {
            self.macsec_desired = true;
        }

        self.macsec_capability = (pkt.buffer[pkt.offset] & 0x30) >> 4;

        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as usize) << 8) |
                             pkt.buffer[pkt.offset + 1] as usize;

        let paramset_len_expected : usize = self.sci.len() + self.mi.len() + 4 + self.alg_agility.len();

        if (paramset_len <= paramset_len_expected) ||
           (paramset_len > (paramset_len_expected + 16)) { // no ckn or ckn > 16
            return -1;
        }

        pkt.offset += 2;

        pkt.decode_bytes(&mut self.sci);
        pkt.decode_bytes(&mut self.mi);
        self.mn = pkt.decode_4_bytes();
        pkt.decode_bytes(&mut self.alg_agility);
        pkt.decode_bytes_w_len(&mut self.ckn, (paramset_len - paramset_len_expected) as usize);

        0
    }
}

#[derive(Clone, Copy)]
pub struct mka_peer {
    mi : [u8; 12],
    mn : u32,
}

impl mka_peer {
    pub fn new() -> mka_peer {
        Self {
            mi : [0; 12],
            mn : 0,
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_bytes(&self.mi, self.mi.len());
        pkt.encode_4_bytes(self.mn);
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        pkt.decode_bytes(&mut self.mi);
        self.mn = pkt.decode_4_bytes();

        0
    }
}

pub struct mka_potential_params {
    n_peers : usize,
    peers   : [mka_peer; 16],
}

impl mka_potential_params {
    pub fn new() -> mka_potential_params {
        Self {
            n_peers : 0,
            peers   : [mka_peer::new(); 16]
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(MKA_POTENTIAL_PEER_TYPE);
        pkt.encode_byte(0); //reserved

        pkt.buffer[pkt.offset] = 0;
        let paramset_len = (self.n_peers * 16) as u16;
        set_paramset_len(pkt, paramset_len);
        for i in 0..self.n_peers {
            self.peers[i].encode(pkt);
        }
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        pkt.offset += 1;

        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as usize) << 8) |
                            (pkt.buffer[pkt.offset + 1]) as usize;
        if paramset_len > (16 * 16) { // > 16 peers
            return -1;
        }

        pkt.offset += 2;

        self.n_peers = paramset_len / 16;
        for i in 0..self.n_peers {
            self.peers[i].decode(pkt);
        }

        0
    }
}

pub struct mka_live_params {
    ks_ssci : u8,
    n_peers : usize,
    peers   : [mka_peer; 16],
}

impl mka_live_params {
    pub fn new() -> mka_live_params {
        Self {
            ks_ssci : 0,
            n_peers : 0,
            peers   : [mka_peer::new(); 16]
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(MKA_LIVE_PEER_TYPE);
        pkt.encode_byte(self.ks_ssci);

        pkt.buffer[pkt.offset] = 0;
        let paramset_len = (self.n_peers * 16) as u16;
        set_paramset_len(pkt, paramset_len);
        for i in 0..self.n_peers {
            self.peers[i].encode(pkt);
        }
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        self.ks_ssci = pkt.decode_byte();
        pkt.offset += 1;

        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as usize) << 8) |
                            (pkt.buffer[pkt.offset + 1]) as usize;
        if paramset_len > 16 * 16 {
            return -1;
        }
        pkt.offset += 2;

        self.n_peers = paramset_len / 16;
        for i in 0..self.n_peers {
            self.peers[i].decode(pkt);
        }

        0
    }
}

pub struct mka_dist_params {
    an              : u8,
    conf_off        : u8,
    kn              : u32,
    cipher_suite    : u8,
    wrapped_key     : [u8; 40],
    wrapped_key_len : u16,
}

impl mka_dist_params {
    pub fn new() -> mka_dist_params {
        Self {
            an              : 0,
            conf_off        : 0,
            kn              : 0,
            cipher_suite    : 0,
            wrapped_key     : [0; 40],
            wrapped_key_len : 0,
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(MKA_DIST_PARAM_TYPE);
        pkt.buffer[pkt.offset] = 0;
        pkt.encode_set_bits(self.an, 6);
        pkt.encode_set_bits(self.conf_off, 4);

        let mut paramset_len : u16;

        paramset_len = 4 + self.wrapped_key_len;
        if self.cipher_suite != MKA_CIPHER_GCM_AES_128 {
            paramset_len += 8;
        }

        set_paramset_len(pkt, paramset_len);
        pkt.encode_4_bytes(self.kn);

        match self.cipher_suite {
            MKA_CIPHER_GCM_AES_256 => {
                pkt.encode_bytes(&MKA_GCM_AES_256, 8);
            },
            MKA_CIPHER_GCM_XPN_AES_128 => {
                pkt.encode_bytes(&MKA_GCM_AES_XPN_128, 8);
            },
            MKA_CIPHER_GCM_XPN_AES_256 => {
                pkt.encode_bytes(&MKA_GCM_AES_XPN_256, 8);
            },
            _ => { }
        }

        pkt.encode_bytes(&self.wrapped_key, self.wrapped_key_len as usize);
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        self.an = pkt.buffer[pkt.offset] >> 6;
        self.conf_off = (pkt.buffer[pkt.offset] & 0x30) >> 4;

        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as u16) << 8) |
                            (pkt.buffer[pkt.offset + 1]) as u16;
        let paramset_len_expected = 24; //GCM-AES-128 (24 bytes)
        pkt.offset += 2;

        self.kn = pkt.decode_4_bytes();

        if paramset_len == paramset_len_expected {
            self.wrapped_key_len = 24;
            pkt.decode_bytes_w_len(&mut self.wrapped_key, self.wrapped_key_len as usize);
        } else {
            let mut cipher_suite : [u8; 8] = [0; 8];

            pkt.decode_bytes(&mut cipher_suite);

            match cipher_suite {
                MKA_GCM_AES_256 => {
                    self.wrapped_key_len = 40;
                    self.cipher_suite = MKA_CIPHER_GCM_AES_256;
                },
                MKA_GCM_AES_XPN_128 => {
                    self.wrapped_key_len = 24;
                    self.cipher_suite = MKA_CIPHER_GCM_XPN_AES_128;
                },
                MKA_GCM_AES_XPN_256 => {
                    self.wrapped_key_len = 40;
                    self.cipher_suite = MKA_CIPHER_GCM_XPN_AES_256;
                },
                _ => { return -1 }
            }

            if (self.wrapped_key_len + 8 + 4) != paramset_len {
                return -1;
            }

            pkt.decode_bytes_w_len(&mut self.wrapped_key, self.wrapped_key_len as usize);
        }

        0
    }
}

pub struct mka_macsec_params {
    lan     : u8,
    ltx     : bool,
    lrx     : bool,
    oan     : u8,
    otx     : bool,
    orx     : bool,
    ptx     : bool,
    prx     : bool,
    dp      : bool,
    lkmi    : [u8; 12],
    lkn     : u32,
    lpn     : u32,
    okmi    : [u8; 12],
    okn     : u32,
    opn     : u32,
}

impl mka_macsec_params {
    pub fn new() -> mka_macsec_params {
        Self {
            lan     : 0,
            ltx     : false,
            lrx     : false,
            oan     : 0,
            otx     : false,
            orx     : false,
            ptx     : false,
            prx     : false,
            dp      : false,
            lkmi    : [0; 12],
            lkn     : 0,
            lpn     : 0,
            okmi    : [0; 12],
            okn     : 0,
            opn     : 0,
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(MKA_MACSEC_PARAM_TYPE);
        pkt.encode_set_bits(self.lan, 6);
        if self.ltx {
            pkt.encode_set_bit(5);
        }
        if self.lrx {
            pkt.encode_set_bit(4);
        }
        pkt.encode_set_bits(self.oan, 2);
        if self.otx {
            pkt.encode_set_bit(1);
        }
        if self.orx {
            pkt.encode_set_bit(0);
        }
        pkt.offset += 1;

        pkt.buffer[pkt.offset] = 0;
        if self.ptx {
            pkt.encode_set_bit(7);
        }
        if self.prx {
            pkt.encode_set_bit(6);
        }
        if self.dp {
            pkt.encode_set_bit(5);
        }

        let paramset_len : u16 = self.lkmi.len() as u16 + 4 + 4 +
                                 self.okmi.len() as u16 + 4 + 4;
        set_paramset_len(pkt, paramset_len);

        pkt.encode_bytes(&self.lkmi, self.lkmi.len());
        pkt.encode_4_bytes(self.lkn);
        pkt.encode_4_bytes(self.lpn);

        pkt.encode_bytes(&self.okmi, self.okmi.len());
        pkt.encode_4_bytes(self.okn);
        pkt.encode_4_bytes(self.opn);
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        self.lan = (pkt.buffer[pkt.offset] & 0xC0) >> 6;
        self.ltx = false;
        if pkt.buffer[pkt.offset] & 0x20 == 0x20 {
            self.ltx = true;
        }

        self.lrx = false;
        if pkt.buffer[pkt.offset] & 0x10 == 0x10 {
            self.lrx = true;
        }

        self.oan = (pkt.buffer[pkt.offset] & 0x0C) >> 2;
        self.otx = false;
        if pkt.buffer[pkt.offset] & 0x02 == 0x02 {
            self.otx = true;
        }

        self.orx = false;
        if pkt.buffer[pkt.offset] & 0x01 == 0x01 {
            self.orx = true;
        }
        pkt.offset += 1;

        self.ptx = false;
        if pkt.buffer[pkt.offset] & 0x80 == 0x80 {
            self.ptx = true;
        }

        self.prx = false;
        if pkt.buffer[pkt.offset] & 0x40 == 0x40 {
            self.prx = true;
        }

        self.dp = false;
        if pkt.buffer[pkt.offset] & 0x10 == 0x10 {
            self.dp = true;
        }

        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as usize) << 8) |
                             (pkt.buffer[pkt.offset + 1] as usize);
        pkt.offset += 2;

        if paramset_len != 40 {
            return -1;
        }

        pkt.decode_bytes(&mut self.lkmi);
        self.lkn = pkt.decode_4_bytes();
        self.lpn = pkt.decode_4_bytes();

        pkt.decode_bytes(&mut self.okmi);
        self.okn = pkt.decode_4_bytes();
        self.opn = pkt.decode_4_bytes();

        0
    }
}

pub struct mka_icv {
    icv : [u8; 16]
}

impl mka_icv {
    pub fn new() -> mka_icv {
        Self {
            icv : [0; 16]
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        pkt.encode_byte(MKA_ICV_TYPE);
        pkt.encode_byte(0);

        set_paramset_len(pkt, 16);
        pkt.encode_bytes(&self.icv, 16);
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        let paramset_len = (((pkt.buffer[pkt.offset] & 0x0F) as usize) << 8) |
                             (pkt.buffer[pkt.offset + 1]) as usize;
        if paramset_len != 16 {
            return -1;
        }

        pkt.decode_bytes(&mut self.icv);

        0
    }
}

pub struct mka_valid_params {
    pp  : bool,
    lp  : bool,
    dp  : bool,
    mp  : bool,
    icv : bool,
}

impl mka_valid_params {
    pub fn new() -> mka_valid_params {
        Self {
            pp  : false,
            lp  : false,
            dp  : false,
            mp  : false,
            icv : false,
        }
    }
}

pub struct mka_hdr {
    bh      : mka_basic_params,
    pp      : mka_potential_params,
    lp      : mka_live_params,
    dp      : mka_dist_params,
    mp      : mka_macsec_params,
    icv     : mka_icv,
    valid   : mka_valid_params,
}

impl mka_hdr {
    pub fn new() -> mka_hdr {
        Self {
            bh      : mka_basic_params::new(),
            pp      : mka_potential_params::new(),
            lp      : mka_live_params::new(),
            dp      : mka_dist_params::new(),
            mp      : mka_macsec_params::new(),
            icv     : mka_icv::new(),
            valid   : mka_valid_params::new(),
        }
    }

    pub fn encode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) {
        self.bh.encode(pkt);

        if self.valid.lp {
            self.lp.encode(pkt);
        }
        if self.valid.pp {
            self.pp.encode(pkt);
        }
        if self.valid.mp {
            self.mp.encode(pkt);
        }
        if self.valid.dp {
            self.dp.encode(pkt);
        }
        if self.valid.icv {
            self.icv.encode(pkt);
        }
    }

    pub fn decode(&mut self, pkt : &mut pkt_buffer::netos_pkt_buffer) -> i32 {
        self.bh.decode(pkt);

        loop {
            let mka_subtype = pkt.decode_byte();
            let ret : i32;

            match mka_subtype {
                MKA_POTENTIAL_PEER_TYPE => {
                    ret = self.pp.decode(pkt);
                    if ret != 0 {
                        return ret;
                    }
                    self.valid.pp = true;
                },
                MKA_LIVE_PEER_TYPE => {
                    ret = self.lp.decode(pkt);
                    if ret != 0 {
                        return ret;
                    }
                    self.valid.lp = true;
                },
                MKA_MACSEC_PARAM_TYPE => {
                    ret = self.mp.decode(pkt);
                    if ret != 0 {
                        return ret;
                    }
                    if (self.valid.lp == true) && (self.valid.dp == false) && (self.valid.icv == false) {
                        self.valid.mp = true;
                    } else {
                        return -1;
                    }
                },
                MKA_DIST_PARAM_TYPE => {
                    ret = self.dp.decode(pkt);
                    if ret != 0 {
                        return ret;
                    }
                    if (self.valid.lp == true) && (self.valid.mp == true) && (self.valid.icv == false) {
                        self.valid.dp = true;
                    } else {
                        return -1;
                    }
                },
                MKA_ICV_TYPE => {
                    ret = self.icv.decode(pkt);
                    if ret != 0 {
                        return ret;
                    }
                    self.valid.icv = true;
                },
                _ => { return -1; }
            }
            if pkt.has_short_len() {
                break;
            }
        }

        if !self.valid.icv {
            return -1;
        }

        0
    }
}

