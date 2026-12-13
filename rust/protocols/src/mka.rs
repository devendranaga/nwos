#![allow(non_camel_case_types)]
#![allow(dead_code)]

pub const MKA_LIVE_PEER_TYPE        : u8 = 1;
pub const MKA_POTENTIAL_PEER_TYPE   : u8 = 2;
pub const MKA_MACSEC_PARAM_TYPE     : u8 = 3;
pub const MKA_DIST_PARAM_TYPE       : u8 = 4;
pub const MKA_ICV_TYPE              : u8 = 255;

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
        }
    }

    pub fn encode() -> i32 {
        -1
    }

    pub fn decode() -> i32 {
        -1
    }
}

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
}

pub struct mka_potential_params {
    n_peers : u32,
    peers   : [mka_peer; 16],
}

impl mka_potential_params {
    pub fn new() -> mka_potential_params {
        Self {
            n_peers : 0,
            peers   : [mka_peer::new(); 16]
        }
    }
}

pub struct mka_live_params {
    ks_ssci : u8,
    peers   : [mka_peer; 16],
}

pub struct mka_dist_params {
    an              : u8,
    conf_off        : u8,
    kn              : u32,
    cipher_suite    : [u8; 8],
    wrapped_key     : [u8; 40],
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

pub struct mka_icv {
    icv : [u8; 16]
}

pub struct mka_hdr {
    bh  : mka_basic_params,
    pp  : mka_potential_params,
    lp  : mka_live_params,
    dp  : mka_dist_params,
    mp  : mka_macsec_params,
    icv : mka_icv,
}

