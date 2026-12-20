#![allow(non_camel_case_types)]

use crate::mka;

pub struct mka_peer_info {
    mi : [u8; 12],
    mn : u32,
}

pub struct mka_instance {
    mi : [u8; 12],
    mn : u32,
    peers : Vec<mka_peer_info>,
}
