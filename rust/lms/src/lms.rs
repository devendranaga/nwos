#![allow(dead_code)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::fs::File;
use std::io::{self, BufWriter, Write};

// LMOTS types
pub const NETOS_LMOTS_SHA256_N32_W1     : u32 = 1;
pub const NETOS_LMOTS_SHA256_N32_W2     : u32 = 2;
pub const NETOS_LMOTS_SHA256_N32_W4     : u32 = 3;
pub const NETOS_LMOTS_SHA256_N32_W8     : u32 = 4;

// LMS types
pub const NETOS_LMS_SHA256_M32_H5       : u32 = 5;
pub const NETOS_LMS_SHA256_M32_H10      : u32 = 6;
pub const NETOS_LMS_SHA256_M32_H15      : u32 = 7;
pub const NETOS_LMS_SHA256_M32_H20      : u32 = 8;
pub const NETOS_LMS_SHA256_M32_H25      : u32 = 9;

pub struct lms_priv_key {
    levels      : u32,
    lms_type    : u32,
    lmots_type  : u32,
    I           : [u8; 16],
    q           : u32,
    seed        : [u8; 32],
}

impl lms_priv_key {
    pub fn new() -> lms_priv_key {
        Self {
            levels      : 0,
            lms_type    : 0,
            lmots_type  : 0,
            I           : [0; 16],
            q           : 0,
            seed        : [0; 32]
        }
    }

    fn write_u32(val : u32, buf : &mut[u8], off : &mut usize) {
        buf[*off]        = ((val & 0xFF000000) >> 24) as u8;
        buf[*off + 1]    = ((val & 0x00FF0000) >> 16) as u8;
        buf[*off + 2]    = ((val & 0x0000FF00) >> 8) as u8;
        buf[*off + 3]    = (val & 0x000000FF) as u8;

        *off += 4;
    }

    fn write_buf(val : &[u8], len : usize, buf : &mut[u8], off : &mut usize) {

        for i in 0..len {
            buf[*off + i] = val[i];
        }

        *off += len;
    }

    pub fn generate_priv_key(&mut self, lmots_type : u32, lms_type : u32, path : &str) -> io::Result <()> {
        let mut buf : [u8; 64] = [0; 64];
        let mut off = 0;

        rand::fill(&mut self.I);
        rand::fill(&mut self.seed);

        self.lms_type = lms_type;
        self.lmots_type = lmots_type;

        lms_priv_key::write_u32(self.levels, &mut buf, &mut off);
        lms_priv_key::write_u32(self.lms_type, &mut buf, &mut off);
        lms_priv_key::write_u32(self.lmots_type, &mut buf, &mut off);
        lms_priv_key::write_buf(&self.I, self.I.len(), &mut buf, &mut off);
        lms_priv_key::write_u32(self.q, &mut buf, &mut off);
        lms_priv_key::write_buf(&self.seed, self.seed.len(), &mut buf, &mut off);

        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(&buf)?;
        writer.flush()?;

        Ok(())
    }
}

