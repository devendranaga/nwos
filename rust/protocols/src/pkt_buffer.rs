#![allow(non_camel_case_types)]

pub struct netos_pkt_buffer {
    pub buffer : [u8; 4096 * 16],
    pub offset : usize,
    pub rx_len : usize,
}

impl netos_pkt_buffer {
    pub fn new() -> Self {
        Self {
            buffer : [0; 4096 * 16],
            offset : 0,
            rx_len : 0,
        }
    }

    pub fn has_short_len(&mut self) -> bool {
        self.offset >= self.rx_len
    }

    pub fn decode_2_bytes(&mut self) -> u16 {
        let u16_val = ((self.buffer[self.offset] as u16) << 8) |
                       (self.buffer[self.offset + 1]) as u16;
        self.offset += 2;

        u16_val
    }

    pub fn encode_byte(&mut self, val : u8) {
        self.buffer[self.offset] = val;
        self.offset += 1;
    }

    pub fn encode_bytes(&mut self, val : &[u8], len : usize) {
        for i in 0..len {
            self.buffer[i + self.offset] = val[i];
        }
        self.offset += len;
    }

    pub fn encode_set_bit(&mut self, pos : u8) {
        self.buffer[self.offset] |= 1 << pos;
    }

    pub fn encode_set_bits(&mut self, val : u8, shift : u8) {
        self.buffer[self.offset] |= val << shift;
    }

    pub fn decode_byte(&mut self) -> u8 {
        let u8_val = self.buffer[self.offset];
        self.offset += 1;

        u8_val
    }

    pub fn decode_bytes(&mut self, val : &mut [u8]) {
        for i in 0..val.len() {
            val[i] = self.buffer[i + self.offset];
        }
        self.offset += val.len();
    }

    pub fn decode_bytes_w_len(&mut self, val : &mut [u8], len : usize) {
        for i in 0..len {
            val[i] = self.buffer[i + self.offset];
        }
        self.offset += len;
    }

    pub fn encode_2_bytes(&mut self, val : u16) {
        self.buffer[self.offset]        = ((val & 0xFF00) >> 8) as u8;
        self.buffer[self.offset + 1]    = (val & 0x00FF) as u8;
        self.offset += 2;
    }

    pub fn encode_4_bytes(&mut self, val : u32) {
        self.buffer[self.offset]        = ((val & 0xFF000000) >> 24) as u8;
        self.buffer[self.offset + 1]    = ((val & 0x00FF0000) >> 16) as u8;
        self.buffer[self.offset + 2]    = ((val & 0x0000FF00) >> 8) as u8;
        self.buffer[self.offset + 3]    = (val & 0x000000FF) as u8;
        self.offset += 4;
    }

    pub fn decode_4_bytes(&mut self) -> u32 {
        let u32_val = ((self.buffer[self.offset] as u32) << 24) |
                      ((self.buffer[self.offset + 1] as u32) << 16) |
                      ((self.buffer[self.offset + 2] as u32) << 8) |
                      ((self.buffer[self.offset + 3] as u32));
        self.offset += 4;

        u32_val
    }
    pub fn decode_macaddr(&mut self, mac_ptr : &mut [u8; 6]) {
        mac_ptr[0] = self.buffer[self.offset];
        mac_ptr[1] = self.buffer[self.offset] + 1;
        mac_ptr[2] = self.buffer[self.offset] + 2;
        mac_ptr[3] = self.buffer[self.offset] + 3;
        mac_ptr[4] = self.buffer[self.offset] + 4;
        mac_ptr[5] = self.buffer[self.offset] + 5;
        self.offset += 6;
    }

    pub fn set_len(&mut self, len : usize) { self.rx_len = len; }

    pub fn has_min_len(&mut self, len : usize) -> bool {
        return (self.offset + len) <= self.rx_len;
    }

    pub fn remaining_rx_len(&mut self) -> usize {
        if self.rx_len > self.offset {
            return self.rx_len - self.offset;
        }
        0
    }
}

