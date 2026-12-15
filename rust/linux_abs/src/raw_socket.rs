#![allow(non_camel_case_types)]
#![allow(dead_code)]

use crate::net_ioctl;
use crate::error_codes;
use error_codes::netos_error_codes;

pub struct raw_socket {
    ifname : String,
    pub fd : i32,
    ifindex : u32,
    mac : [u8; 6],
}

impl raw_socket {
    pub fn new() -> raw_socket {
        raw_socket {
            ifname : String::new(),
            fd : -1,
            ifindex : 0,
            mac : [0; 6]
        }
    }

    pub fn create(&mut self, device_name: & String) -> Option<netos_error_codes> {
        unsafe {
            // create the raw socket
            self.fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (libc::ETH_P_ALL as u16).to_be() as libc::c_int);
            if self.fd < 0 {
                return Some(netos_error_codes::Netos_Error_Raw_Sock_Create_Failure);
            }
        }

        // setup promiscuous mode of operation
        let mut err = net_ioctl::net_ioctl::modify_promisc(device_name, self.fd, true);
        match err {
            Some(netos_error_codes::Netos_Error_No_Error) => {
                // get interface index
                let res = net_ioctl::net_ioctl::get_ifindex(device_name, self.fd);
                match res {
                    Ok(value) => self.ifindex = value,
                    Err(err) => { return Some(err); }
                }
            },
            _ => {
                return err;
            }
        }

        // get the interface mac address
        err = net_ioctl::net_ioctl::get_mac_addr(device_name, self.fd, &mut self.mac);
        match err {
            Some(netos_error_codes::Netos_Error_No_Error) => {
                // copy device name
                self.ifname = device_name.clone();
            },
            _ => {
                return err;
            }
        }

        match net_ioctl::net_ioctl::get_ifindex(device_name, self.fd) {
            Ok(value) => self.ifindex = value,
            Err(err) => { return Some(err); }
        }

        unsafe {
            let mut sll : libc::sockaddr_ll = std::mem::zeroed();
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            sll.sll_ifindex = self.ifindex as i32;

            let ret = libc::bind(self.fd,
                                 &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                                 std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t);
            if ret < 0 {
                return Some(netos_error_codes::Netos_Error_Raw_Sock_Bind_Failure);
            }
        }


        return Some(netos_error_codes::Netos_Error_No_Error);
    }

    pub fn send(&self, frame : &[u8]) -> Result<usize, netos_error_codes> {
        if self.fd < 0 {
            return Err(netos_error_codes::Netos_Error_Raw_Sock_Not_Open);
        }

        unsafe {
            let ret = libc::send(self.fd, frame.as_ptr() as *const libc::c_void,
                                 frame.len(), 0);
            if ret < 0 {
                return Err(netos_error_codes::Netos_Error_Raw_Sock_Send_Failure);
            }
            Ok(ret as usize)
        }
    }

    pub fn recv(&self, buf : &mut [u8]) -> Result<usize, netos_error_codes> {
        if self.fd < 0 {
            return Err(netos_error_codes::Netos_Error_Raw_Sock_Not_Open);
        }

        loop {
            unsafe {
                let mut sll : libc::sockaddr_ll = std::mem::zeroed();
                let mut sll_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;

                let ret = libc::recvfrom(self.fd, buf.as_mut_ptr() as *mut libc::c_void,
                                         buf.len(), 0,
                                         &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                                         &mut sll_len);
                if ret < 0 {
                    let errno = *libc::__errno_location();
                    return match errno {
                        libc::EINTR => continue,
                        libc::EAGAIN => Err(netos_error_codes::Netos_Error_Raw_Sock_Recv_Timeout),
                        _ => Err(netos_error_codes::Netos_Error_Raw_Sock_Recv_Failure),
                    };
                }

                return Ok(ret as usize);
            }
        }
    }

    pub fn close(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd); }
            self.fd = -1;
        }
    }
}

impl Drop for raw_socket {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct socket {
    raw : raw_socket
}

impl socket {
}
