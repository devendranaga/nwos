pub mod eth;
pub mod arp;
pub mod macsec;
pub mod mka;
pub mod chksum;
pub mod ipv4;
pub mod ipv6;
pub mod icmp;
pub mod udp;
pub mod tcp;
pub mod icmp6;
pub mod pkt_buffer;
pub mod pkt_struct;
pub mod netos_status;
pub mod dot1x_mka;
pub mod protocols;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}
