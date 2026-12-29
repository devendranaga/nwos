#![allow(unused_imports)]

use clap::{Arg, ArgAction, Command};
use pcapng::pcap;
use protocols::pkt_buffer::netos_pkt_buffer;
use protocols::eth;
use protocols::arp;
use protocols::ipv4;
use protocols::icmp;
use protocols::udp;
use protocols::tcp;
use protocols::icmp6;
use protocols::pkt_struct;

use std::io::{Cursor, Write};

fn netos_pktdump_print_decoded_frame(pkt_s : &mut pkt_struct::packet) {
    let mut buf = [0u8; 2048];
    let mut cursor = Cursor::new(&mut buf[..]);

    if pkt_s.valid.eth {
        write!(cursor, "DA: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        pkt_s.eth_hdr.dst[0],
                        pkt_s.eth_hdr.dst[1],
                        pkt_s.eth_hdr.dst[2],
                        pkt_s.eth_hdr.dst[3],
                        pkt_s.eth_hdr.dst[4],
                        pkt_s.eth_hdr.dst[5]).unwrap();

        write!(cursor, " SA: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        pkt_s.eth_hdr.src[0],
                        pkt_s.eth_hdr.src[1],
                        pkt_s.eth_hdr.src[2],
                        pkt_s.eth_hdr.src[3],
                        pkt_s.eth_hdr.src[4],
                        pkt_s.eth_hdr.src[5]).unwrap();

        write!(cursor, " 0x{:04x}({})",
                        pkt_s.eth_hdr.ethertype,
                        eth::get_ethertype(pkt_s.eth_hdr.ethertype)).unwrap();
    }
    if pkt_s.valid.ipv4 {
        write!(cursor, " IP src : {} dst : {}",
                        ipv4::to_ip_fmt(pkt_s.ipv4_hdr.src_ipaddr),
                        ipv4::to_ip_fmt(pkt_s.ipv4_hdr.dst_ipaddr)).unwrap();
    }

    let written = cursor.position() as usize;
    let text = std::str::from_utf8(&buf[..written]).unwrap();
    println!("{}", text);
}

fn netos_pktdump_parse_frame(pkt : &mut pcap::netos_pcap_packet_header) {
    let mut pkt_buf = netos_pkt_buffer::new();
    let mut i = 0;

    while i < pkt.incl_len as usize {
        pkt_buf.buffer[i] = pkt.packet_data[i];
        i += 1;
    }

    pkt_buf.offset = 0;
    pkt_buf.rx_len = pkt.incl_len as usize;

    let mut pkt_s = pkt_struct::packet::new();
    let ret = pkt_s.parse(&mut pkt_buf);
    if ret != 0 {
        return;
    }
    netos_pktdump_print_decoded_frame(&mut pkt_s);
}

fn netos_pktdump_read_callback(pkt : &mut pcap::netos_pcap_packet_header) {
    netos_pktdump_parse_frame(pkt);
}

fn netos_pktdump_pcapfile_parse(filename : &String, summarize : bool) {
    let mut pcap_parser = pcap::netos_pcap_parser::new(netos_pktdump_read_callback);
    let ret = pcap_parser.read(filename.to_string());
    if ret != 0 {
        println!("invalid pcap file format in {}", filename);
    }
}

fn main() {
    let matches = Command::new("pktdump")
                    .version("1.0.0")
                    .author("Devendra Naga")
                    .about("xyz")
                    .arg(
                        Arg::new("pcap filename")
                            .short('p')
                            .long("pcapfile")
                            .value_name("FILE")
                            .help("PCAP file path")
                            .default_value("")
                    )
                    .arg(
                        Arg::new("summarize")
                            .short('r')
                            .long("summarize")
                            .value_name("summarize")
                            .help("summarize the PCAP file")
                            .action(ArgAction::SetTrue)
                    )
                    .get_matches();

    let pcap_filename = matches.get_one::<String>("pcap filename").unwrap();
    let summarize = matches.get_flag("summarize");

    if pcap_filename != "" {
        println!("pcapfile : {}", pcap_filename);
        netos_pktdump_pcapfile_parse(&pcap_filename, summarize);
    }
}

