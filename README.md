PCAP Steganography allows you to embed small secret messages into the least significant bit (LSB) of the IPv4 identifier field of packets in a PCAP file. You can then extract the hidden message from the modified PCAP file.


Think of it as hiding tiny bits of information in plain sight, without touching the packet payload. It’s intended as a demonstration for educational purposes in cybersecurity, network protocols, and steganography.


Features:


Embed secret data into IPv4 packet headers of a PCAP file


Extract hidden data from a steganographed PCAP file


Works entirely offline on PCAP files, not on live network traffic

Dependencies:


libpcap


compile:


gcc -o PCAP_steg PCAP_steg.c -lpcap


Usage:


./PCAP_steg embed input.pcap output.pcap secret.txt


./PCAP_steg extract output.pcap extracted_secret.txt


Limitations:

Only works with IPv4 packets


Fragmented packets not supported


IP checksums are not recalculated so packets can appear invalid


very low bandwidth, 1bit per packet


headers may be modified by NAT, firewalls, network devices breaking hidden data


detectable if monitoring packet header statistics


How it works:

Embed via converting secret file into a bitstream


First 32 bits store length of secret


Each following bit is hidden in the LSB of the IPv4 ID field of successive packets


Extraction via the first 32 bits to determine length, sequentially read LSB of IPv4 ID fields