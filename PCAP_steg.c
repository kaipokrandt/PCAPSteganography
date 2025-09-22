// to run gcc -o PCAP_steg PCAP_steg.c -lpcap
// ./PCAP_steg embed input.pcap output.pcap secret.txt
// ./PCAP_steg extract output.pcap extracted_secret.bin

// create a sample .txt file for "secret" data
// generate a pcap file larger than 1000 packets for testing
// e.g. sudo tcpdump -i eth0 -c 2000 -w input.pcap

// PCAP_steg.c
// embeds secret data into the LSB of the IPv4 identiifier field across IPv4 packets
// extracts secret from IPv4 identifier field LSBs

// this tool is offline only on pcap files

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pcap.h>
#include <arpa/inet.h>

#define ETH_HDR_LEN 14
#define MIN_IP_HDR_LEN 20

// ethernet header
struct eth_hdr {
    uint8_t dest[6];
    uint8_t src[6];
    uint16_t ethertype;
} __attribute__((packed));

// IPv4 header (only relevant fields)
struct ip_hdr {
    #if __BYTE_ORDER == __LITTLE_ENDIAN
        uint8_t ihl:4;
        uint8_t version:4;
    #else
        uint8_t version:4;
        uint8_t ihl:4;
    #endif
    uint8_t tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} __attribute__((packed));

// read whole file into buffer, return size, buffer set to malloc'd data
static long read_file_to_buf(const char *path, uint8_t **buf) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("fopen");
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(sz);
    if (!b) {
        perror("malloc");
        fclose(f);
        return -1;
    }
    if (fread(b, 1, sz, f) != sz) {
        perror("fread");
        free(b);
        fclose(f);
        return -1;
    }
    fclose(f);
    *buf = b;
    return sz;
}

// helper : write single bit into LSB of packet, ID in buffer, return 1 if good, 0 if bad
static int write_bit_into_packet(uint8_t *packet, size_t pktlen, int bit) {

    // basic checks
    if (pktlen < ETH_HDR_LEN + MIN_IP_HDR_LEN) {
        return 0; // no good, too small
    }

    //check ethertype
    uint16_t ethertype = (packet[12] << 8) | packet[13];
    if (ethertype != 0x0800) {
        return 0; // not IPv4
    }

   uint8_t ip_offset = ETH_HDR_LEN;
   uint8_t version_ihl = packet[ip_offset];
   uint8_t version = version_ihl >> 4;
   uint8_t ihl = version_ihl & 0x0F;
   if (version != 4 || ihl < 5) {
       return 0; // not IPv4 or invalid header length
   }
   size_t ip_hdr_bytes = ihl * 4;
   if (pktlen < ETH_HDR_LEN + ip_hdr_bytes) {
       return 0; // not enough for full IP header
   }
   uint16_t id = (packet[ip_offset + 4] << 8) | packet[ip_offset + 5];
   id = (id & 0xFFFE) | (bit & 0x1); // set LSB to bit
   packet[ip_offset + 4] = (id >> 8) & 0xFF;
   packet[ip_offset + 5] = id & 0xFF;
   return 1; // success
}

// helper : read LSB bit from packet ID, returns -1 if bad, 0 or 1 if good
static int read_bit_from_packet(const uint8_t *packet, size_t pktlen) {
    if (pktlen < ETH_HDR_LEN + MIN_IP_HDR_LEN) {
        return -1; // no good, too small
    }
    uint16_t ethertype = (packet[12] << 8) | packet[13];
    if (ethertype != 0x0800) {
        return -1; // not IPv4
    }
    uint8_t ip_offset = ETH_HDR_LEN;
    uint8_t version_ihl = packet[ip_offset];
    uint8_t version = version_ihl >> 4;
    uint8_t ihl = version_ihl & 0x0F;
    if (version != 4 || ihl < 5) {
        return -1; // not IPv4 or invalid header length
    }
    size_t ip_hdr_bytes = ihl * 4;
    if (pktlen < ETH_HDR_LEN + ip_hdr_bytes) {
        return -1; // not enough for full IP header
    }
    uint16_t id = (packet[ip_offset + 4] << 8) | packet[ip_offset + 5];
    return id & 0x1; // return LSB
}

// embed function
static int embed(const char *in_pcap, const char *out_pcap, const char *secret_path) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pin = pcap_open_offline(in_pcap, errbuf);
    if (!pin) {
        fprintf(stderr, "pcap_open_offline: %s\n", errbuf);
        return -1;
    } else {
        fprintf(stderr, "Opened input pcap: %s\n", in_pcap);
        fflush(stderr);
    }

    pcap_dumper_t *dout = NULL;
    pcap_t *ptmp = NULL;

    // prepare dumper, need pcap_t, pcap_dump_open, pcap_open_dead
    ptmp = pcap_open_dead(DLT_EN10MB, 65535); // dummy pcap_t
    if (!ptmp) {
        fprintf(stderr, "pcap_open_dead failed\n");
        pcap_close(pin);
        return -1;
    } else {
        fprintf(stderr, "Prepared pcap dumper : %s\n", out_pcap);
        fflush(stderr);
    }
    dout = pcap_dump_open(ptmp, out_pcap);
    if (!dout) {
        fprintf(stderr, "pcap_dump_open: %s\n", pcap_geterr(ptmp));
        pcap_close(pin);
        pcap_close(ptmp);
        return -1;
    } else {
        fprintf(stderr, "Opened output pcap: %s\n", out_pcap);
        fflush(stderr);
    }

    // load secret
    uint8_t *secret = NULL;
    long secret_len = read_file_to_buf(secret_path, &secret);
    if (secret_len < 0) {
        pcap_close(pin);
        pcap_dump_close(dout);
        pcap_close(ptmp);
        return -1;
    }

    // build bitstream
    uint32_t len32 = (uint32_t)secret_len;
    size_t total_bits = 32 + (size_t)secret_len * 8; // 32 bits for length + data bits
    uint8_t *bits = malloc(total_bits);
    if (!bits) {
        perror("malloc");
        free(secret);
        pcap_close(pin);
        pcap_dump_close(dout);
        pcap_close(ptmp);
        return -1;
    }
    // first 32 bits are length
    for (int i = 0; i < 32; i++) {
        bits[i] = (len32 >> (31 - i)) & 0x1;
    }
    // payload bits
    for (size_t b = 0; b < (size_t)secret_len; b++) {
        for (int bit = 0; bit < 8; bit++) {
            bits[32 + b * 8 + bit] = (secret[b] >> (7 - bit)) & 0x1;
        }
    }

    // iterate packets and write bits into first total_bits IPv4 packets
    struct pcap_pkthdr *hdr;
    const uint8_t *pkt;
    size_t bit_index = 0;
    int res;
    while ((res = pcap_next_ex(pin, &hdr, &pkt)) >= 0) {
        // make writable copy
        uint8_t *pkt_copy = malloc(hdr->caplen);
        if (!pkt_copy) {
            perror("malloc");
            break;
        }
        memcpy(pkt_copy, pkt, hdr->caplen);

        if (bit_index < total_bits) {
            if (write_bit_into_packet(pkt_copy, hdr->caplen, bits[bit_index])) {
                bit_index++;
            }
        }
        pcap_dump((u_char *)dout, hdr, pkt_copy);
        free(pkt_copy);
    }
    if (res == -1) {
        fprintf(stderr, "pcap_next_ex error: %s\n", pcap_geterr(pin));
    }
    if (bit_index < total_bits) {
        fprintf(stderr, "Warning: not all bits embedded, only %zu of %zu\n", bit_index, total_bits);
    } else {
        printf("Successfully embedded %zu bytes of secret data\n", secret_len);
    }
    // cleanup
    free(bits);
    free(secret);
    pcap_close(pin);
    pcap_dump_close(dout);
    pcap_close(ptmp);
    return 0;
}

// extract function
static int extract(const char *in_pcap, const char *out_secret_path) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pin = pcap_open_offline(in_pcap, errbuf);
    if (!pin) {
        fprintf(stderr, "pcap_open_offline: %s\n", errbuf);
        return -1;
    }

    struct pcap_pkthdr *hdr;
    const uint8_t *pkt;
    int res;
    size_t bit_index = 0;
    uint8_t len_bits[32];
    uint32_t message_len = 0;
    uint8_t *payload_bits = NULL;

    // read all bits in a single loop
    while ((res = pcap_next_ex(pin, &hdr, &pkt)) >= 0) {
        int b = read_bit_from_packet(pkt, hdr->caplen);
        if (b < 0) continue; // skip non-IPv4 packets

        if (bit_index < 32) {
            len_bits[bit_index++] = (uint8_t)b;
            if (bit_index == 32) {
                // convert length bits to integer
                for (int i = 0; i < 32; i++)
                    message_len = (message_len << 1) | (len_bits[i] & 1);
                printf("Extracted message length: %u bytes\n", message_len);
                if (message_len == 0) {
                    FILE *outf = fopen(out_secret_path, "wb");
                    if (outf) fclose(outf);
                    pcap_close(pin);
                    return 0;
                }
                payload_bits = malloc((size_t)message_len * 8);
                if (!payload_bits) {
                    perror("malloc");
                    pcap_close(pin);
                    return 1;
                }
            }
        } else if (bit_index < 32 + message_len * 8) {
            payload_bits[bit_index - 32] = (uint8_t)b;
            bit_index++;
        } else {
            break; // collected all bits
        }
    }

    if (bit_index < 32 + message_len * 8) {
        fprintf(stderr, "Warning: not enough IPv4 packets to read full message, got %zu of %zu bits\n",
                bit_index - 32, (size_t)message_len * 8);
    }

    // reconstruct message bytes
    FILE *outf = fopen(out_secret_path, "wb");
    if (!outf) {
        perror("fopen");
        free(payload_bits);
        pcap_close(pin);
        return 1;
    }

    size_t full_bytes = (bit_index - 32) / 8;
    for (size_t b = 0; b < full_bytes; b++) {
        uint8_t byte = 0;
        for (int bit = 0; bit < 8; bit++) {
            byte = (byte << 1) | (payload_bits[b * 8 + bit] & 1);
        }
        fwrite(&byte, 1, 1, outf);
    }
    fclose(outf);
    free(payload_bits);
    pcap_close(pin);

    if (full_bytes < message_len)
        printf("Extracted partial secret file with %zu bytes\n", full_bytes);
    else
        printf("Successfully extracted %u bytes of secret data\n", message_len);

    return 0;
}


int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  %s embed <input.pcap> <output.pcap> <secret.txt>\n", argv[0]);
        fprintf(stderr, "  %s extract <input.pcap> <extracted_secret.bin>\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "embed") == 0) {
        if (argc != 5) {
            fprintf(stderr, "Usage: %s embed <input.pcap> <output.pcap> <secret.txt>\n", argv[0]);
            return 1;
        }
        return embed(argv[2], argv[3], argv[4]);
    } 
    else if (strcmp(argv[1], "extract") == 0) {
        if (argc != 4) {
            fprintf(stderr, "Usage: %s extract <input.pcap> <extracted_secret.bin>\n", argv[0]);
            return 1;
        }
        return extract(argv[2], argv[3]);
    } 
    else {
        fprintf(stderr, "Unknown command: %s\n", argv[1]);
        return 1;
    }
}



// capacity = number of IPv4 packets in pcap file / 8 - 4 bytes for length
// so a pcap with 1000 IPv4 packets can hold 122 bytes of secret data
// limitations: only works with IPv4 packets, does not handle fragmentation, does not recalculate checksums
// use with caution, this is a simple demo tool
// IP.ID LSB (1 bit per IPv4 packet), increased by using multiple LSBs of IP.ID (more detectable)
// could also use other fields, e.g. IP.TTL LSB, TCP/UDP source/dest port LSB, etc.
// embedding in payload bytes is also possible, but more complex due to variable payload sizes
// this is a simple demo, not production quality code


// use cases : secret comms, watermarking, data exfiltration
// embed secret messages into the LSB to transmit normal looking packets and network traffic
// malicious software could use this to exfiltrate data from a network, leaking data without triggering IDS/IPS alert
// fingerprinting/watermarking content, trace leaks across network

// to do: pseudo-random packet selection using shared key, or encode bitstream across multiple header fields
