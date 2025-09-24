# PCAPSteganography

PCAPSteganography is a tool that allows you to hide secret messages in the IPv4 identifier field of packets within a PCAP file. This technique can be used for covert data transmission within network captures.

---

## Features

- **Embed secret messages** into PCAP files.  
- **Extract hidden messages** from steganographed PCAP files.  
- Works entirely offline — no live network traffic is required.

---

## Dependencies

- `libpcap` for packet capture and analysis.  
- A C compiler (e.g., GCC) to compile the source code.

---

## Compiling the Tool

```
gcc -o PCAP_Steganography PCAP_steg.c -lpcap
```

This produces an executable called `PCAP_Steganography`.

---

## Capturing PCAP Files

Before using the tool, you need a PCAP file. You can capture network traffic using Wireshark or tcpdump.

### Using Wireshark

1. **Install Wireshark**: [https://www.wireshark.org/download.html](https://www.wireshark.org/download.html)  
2. **Start Wireshark** and select your network interface (e.g., `eth0`, `wlan0`).  
3. **Start capturing** by clicking the shark fin icon.  
4. **Stop capturing** by clicking the red square icon when done.  
5. **Save the capture**: `File > Save As...`, choose a `.pcap` file.  

### Using tcpdump

1. **Install tcpdump**:

```
sudo apt-get install tcpdump   # Linux (Ubuntu/Debian)
```

2. **Capture traffic**:

```
sudo tcpdump -i <interface> -s 65535 -w capture.pcap
```

Replace `<interface>` with your network interface.  

3. **Stop capture**: Press `Ctrl+C`.

---

## Usage

### Embedding a Message

```
./PCAP_Steganography embed input.pcap output.pcap secret.txt
```

- `input.pcap`: Original PCAP file  
- `output.pcap`: PCAP file with the embedded message  
- `"Your secret message"`: The message to hide  

### Extracting a Message

```
./PCAP_Steganography extract output.pcap
```

- `input.pcap`: PCAP file containing the hidden message  
- The extracted message will be printed in the terminal  

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## Notes

- Ensure your PCAP files contain enough IPv4 packets to embed the message.  
- For security and privacy, avoid using sensitive network traffic in public PCAP files.
- Please do not convert this tool to use for live traffic packet embedding.
