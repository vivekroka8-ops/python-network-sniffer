# Python Network Sniffer

A lightweight packet sniffer built with Python and Scapy to capture and analyze live network traffic on Windows/Linux interfaces.

## Features
- Auto-detects active private network interfaces (`192.168.x.x`, `10.x.x.x`, `172.x.x.x`)
- Captures IPv4 packets and classifies `TCP`, `UDP`, and `ICMP` traffic
- Displays source/destination IPs, packet size, and timestamps

## Setup & Usage
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
