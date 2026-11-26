
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr
from datetime import datetime
import socket
def find_wifi_interface():

    for interface in get_if_list():
        try:
            ip = get_if_addr(interface)

            if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
                return interface, ip

        except:
            pass

    return None, None

def packet_info(packet):

    if packet.haslayer(IP):

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if packet.haslayer(TCP):
            protocol = "TCP"

        elif packet.haslayer(UDP):
            protocol = "UDP"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        else:
            protocol = "Other"

        packet_size = len(packet)

        packet_time = datetime.fromtimestamp(
            float(packet.time)
        )

        print("\n===================================")
        print("          PACKET DETECTED")
        print("===================================")

        print("Source IP      :", source_ip)
        print("Destination IP :", destination_ip)
        print("Protocol       :", protocol)
        print("Packet Size    :", packet_size, "bytes")
        print("Time           :", packet_time)

        print("===================================")

print("\n===================================")
print("       BASIC NETWORK SNIFFER")
print("===================================")

interface, ip_address = find_wifi_interface()

if interface is None:

    print("No suitable network interface found.")
    print("Check your Wi-Fi connection.")

else:

    print("Network Interface:", interface)
    print("Your IP Address  :", ip_address)

    print("\nStarting packet capture...")
    print("Capturing 20 packets.")
    print("Please wait...\n")

    try:

        sniff(
            iface=interface,
            prn=packet_info,
            count=20,
            store=False
        )

        print("\nPacket capturing completed!")

    except PermissionError:

        print("Permission denied!")
        print("Try running VS Code as Administrator.")

    except Exception as error:

        print("An error occurred:", error)
