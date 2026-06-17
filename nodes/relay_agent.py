import scapy.all as scapy
from scapy.layers.dhcp import DHCPOptions

# Nokia Option 82 Monkey Patch
DHCPOptions[82] = "nokia_opt82"

IFACE = "enp0s2"
RELAY_IP = "192.168.128.5"
SERVER_IP = "192.168.128.3"
RELAY_MAC = scapy.get_if_hwaddr(IFACE)
NOKIA_PAYLOAD = b'\x01\x06Port-5\x02\x07Nokia-1'

def inject_option82(dhcp_options):
    new_options = []
    end_found = False
    for opt in dhcp_options:
        if opt == "end":
            new_options.append((82, NOKIA_PAYLOAD))
            new_options.append("end")
            end_found = True
        elif isinstance(opt, tuple) and (opt[0] == 82 or opt[0] == "nokia_opt82"):
            pass # Remove existing Option 82 to prevent duplicates
        else:
            new_options.append(opt)
    
    # Failsafe: If no 'end' was found, append it anyway
    if not end_found:
        new_options.append((82, NOKIA_PAYLOAD))
        new_options.append("end")
        
    return new_options

def process_packet(packet):
    if not packet.haslayer(scapy.DHCP):
        return

    msg_type = None
    for opt in packet[scapy.DHCP].options:
        if isinstance(opt, tuple) and opt[0] == 'message-type':
            msg_type = opt[1]

    # From Client (Discover = 1, Request = 3) -> Forward to Server
    # Only forward packets that haven't already been relayed (giaddr == 0.0.0.0)
    if msg_type in [1, 3] and packet[scapy.IP].dst == "255.255.255.255" and packet[scapy.BOOTP].giaddr == "0.0.0.0":
        if packet[scapy.BOOTP].giaddr != "0.0.0.0": return
        print(f"[*] Relay received DHCP {msg_type} from Client. Injecting Option 82...")
        
        # Modify BOOTP
        bootp = packet[scapy.BOOTP].copy()
        bootp.giaddr = RELAY_IP
        bootp.remove_payload()
        
        # Modify DHCP
        dhcp = packet[scapy.DHCP].copy()
        dhcp.options = inject_option82(dhcp.options)
        
        # Craft new packet
        ether = scapy.Ether(src=RELAY_MAC, dst="ff:ff:ff:ff:ff:ff") # Broadcast or Server MAC
        ip = scapy.IP(src=RELAY_IP, dst=SERVER_IP)
        udp = scapy.UDP(sport=67, dport=67)
        
        new_pkt = ether / ip / udp / bootp / dhcp
        scapy.sendp(new_pkt, iface=IFACE, verbose=False)
        print(f"[*] Forwarded DHCP {msg_type} to Server {SERVER_IP}")

    # From Server (Offer = 2, Ack = 5) -> Forward to Client
    elif msg_type in [2, 5] and packet[scapy.IP].src == SERVER_IP and packet[scapy.BOOTP].giaddr == RELAY_IP:
        print(f"[*] Relay received DHCP {msg_type} from Server. Forwarding to Client...")
        
        bootp = packet[scapy.BOOTP].copy()
        bootp.remove_payload()
        dhcp = packet[scapy.DHCP].copy()
        
        # Relay generally forwards to broadcast
        ether = scapy.Ether(src=RELAY_MAC, dst="ff:ff:ff:ff:ff:ff")
        ip = scapy.IP(src=RELAY_IP, dst="255.255.255.255")
        udp = scapy.UDP(sport=67, dport=68)
        
        new_pkt = ether / ip / udp / bootp / dhcp
        scapy.sendp(new_pkt, iface=IFACE, verbose=False)

def main():
    print(f"[*] Starting Relay Agent on {IFACE}...")
    print(f"[*] Giaddr: {RELAY_IP} | Server: {SERVER_IP}")
    scapy.sniff(iface=IFACE, filter="(udp port 67 or udp port 68) and not host 192.168.128.1", prn=process_packet, store=False)

if __name__ == "__main__":
    main()
