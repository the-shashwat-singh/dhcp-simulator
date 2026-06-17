import scapy.all as scapy
import threading
import time
import uuid
import subprocess
from scapy.layers.dhcp import DHCPOptions

# Nokia Option 82 Monkey Patch
DHCPOptions[82] = "nokia_opt82"

IFACE = "enp0s2"
CLIENT_MAC = scapy.get_if_hwaddr(IFACE)
XID = int(uuid.uuid4().hex[:8], 16)
EXPECTED_SERVER = "192.168.128.3"

state = "INIT"
offered_ip = None
server_id = None

def handle_packet(packet):
    global state, offered_ip, server_id
    
    if not packet.haslayer(scapy.DHCP):
        return

    options = packet[scapy.DHCP].options
    msg_type = None
    sid = None
    
    for opt in options:
        if isinstance(opt, tuple):
            if opt[0] == 'message-type':
                msg_type = opt[1]
            elif opt[0] == 'server_id':
                sid = opt[1]

    # Handle Offer
    if msg_type == 2 and state == "SELECTING":  # Offer
        if packet[scapy.BOOTP].xid == XID:
            if sid != EXPECTED_SERVER:
                print(f"[!] Ignoring Rogue DHCP Offer from {sid}")
                return
                
            offered_ip = packet[scapy.BOOTP].yiaddr
            server_id = sid
            print(f"[*] Received DHCP Offer: IP {offered_ip} from Server {server_id}")
            state = "REQUESTING"
            send_request(offered_ip, server_id)

    # Handle Ack
    elif msg_type == 5 and state == "REQUESTING":  # Ack
        if packet[scapy.BOOTP].xid == XID:
            if sid != EXPECTED_SERVER:
                return
                
            print(f"[*] Received DHCP Ack. Lease acquired for {offered_ip}!")
            
            subnet_mask = "255.255.255.0"
            for opt in options:
                if isinstance(opt, tuple) and opt[0] == 'subnet_mask':
                    subnet_mask = opt[1]
                    
            # Convert subnet mask to CIDR notation
            try:
                cidr = sum([bin(int(x)).count('1') for x in subnet_mask.split('.')])
            except Exception:
                cidr = 24
                
            print(f"[*] Binding {offered_ip}/{cidr} to interface {IFACE}...")
            try:
                subprocess.run(["sudo", "ip", "addr", "flush", "dev", IFACE], check=True)
                subprocess.run(["sudo", "ip", "addr", "replace", f"{offered_ip}/{cidr}", "dev", IFACE], check=True)
                subprocess.run(["sudo", "ip", "link", "set", "dev", IFACE, "up"], check=True)
                
                print("[*] Verifying IP binding:")
                result = subprocess.run(["ip", "a", "show", IFACE], capture_output=True, text=True)
                print(result.stdout)
            except subprocess.CalledProcessError as e:
                print(f"[!] Failed to bind IP to OS interface: {e}")
                
            state = "BOUND"

def send_discover():
    global state
    print("[*] Sending DHCP Discover...")
    ether = scapy.Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
    ip = scapy.IP(src="0.0.0.0", dst="255.255.255.255")
    udp = scapy.UDP(sport=68, dport=67)
    bootp = scapy.BOOTP(chaddr=scapy.mac2str(CLIENT_MAC), xid=XID, flags=0x8000)
    dhcp = scapy.DHCP(options=[("message-type", "discover"), "end"])
    
    packet = ether / ip / udp / bootp / dhcp
    scapy.sendp(packet, iface=IFACE, verbose=False)
    state = "SELECTING"

def send_request(requested_ip, sid):
    print(f"[*] Sending DHCP Request for {requested_ip}...")
    ether = scapy.Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
    ip = scapy.IP(src="0.0.0.0", dst="255.255.255.255")
    udp = scapy.UDP(sport=68, dport=67)
    bootp = scapy.BOOTP(chaddr=scapy.mac2str(CLIENT_MAC), xid=XID, flags=0x8000)
    dhcp = scapy.DHCP(options=[
        ("message-type", "request"),
        ("requested_addr", requested_ip),
        ("server_id", sid),
        "end"
    ])
    
    packet = ether / ip / udp / bootp / dhcp
    scapy.sendp(packet, iface=IFACE, verbose=False)

def main():
    # Start sniffer in background
    sniffer = threading.Thread(target=scapy.sniff, kwargs={
        "iface": IFACE, 
        "filter": "udp port 68 and not host 192.168.128.1", 
        "prn": handle_packet, 
        "store": False
    }, daemon=True)
    sniffer.start()

    # Trigger Discover
    send_discover()

    # Wait for completion (event-driven via handle_packet)
    try:
        while state != "BOUND":
            time.sleep(0.5)
        print("[*] DORA Cycle Complete. Exiting client agent.")
        # Keep alive to not exit immediately if visualization needs time
        time.sleep(2)
    except KeyboardInterrupt:
        print("[*] Exiting...")

if __name__ == "__main__":
    main()
