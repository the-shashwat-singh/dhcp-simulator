import scapy.all as scapy
import threading
import json
import socket
from scapy.layers.dhcp import DHCPOptions

# Nokia Option 82 Monkey Patch
DHCPOptions[82] = "nokia_opt82"

IFACE = "enp0s2"
SERVER_IP = "192.168.128.3"
SERVER_MAC = scapy.get_if_hwaddr(IFACE)
IP_POOL = [f"192.168.128.{i}" for i in range(100, 151)]

leases = {}  # mac_address: allocated_ip

def revoke_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 9999))
    print("[*] Server Revoke Listener started on UDP 9999")
    while True:
        data, addr = sock.recvfrom(1024)
        try:
            cmd = json.loads(data.decode())
            if cmd.get("command") == "revoke":
                mac = cmd.get("mac")
                if mac in leases:
                    ip = leases.pop(mac)
                    IP_POOL.append(ip)
                    print(f"[!] Force Revoked lease for MAC {mac} (IP {ip})")
        except Exception as e:
            print(f"Error processing revoke command: {e}")

def get_ip_for_mac(mac):
    if mac in leases:
        return leases[mac]
    if IP_POOL:
        ip = IP_POOL.pop(0)
        leases[mac] = ip
        return ip
    return None

def process_packet(packet):
    if not packet.haslayer(scapy.DHCP):
        return

    # Only process packets coming from the Relay (for simulation strictness)
    # If the user runs everything locally without a relay, we might want to relax this.
    # But prompt says it's a 3-node cluster and Relay injects Option 82.
    giaddr = packet[scapy.BOOTP].giaddr
    if giaddr == "0.0.0.0":
        return  # Ignore non-relayed packets

    msg_type = None
    requested_ip = None
    has_opt82 = False
    client_server_id = None
    
    for opt in packet[scapy.DHCP].options:
        if isinstance(opt, tuple):
            if opt[0] == 'message-type':
                msg_type = opt[1]
            elif opt[0] == 'requested_addr':
                requested_ip = opt[1]
            elif opt[0] == 'server_id':
                client_server_id = opt[1]
            elif opt[0] == 82 or opt[0] == 'nokia_opt82':
                has_opt82 = True

    if not has_opt82:
        print("[!] Security Violation: Missing Nokia Option 82. Dropping packet.")
        return

    client_mac = packet[scapy.BOOTP].chaddr.hex()[:12]
    mac_formatted = ':'.join(client_mac[i:i+2] for i in range(0, 12, 2))

    if msg_type == 1:  # Discover
        print(f"[*] Server received DHCP Discover from Relay (for MAC {mac_formatted})")
        ip = get_ip_for_mac(mac_formatted)
        if not ip:
            print("[!] IP Pool exhausted!")
            return
            
        print(f"[*] Offering IP {ip}")
        send_reply(packet, msg_type=2, assigned_ip=ip)

    elif msg_type == 3:  # Request
        if client_server_id and client_server_id != SERVER_IP:
            print(f"[*] Ignoring Request directed to another server: {client_server_id}")
            return
            
        print(f"[*] Server received DHCP Request for IP {requested_ip} from MAC {mac_formatted}")
        ip = leases.get(mac_formatted)
        
        if ip and ip == requested_ip:
            print(f"[*] Acknowledging IP {ip}")
            send_reply(packet, msg_type=5, assigned_ip=ip)
        else:
            if client_server_id == SERVER_IP:
                print("[!] NAK: Requested IP does not match lease for this server.")
                send_reply(packet, msg_type=6, assigned_ip="0.0.0.0") # NAK
            else:
                print("[*] Ignoring Request for unknown IP (RFC 2131 compliance).")

def send_reply(req_packet, msg_type, assigned_ip):
    bootp = req_packet[scapy.BOOTP]
    
    # Send broadcast back to ensure the Relay/Host receives it across the virtual switch
    ether = scapy.Ether(src=SERVER_MAC, dst="ff:ff:ff:ff:ff:ff")
    ip = scapy.IP(src=SERVER_IP, dst=bootp.giaddr)
    udp = scapy.UDP(sport=67, dport=67)
    
    rep_bootp = scapy.BOOTP(
        op=2,
        xid=bootp.xid,
        yiaddr=assigned_ip,
        siaddr=SERVER_IP,
        giaddr=bootp.giaddr,
        chaddr=bootp.chaddr
    )
    
    msg_types = {2: "offer", 5: "ack", 6: "nak"}
    
    dhcp = scapy.DHCP(options=[
        ("message-type", msg_types[msg_type]),
        ("server_id", SERVER_IP),
        ("lease_time", 86400),
        ("subnet_mask", "255.255.255.0"),
        ("router", bootp.giaddr),
        "end"
    ])
    
    reply = ether / ip / udp / rep_bootp / dhcp
    scapy.sendp(reply, iface=IFACE, verbose=False)

def main():
    print(f"[*] Starting DHCP Server Agent on {IFACE}...")
    print(f"[*] IP Pool: {IP_POOL[0]} - {IP_POOL[-1]}")
    
    # Start revoke listener
    t = threading.Thread(target=revoke_listener, daemon=True)
    t.start()
    
    scapy.sniff(iface=IFACE, filter="udp port 67 and not host 192.168.128.1", prn=process_packet, store=False)

if __name__ == "__main__":
    main()
