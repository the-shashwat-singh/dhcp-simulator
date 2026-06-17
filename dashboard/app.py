import asyncio
import json
import socket
import threading
import os
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

# --- EXPLICIT SCAPY IMPORTS (Fix for AttributeError) ---
from scapy.all import sniff, Ether, IP, UDP, BOOTP, DHCP
from scapy.layers.dhcp import DHCPOptions

# --- THE INDUSTRY MONKEY PATCH ---
DHCPOptions[82] = "nokia_opt82"
# ---------------------------------

app = FastAPI()

# Allow CORS for UI flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve Frontend static files if they exist
if os.path.exists("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

# WebSocket Manager to stream packets to the UI
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: str):
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except:
                pass

manager = ConnectionManager()

from pydantic import BaseModel
from scapy.all import sendp

class CraftPacketRequest(BaseModel):
    src_mac: str
    xid: str
    ciaddr: str
    broadcast_flag: bool

pending_offers = {}
offer_events = {}

def process_packet(pkt):
    """Parses live traffic and sends JSON events to the UI via WebSockets."""
    if BOOTP not in pkt or DHCP not in pkt:
        return

    print("[DEBUG] Sniffed a DHCP Packet!")
    
    options = pkt[DHCP].options
    msg_type_code = next((opt[1] for opt in options if isinstance(opt, tuple) and opt[0] == "message-type"), None)
    
    msg_types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 5: "ACK", 6: "NAK"}
    msg_type = msg_types.get(msg_type_code, "UNKNOWN")

    # Extract Option 82 safely
    opt82_raw = next((opt[1] for opt in options if isinstance(opt, tuple) and opt[0] == "nokia_opt82"), None)
    
    # Format Option 82
    if opt82_raw:
        if isinstance(opt82_raw, bytes):
            opt82_hex = opt82_raw.hex()
            try:
                opt82_str = opt82_raw.decode('utf-8', errors='replace')
            except:
                opt82_str = str(opt82_raw)
        else:
            opt82_hex = ""
            opt82_str = str(opt82_raw)
    else:
        opt82_hex = None
        opt82_str = None

    # Parse all options into a list of dicts
    parsed_options = []
    server_id = "0.0.0.0"
    for opt in options:
        if opt == "end" or opt == "pad":
            parsed_options.append({"name": opt, "value": ""})
        elif isinstance(opt, tuple):
            val = opt[1]
            if opt[0] == "server_id":
                server_id = val
            if isinstance(val, bytes):
                val = val.hex()
            parsed_options.append({"name": str(opt[0]), "value": str(val)})

    # Build exhaustive Wireshark-style payload
    packet_data = {
        "type": "packet",
        "msg_type": msg_type,
        "l2": {
            "src_mac": pkt[Ether].src if Ether in pkt else "N/A",
            "dst_mac": pkt[Ether].dst if Ether in pkt else "N/A",
            "type": hex(pkt[Ether].type) if Ether in pkt else "N/A",
            "len": len(pkt[Ether]) if Ether in pkt else 0
        },
        "l3": {
            "src_ip": pkt[IP].src if IP in pkt else "0.0.0.0",
            "dst_ip": pkt[IP].dst if IP in pkt else "255.255.255.255",
            "version": pkt[IP].version if IP in pkt else 4,
            "ihl": pkt[IP].ihl if IP in pkt else 5,
            "tos": pkt[IP].tos if IP in pkt else 0,
            "len": pkt[IP].len if IP in pkt else 0,
            "ttl": pkt[IP].ttl if IP in pkt else 0,
            "proto": pkt[IP].proto if IP in pkt else 17
        },
        "l4": {
            "src_port": pkt[UDP].sport if UDP in pkt else 68,
            "dst_port": pkt[UDP].dport if UDP in pkt else 67,
            "len": pkt[UDP].len if UDP in pkt else 0,
            "chksum": hex(pkt[UDP].chksum) if UDP in pkt else "0x0"
        },
        "l7": {
            "op": pkt[BOOTP].op,
            "htype": pkt[BOOTP].htype,
            "hlen": pkt[BOOTP].hlen,
            "hops": pkt[BOOTP].hops,
            "xid": hex(int(pkt[BOOTP].xid)),
            "secs": pkt[BOOTP].secs,
            "flags": str(pkt[BOOTP].flags),
            "ciaddr": pkt[BOOTP].ciaddr,
            "yiaddr": pkt[BOOTP].yiaddr,
            "siaddr": pkt[BOOTP].siaddr,
            "giaddr": pkt[BOOTP].giaddr,
            "chaddr": pkt[BOOTP].chaddr.hex()[:16],
            "sname": pkt[BOOTP].sname.decode('utf-8', errors='ignore').strip('\x00'),
            "file": pkt[BOOTP].file.decode('utf-8', errors='ignore').strip('\x00')
        },
        "options": parsed_options,
        "server_id": server_id,
        "opt82": {
            "raw": opt82_str,
            "hex": opt82_hex
        } if opt82_str else None
    }

    # Intercept for state machine
    xid_int = int(pkt[BOOTP].xid)
    if msg_type == "OFFER" and xid_int in offer_events:
        pending_offers[xid_int] = packet_data
        loop.call_soon_threadsafe(offer_events[xid_int].set)

    # Dispatch to the active async event loop to push to WebSockets
    try:
        print(f"[DEBUG] Emitting {msg_type} packet to UI WebSockets...")
        asyncio.run_coroutine_threadsafe(manager.broadcast(json.dumps(packet_data)), loop)
    except Exception as e:
        print(f"[DEBUG] Failed to broadcast: {e}")

def start_sniffer():
    """Runs Scapy sniff in a blocking thread so it doesn't halt FastAPI."""
    print("[*] Starting UI Background Sniffer on bridge101...")
    sniff(filter="(udp port 67 or udp port 68) and not host 192.168.128.1", iface="bridge101", prn=process_packet)

@app.on_event("startup")
async def startup_event():
    global loop
    loop = asyncio.get_running_loop()
    # Spin up the scapy sniffer in a daemon thread
    thread = threading.Thread(target=start_sniffer, daemon=True)
    thread.start()

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.post("/api/revoke/{mac}")
async def revoke_lease(mac: str):
    """Endpoint triggered by UI to force-expire a lease."""
    SERVER_IP = "192.168.128.3"
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(mac.encode("utf-8"), (SERVER_IP, 9999))
        return {"status": "success", "message": f"Revocation command sent for {mac}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

async def run_story_mode(req: CraftPacketRequest):
    xid_int = int(req.xid, 16)
    flags = 0x8000 if req.broadcast_flag else 0x0000
    mac_clean = req.src_mac.replace(':', '').replace('-', '').lower()
    mac_bytes = bytes.fromhex(mac_clean)
    chaddr_padded = mac_bytes + b'\x00' * (16 - len(mac_bytes))

    # Phase 1: DISCOVER
    await manager.broadcast(json.dumps({"type": "story_update", "phase": "DISCOVER", "message": "Client is broadcasting a DISCOVER packet to find any available DHCP Server on the network."}))
    
    ether = Ether(src=req.src_mac, dst="ff:ff:ff:ff:ff:ff")
    ip = IP(src="0.0.0.0", dst="255.255.255.255")
    udp = UDP(sport=68, dport=67)
    bootp = BOOTP(chaddr=chaddr_padded, xid=xid_int, flags=flags, ciaddr=req.ciaddr)
    
    options = [("message-type", "discover")]
    options.append("end")
    
    dhcp = DHCP(options=options)
    packet = ether / ip / udp / bootp / dhcp
    if len(packet) < 342:
        packet = packet / (b'\x00' * (342 - len(packet)))
        
    # Setup waiter
    offer_events[xid_int] = asyncio.Event()
    sendp(packet, iface="bridge101", verbose=False)

    # Wait for OFFER
    try:
        # Give time for the slow-mo animation to play out (Client -> Relay -> Server -> Relay -> Client = ~3-4 seconds)
        await asyncio.wait_for(offer_events[xid_int].wait(), timeout=10.0)
        offer_data = pending_offers.get(xid_int)
        offered_ip = offer_data["l7"]["yiaddr"]
        server_ip = offer_data.get("server_id", "192.168.128.3")
        
        await asyncio.sleep(2) # Give UI time to digest
        await manager.broadcast(json.dumps({"type": "story_update", "phase": "OFFER", "message": f"Server sent an OFFER proposing IP {offered_ip}. Client is preparing to formally REQUEST it."}))
        
        # Phase 3: REQUEST
        await asyncio.sleep(2) # Pause for story beat
        await manager.broadcast(json.dumps({"type": "story_update", "phase": "REQUEST", "message": f"Client broadcasting REQUEST, officially claiming IP {offered_ip}."}))
        
        req_bootp = BOOTP(chaddr=chaddr_padded, xid=xid_int, flags=flags, ciaddr=req.ciaddr)
        req_options = [
            ("message-type", "request"),
            ("requested_addr", offered_ip),
            ("server_id", server_ip)
        ]
        req_options.append("end")
        
        req_packet = ether / ip / udp / req_bootp / DHCP(options=req_options)
        if len(req_packet) < 342:
            req_packet = req_packet / (b'\x00' * (342 - len(req_packet)))
            
        sendp(req_packet, iface="bridge101", verbose=False)

        await asyncio.sleep(4) # Wait for ACK animation
        await manager.broadcast(json.dumps({"type": "story_update", "phase": "ACK", "message": f"Server sent ACK. IP {offered_ip} is strictly leased. Story Complete!"}))
        
    except asyncio.TimeoutError:
        await manager.broadcast(json.dumps({"type": "story_update", "phase": "TIMEOUT", "message": "The DORA flow timed out waiting for an OFFER from the server."}))
    finally:
        if xid_int in offer_events:
            del offer_events[xid_int]
        if xid_int in pending_offers:
            del pending_offers[xid_int]

@app.post("/api/craft_discover")
async def craft_discover(req: CraftPacketRequest):
    mac_clean = req.src_mac.replace(':', '').replace('-', '').lower()
    if len(mac_clean) != 12:
        return {"status": "error", "message": "Invalid MAC address format"}
        
    # Kick off the story mode in the background
    asyncio.create_task(run_story_mode(req))
    
    return {"status": "success", "message": "Story Mode Initiated"}

@app.get("/")
async def get_index():
    """Serves the main Dashboard HTML."""
    if os.path.exists("static/index.html"):
        return FileResponse("static/index.html")
    return {"error": "UI files not found. Ensure index.html is inside the 'static' directory."}