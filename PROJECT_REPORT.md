# Nokia-Standard DHCP DORA Simulator: Project Report & Source of Truth

## 1. Executive Summary
The Nokia-Standard DHCP DORA Simulator is a highly customized, RFC-compliant network sandbox built to visualize and educate users on the intricate byte-level mechanics of the DHCP handshake. Deployed across a 3-node Ubuntu VM cluster on a macOS host via UTM virtualization, the architecture heavily leverages Python, Scapy, and a real-time FastAPI WebSocket backend. 

The primary goal of this project is to provide a "Story-Mode" educational presentation tool. It transcends typical packet sniffers by natively injecting, tracking, and explaining enterprise-grade features (such as Relay Agent Information Option 82) in plain English through an interactive, Wireshark-style dashboard.

## 2. System Architecture & Topology
The environment relies on a host-only bridge network (`bridge101` on the macOS Host / `enp0s2` on the Ubuntu VMs) to isolate broadcast traffic from external DHCP servers.

### Node Layout
*   **DHCP Client Node (`192.168.128.4`)**: Initiates the DORA process. It has been upgraded to a true OS-level client that dynamically extracts its hardware MAC, actively filters rogue hypervisor DHCP servers, and uses `subprocess` to physically bind the leased IP and CIDR to the Ubuntu network stack.
*   **DHCP Relay Agent (`192.168.128.5`)**: Simulates a Nokia Enterprise Switch. It intercepts the Client's broadcast, injects Option 82, modifies the Gateway IP (`giaddr`), and unicasts the packet to the Server.
*   **DHCP Server Node (`192.168.128.3`)**: Manages the IP pool (`.100 - .150`). It strictly mandates the presence of the Nokia Option 82 payload before offering leases. It is fully RFC 2131 compliant, managing state logic and silently ignoring requests directed to other servers to prevent NAK storms.

## 3. Technical Deep-Dive

### The Industry Monkey Patch
By default, the Python `scapy` library strictly adheres to standard DHCP specifications and strips out unrecognized options. To inject the custom enterprise payload, a global monkey patch was applied across all agents:
```python
from scapy.layers.dhcp import DHCPOptions
DHCPOptions[82] = "nokia_opt82"
```
This forces the packet builder and parser to explicitly recognize Option 82.

### RFC Compliance & Padding Logic
To emulate true enterprise environments, the Packet Crafter ensures strict adherence to minimum frame sizes. The BOOTP specification requires a ~300-byte minimum payload. The backend artificially pads under-sized DHCP payloads with null bytes (`\x00`) before calling `sendp()` to guarantee realistic network footprints.

### Option 82 Enforcement
The Server Agent implements strict security validation. It actively parses the `options` array of incoming DISCOVER and REQUEST packets. If the Nokia Option 82 tag is not present or the `giaddr` is missing, the packet is flagged as a security violation and aggressively dropped, preventing unauthorized leases.

### RFC 2131 NAK Storm Prevention
To coexist on a hypervisor network with existing host DHCP servers, the Python `server_agent.py` implements RFC 2131 (Section 4.3.2) compliance. It reads the `server_id` option of incoming REQUESTs and silently ignores requests directed to other servers (like the host hypervisor). It also remains silent instead of issuing NAKs for leases it does not authoritatively own, effectively eliminating NAK storms.

### BPF Noise Filtering
To ensure the Deep Packet Inspector and terminal logs remain pristine, Scapy Berkeley Packet Filters (BPF) are applied globally (`filter="(udp port 67 or udp port 68) and not host 192.168.128.1"`). This isolates the simulation by instructing the Linux kernel to blindly ignore all background OS lease-renewal chatter originating from the host machine's native DHCP daemon.

## 4. The "DORA Story" Workflow
The UI backend (`app.py`) operates as an asynchronous state machine to transform raw networking into an educational narrative:
1. **DISCOVER**: Triggered via the UI, the backend injects a custom DISCOVER packet onto `bridge101` using `sendp()`.
2. **WAIT (OFFER)**: The backend suspends the flow using an `asyncio.Event()`, waiting for the global `sniff()` thread to catch an OFFER matching the specific Transaction ID (XID).
3. **REQUEST**: Upon intercepting the OFFER, the backend automatically extracts the `yiaddr` and `server_id`, formats a formal REQUEST, and injects it.
4. **ACK**: The backend awaits the Server's ACK, verifying the lease is established.
5. **WebSockets**: At every phase, `story_update` events are emitted over WebSockets to trigger frontend animations and plain-English tooltips.

## 5. Interface & UX Design

### Real-Time CSS Animations
The dashboard features an interactive topology map. As the DORA cycle executes, dynamic CSS "marching ants" animations (`.flow-lr`, `.flow-rl`) trace the exact physical path of the packet (e.g., Client -> Relay -> Server) along dashed SVG connecting lines, providing presenters time to narrate the flow as node speech bubbles announce the network states.

### Differential Highlighting
The "Deep Packet Inspector" uses an intelligent diffing algorithm. When an intercepted packet originates from a Relay (`giaddr != 0.0.0.0`), the UI automatically applies a soft yellow `relay-highlight` glow to the `giaddr` and Option 82 fields. An "Educational Note" sub-text is appended, explaining that the Relay modified these specific bytes to route the packet and identify the ingress port.

### The Wireshark-Style Inspector
Packets are transformed into clickable accordions. Upon expansion, the exact OSI layered payload (L2 Ethernet, L3 IP, L4 UDP, L7 BOOTP) is exposed, fully parsed with hexadecimal XIDs, parsed flag strings, and decoded Option 82 hex dumps.

## 6. Code Manifest

*   `nodes/client_agent.py`: A fully functional OS-level client. It dynamically extracts physical MAC addresses, filters rogue offers, converts subnet masks to CIDR format, and executes `ip addr replace` to physically bind the lease to the Linux kernel.
*   `nodes/relay_agent.py`: Intercepts broadcasts, patches in `giaddr` + `nokia_opt82` (integer payload 82), strips duplicate payloads to prevent structural corruption, and unicasts to the server.
*   `nodes/server_agent.py`: The core DHCP authority. Tracks MAC leases, validates Option 82 security, and listens on UDP 9999 for remote revocation commands.
*   `dashboard/app.py`: The FastAPI powerhouse. Manages the background Scapy sniffer, the asynchronous DORA state machine, and WebSocket event broadcasting.
*   `dashboard/static/index.html`: The HTML5 structure, featuring the SVG Topology map, the UI Packet Crafter form, and the Server Lease table.
*   `dashboard/static/script.js`: The frontend logic handling WebSocket ingestion, the dynamic generation of the Wireshark Inspector accordions, and the orchestration of the CSS narrative animations.
*   `dashboard/static/style.css`: Custom Tailwind definitions for the glass-morphism panels, `relay-highlight` glows, and SVG pulse effects.
