<div align="center">
  <img src="screenshots/dashbaord.png" alt="DHCP Simulator Dashboard" width="100%" />
  
  # 🌐 Nokia-Standard DHCP DORA Simulator

  <p align="center">
    A highly customized, RFC-compliant network sandbox built to visualize and educate users on the intricate byte-level mechanics of the DHCP handshake.
  </p>

  ![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python&logoColor=white)
  ![FastAPI](https://img.shields.io/badge/FastAPI-005571?style=for-the-badge&logo=fastapi)
  ![TailwindCSS](https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)
  ![Ubuntu VM Cluster](https://img.shields.io/badge/Ubuntu_Cluster-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
  ![Scapy](https://img.shields.io/badge/Scapy-Networking-yellow?style=for-the-badge)
  ![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)

</div>

---

## 📖 1. Executive Summary

The **Nokia-Standard DHCP DORA Simulator** provides a "Story-Mode" educational presentation tool. It transcends typical packet sniffers by natively injecting, tracking, and explaining enterprise-grade features (such as **Relay Agent Information Option 82**) in plain English through an interactive, Wireshark-style dashboard.

Deployed across a **3-node Ubuntu VM cluster** on a macOS host via UTM virtualization, the architecture heavily leverages **Python, Scapy, and a real-time FastAPI WebSocket backend**.

---

## 🏗️ 2. System Architecture & Topology

The environment relies on a host-only bridge network (`bridge101` on macOS Host / `enp0s2` on Ubuntu VMs) to isolate broadcast traffic from external DHCP servers.

<div align="center">
  <img src="diagrams/Diagram_1_Network_Topology.png" alt="Network Topology" width="80%" />
</div>

### 🖥️ Node Layout
*   **DHCP Client Node (`192.168.128.4`)**: Initiates the DORA process. It has been upgraded to a true OS-level client that dynamically extracts its hardware MAC, actively filters rogue hypervisor DHCP servers, and uses `subprocess` to physically bind the leased IP and CIDR to the Ubuntu network stack.
*   **DHCP Relay Agent (`192.168.128.5`)**: Simulates a Nokia Enterprise Switch. It intercepts the Client's broadcast, injects Option 82, modifies the Gateway IP (`giaddr`), and unicasts the packet to the Server.
*   **DHCP Server Node (`192.168.128.3`)**: Manages the IP pool (`.100 - .150`). It strictly mandates the presence of the Nokia Option 82 payload before offering leases. It is fully RFC 2131 compliant, managing state logic and silently ignoring requests directed to other servers to prevent NAK storms.

<div align="center">
  <img src="diagrams/Diagram_2_Software_Architecture.png" alt="Software Architecture" width="80%" />
</div>

---

## ⚙️ 3. Technical Deep-Dive

### 🛠️ The Industry Monkey Patch
By default, the Python `scapy` library strictly adheres to standard DHCP specifications and strips out unrecognized options. To inject the custom enterprise payload, a global monkey patch was applied across all agents:
```python
from scapy.layers.dhcp import DHCPOptions
DHCPOptions[82] = "nokia_opt82"
```

### 📦 RFC Compliance & Padding Logic
To emulate true enterprise environments, the Packet Crafter ensures strict adherence to minimum frame sizes. The backend artificially pads under-sized DHCP payloads with null bytes (`\x00`) before calling `sendp()` to guarantee realistic network footprints (~300-byte minimum).

### 🔒 Option 82 Enforcement
The Server Agent implements strict security validation. It actively parses the `options` array of incoming DISCOVER and REQUEST packets. If the Nokia Option 82 tag is not present or the `giaddr` is missing, the packet is flagged as a security violation and aggressively dropped.

<div align="center">
  <img src="diagrams/Diagram_3_Packet_Transformation.png" alt="Packet Transformation" width="80%" />
</div>

### 🚫 RFC 2131 NAK Storm Prevention
The server implements RFC 2131 (Section 4.3.2) compliance to coexist on a hypervisor network. It silently ignores requests directed to other servers and remains silent instead of issuing NAKs for leases it does not authoritatively own.

---

## 🔄 4. The "DORA Story" Workflow

The UI backend (`app.py`) operates as an asynchronous state machine to transform raw networking into an educational narrative:

1. **DISCOVER**: Triggered via the UI, backend injects a custom DISCOVER packet onto `bridge101`.
2. **WAIT (OFFER)**: Backend suspends flow using an `asyncio.Event()`, waiting for the global `sniff()` thread to catch an OFFER.
3. **REQUEST**: Upon intercepting the OFFER, backend formats a formal REQUEST and injects it.
4. **ACK**: Awaits the Server's ACK, verifying lease establishment.
5. **WebSockets**: At every phase, events trigger frontend animations and plain-English tooltips.

<div align="center">
  <img src="diagrams/Diagram_4_DORA_Sequence.png" alt="DORA Sequence" width="80%" />
</div>

---

## 🎨 5. Interface & UX Design

### ✨ Real-Time CSS Animations
The dashboard features an interactive topology map with dynamic CSS "marching ants" animations. These trace the exact physical path of the packet (e.g., Client -> Relay -> Server) providing presenters time to narrate the flow.

### 🔍 Differential Highlighting
When an intercepted packet originates from a Relay (`giaddr != 0.0.0.0`), the UI automatically applies a soft yellow `relay-highlight` glow to the `giaddr` and Option 82 fields with an "Educational Note" sub-text.

### 🕵️‍♂️ The Wireshark-Style Inspector
Packets are transformed into clickable accordions exposing the exact OSI layered payload (L2 Ethernet, L3 IP, L4 UDP, L7 BOOTP).

<div align="center">
  <img src="screenshots/wireshark_capture.png" alt="Wireshark Inspector" width="80%" />
</div>

---

## 📂 6. Code Manifest

| File | Description |
|------|-------------|
| 🖥️ [`nodes/client_agent.py`](nodes/client_agent.py) | OS-level client. Dynamically extracts MACs, filters rogue offers, binds leases. |
| 🔀 [`nodes/relay_agent.py`](nodes/relay_agent.py) | Intercepts broadcasts, patches `giaddr` & `nokia_opt82`, unicasts to server. |
| 💾 [`nodes/server_agent.py`](nodes/server_agent.py) | Core DHCP authority. Tracks MAC leases, validates Option 82 security. |
| ⚡ [`dashboard/app.py`](dashboard/app.py) | FastAPI powerhouse managing Scapy sniffer, async state machine, and WebSockets. |
| 🌐 [`dashboard/static/index.html`](dashboard/static/index.html) | HTML5 structure with SVG Topology map and UI elements. |
| 📜 [`dashboard/static/script.js`](dashboard/static/script.js) | Frontend logic handling WebSockets, Inspector accordions, CSS animations. |
| 🎨 [`dashboard/static/style.css`](dashboard/static/style.css) | Custom Tailwind definitions for glass-morphism panels, glows, SVG pulse effects. |

---

<div align="center">
  <b>Screenshots Collection</b>
  <br/><br/>
  <img src="screenshots/01-dhcp-discover-client-broadcast.png" width="45%" />
  <img src="screenshots/02-dhcp-discover-relayed-unicast-opt82.png" width="45%" />
  <img src="screenshots/client_agent.png" width="45%" />
  <img src="screenshots/server_agent.png" width="45%" />
</div>
