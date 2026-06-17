const ws = new WebSocket(`ws://${window.location.host}/ws`);

const state = {
    leases: {}, // MAC -> { ip, status, timer }
    packetCounter: 0,
    packetLogs: []
};

ws.onmessage = function(event) {
    const data = JSON.parse(event.data);
    if (data.type === "story_update") {
        handleStoryUpdate(data);
    } else if (data.type === "packet") {
        handlePacket(data);
    }
};

function handleStoryUpdate(update) {
    // Update Progress Bar
    const phases = ['DISCOVER', 'OFFER', 'REQUEST', 'ACK'];
    phases.forEach(p => {
        document.getElementById(`pb-${p}`).classList.remove('pb-active');
    });
    
    if (update.phase !== "TIMEOUT") {
        document.getElementById(`pb-${update.phase}`).classList.add('pb-active');
    }

    // Update floating status
    const statusEl = document.getElementById('flow-status');
    statusEl.textContent = update.message;
    statusEl.classList.remove('opacity-0');
    statusEl.classList.add('opacity-100');
    
    setTimeout(() => {
        statusEl.classList.remove('opacity-100');
        statusEl.classList.add('opacity-0');
    }, 4000);
}

function handlePacket(pkt) {
    state.packetCounter++;
    state.packetLogs.push(pkt);
    appendLog(pkt, state.packetCounter);
    animateFlow(pkt.msg_type);
    
    // Update lease state on Ack
    if (pkt.msg_type === 'ACK' && pkt.l7) {
        // Correctly parse the Client's hardware address from the BOOTP chaddr field
        // Note: chaddr is a 16-byte hex string in our JSON. We need the first 12 chars (6 bytes) formatted as MAC.
        const rawMac = pkt.l7.chaddr.substring(0, 12);
        const mac = rawMac.match(/.{1,2}/g).join(':');
        
        const ip = pkt.l7.yiaddr;
        if (ip && ip !== '0.0.0.0') {
            state.leases[mac] = {
                ip: ip,
                status: 'Active',
                addedAt: Date.now()
            };
            renderLeaseTable();
        }
    }
}

function randomizeMac() {
    const arr = new Uint8Array(4);
    crypto.getRandomValues(arr);
    const mac = `00:11:${arr[0].toString(16).padStart(2, '0')}:${arr[1].toString(16).padStart(2, '0')}:${arr[2].toString(16).padStart(2, '0')}:${arr[3].toString(16).padStart(2, '0')}`;
    document.getElementById('craft-mac').value = mac;
    
    const xidArr = new Uint32Array(1);
    crypto.getRandomValues(xidArr);
    const newXid = '0x' + xidArr[0].toString(16).padStart(8, '0');
    document.getElementById('craft-xid').value = newXid;
}

async function craftPacket() {
    const btn = document.getElementById('btn-craft');
    btn.innerHTML = `<span class="animate-pulse">Crafting Sequence...</span>`;
    btn.disabled = true;

    // Reset progress bar
    const phases = ['DISCOVER', 'OFFER', 'REQUEST', 'ACK'];
    phases.forEach(p => {
        document.getElementById(`pb-${p}`).classList.remove('pb-active');
    });

    const reqData = {
        src_mac: document.getElementById('craft-mac').value,
        xid: document.getElementById('craft-xid').value,
        ciaddr: document.getElementById('craft-ciaddr').value,
        broadcast_flag: document.getElementById('craft-broadcast').checked
    };

    try {
        const response = await fetch('/api/craft_discover', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(reqData)
        });
        const res = await response.json();
        if (res.status !== 'success') {
            alert('Failed to initiate story: ' + res.message);
        }
    } catch (e) {
        alert('Error communicating with backend API.');
    } finally {
        setTimeout(() => {
            btn.innerHTML = `<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"></path></svg> Send Standard-Compliant DISCOVER`;
            btn.disabled = false;
        }, 15000); // Wait 15s before re-enabling for story to finish
    }
}

function toggleAccordion(id) {
    const content = document.getElementById(`acc-content-${id}`);
    const icon = document.getElementById(`acc-icon-${id}`);
    if (content.classList.contains('hidden')) {
        content.classList.remove('hidden');
        icon.classList.add('rotate-90');
    } else {
        content.classList.add('hidden');
        icon.classList.remove('rotate-90');
    }
}

function appendLog(pkt, id) {
    const logDiv = document.getElementById('packet-log');
    
    if (state.packetCounter === 1) {
        logDiv.innerHTML = '';
    }

    const isNokia = pkt.opt82 ? true : false;
    const isRelayed = pkt.l7.giaddr !== '0.0.0.0';
    
    let colorClass = 'text-gray-600';
    let bgClass = 'bg-white';
    let borderClass = 'border-gray-200';
    
    if (pkt.msg_type === 'DISCOVER') { colorClass = 'text-blue-700'; bgClass = 'bg-blue-50/50'; borderClass = 'border-blue-200'; }
    if (pkt.msg_type === 'OFFER') { colorClass = 'text-emerald-700'; bgClass = 'bg-emerald-50/50'; borderClass = 'border-emerald-200'; }
    if (pkt.msg_type === 'REQUEST') { colorClass = 'text-amber-700'; bgClass = 'bg-amber-50/50'; borderClass = 'border-amber-200'; }
    if (pkt.msg_type === 'ACK') { colorClass = 'text-purple-700'; bgClass = 'bg-purple-50/50'; borderClass = 'border-purple-200'; }

    let opt82Html = '';
    let relayNote = '';
    let giaddrHighlight = isRelayed ? 'relay-highlight rounded px-1' : '';

    if (isRelayed && (pkt.msg_type === 'OFFER' || pkt.msg_type === 'ACK' || pkt.msg_type === 'DISCOVER')) {
        relayNote = `
            <div class="mt-3 text-[11px] text-amber-700 bg-amber-50 border border-amber-200 p-2.5 rounded-md">
                <strong class="text-amber-800">Educational Note:</strong> This packet was modified by the Relay Agent. It injected its own IP into \`giaddr\` so the server knows which subnet to allocate from, and attached Option 82 to identify the specific port.
            </div>
        `;
    }

    if (isNokia) {
        opt82Html = `
            <div class="mt-3 p-3 bg-blue-50/50 border border-blue-100 rounded-md text-[12px] ${isRelayed ? 'relay-highlight' : ''}">
                <div class="font-bold text-nokia mb-2 text-sm">Option 82 (Relay Agent Information)</div>
                <div class="grid grid-cols-3 gap-y-1.5 gap-x-3">
                    <div class="text-gray-500 font-medium text-right">Raw Decoded:</div>
                    <div class="col-span-2 text-gray-900 font-mono bg-white px-2 py-0.5 rounded border border-gray-200">${pkt.opt82.raw}</div>
                    <div class="text-gray-500 font-medium text-right">Hex Dump:</div>
                    <div class="col-span-2 text-gray-900 font-mono bg-white px-2 py-0.5 rounded border border-gray-200 break-all leading-snug">${pkt.opt82.hex}</div>
                </div>
            </div>
        `;
    }

    const optionsHtml = pkt.options.map(o => {
        if (o.name === 'pad' || o.name === 'end') return `<span class="text-gray-400 font-mono">[${o.name}]</span>`;
        return `<div class="flex"><span class="text-gray-500 w-32 shrink-0">${o.name}:</span> <span class="text-gray-900 font-mono bg-gray-50 px-1 rounded">${o.value}</span></div>`;
    }).join('');

    const entry = document.createElement('div');
    entry.className = `packet-entry rounded-lg border ${bgClass} ${borderClass} mb-2 overflow-hidden transition-all shadow-sm`;
    
    entry.innerHTML = `
        <div class="p-3 cursor-pointer hover:bg-gray-50 flex justify-between items-center select-none" onclick="toggleAccordion(${id})">
            <div class="flex items-center gap-3">
                <svg id="acc-icon-${id}" class="w-4 h-4 text-gray-400 transition-transform duration-200" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path></svg>
                <span class="font-bold ${colorClass}">[DHCP ${pkt.msg_type}]</span>
                <span class="text-gray-500 text-[12px] ml-2 font-mono">${pkt.l3.src_ip} <span class="text-gray-300">→</span> ${pkt.l3.dst_ip}</span>
            </div>
            <div class="text-[11px] font-medium flex items-center gap-2">
                <span class="text-gray-500 mr-2">Len: ${pkt.l2.len}</span>
                ${isRelayed ? `<span class="bg-amber-100 text-amber-700 px-2 py-0.5 rounded-full border border-amber-200">Relayed</span>` : ''}
                ${isNokia ? `<span class="bg-blue-100 text-nokia px-2 py-0.5 rounded-full border border-blue-200">Opt82</span>` : ''}
            </div>
        </div>
        
        <div id="acc-content-${id}" class="hidden border-t border-gray-200 text-[12px] bg-white">
            <div class="p-3 border-b border-gray-100 bg-gray-50/50">
                <div class="font-bold text-gray-700 mb-2 flex items-center gap-2">
                    <span class="w-2 h-2 rounded-full bg-gray-400"></span> Layer 2: Ethernet II
                </div>
                <div class="grid grid-cols-2 gap-x-6 gap-y-1 pl-4">
                    <div><span class="text-gray-500 w-32 inline-block">Source MAC:</span> <span class="text-gray-900 font-mono">${pkt.l2.src_mac}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Dest MAC:</span> <span class="text-gray-900 font-mono">${pkt.l2.dst_mac}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Type:</span> <span class="text-gray-900">${pkt.l2.type} (IPv4)</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Frame Length:</span> <span class="text-gray-900">${pkt.l2.len} bytes</span></div>
                </div>
            </div>

            <div class="p-3 border-b border-gray-100">
                <div class="font-bold text-gray-700 mb-2 flex items-center gap-2">
                    <span class="w-2 h-2 rounded-full bg-blue-500"></span> Layer 3: Internet Protocol v${pkt.l3.version}
                </div>
                <div class="grid grid-cols-2 gap-x-6 gap-y-1 pl-4">
                    <div><span class="text-gray-500 w-32 inline-block">Source IP:</span> <span class="text-gray-900 font-mono">${pkt.l3.src_ip}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Dest IP:</span> <span class="text-gray-900 font-mono">${pkt.l3.dst_ip}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Total Length:</span> <span class="text-gray-900">${pkt.l3.len}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Time to Live:</span> <span class="text-gray-900">${pkt.l3.ttl}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Protocol:</span> <span class="text-gray-900">${pkt.l3.proto} (UDP)</span></div>
                </div>
            </div>

            <div class="p-3 border-b border-gray-100 bg-gray-50/50">
                <div class="font-bold text-gray-700 mb-2 flex items-center gap-2">
                    <span class="w-2 h-2 rounded-full bg-yellow-500"></span> Layer 4: User Datagram Protocol
                </div>
                <div class="grid grid-cols-2 gap-x-6 gap-y-1 pl-4">
                    <div><span class="text-gray-500 w-32 inline-block">Source Port:</span> <span class="text-gray-900 font-mono">${pkt.l4.src_port}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Dest Port:</span> <span class="text-gray-900 font-mono">${pkt.l4.dst_port}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Length:</span> <span class="text-gray-900">${pkt.l4.len}</span></div>
                    <div><span class="text-gray-500 w-32 inline-block">Checksum:</span> <span class="text-gray-900 font-mono">${pkt.l4.chksum}</span></div>
                </div>
            </div>

            <div class="p-3 border-b border-gray-100">
                <div class="font-bold text-gray-700 mb-2 flex items-center gap-2">
                    <span class="w-2 h-2 rounded-full bg-purple-500"></span> Layer 7: Bootstrap Protocol (DHCP)
                </div>
                <div class="grid grid-cols-2 gap-x-6 gap-y-1 pl-4">
                    <div class="col-span-2">
                        <span class="text-gray-500 w-44 inline-block">Message Type:</span> 
                        <span class="text-gray-900 font-medium">${pkt.l7.op === 1 ? 'Boot Request (1)' : 'Boot Reply (2)'}</span>
                    </div>
                    
                    <div class="col-span-2 group relative inline-block">
                        <span class="text-gray-500 w-44 inline-block border-b border-dashed border-gray-300 cursor-help">Transaction ID (XID):</span> 
                        <span class="text-gray-900 font-mono bg-gray-50 px-1 rounded border border-gray-200">${pkt.l7.xid}</span>
                    </div>
                    
                    <div><span class="text-gray-500 w-44 inline-block">Hardware Type:</span> <span class="text-gray-900">${pkt.l7.htype}</span></div>
                    <div><span class="text-gray-500 w-44 inline-block">Hardware Len:</span> <span class="text-gray-900">${pkt.l7.hlen}</span></div>
                    <div><span class="text-gray-500 w-44 inline-block">Hops:</span> <span class="text-gray-900">${pkt.l7.hops}</span></div>
                    <div></div>
                    
                    <div><span class="text-gray-500 w-44 inline-block">ciaddr (Client):</span> <span class="text-gray-900 font-mono">${pkt.l7.ciaddr}</span></div>
                    <div><span class="text-gray-500 w-44 inline-block">yiaddr (Your IP):</span> <span class="text-primary font-mono font-bold bg-blue-50 px-1 rounded">${pkt.l7.yiaddr}</span></div>
                    <div><span class="text-gray-500 w-44 inline-block">siaddr (Next Server):</span> <span class="text-gray-900 font-mono">${pkt.l7.siaddr}</span></div>
                    
                    <div class="group relative inline-block ${giaddrHighlight}">
                        <span class="text-gray-500 w-44 inline-block border-b border-dashed border-gray-300 cursor-help">giaddr (Gateway IP):</span> 
                        <span class="text-gray-900 font-mono font-bold">${pkt.l7.giaddr}</span>
                    </div>
                    
                    <div class="col-span-2 mt-1">
                        <span class="text-gray-500 w-44 inline-block">Client MAC (chaddr):</span> 
                        <span class="text-gray-900 font-mono">${pkt.l7.chaddr}</span>
                    </div>
                </div>
                
                <div class="mt-4 pl-4 pt-3 border-t border-gray-100">
                    <div class="text-gray-700 font-bold mb-2">DHCP Options:</div>
                    <div class="pl-2 space-y-1">
                        ${optionsHtml}
                    </div>
                </div>

                <div class="px-4 pb-2">
                    ${opt82Html}
                    ${relayNote}
                </div>
            </div>
        </div>
    `;

    logDiv.appendChild(entry);
    logDiv.scrollTop = logDiv.scrollHeight;
}

function clearInspector() {
    document.getElementById('packet-log').innerHTML = '<div class="text-gray-400 italic p-3 text-center mt-10">Log cleared. Waiting for traffic...</div>';
    state.packetCounter = 0;
    state.packetLogs = [];
}

function showBubble(nodeId, text) {
    const bubble = document.getElementById(`bubble-${nodeId}`);
    if(bubble) {
        bubble.textContent = text;
        bubble.classList.remove('opacity-0');
        bubble.classList.add('opacity-100');
        setTimeout(() => {
            bubble.classList.remove('opacity-100');
            bubble.classList.add('opacity-0');
        }, 3000);
    }
}

function animateFlow(msgType) {
    const client = document.getElementById('node-client');
    const relay = document.getElementById('node-relay');
    const server = document.getElementById('node-server');
    const path1 = document.getElementById('path-client-relay');
    const path2 = document.getElementById('path-relay-server');
    
    const triggerFlow = (path, dirClass, duration) => {
        path.classList.add(dirClass);
        setTimeout(() => path.classList.remove(dirClass), duration);
    };
    
    // Slow travel ping sequence (1.5s per step to match SVG animation)
    if (msgType === 'DISCOVER') {
        pingNode(client);
        showBubble('client', 'Sending Broadcast DISCOVER');
        triggerFlow(path1, 'flow-lr', 750);
        setTimeout(() => {
            pingNode(relay);
            showBubble('relay', 'Injecting Option 82 & giaddr');
            triggerFlow(path2, 'flow-lr', 750);
        }, 750);
        setTimeout(() => pingNode(server), 1500);
    } else if (msgType === 'OFFER') {
        pingNode(server);
        showBubble('server', 'Allocating IP and OFFERING');
        triggerFlow(path2, 'flow-rl', 750);
        setTimeout(() => {
            pingNode(relay);
            triggerFlow(path1, 'flow-rl', 750);
        }, 750);
        setTimeout(() => {
            pingNode(client);
            showBubble('client', 'Received OFFER');
        }, 1500);
    } else if (msgType === 'REQUEST') {
        pingNode(client);
        showBubble('client', 'Sending formal REQUEST');
        triggerFlow(path1, 'flow-lr', 750);
        setTimeout(() => {
            pingNode(relay);
            triggerFlow(path2, 'flow-lr', 750);
        }, 750);
        setTimeout(() => pingNode(server), 1500);
    } else if (msgType === 'ACK') {
        pingNode(server);
        showBubble('server', 'Confirming Lease (ACK)');
        triggerFlow(path2, 'flow-rl', 750);
        setTimeout(() => {
            pingNode(relay);
            triggerFlow(path1, 'flow-rl', 750);
        }, 750);
        setTimeout(() => {
            pingNode(client);
            showBubble('client', 'IP Successfully Assigned!');
        }, 1500);
    }
}

function pingNode(nodeEl) {
    nodeEl.classList.add('active');
    setTimeout(() => {
        nodeEl.classList.remove('active');
    }, 500);
}

function renderLeaseTable() {
    const tbody = document.getElementById('lease-table-body');
    tbody.innerHTML = '';
    
    const macs = Object.keys(state.leases);
    if (macs.length === 0) {
        tbody.innerHTML = `
            <tr id="empty-lease-row">
                <td colspan="4" class="px-5 py-10 text-center text-gray-400 italic">No active leases</td>
            </tr>`;
        return;
    }

    macs.forEach(mac => {
        const lease = state.leases[mac];
        const tr = document.createElement('tr');
        tr.className = "hover:bg-gray-50 transition-colors";
        
        tr.innerHTML = `
            <td class="px-5 py-3 font-mono text-gray-700">${mac}</td>
            <td class="px-5 py-3 text-primary font-bold">${lease.ip}</td>
            <td class="px-5 py-3">
                <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-800 border border-emerald-200">
                    <span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
                    ${lease.status} (86400s)
                </span>
            </td>
            <td class="px-5 py-3 text-right">
                <button onclick="revokeLease('${mac}')" class="text-[11px] font-semibold bg-white text-red-600 hover:bg-red-50 hover:text-red-700 border border-red-200 px-3 py-1.5 rounded-md transition-colors shadow-sm">
                    Force Revoke
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

async function revokeLease(mac) {
    try {
        const response = await fetch(`/api/revoke/${mac}`, { method: 'POST' });
        const res = await response.json();
        if (res.status === 'success') {
            delete state.leases[mac];
            renderLeaseTable();
        } else {
            alert('Failed to revoke lease: ' + res.message);
        }
    } catch (e) {
        alert('Error communicating with backend.');
    }
}

function downloadLog() {
    if (state.packetLogs.length === 0) {
        alert("No packets captured yet.");
        return;
    }
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(state.packetLogs, null, 4));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href", dataStr);
    downloadAnchorNode.setAttribute("download", "dhcp_dora_capture.json");
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
}
