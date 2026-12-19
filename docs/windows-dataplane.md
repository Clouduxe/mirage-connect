# Windows data plane

On Linux the kernel already has every piece: WireGuard, conntrack marks, policy routing and nftables. Windows has none of them in a form a game server can use. This note shows how Mirage Connect builds the same behaviour from three parts, and lists the pitfalls each part is checked against.

The three parts are:

- **Wintun**, a layer 3 virtual adapter;
- **boringtun**, the tunnel protocol in user space;
- **WinDivert**, packet capture and injection at the network layer.

The packet decisions live in `src/xlate.rs`, with no driver involved, so the unit tests cover them on every platform.

Sources checked: the WinDivert 2.2 manual (<https://reqrypt.org/windivert-doc.html>), Microsoft's `MIB_IPINTERFACE_ROW` and `SetIpInterfaceEntry` pages, and the WFP filtering-condition pages.

## Names

| | |
|---|---|
| **L** | this server's own address: the source of its default route, the address the game answers on |
| **I** | this server's end of the tunnel /31 (the odd address) |
| **P** | a player |
| **M** | the protected Mirage address players connect to |
| **E** | the Mirage endpoint (address:port) |

## The path of one packet

### Player to game

1. P sends to M. The Mirage host forwards the packet unchanged (source P) into the tunnel, addressed to I.
2. Mirage Connect receives the UDP datagram from E on an ordinary socket, and boringtun decrypts it.
3. `Xlate::inbound` checks the packet. Only TCP or UDP passes; I must be the destination; the source must be public; and the destination port must be a game port of that transport. Everything else is dropped and counted.
4. The flow (transport, game port, P:port) is recorded in the flow table. A TCP SYN has its MSS clamped to the tunnel MTU less 40.
5. The destination is rewritten I to L, with incremental checksums (RFC 1624). This is the Linux path's `dnat ip to L`.
6. The packet is written to the Wintun adapter. To Windows it is a packet that arrived on the Mirage adapter, addressed to L.

### Game to player

1. The game, bound to 0.0.0.0, answers from L, the address the request was sent to. Its route to P is the default route on the physical adapter.
2. WinDivert, at `WINDIVERT_LAYER_NETWORK`, captures the packet on the outbound path, before it reaches that adapter.
3. `Xlate::outbound` looks it up. If (game port, P) is in the flow table, the packet is a reply to a tunnel player. The source is rewritten L to I, the checksums are computed in full, it is cut to the tunnel MTU if needed, and it goes into the tunnel. The captured original is dropped.
4. If the packet is not a reply to a tunnel player, it is re-injected unchanged. Examples: a player who reached L directly while the lock is off, or any other traffic the filter matched.

### Server-list announcements

These are UDP packets from a game port to one of the config's `announcePorts`. They take the tunnel too, with source I, just as on Linux, and the list's answer comes back through the tunnel. Mirage allows only those destinations, and caps them.

## WinDivert

### Capture filter

The capture filter is built only from typed values (`xlate::divert_filter`):

```
outbound and !loopback and ip and ip.SrcAddr == L
  and ((udp and <udp game ports>) or (tcp and <tcp game ports>) or fragment)
  and !(udp and ip.DstAddr == <E addr> and udp.DstPort == <E port>)
```

- **Outbound only.** WinDivert never sees the packets written to Wintun, since those are inbound. The filter therefore cannot recapture anything this client delivers.
- **`!loopback`.** The manual: "Windows considers any packet originating from, and destined to, the current machine to be a loopback packet". It also counts loopback packets as outbound only. Local tools that talk to the game on L keep working and are never tunneled.
- **The tunnel's own traffic is excluded.** The encrypted UDP to E is excluded by name. It could also never match, since the tunnel socket's source port is not a game port.
- **Fragments.** `fragment` is the manual's own field ("Is IP fragment packet?"). A later fragment carries no ports. It is tunneled only when the first fragment of the same datagram (the destination plus IP id) was, and otherwise it is re-injected.
- **Size.** The manual states no filter length limit, only "as short as possible; and as selective as possible". Beyond 16 port ranges per transport, the filter matches one span (lowest to highest) and `Xlate` does the exact test.

### Reinjection loops

- The manual: "Injected packets can be captured and diverted again by other WinDivert handles with lower priorities", and "a packet is only diverted once per priority level".
- Mirage Connect opens one handle, at priority 0. A packet it re-injects unchanged is therefore never captured by it again.
- Mirage Connect never sets the `Impostor` flag. The manual warns that impostor packets can loop.
- Packets that go into the tunnel are never re-injected at all. They leave as encrypted UDP from the tunnel socket, which the filter excludes.

### Checksum offload

- The manual says captured packets "are guaranteed to have correct checksums or have the corresponding *Checksum flag unset", and that with offload on, the values "may be arbitrary".
- **Packets for the tunnel** get all their checksums recomputed from scratch (`packet::recompute`). The flags are never trusted. The tunnel has no offload.
- **A first fragment** is the one exception. Its TCP/UDP checksum covers the whole datagram, so it is updated incrementally. Windows fills in checksums before it fragments, so the incremental update starts from a correct value.
- **Packets re-injected unchanged** keep their address, including the checksum flags as WinDivert reported them. That is exactly what `WinDivertSend` asks for: correct checksums, or the corresponding flag unset.

### Large send and MTU

- The manual says nothing about large send (TSO/LSO). At the network layer, though, an outbound TCP packet can be larger than the path MTU, because the adapter would have cut it.
- The tunnel has no such adapter, so `packet::segment_tcp` cuts an oversized TCP packet into MSS-sized segments, each with its own sequence number and checksums. FIN and PSH stay on the last segment only.
- An oversized UDP reply is fragmented to the tunnel MTU (`packet::fragment`).
- The inbound SYN's MSS is clamped to MTU minus 40. The SYN-ACK's is clamped the same way before it enters the tunnel. Large TCP segments are therefore rare, and the Linux table's `post_mss` chain is matched both ways.

## Wintun adapter

The adapter is named "Mirage" and configured only through IP Helper calls, never `netsh`. (The wintun crate's own `set_address`, `set_mtu` and similar run `netsh` with the adapter name, so Mirage Connect does not use them.)

- **Address:** `CreateUnicastIpAddressEntry` adds I/31.
- **Interface settings:** `GetIpInterfaceEntry`, then `SetIpInterfaceEntry` (with `SitePrefixLength` set to 0, as the page requires for IPv4) sets:
  - `NlMtu` to the config's MTU;
  - `WeakHostReceive` to TRUE;
  - `DisableDefaultRoutes`;
  - a high `Metric`, so nothing else routes through the adapter.
- **Weak host receive is required.** Since Vista, Windows is a strong host by default: a packet is accepted only on the interface that owns its destination address. A packet to L that arrives on the Mirage adapter would be dropped. With weak host receive on, Windows accepts "any locally destined packet, regardless of the interface on which the packet was received". It is enabled on the Mirage adapter only. Weak host send stays off, because replies leave through the physical adapter and are captured there.
- **No default route** is added, so the server's own traffic never uses the adapter. That matches the Linux path, which adds the tunnel default route only in its own table.
- **The Windows firewall profile:** the adapter shows as an unidentified network, so Windows gives it the Public profile. A game whose Windows Firewall rule allows only the Private profile would not answer through Mirage. The setup guide tells customers to allow the game on the Public profile; the end-to-end test checks it. (Mirage Connect adds no firewall allow rule of its own in this release.)

## The port lock (WFP, and below it WinDivert)

This is the same rule as the Linux `lock` chain: new connections to the game ports are refused unless they came through Mirage. It is on by default, and `--no-lock` turns it off.

- **Where it lives:** one provider and one sublayer, with fixed GUIDs.
- **Filters,** at `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` and the same set at `..._V6`. Mirage is IPv4, so over IPv6 the game ports are simply closed: an IPv6 address must never be a way around the tunnel.
  - permit, at high weight, when `FWPM_CONDITION_IP_ARRIVAL_INTERFACE` (an interface LUID, `FWP_UINT64`) is the Mirage adapter;
  - permit loopback (`FWP_CONDITION_FLAG_IS_LOOPBACK`);
  - block, at lower weight, for each game port range on its transport (`FWPM_CONDITION_IP_LOCAL_PORT` range, `FWPM_CONDITION_IP_PROTOCOL`).
- **What the ALE layer sees:** it classifies the first packet of a flow, so it acts on new connections and new UDP flows. That is the Linux `ct state new` meaning. Established flows are not torn down when the lock is applied.
- **Below the flow layer:** a flow the game itself opens from its game port (an announcement, or a reply to a player who came directly while unlocked) is one ALE would let answers back in on without asking again. A spoofed packet could then reach the game around the lock. So while the lock is on, a second WinDivert handle with the drop flag (`WINDIVERT_FLAG_DROP`: the driver drops, nothing reaches user space) drops every inbound TCP and UDP packet to a game port that did not arrive on the Mirage adapter: `inbound and !loopback and ifIdx != <Mirage> and (<exact game ports>)`, for IPv4 and IPv6 alike, whatever flow state Windows holds (`xlate::inbound_lock_filter`). The filter lists the exact ranges, never a span.
- **Checked while running:** every 30 s the service checks that the lock's filters are still there, and puts them back if something removed them.
- **Persistence:** the filters are persistent, not tied to a dynamic session. A crash of the service must not open the lock, which is how the Linux table behaves. `down` and the uninstaller delete the sublayer's filters. `up` replaces them every time, so a changed port list never leaves a stale filter.
- **Container bridges:** Windows has no equivalent of the Linux `docker*`/`br-*` exceptions, since a Windows game server runs on the host. Hyper-V or WSL guests behind NAT are out of scope for the first release.

## What is not covered (first release)

- IPv6 players. Mirage's protected address is IPv4, and the tunnel carries IPv4 only, as on Linux.
- ICMP through the tunnel, including Path MTU messages. The MSS clamp and the fragmenting make the path work without them.
- A game that binds its socket to L explicitly. That works the same as 0.0.0.0. A game that binds to another local address is never captured, since the filter matches source L only.
- Several protected services on one Windows server. That would need one adapter, one flow table and one handle each. The first release supports one service, as the panel offers one per server.

## End-to-end test (on a disposable Windows server, never a build machine)

`tests/windows-e2e.ps1` installs the drivers, enrolls against a test API over the lab feature's plain HTTP (token from the environment), and checks:

1. **UDP echo** on a game port through Mirage: the game sees the player's address, and the reply comes back from M.
2. **TCP**, with a 1 MB transfer: exercises the MSS clamp and large-send segmenting.
3. **The lock:** the same port on L directly is refused. With `--no-lock` it is answered, and that reply does not enter the tunnel.
   - **No flow-state bypass:** the game opens a flow to the player from its game port, outside the tunnel. The player's answer on that flow, sent straight to L, must still be dropped.
4. **An announcement** to an announce port leaves with source I.
5. **`down`** removes the adapter and the WFP filters, and the game answers on L again.
