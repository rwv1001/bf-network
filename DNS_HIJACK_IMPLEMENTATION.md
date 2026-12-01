# DNS hijacking

How a captive device is steered to the portal. This is one half of
enforcement; the other half is the switch ACL block described in
[BLOCKED_POOL_IMPLEMENTATION.md](BLOCKED_POOL_IMPLEMENTATION.md). The two are
always applied and removed together. For the wider picture see
[SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md).

Examples use `192.168.99.4` for `PORTAL_IP` and `192.168.99.5` for
`HIJACK_DNS_IP`; the real values are in `.env`.

## The two resolvers

| Resolver | Container | Listens on | Answers |
|---|---|---|---|
| Normal | `pihole` | `PORTAL_IP` and loopback | Real answers, with Pi-hole filtering. Also answers the portal's own hostname with `PORTAL_IP`, so on-site clients reach the portal directly rather than through the VPS |
| Captive | `dnsmasq-hijack` | `HIJACK_DNS_IP` | See below |

`HIJACK_DNS_IP` is a second address on the management-VLAN interface, added by
`scripts/setup-ip-alias.sh`.

Clients on user VLANs and the management VLAN are given `PORTAL_IP` as their
DNS server by DHCP. Clients on the wired-unregistered VLAN are given
`HIJACK_DNS_IP`.

## What the captive resolver returns

The configuration is generated at container start by
[dnsmasq/entrypoint.sh](dnsmasq/entrypoint.sh). `dnsmasq/conf/hijack.conf` is
only a reference copy and is not loaded.

| Name asked for | Answer |
|---|---|
| Operating-system captive-portal probe hosts | `PORTAL_IP` |
| The portal's own hostname (from `PORTAL_URL`) | `PORTAL_IP` |
| Microsoft sign-in hosts, when the pre-auth relay is enabled | `HIJACK_DNS_IP` |
| Anything else | Forwarded to Pi-hole and answered normally |

It does **not** answer every name with the portal address, because a client
(Windows in particular) may cache a false address for an ordinary site.
Ordinary sites therefore resolve correctly while a device is captive, and are
unreachable because of the switch ACL. The resolver keeps no cache of its own.

The default probe list is `captive.apple.com`,
`connectivitycheck.gstatic.com`, `connectivitycheck.android.com`,
`clients3.google.com`, `www.msftconnecttest.com`, `msftconnecttest.com`,
`ipv6.msftconnecttest.com`, `msftncsi.com`, `www.msftncsi.com`,
`detectportal.firefox.com`, `nmcheck.gnome.org`, `network-test.debian.org`,
`connectivity-check.ubuntu.com` and `connect.rom.miui.com`. Override it with
`CAPTIVE_DNS_PROBE_HOSTS`.

The portal answers those probe URLs (`/generate_204`, `/hotspot-detect.html`,
`/ncsi.txt`, `/connecttest.txt`, `/success.txt` and others, in
`blueprints/portal.py`) with a redirect to the registration page, which is
what makes the device open its sign-in window.

Kea also hands out DHCP option 114 (RFC 8910) on every VLAN except
management, pointing at the portal's RFC 8908 API,
`PORTAL_URL/.well-known/captive-portal` (or `CAPPORT_API_URL` if set). The URL
must be `https://`; config generation fails otherwise. That endpoint reports
`captive: false` only for a registered, unblocked device whose hijack and
switch rules have both been cleared.

## How a device's queries reach the captive resolver

`scripts/dns-hijack.sh` manages iptables rules in `nat/PREROUTING`:

| Command | Effect |
|---|---|
| `hijack <ip>` (also `block <ip>`) | DNAT all UDP and TCP port-53 traffic from `<ip>` to `HIJACK_DNS_IP:53`, whichever resolver the device addressed |
| `unhijack <ip>` (also `unblock <ip>`) | Remove those rules, fail if any remain, and delete the address's port-53 conntrack entries so that existing flows stop being redirected |
| `hijack-blocked-pools` | Add range rules for every blocked pool and for the whole wired-unregistered subnet. These redirect queries addressed to `PORTAL_IP` |
| `refresh-blocked-pools` | Remove every rule that redirects to `HIJACK_DNS_IP:53` and re-add the range rules from the current Kea config |
| `unhijack-blocked-pools` | Remove the range rules |

The script refuses to act on the portal, hijack resolver, management gateway
and switch addresses.

Who calls it:

- **The Kea hook**, when a lease is committed, renewed or expires — see
  [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md#5-what-the-kea-hook-does).
- **The portal** (`core/network.py: manage_dns_hijack`), when a device is
  registered, approved, blocked, unblocked, unregistered or abandoned. It also
  keeps `ip_leases.dns_hijacked` in step with the rule.
- **The lease sweeper**, every 20 seconds, for expired leases.
- **Web container start-up** runs `refresh-blocked-pools`, because iptables
  rules do not survive a reboot.

After changes that could leave stray rules, the portal removes hijack rules
for addresses that no longer belong to an active device
(`cleanup_orphan_hijack_rules`).

## The pre-auth relay

Registering on a password-protected VLAN with a Microsoft 365 account needs
the captive device to reach Microsoft's sign-in pages. When
`DOMAIN_AUTH_PROVIDERS` is set (or `PREAUTH_HTTPS_RELAY_ENABLED` is forced
on):

- the captive resolver answers the Microsoft sign-in hostnames with
  `HIJACK_DNS_IP`;
- the `preauth-relay` container redirects `HIJACK_DNS_IP:443` to a local TLS
  relay (`scripts/preauth_sni_proxy.py`), which reads the server name from the
  TLS handshake, forwards only the allow-listed Microsoft hosts, and closes
  every other connection.

Traffic to `PORTAL_IP:443` is not intercepted; it goes straight to NPM, so the
portal sees the device's real address. The allow list can be replaced with
`PREAUTH_ALLOWED_SNI`.

## Checking it

```bash
# Normal resolver: real answer
dig @192.168.99.4 example.com +short

# Captive resolver: a probe host returns the portal, an ordinary host does not
dig @192.168.99.5 captive.apple.com +short      # -> 192.168.99.4
dig @192.168.99.5 example.com +short            # -> real answer

# Which addresses are hijacked right now
sudo iptables -t nat -S PREROUTING | grep -- '--to-destination 192.168.99.5:53'

# Hijack / unhijack one address by hand (run inside the web container)
docker exec captive-portal-web /scripts/dns-hijack.sh hijack 192.168.10.100
docker exec captive-portal-web /scripts/dns-hijack.sh unhijack 192.168.10.100

# Containers and the alias address
docker ps --format '{{.Names}}\t{{.Status}}' | grep -E 'pihole|dnsmasq-hijack|preauth-relay'
ip addr show | grep 192.168.99.5

# What the hook did for a device
docker logs kea --tail 200 | grep 'DNS Hijack Hook'
```

A manual `unhijack` does not remove the switch ACL block and does not change
the portal database; use the admin dashboard to change a device's state.

## Troubleshooting

| Symptom | Check |
|---|---|
| No sign-in window on a new device | Is there a hijack rule for its address? Does `dig @HIJACK_DNS_IP` for its probe host return `PORTAL_IP`? Is `dnsmasq-hijack` running and the alias address present? |
| Registered device still sees the portal | Is a hijack rule still present for its address? Is `ip_leases.dns_hijacked` still true? The registration page waits for both the rule and the switch ACL rule to clear |
| Captive resolver not answering | `docker logs dnsmasq-hijack`. The container exits at start if `PORTAL_IP` or `HIJACK_DNS_IP` is missing or a probe hostname is malformed |
| Rules missing after a reboot | They are re-created when the web container starts; per-device rules are re-created by the hook at the next lease or renewal |
