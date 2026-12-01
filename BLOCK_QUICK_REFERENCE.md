# Quick reference: captive, block and unblock

Summary of [BLOCKED_POOL_IMPLEMENTATION.md](BLOCKED_POOL_IMPLEMENTATION.md).
Ranges are for a /24.

## Device states

| State | Address pool | Held by | `devices` fields |
|---|---|---|---|
| Unregistered or awaiting approval | Main (`.1`–`.215`) | Per-address DNS hijack and switch deny rule | `assigned_vlan` null, `registration_status = pending` |
| Registered, on its assigned VLAN | Main | Nothing; full access | `internet_accessible = true`, `registration_status = registered` |
| Registered, on another VLAN | Main | Per-address DNS hijack and switch deny rule | `internet_accessible = false`, `registration_status = wrong_vlan` |
| Blocked by an administrator | Blocked (`.216`–`.254`) from its next lease | Until then, per-address rules; afterwards the blocked-pool range rules | `internet_blocked = true`, `registration_status = blocked` |
| Wired, unknown or blocked | Wired-unregistered VLAN | VLAN-wide ACLs and a per-port ACL from RADIUS | — |

A device keeps its main-pool address when it registers; only the block on
that address is lifted.

## Administrator blocks a device

At once:

1. Database: `internet_blocked = true`, `internet_accessible = null`.
2. Kea: reservation gets class `BLOCKED` and a reserved blocked-pool address;
   the current lease is deleted.
3. Current address: DNS hijacked, deny rule queued for the switch.

At the next DHCP exchange: DHCPNAK, then a blocked-pool address. The rules on
the old address are removed.

Blocking a **user** does this for every device the user owns.

## Administrator unblocks a device

1. Database: `internet_blocked` cleared; assigned VLAN set to the current VLAN.
2. Kea: `BLOCKED` class and reserved address removed.
3. If the device holds a main-pool address and is eligible: hijack and deny
   rule removed, access restored at once.
4. If it holds a blocked-pool address: it must reconnect (or wait for its
   renewal), when it is NAKed, leased a main-pool address and given access.

Unblocking a **user** does not unblock the user's devices, and a device cannot
be unblocked while its owner is blocked.

## Rule numbers in an uplink ACL (3951–3957)

| Rules | Purpose | Written by |
|---|---|---|
| 5 | Permit the portal | `hp5130-acl-baseline.sh` |
| 1000+ | Deny user subnets routed through a different ISP | `hp5130-acl-baseline.sh` |
| 5000+ | Force DNS through Pi-hole; deny known DoH/DoT resolvers | `hp5130-acl-baseline.sh` |
| 10000–19999 | Per-device deny rules | `hp5130-acl.sh` |
| 20000+ | Deny the blocked pools | `hp5130-acl-baseline.sh` |
| 30000 | Permit everything else | `hp5130-acl-baseline.sh` |

## Commands

```bash
# Addresses with a per-device switch rule
docker exec captive-portal-db psql -U portal_user -d captive_portal -c "SELECT * FROM acl_rule_allocations ORDER BY 1"

# Addresses with a DNS hijack rule
sudo iptables -t nat -S PREROUTING | grep -- "--to-destination ${HIJACK_DNS_IP}:53"

# ACL worker log
tail -f shared/acl-queue/hp5130-acl-192_168_99_2.log
```

Block and unblock devices from the admin dashboard rather than by running
`hp5130-acl.sh` or `dns-hijack.sh` by hand: rules changed by hand do not
change the portal database, and the Kea hook puts them back to match the
device's recorded state at its next lease or renewal.

On the switch: `display acl 3952`.
