#!/bin/bash
# Host firewall isolation for the breadbug-server bridge network.
#
# A Docker bridge alone does not isolate the container: everything the host
# publishes answers on the bridge gateway and on the host LAN address, so a
# compromised intake can reach every other host service. This script adds
# scoped rules for traffic originating from the breadbug subnet only:
#
# - DOCKER-USER: established replies and same-subnet traffic pass; traffic to
#   other Docker subnets, the host LAN, the tailnet range and the bridge
#   gateway is dropped, except the optional embed host port on the gateway.
#   Port publishing rewrites the destination before forwarding, so the drop
#   matches on the other subnets the rewritten packet is headed for, not
#   only on the gateway.
# - INPUT: traffic from the subnet destined for the host itself is dropped,
#   except established replies and DNS to the Docker embedded resolver on
#   the gateway, without which service discovery inside the container stops.
#
# These rules are IPv4 only, matching the compose bridge. Docker networks
# that also have IPv6 IPAM subnets are skipped when enumerating other Docker
# subnets, because passing an IPv6 prefix to IPv4 iptables fails. Apply is
# transactional: if any rule fails after earlier rules were inserted, every
# rule added in this run is removed again and the script exits nonzero.
#
# Outbound internet traffic is left alone: promotion to a hosted board may
# need it, and the server already refuses to send report text to any embed
# URL that resolves outside loopback or private space.
#
# Run as root (or via sudo) after `docker compose up` has created the
# network. Install it with packaging/breadbug-network-isolation.service so
# the rules are re-applied on boot and after network changes; the script is
# idempotent. Usage:
#
#   network-isolation.sh           apply the rules
#   network-isolation.sh remove    delete the rules it would apply today
#
# Environment:
#   BREADBUG_NETWORK           Docker network name (default packaging_breadbug)
#   BREADBUG_LAN_SUBNET        Host LAN to deny (default 192.168.1.0/24, empty to skip)
#   BREADBUG_TAILNET_SUBNET    Tailnet range to deny (default 100.64.0.0/10, empty to skip)
#   BREADBUG_EMBED_HOST_PORT   Gateway TCP port to allow when the embedding
#                              service moves onto the host (default unset)
set -euo pipefail

MODE="${1:-apply}"
NETWORK="${BREADBUG_NETWORK:-packaging_breadbug}"
LAN_SUBNET="${BREADBUG_LAN_SUBNET:-192.168.1.0/24}"
TAILNET_SUBNET="${BREADBUG_TAILNET_SUBNET:-100.64.0.0/10}"
EMBED_HOST_PORT="${BREADBUG_EMBED_HOST_PORT:-}"

die() { echo "network-isolation: $*" >&2; exit 1; }

[ "$EUID" -eq 0 ] || { command -v sudo >/dev/null && exec sudo --preserve-env=BREADBUG_NETWORK,BREADBUG_LAN_SUBNET,BREADBUG_TAILNET_SUBNET,BREADBUG_EMBED_HOST_PORT "$0" "$@"; die "must run as root"; }
command -v docker >/dev/null || die "docker not found"
command -v iptables >/dev/null || die "iptables not found"
case "$MODE" in apply|remove) ;; *) die "usage: $0 [apply|remove]";; esac

SUBNET="$(docker network inspect "$NETWORK" --format '{{(index .IPAM.Config 0).Subnet}}' 2>/dev/null)" \
    || die "network $NETWORK not found (run docker compose up first)"
GATEWAY="$(docker network inspect "$NETWORK" --format '{{(index .IPAM.Config 0).Gateway}}')"
[ -n "$SUBNET" ] && [ -n "$GATEWAY" ] || die "network $NETWORK has no subnet or gateway"

valid_prefix() { [[ "$1" =~ ^[0-9A-Fa-f.:]+/[0-9]+$ ]]; }
valid_ipv4_prefix() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; }
valid_ipv4_address() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
valid_prefix "$SUBNET" || die "unexpected subnet value: $SUBNET"
valid_ipv4_prefix "$SUBNET" || die "network $NETWORK subnet must be IPv4 (rules are IPv4 only): $SUBNET"
[[ "$GATEWAY" =~ ^[0-9A-Fa-f.:]+$ ]] || die "unexpected gateway value: $GATEWAY"
valid_ipv4_address "$GATEWAY" || die "network $NETWORK gateway must be IPv4 (rules are IPv4 only): $GATEWAY"
if [ -n "$LAN_SUBNET" ]; then
    valid_prefix "$LAN_SUBNET" || die "unexpected LAN subnet: $LAN_SUBNET"
    valid_ipv4_prefix "$LAN_SUBNET" || die "LAN subnet must be IPv4 (rules are IPv4 only): $LAN_SUBNET"
fi
if [ -n "$TAILNET_SUBNET" ]; then
    valid_prefix "$TAILNET_SUBNET" || die "unexpected tailnet subnet: $TAILNET_SUBNET"
    valid_ipv4_prefix "$TAILNET_SUBNET" || die "tailnet subnet must be IPv4 (rules are IPv4 only): $TAILNET_SUBNET"
fi
if [ -n "$EMBED_HOST_PORT" ]; then [[ "$EMBED_HOST_PORT" =~ ^[0-9]+$ ]] || die "unexpected embed host port: $EMBED_HOST_PORT"; fi

# Every other Docker subnet, so published ports on the host (rewritten to a
# container on another network) are denied too. Docker may report IPv6 IPAM
# subnets; skip those since these rules are IPv4 only and must never be fed
# to IPv4 iptables.
OTHER_SUBNETS=()
while IFS= read -r candidate; do
    [ -n "$candidate" ] || continue
    if [ "$candidate" = "$SUBNET" ]; then continue; fi
    valid_prefix "$candidate" || continue
    if ! valid_ipv4_prefix "$candidate"; then
        # IPv6 subnet from Docker IPAM: intentionally not handled here.
        continue
    fi
    OTHER_SUBNETS+=("$candidate")
done <<EOF
$(docker network ls -q | while IFS= read -r id; do
    docker network inspect "$id" --format '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}'
done | sort -u)
EOF

# Rule specs in the priority order they must appear in each chain.
DOCKER_RULES=(
    "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    "-s $SUBNET -d $SUBNET -j ACCEPT"
    "-s $SUBNET -d $GATEWAY -p udp --dport 53 -j ACCEPT"
    "-s $SUBNET -d $GATEWAY -p tcp --dport 53 -j ACCEPT"
)
INPUT_RULES=(
    "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    "-s $SUBNET -d $GATEWAY -p udp --dport 53 -j ACCEPT"
    "-s $SUBNET -d $GATEWAY -p tcp --dport 53 -j ACCEPT"
)
if [ -n "$EMBED_HOST_PORT" ]; then
    DOCKER_RULES+=("-s $SUBNET -d $GATEWAY -p tcp --dport $EMBED_HOST_PORT -j ACCEPT")
    INPUT_RULES+=("-s $SUBNET -d $GATEWAY -p tcp --dport $EMBED_HOST_PORT -j ACCEPT")
fi
INPUT_RULES+=("-s $SUBNET -j DROP")
for other in "${OTHER_SUBNETS[@]}"; do
    DOCKER_RULES+=("-s $SUBNET -d $other -j DROP")
done
[ -n "$LAN_SUBNET" ] && DOCKER_RULES+=("-s $SUBNET -d $LAN_SUBNET -j DROP")
[ -n "$TAILNET_SUBNET" ] && DOCKER_RULES+=("-s $SUBNET -d $TAILNET_SUBNET -j DROP")
DOCKER_RULES+=("-s $SUBNET -d $GATEWAY -j DROP")

ADDED_CHAINS=()
ADDED_SPECS=()
APPLY_OK=0

rollback_added() {
    local idx count="${#ADDED_CHAINS[@]}"
    [ "$count" -gt 0 ] || return 0
    for (( idx=count-1; idx>=0; idx-- )); do
        # Intentional word splitting, as in remove_chain.
        if ! iptables -D "${ADDED_CHAINS[idx]}" ${ADDED_SPECS[idx]} 2>/dev/null; then
            echo "network-isolation: rollback could not remove ${ADDED_CHAINS[idx]} rule: ${ADDED_SPECS[idx]}" >&2
        fi
    done
    echo "network-isolation: apply failed; rolled back $count added rule(s)" >&2
}

on_exit() {
    local status=$?
    trap - EXIT
    if [ "$APPLY_OK" -ne 1 ]; then
        rollback_added || true
    fi
    exit "$status"
}

apply_chain() {
    local chain="$1"; shift
    local specs=("$@")
    local i spec
    # Insert in reverse order so the first spec ends up first in the chain.
    for (( i=${#specs[@]}-1; i>=0; i-- )); do
        spec="${specs[i]}"
        # Intentional word splitting: each spec is a simple rule argument list.
        if ! iptables -C "$chain" $spec 2>/dev/null; then
            if ! iptables -I "$chain" 1 $spec; then
                die "failed to add $chain rule: $spec"
            fi
            ADDED_CHAINS+=("$chain")
            ADDED_SPECS+=("$spec")
        fi
    done
}

remove_chain() {
    local chain="$1"; shift
    local spec
    for spec in "$@"; do
        # Intentional word splitting, as in apply_chain.
        iptables -D "$chain" $spec 2>/dev/null || true
    done
}

if [ "$MODE" = apply ]; then
    trap on_exit EXIT
    apply_chain DOCKER-USER "${DOCKER_RULES[@]}"
    apply_chain INPUT "${INPUT_RULES[@]}"
    echo "network-isolation: $NETWORK ($SUBNET via $GATEWAY) isolated; other docker subnets denied: ${#OTHER_SUBNETS[@]}; embed host port exception: ${EMBED_HOST_PORT:-none}"
    APPLY_OK=1
else
    remove_chain DOCKER-USER "${DOCKER_RULES[@]}"
    remove_chain INPUT "${INPUT_RULES[@]}"
    echo "network-isolation: rules for $NETWORK ($SUBNET) removed"
fi
