#!/bin/sh
# Prepare a temporary nftables blocklist; does not block any IP yet.
set -eu

nft list chain inet fw4 input | grep -q 'IDS_PORT' || \
    nft insert rule inet fw4 input ct state new tcp flags syn limit rate 20/second log prefix \"IDS_PORT \"

nft list table inet fw4 >/dev/null || exit 1
nft list set inet fw4 ids_block >/dev/null 2>&1 || \
    nft add set inet fw4 ids_block '{ type ipv4_addr; flags timeout; }'

nft list chain inet fw4 input | grep -q 'ip saddr @ids_block drop' || \
    nft insert rule inet fw4 input ip saddr @ids_block drop comment 'unix-ids-test-block'

echo 'Temporary blocklist ready (lost on reboot/firewall reload).'
