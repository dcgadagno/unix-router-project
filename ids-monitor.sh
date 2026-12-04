#!/bin/sh
# OpenWrt IDS: SSH failures, port scans, and optional 10-minute blocking.
set -u

DIR=/tmp/unix-ids
WINDOW=60
LOGIN_LIMIT=5
PORT_LIMIT=10
BLOCK=${IDS_BLOCK:-0}
SAFE_IP=${IDS_PROTECTED_IP:-}
NTFY_URL=${IDS_NTFY_URL:-}

if [ "$BLOCK" = 1 ] && [ -z "$SAFE_IP" ]; then
    echo 'Set IDS_PROTECTED_IP before enabling blocking.' >&2
    exit 1
fi
mkdir -p "$DIR" || exit 1
touch "$DIR/events.tsv" || exit 1

valid_ip() {
    case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1;; esac
    old=$IFS; IFS=.; set -- $1; IFS=$old
    [ "$#" -eq 4 ] || return 1
    for n do
        [ "${#n}" -le 3 ] && [ -n "$n" ] || return 1
        [ "$n" -ge 0 ] 2>/dev/null && [ "$n" -le 255 ] || return 1
    done
}

alert() {
    type=$1 ip=$2 count=$3
    action=detected
    if [ "$BLOCK" = 1 ] && [ "$ip" != "$SAFE_IP" ]; then
        if nft add element inet fw4 ids_block "{ $ip timeout 10m }"; then
            action=blocked_10m
        else
            action=block_failed
        fi
    fi
    printf '%s\t%s\t%s\t%s\t%s hits in %ss\n' \
        "$(date +%s)" "$type" "$ip" "$action" "$count" "$WINDOW" >> "$DIR/events.tsv"
    echo "$action: $type from $ip ($count hits in ${WINDOW}s)"
    if [ -n "$NTFY_URL" ]; then
        uclient-fetch -q -O /dev/null \
            --post-data="IDS: $type from $ip ($action, $count hits in ${WINDOW}s)" \
            "$NTFY_URL" >/dev/null 2>&1 &
    fi
}

# Keep only recent events from this IP; count unique ports for scans.
check_hit() {
    type=$1 ip=$2 port=$3 limit=$4
    now=$(date +%s)
    file="$DIR/$type-$ip"
    : > "$file.new"
    if [ -f "$file" ]; then
        while read -r time value; do
            case "$time" in ''|*[!0-9]*) continue;; esac
            if [ "$time" -le "$now" ] && [ $((now-time)) -lt "$WINDOW" ]; then
                echo "$time $value" >> "$file.new"
            fi
        done < "$file"
    fi
    if [ "$type" = portscan ]; then
        grep -q " $port\$" "$file.new" || echo "$now $port" >> "$file.new"
    else
        echo "$now failure" >> "$file.new"
    fi
    mv "$file.new" "$file"
    count=$(wc -l < "$file")
    marker="$DIR/last-$type-$ip"
    last=0
    [ -r "$marker" ] && read -r last < "$marker"
    case "$last" in ''|*[!0-9]*) last=0;; esac
    if [ "$count" -ge "$limit" ] && [ $((now-last)) -ge "$WINDOW" ]; then
        alert "$type" "$ip" "$count"
        echo "$now" > "$marker"
    fi
}

echo "Monitoring; blocking=$BLOCK" >&2
logread -f | while IFS= read -r line; do
    case "$line" in
        *'Bad password attempt'*' from '*)
            ip=$(echo "$line" | sed -n 's/.* from \([0-9.]*\):[0-9]*.*/\1/p')
            valid_ip "$ip" && check_hit bruteforce "$ip" failure "$LOGIN_LIMIT"
            ;;
        *'IDS_PORT'*SRC=*DPT=*)
            ip=$(echo "$line" | sed -n 's/.*SRC=\([0-9.]*\) .*/\1/p')
            port=$(echo "$line" | sed -n 's/.*DPT=\([0-9][0-9]*\)\([ ].*\)\{0,1\}$/\1/p')
            case "$port" in ''|*[!0-9]*) continue;; esac
            if valid_ip "$ip" && [ "$port" -le 65535 ]; then
                check_hit portscan "$ip" "$port" "$PORT_LIMIT"
            fi
            ;;
    esac
done

