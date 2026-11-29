# nftables reporting helpers for mwan3.
#
# These replace the iptables/ipset implementations of the report_* functions
# kept in mwan3.sh. Function names, arguments and output format are unchanged so
# the CLI (and anything sourcing the library) needs no change; only the data
# source moves from `iptables -S` / `ipset save` to the nftables ruleset.
#
# Data sources, in this order:
#  1. the current generation directory (/var/run/mwan3/nft/current -> generation.<n>),
#     written by the driver; the pointer is resolved once per call, and a
#     generation that is not 'status=ok' is never reported as live;
#  2. the live ruleset (nft list table/chain/set), used when no committed
#     generation exists or when it carries no snapshot for this family.
# A missing mwan3 table always yields empty output, never a ready-looking result.

MWAN3_NFT_STATE_DIR=${MWAN3_NFT_STATE_DIR:-/var/run/mwan3/nft}

# Resolved nft binary; /usr/sbin/nft first so a restricted PATH cannot hide it.
mwan3_nft_report__nft() {
	if [ -n "${MWAN3_NFT_BIN:-}" ] && [ -x "$MWAN3_NFT_BIN" ]; then
		echo "$MWAN3_NFT_BIN"
		return 0
	fi
	if [ -x /usr/sbin/nft ]; then
		echo /usr/sbin/nft
	else
		command -v nft
	fi
}

mwan3_nft_report__family() {
	case "$1" in
		4|ip) echo ip ;;
		6|ip6) echo ip6 ;;
		*) return 1 ;;
		esac
}

mwan3_nft_report__table_ready() {
	local fam
	fam=$(mwan3_nft_report__family "$1") || return 1
	[ -n "$fam" ] || return 1
	$(mwan3_nft_report__nft) list table "$fam" mwan3 >/dev/null 2>&1
}

# The compiler stamps every family with a "chain mwan3_meta" carrying
# comment "mwan3-gen=<n>". A table without that marker (a stopped backend keeps
# only third-party sets) is not an applied mwan3 ruleset.
mwan3_nft_report__marker_gen() {
	local fam
	fam=$(mwan3_nft_report__family "$1") || return 1
	$(mwan3_nft_report__nft) list chain "$fam" mwan3 mwan3_meta 2>/dev/null |
		sed -n 's/.*comment "mwan3-gen=\([0-9][0-9]*\)".*/\1/p' |
		head -n 1
}

# A family is reportable only when the committed generation is healthy and the
# kernel marker names exactly that generation.
mwan3_nft_report__family_ready() {
	local gen
	mwan3_nft_report__resolve
	# A flat legacy applied file without a committed generation is not enough.
	[ -n "$_mwan3_state_dir" ] || return 1
	[ "$_mwan3_state_status" = "ok" ] || return 1
	case "$_mwan3_state_gen" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$_mwan3_state_gen" -gt 0 ] 2>/dev/null || return 1
	gen=$(mwan3_nft_report__marker_gen "$1")
	[ "$gen" = "$_mwan3_state_gen" ]
}

# Backend readiness for the command layer: a committed generation plus the
# marker of every enabled family, so a leftover third-party table is never
# reported as ready.
mwan3_nft_report_ready() {
	mwan3_nft_report__family_ready 4 || return 1
	if [ "${NO_IPV6:-0}" -ne 0 ]; then
		return 0
	fi
	mwan3_nft_report__family_ready 6
}

# Prints the generation directory when 'current' is a symlink to a plain
# 'generation.<n>' directory; refuses anything that could escape the state dir.
mwan3_nft_report__committed_dir() {
	local link="$MWAN3_NFT_STATE_DIR/current" target
	[ -L "$link" ] || return 1
	target=$(readlink "$link" 2>/dev/null) || return 1
	case "$target" in
		generation.*) ;;
		*) return 1 ;;
	esac
	case "$target" in
		*/*) return 1 ;;
	esac
	num=${target#generation.}
	case "$num" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$num" -gt 0 ] 2>/dev/null || return 1
	[ -d "$MWAN3_NFT_STATE_DIR/$target" ] || return 1
	echo "$MWAN3_NFT_STATE_DIR/$target"
}

# Resolves the pointer once and remembers what it saw, so every field of one
# report comes from the same generation directory.
_mwan3_state_dir=
_mwan3_state_gen=
_mwan3_state_status=
_mwan3_pin_depth=0
_mwan3_pinned_target=

mwan3_nft_report__resolve() {
	local dir file pair

	# A caller that pinned the pointer already resolved it for this command.
	[ "$_mwan3_pin_depth" -gt 0 ] && return 0

	_mwan3_state_dir=
	_mwan3_state_gen=
	_mwan3_state_status=
	if dir=$(mwan3_nft_report__committed_dir); then
		_mwan3_state_dir=$dir
		file="$dir/applied"
	else
		file="$MWAN3_NFT_STATE_DIR/applied"
	fi
	[ -f "$file" ] || return 0
	for pair in $(tr ' ' '\n' < "$file"); do
		case "$pair" in
			gen=*) _mwan3_state_gen=${pair#gen=} ;;
			status=*) _mwan3_state_status=${pair#status=} ;;
		esac
	done
}
# The committed pointer can move at any time (atomic rename by the driver). One
# report command must not splice two generations, so the command entry pins the
# pointer, runs every section, then checks whether it moved.
mwan3_nft_report__raw_target() {
	local link="$MWAN3_NFT_STATE_DIR/current"
	[ -L "$link" ] || return 0
	readlink "$link" 2>/dev/null
}

mwan3_nft_report_pin() {
	if [ "$_mwan3_pin_depth" -eq 0 ]; then
		_mwan3_pinned_target=$(mwan3_nft_report__raw_target)
		mwan3_nft_report__resolve
	fi
	_mwan3_pin_depth=$((_mwan3_pin_depth + 1))
}

mwan3_nft_report_unpin() {
	[ "$_mwan3_pin_depth" -gt 0 ] || return 0
	_mwan3_pin_depth=$((_mwan3_pin_depth - 1))
	[ "$_mwan3_pin_depth" -eq 0 ] && _mwan3_pinned_target=
	return 0
}

# Returns 0 when the pointer moved since the pin; the caller must redo the report.
mwan3_nft_report_stale() {
	[ "$_mwan3_pin_depth" -gt 0 ] || return 1
	[ "$(mwan3_nft_report__raw_target)" = "$_mwan3_pinned_target" ] || return 0
	return 1
}

# A committed snapshot may be reported only while the driver says the generation
# is applied and, when the snapshot names its generation, it matches it.
mwan3_nft_report__snapshot() {
	local dir file gen first
	mwan3_nft_report__resolve
	[ "$_mwan3_state_status" = "ok" ] || return 1
	dir=$_mwan3_state_dir
	[ -n "$dir" ] || return 1
	file="$dir/policies"
	[ -f "$file" ] || return 1
	first=$(head -1 "$file")
	case "$first" in
		gen\ *) ;;
		*) return 1 ;;
	esac
	gen=${first#gen }
	[ -n "$_mwan3_state_gen" ] || return 1
	[ "$gen" = "$_mwan3_state_gen" ] || return 1
	echo "$file"
}

# Elements of an nft set: 'elements = { a, b }', possibly spread over lines.
mwan3_nft_report__set_elements() {
	local fam
	fam=$1
	$(mwan3_nft_report__nft) list set "$fam" mwan3 mwan3_connected 2>/dev/null |
		tr '\n' ' ' |
		sed -n 's/.*elements = {//p' |
		sed 's/}.*//' |
		tr ',' '\n' |
		sed 's/^[[:space:]]*//; s/[[:space:]]*$//' |
		grep -v '^$'
}

mwan3_report_connected_v4() {
	mwan3_nft_report__family_ready 4 || return 0
	mwan3_nft_report__set_elements ip
}

mwan3_report_connected_v6() {
	mwan3_nft_report__family_ready 6 || return 0
	mwan3_nft_report__set_elements ip6
}

# Policy member records from the live ruleset: one rule per member carries the
# comment '<iface> <weight> <total>'; interface-level 'out <iface> <device>'
# comments and memberless policies ('blackhole' and friends) keep their shape.
mwan3_nft_report__policy_names() {
	local fam
	fam=$1
	$(mwan3_nft_report__nft) list table "$fam" mwan3 2>/dev/null |
		awk '/^[ \t]*chain mwan3_policy_/ { sub(/^mwan3_policy_/, "", $2); print $2 }' |
		sort -u
}

mwan3_nft_report__policy_records() {
	local fam policy
	fam=$1
	policy=$2
	$(mwan3_nft_report__nft) list table "$fam" mwan3 2>/dev/null |
		awk -v want="mwan3_policy_$policy" '
			$1 == "chain" { inpol = ($2 == want); next }
			inpol && /comment "/ {
				line = $0
				sub(/.*comment "/, "", line)
				sub(/".*/, "", line)
				print line
			}'
}

mwan3_report_policies() {
	local fam policy
	fam=$(mwan3_nft_report__family "$1") || return 1
	policy=$2
	[ -n "$fam" ] || return 1

	mwan3_nft_report__policy_records "$fam" "$policy" | awk '
		{ n++; iface[n] = $1; weight[n] = $2; total[n] = $3 }
		END {
			share = 0
			for (i = 1; i <= n; i++) {
				if (iface[i] != "out" && weight[i] ~ /^[0-9]+$/ && total[i] ~ /^[0-9]+$/ && total[i] > 0) {
					share = total[i]
					break
				}
			}
			if (share > 0) {
				for (i = 1; i <= n; i++) {
					if (iface[i] == "out" || weight[i] !~ /^[0-9]+$/ || total[i] !~ /^[0-9]+$/) continue
					printf " %s (%d%%)\n", iface[i], weight[i] * 100 / share
				}
			} else {
				for (i = 1; i <= n; i++) {
					if (iface[i] == "out") continue
					print " " iface[i]
					break
				}
			}
		}'
}

# Fallback when the renderer stops emitting one rule per member: the committed
# snapshot carries the same data ('policy <4|6> <name> [<iface> <weight> <total>]').
mwan3_nft_report__policies_from_snapshot() {
	local ver file
	ver=$1
	file=$(mwan3_nft_report__snapshot "$ver") || return 1
	awk -v ver="$ver" '
		$1 == "policy" && $2 == ver {
			name = $3
			if (NF >= 6) {
				members[name] = members[name] sprintf(" %s (%d%%)\n", $4, $5 * 100 / $6)
			} else if (!(name in members)) {
				members[name] = ""
			}
			if (!(name in order)) { order[name] = 1; names[++n] = name }
		}
		END { for (i = 1; i <= n; i++) { printf "%s:\n", names[i]; printf "%s", members[names[i]] } }
	' "$file"
}

mwan3_nft_report__policies_for() {
	local ver fam policy any
	ver=$1
	fam=$(mwan3_nft_report__family "$ver") || return 1
	mwan3_nft_report__family_ready "$ver" || return 0

	any=
	for policy in $(mwan3_nft_report__policy_names "$fam"); do
		any=1
		echo "$policy:"
		mwan3_report_policies "$fam" "$policy"
	done

	if [ -z "$any" ]; then
		mwan3_nft_report__policies_from_snapshot "$ver"
	fi
}

mwan3_report_policies_v4() {
	mwan3_nft_report__policies_for 4
}

mwan3_report_policies_v6() {
	mwan3_nft_report__policies_for 6
}

# Rules of mwan3_rules, with the upstream naming: policy jumps become '- <name>'
# and rule chains 'S <name>'.
mwan3_nft_report__rules() {
	local fam
	fam=$(mwan3_nft_report__family "$1") || return 1
	mwan3_nft_report__family_ready "$1" || return 0
	$(mwan3_nft_report__nft) list chain "$fam" mwan3 mwan3_rules 2>/dev/null |
		awk '
			/^[ \t]*[^ \t]/ {
				line = $0
				sub(/^[ \t]+/, "", line)
				if (line ~ /^(table|chain|type|policy|}$)/) next
				sub(/[ \t]*# handle [0-9]+.*$/, "", line)
				sub(/[ \t]+$/, "", line)
				gsub(/jump mwan3_policy_/, "- ", line)
				gsub(/jump mwan3_rule_/, "S ", line)
				gsub(/mwan3_rule_/, "S ", line)
				print line
			}'
}

mwan3_report_rules_v4() {
	mwan3_nft_report__rules 4
}

mwan3_report_rules_v6() {
	mwan3_nft_report__rules 6
}

# Interface status: identical text to the iptables version, except that the
# interface chain presence is read from nftables instead of 'iptables -S'.
mwan3_report_iface_status() {
	local device result tracking IP fam bit
	local status online uptime

	mwan3_get_iface_id id "$1"
	network_get_device device "$1"
	config_get_bool enabled "$1" enabled 0
	config_get family "$1" family ipv4

	if [ "$family" = "ipv6" ]; then
		IP="$IP6"
		fam=ip6
	else
		IP="$IP4"
		fam=ip
	fi

	if [ -f "$MWAN3TRACK_STATUS_DIR/${1}/STATUS" ]; then
		readfile status "$MWAN3TRACK_STATUS_DIR/${1}/STATUS"
	else
		status="unknown"
	fi

	if [ "$status" = "online" ]; then
		get_online_time online "$1"
		network_get_uptime uptime "$1"
		online="$(printf '%02dh:%02dm:%02ds\n' $((online/3600)) $((online%3600/60)) $((online%60)))"
		uptime="$(printf '%02dh:%02dm:%02ds\n' $((uptime/3600)) $((uptime%3600/60)) $((uptime%60)))"
		result="$(mwan3_get_iface_hotplug_state $1) $online, uptime $uptime"
	else
		result=0
		[ -n "$($IP rule | awk '$1 == "'$((id+1000)):'"')" ] ||
			result=$((result+1))
		[ -n "$($IP rule | awk '$1 == "'$((id+2000)):'"')" ] ||
			result=$((result+2))
		[ -n "$($IP rule | awk '$1 == "'$((id+3000)):'"')" ] ||
			result=$((result+4))
		mwan3_nft_report__iface_present "$fam" "$1" "$device" ||
			result=$((result+8))
		[ -n "$($IP route list table $id default dev $device 2> /dev/null)" ] ||
			result=$((result+16))
		[ "$result" = "0" ] && result=""
	fi

	mwan3_get_mwan3track_status tracking $1
	if [ -n "$result" ]; then
		echo " interface $1 is $status and tracking is $tracking ($result)"
	else
		echo " interface $1 is $status and tracking is $tracking"
	fi
}

# Every interface shares the aggregated mwan3_ifaces_in chain; the compiler tags
# the rule that writes the interface mark with comment "iface:<uci-name>". Presence
# is that tag together with the current device, both in one rule of this family.
mwan3_nft_report__iface_present() {
	local fam=$1 iface=$2 device=$3
	[ -n "$iface" ] && [ -n "$device" ] || return 1
	mwan3_nft_report__table_ready "$fam" || return 1
	$(mwan3_nft_report__nft) list chain "$fam" mwan3 mwan3_ifaces_in 2>/dev/null |
		awk -v dev="iifname \"$device\"" -v tag="comment \"iface:$iface\"" 			'index($0, dev) && index($0, tag) { found = 1 } END { exit !found }'
}