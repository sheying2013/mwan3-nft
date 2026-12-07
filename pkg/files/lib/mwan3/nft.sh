#!/bin/sh
#
# mwan3 nftables backend
#
# Work-in-progress helpers for the native nftables backend.
# These helpers are not yet connected to the service lifecycle.
# An nft batch is atomic; route and policy-rule changes are separate operations.
#
# Layout, per address family (table ip mwan3 / table ip6 mwan3):
#
#   set  mwan3_connected / mwan3_custom / mwan3_dynamic   (address sets)
#   set  mwan3_sticky_<rule>                              (address . mark, timeout)
#   map  mwan3_lb_<policy>                                (slot -> mark)
#   chain mwan3_prerouting / mwan3_output                 (base chains, mangle)
#   chain mwan3_hook                                      (connmark save/restore)
#   chain mwan3_ifaces_in / mwan3_iface_in_<iface>
#   chain mwan3_custom / mwan3_connected / mwan3_dynamic
#   chain mwan3_policy_<policy>
#   chain mwan3_rules / mwan3_rule_<rule>
#

MWAN3_NFT_DIR="/var/run/mwan3/nft"
# Validate without changing UCI or the running ruleset.
mwan3_nft_validate_mask()
{
	local input=$1 digits value count
	case "$input" in
		0[xX]*)
			digits=${input#??}
			case "$digits" in ""|*[!0-9a-fA-F]*) return 1;; esac
			while [ "${digits#0}" != "$digits" ] && [ "${#digits}" -gt 1 ]; do digits=${digits#0}; done
			[ "${#digits}" -le 8 ] || return 1
			value=$((0x$digits))
			;;
		*)
			digits=$input
			case "$digits" in ""|*[!0-9]*) return 1;; esac
			while [ "${digits#0}" != "$digits" ] && [ "${#digits}" -gt 1 ]; do digits=${digits#0}; done
			[ "${#digits}" -le 10 ] || return 1
			value=$digits
			[ "$value" -le 4294967295 ] || return 1
			;;
	esac
	count=0
	while [ "$value" -gt 0 ]; do
		value=$((value & (value - 1)))
		count=$((count + 1))
	done
	[ "$count" -ge 3 ]
}



# Canonicalize a validated numeric mask without treating decimal zeros as octal.
mwan3_nft_mask_canonical()
{
	local input=$1 digits value
	mwan3_nft_validate_mask "$input" || return 1
	case "$input" in
		0[xX]*) digits=${input#??}; while [ "${digits#0}" != "$digits" ] && [ "${#digits}" -gt 1 ]; do digits=${digits#0}; done; value=$((0x$digits));;
		*) digits=$input; while [ "${digits#0}" != "$digits" ] && [ "${#digits}" -gt 1 ]; do digits=${digits#0}; done; value=$digits;;
	esac
	printf "0x%08x" "$value"
}
# Accept a plain 32 bit number as 0xHEX (1-8 digits) or decimal, without the
# routing mask floor that mwan3_nft_validate_mask enforces. Print the value as a
# canonical decimal number: a later $(( )) never sees 0xHEX or a leading zero,
# and 08/010 cannot be misread as octal.
mwan3_nft_number_value()
{
	local input=$1 digits
	case "$input" in
		0[xX]*)
			digits=${input#??}
			case "$digits" in ""|*[!0-9a-fA-F]*) return 1;; esac
			while [ "${digits#0}" != "$digits" ] && [ "${#digits}" -gt 1 ]; do digits=${digits#0}; done
			[ "${#digits}" -le 8 ] || return 1
			printf '%d' "$((0x$digits))"
			;;
		*)
			case "$input" in ""|*[!0-9]*) return 1;; esac
			# 08 and 010 are octal to $(( )) but decimal to a reader, so only the
			# canonical spelling of a decimal number is accepted here.
			case "$input" in 0?*) return 1;; esac
			[ "${#input}" -le 10 ] || return 1
			[ "$input" -le 4294967295 ] || return 1
			printf '%d' "$input"
			;;
	esac
}

mwan3_nft_number_ok()
{
	mwan3_nft_number_value "$1" >/dev/null
}

mwan3_nft_notmask()
{
	printf '0x%08x' $(( (~$1) & 0xffffffff ))
}

# keep only the bits owned by mwan3
mwan3_nft_maskval()
{
	local value
	# canonicalise first: the raw UCI string may be 0xHEX or a zero padded
	# decimal that $(( )) would read as octal
	value=$(mwan3_nft_number_value "$1") || return 1
	printf '0x%08x' $(( value & MMX_MASK ))
}

mwan3_nft_mark_expr()
{
	printf 'meta mark set meta mark & %s | %s' "$(mwan3_nft_notmask "$MMX_MASK")" "$(mwan3_nft_maskval "$1")"
}

# Caller must serialize writers and keep the generated batch immutable until return.
# nft applies a batch atomically; a failed check never submits an update.
mwan3_nft_apply_batch()
{
	local batch=$1
	[ -f "$batch" ] && [ -r "$batch" ] || return 1
	mwan3_nft_validate_mask "$MMX_MASK" || return 1
	nft -c -f "$batch" || return 1
	nft -f "$batch"
}

mwan3_nft_ready()
{
	local gen state dir
	type mwan3_nft_svc_current_gen >/dev/null 2>&1 || return 1
	type mwan3_nft_svc_kernel_state >/dev/null 2>&1 || return 1
	gen=$(mwan3_nft_svc_current_gen) || return 1
	state=$(mwan3_nft_svc_kernel_state) || return 1
	[ "$state" = "gen:$gen" ] || return 1
	dir=$MWAN3_NFT_DIR/generation.$gen
	[ -f "$dir/protected" ] && [ ! -L "$dir/protected" ] &&
		[ -f "$dir/protected.digest" ] && [ ! -L "$dir/protected.digest" ] || return 1
	type mwan3_nft_route_protected_validate >/dev/null 2>&1 || return 1
	mwan3_nft_route_protected_validate "$dir/protected" "$dir/protected.digest"
}

mwan3_nft_init()
{
	[ -d "$MWAN3_NFT_DIR" ] || mkdir -p "$MWAN3_NFT_DIR"
}

mwan3_nft_csv()
{
	tr '\n' ',' | sed 's/,$//'
}

mwan3_nft_emit_set()
{
	# $1 name, $2 type, $3 flags, $4 comma separated elements (may be empty)
	echo "	set $1 {"
	echo "		type $2"
	[ -n "$3" ] && echo "		flags $3"
	[ -n "$4" ] && echo "		elements = { $4 }"
	echo "	}"
}

mwan3_nft_emit_timeout_set()
{
	# $1 name, $2 type, $3 timeout seconds
	echo "	set $1 {"
	echo "		type $2"
	echo "		flags timeout"
	echo "		timeout $3s"
	echo "		size 65536"
	echo "	}"
}

mwan3_nft_connected_v4()
{
	local routes all
	routes=$($IP4 route 2>/dev/null) || return 1
	all=$($IP4 route list table 0 2>/dev/null) || return 1
	{
		printf "%s\n" "$routes" | awk '{print $1}'
		printf "%s\n" "$all" | awk '{print $2}'
		echo 224.0.0.0/3
	} | grep -E "^($IPv4_REGEX)(/[0-9]+)?$" | sort -u
}

mwan3_nft_connected_v6()
{
	local routes
	routes=$($IP6 route 2>/dev/null) || return 1
	printf "%s\n" "$routes" | awk '{print $1}' |
		grep -E '^[0-9a-fA-F:]+(/[0-9]+)?$' | sort -u
}

# Callbacks run in the caller shell: defer all output until every lookup succeeds.
mwan3_nft_custom_table_v4()
{
	local routes
	routes=$($IP4 route list table "$1" 2>/dev/null) || { nft_custom_error=1; return; }
	nft_custom_routes="$nft_custom_routes
$routes"
}

mwan3_nft_custom_table_v6()
{
	local routes
	routes=$($IP6 route list table "$1" 2>/dev/null) || { nft_custom_error=1; return; }
	nft_custom_routes="$nft_custom_routes
$routes"
}

mwan3_nft_custom_v4()
{
	local nft_custom_routes= nft_custom_error=0
	config_list_foreach globals rt_table_lookup mwan3_nft_custom_table_v4
	[ "$nft_custom_error" -eq 0 ] || return 1
	printf "%s\n" "$nft_custom_routes" | awk '{print $1}' |
		grep -E "^($IPv4_REGEX)(/[0-9]+)?$" | sort -u
}

mwan3_nft_custom_v6()
{
	local nft_custom_routes= nft_custom_error=0
	config_list_foreach globals rt_table_lookup mwan3_nft_custom_table_v6
	[ "$nft_custom_error" -eq 0 ] || return 1
	printf "%s\n" "$nft_custom_routes" | awk '{print $1}' |
		grep -E "^($IPv6_REGEX)(/[0-9]+)?$" | sort -u
}

# --------------------------------------------------------------- metadata ---

mwan3_nft_iface_id()
{
	local id
	mwan3_get_iface_id id "$1"
	echo "$id"
}

mwan3_nft_iface_family_ok()
{
	# $1 iface section, $2 address family (ip / ip6)
	local family
	config_get family "$1" family ipv4
	if [ "$2" = "ip6" ]; then
		[ "$family" = "ipv6" ] || return 1
	else
		[ "$family" = "ipv4" ] || return 1
	fi
	return 0
}

mwan3_nft_list_iface()
{
	local iface=$1 fam=$2 device enabled
	config_get_bool enabled "$iface" enabled 0
	[ "$enabled" = "1" ] || return
	mwan3_nft_iface_family_ok "$iface" "$fam" || return
	network_get_device device "$iface"
	[ -n "$device" ] || return
	echo "$iface:$device"
}

mwan3_nft_ifaces()
{
	config_foreach mwan3_nft_list_iface interface "$1"
}


# Emit only mwan3-owned chains; existing sets and other tables stay intact.
mwan3_nft_emit_base_chains()
{
	local family=$1 chain
	case "$family" in ip|ip6) ;; *) return 1;; esac
	printf "add table %s mwan3\n" "$family"
	printf "add chain %s mwan3 mwan3_prerouting { type filter hook prerouting priority mangle - 1; policy accept; }\n" "$family"
	printf "add chain %s mwan3 mwan3_output { type route hook output priority mangle - 1; policy accept; }\n" "$family"
	for chain in mwan3_prerouting mwan3_output mwan3_hook mwan3_ifaces_in mwan3_ct_restore mwan3_ct_save; do
		printf "add chain %s mwan3 %s\n" "$family" "$chain"
		printf "flush chain %s mwan3 %s\n" "$family" "$chain"
	done
	printf "add rule %s mwan3 mwan3_prerouting jump mwan3_hook\n" "$family"
	printf "add rule %s mwan3 mwan3_output jump mwan3_hook\n" "$family"
}


# Renderers and route planning use one caller-owned snapshot per transaction.
mwan3_nft_snapshot_iface()
{
	local iface=$1 device= state= existing= initial= tracker= state_dir
	case "$iface" in ""|*[!a-zA-Z0-9_.-]*) nft_state_error=1; return;; esac
	if network_is_up "$iface"; then network_get_device device "$iface" || device=; fi
	if [ "$iface" = "$nft_state_event_iface" ]; then
		nft_state_found=1
		case "$nft_state_event_action" in
			ifdown) device=;;
			ifup) device=$nft_state_event_device;;
		esac
	fi
	case "$device" in *[!a-zA-Z0-9_.:-]*) nft_state_error=1; return;; esac
	[ "${#device}" -le 15 ] || { nft_state_error=1; return; }
	state_dir="$MWAN3_NFT_DIR/current/iface_state"
	[ -d "$state_dir" ] || state_dir="$MWAN3_STATUS_DIR/iface_state"
	if [ -r "$state_dir/$iface" ]; then
		readfile existing "$state_dir/$iface" || { nft_state_error=1; return; }
	fi
	case "$existing" in ""|online|offline) ;; *) nft_state_error=1; return;; esac
	state=$existing
	if [ -z "$state" ] || { [ "$iface" = "$nft_state_event_iface" ] && [ "$nft_state_event_action" = ifup ]; }; then
		config_get initial "$iface" initial_state online
		case "$initial" in online|offline) ;; *) nft_state_error=1; return;; esac
		state=$initial
		if [ "$initial" = offline ]; then
			if [ -r "$MWAN3TRACK_STATUS_DIR/$iface/STATUS" ]; then
				readfile tracker "$MWAN3TRACK_STATUS_DIR/$iface/STATUS" || { nft_state_error=1; return; }
			fi
			[ "$tracker" = online ] && state=online
		fi
	fi
	if [ "$iface" = "$nft_state_event_iface" ]; then
		case "$nft_state_event_action" in connected) state=online;; disconnected|ifdown) state=offline;; esac
	fi
	[ -n "$device" ] || state=offline
	printf "%s\n" "$state" > "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface" || { nft_state_error=1; return; }
	printf "%s\n" "$device" > "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" || nft_state_error=1
}

# Arguments: candidate directory, optional action/interface/device.
mwan3_nft_state_snapshot()
{
	local MWAN3_NFT_CANDIDATE_DIR=$1 nft_state_event_action=$2
	local nft_state_event_iface=$3 nft_state_event_device=$4 nft_state_error=0 nft_state_found=0
	[ -n "$MWAN3_NFT_CANDIDATE_DIR" ] && [ -d "$MWAN3_NFT_CANDIDATE_DIR" ] || return 1
	case "$nft_state_event_action" in ""|ifup|ifdown|connected|disconnected) ;; *) return 1;; esac
	[ -z "$nft_state_event_action" ] || [ -n "$nft_state_event_iface" ] || return 1
	mkdir "$MWAN3_NFT_CANDIDATE_DIR/iface_state" "$MWAN3_NFT_CANDIDATE_DIR/iface_device" || return 1
	config_foreach mwan3_nft_snapshot_iface interface
	[ "$nft_state_error" -eq 0 ] || return 1
	[ -z "$nft_state_event_action" ] || [ "$nft_state_found" -eq 1 ]
}
# Render ingress ownership for configured, currently active devices.
mwan3_nft_emit_iface()
{
	local iface=$1 enabled device id mark set
	case "$iface" in ""|*[!a-zA-Z0-9_.-]*) nft_iface_error=1; return;; esac
	config_get_bool enabled "$iface" enabled 0
	[ "$enabled" = 1 ] || return 0
	mwan3_nft_iface_family_ok "$iface" "$nft_iface_family" || return 0
	if [ -n "${MWAN3_NFT_CANDIDATE_DIR:-}" ]; then
		[ -r "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" ] &&
			readfile device "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" || { nft_iface_error=1; return; }
	else
		network_get_device device "$iface" || return 0
	fi
	[ -n "$device" ] || return 0
	case "$device" in *[!a-zA-Z0-9_.:-]*) nft_iface_error=1; return;; esac
	[ "${#device}" -le 15 ] || { nft_iface_error=1; return; }
	mwan3_get_iface_id id "$iface"
	case "$id" in ""|*[!0-9]*) nft_iface_error=1; return;; esac
	[ "$id" -gt 0 ] && [ "$id" -le "$MWAN3_INTERFACE_MAX" ] || { nft_iface_error=1; return; }
	mark=$(mwan3_id2mask id MMX_MASK) || { nft_iface_error=1; return; }
	for set in custom connected dynamic; do
		printf 'add rule %s mwan3 mwan3_ifaces_in meta mark & %s == 0 iifname "%s" %s saddr @mwan3_%s %s\n' "$nft_iface_family" "$MMX_MASK" "$device" "$nft_iface_family" "$set" "$(mwan3_nft_mark_expr "$MMX_DEFAULT")"
	done
	printf 'add rule %s mwan3 mwan3_ifaces_in meta mark & %s == 0 iifname "%s" %s comment "iface:%s"\n' "$nft_iface_family" "$MMX_MASK" "$device" "$(mwan3_nft_mark_expr "$mark")" "$iface"
}

mwan3_nft_emit_ifaces()
{
	local nft_iface_family=$1 nft_iface_error=0
	case "$nft_iface_family" in ip|ip6) ;; *) return 1;; esac
	config_foreach mwan3_nft_emit_iface interface
	[ "$nft_iface_error" -eq 0 ]
}
# Values the ct mark owner field may legitimately hold: zero, the three
# reserved marks and every enabled interface of this family. An unknown value
# is left untouched instead of being rebuilt bit by bit.
mwan3_nft_ct_save_value_iface()
{
	local iface=$1 family=$2 enabled id mark value
	config_get_bool enabled "$iface" enabled 0
	[ "$enabled" = "1" ] || return
	mwan3_nft_iface_family_ok "$iface" "$family" || return
	mwan3_get_iface_id id "$iface" || { _mwan3_nft_save_err=1; return; }
	case "$id" in
		""|*[!0-9]*) _mwan3_nft_save_err=1; return;;
	esac
	[ "$id" -gt 0 ] && [ "$id" -le "$MWAN3_INTERFACE_MAX" ] || { _mwan3_nft_save_err=1; return; }
	mark=$(mwan3_id2mask "$id" "$MMX_MASK") || { _mwan3_nft_save_err=1; return; }
	# keep the maskval status visible: a bare $(...) inside an assignment would
	# turn any failure into an empty string and emit a broken rule
	value=$(mwan3_nft_maskval "$mark") || { _mwan3_nft_save_err=1; return; }
	_mwan3_nft_save_values="$_mwan3_nft_save_values
$value"
}

mwan3_nft_ct_save_values()
{
	local family=$1 _mwan3_nft_save_values= _mwan3_nft_save_err=0 value val
	case "$family" in ip|ip6) ;; *) return 1;; esac
	# MMX_DEFAULT carries every unmarked packet, so it is mandatory; the two
	# reserved marks are optional and only skipped when not configured.
	mwan3_nft_number_ok "$MMX_DEFAULT" || return 1
	for value in "$MMX_DEFAULT" "$MMX_BLACKHOLE" "$MMX_UNREACHABLE"; do
		[ -n "$value" ] || continue
		mwan3_nft_number_ok "$value" || return 1
		val=$(mwan3_nft_maskval "$value") || return 1
		_mwan3_nft_save_values="$_mwan3_nft_save_values
$val"
	done
	_mwan3_nft_save_values="$_mwan3_nft_save_values
0x00000000"
	config_foreach mwan3_nft_ct_save_value_iface interface "$family"
	[ "$_mwan3_nft_save_err" -eq 0 ] || return 1
	printf "%s\n" "$_mwan3_nft_save_values" | sort -u | grep .
}

# One constant store per legal value: only MMX_MASK bits change, in one write.
# A concurrent packet of the same connection never observes a cleared or
# half-rebuilt owner field, and the guard confines the write to the first
# packet that actually changes the value.
mwan3_nft_emit_ct_save_rules()
{
	local family=$1 inverse values value
	case "$family" in ip|ip6) ;; *) return 1;; esac
	inverse=$(mwan3_nft_notmask "$MMX_MASK") || return 1
	values=$(mwan3_nft_ct_save_values "$family") || return 1
	[ -n "$values" ] || return 1
	for value in $values; do
		printf "add rule %s mwan3 mwan3_ct_save meta mark & %s == %s ct mark & %s != %s ct mark set ct mark & %s | %s\n" \
			"$family" "$MMX_MASK" "$value" "$MMX_MASK" "$value" "$inverse" "$value"
	done
}

# Emit rules for an already-created, empty mwan3_hook chain.
# The caller creates the chain, named sets and mwan3_rules in the same batch.
mwan3_nft_emit_hook_rules()
{
	local family=$1 inverse set bit bitmask
	case "$family" in ip|ip6) ;; *) return 1;; esac
	mwan3_nft_validate_mask "$MMX_MASK" || return 1
	inverse=$(mwan3_nft_notmask "$MMX_MASK")
	if [ "$family" = ip6 ]; then
		# Use icmpv6 directly to avoid protocol-name resolution differences.
		printf "add rule %s mwan3 mwan3_hook icmpv6 type { 133, 134, 135, 136, 137 } return\n" "$family"
	fi
	# nft bitwise supports one register source: restore rebuilds the packet mark
	# bit by bit (packet-local state) while save writes each legal value with a
	# single constant store, so the shared ct mark is never left half rebuilt.
	# A separate chain preserves the single entry condition during restoration.
	printf "add rule %s mwan3 mwan3_hook meta mark & %s == 0 jump mwan3_ct_restore\n" "$family" "$MMX_MASK"
	printf "add rule %s mwan3 mwan3_ct_restore meta mark set meta mark & %s\n" "$family" "$inverse"
	bit=0
	while [ "$bit" -lt 32 ]; do
		bitmask=$((1 << bit))
		if [ $((bitmask & MMX_MASK)) -ne 0 ]; then
			printf "add rule %s mwan3 mwan3_ct_restore ct mark & 0x%x != 0 meta mark set meta mark | 0x%x\n" "$family" "$bitmask" "$bitmask"
		fi
		bit=$((bit + 1))
	done
	mwan3_nft_emit_ct_save_rules "$family" || return 1
	printf "add rule %s mwan3 mwan3_hook meta mark & %s == 0 jump mwan3_ifaces_in\n" "$family" "$MMX_MASK"
	for set in custom connected dynamic; do
		printf "add rule %s mwan3 mwan3_hook meta mark & %s == 0 %s daddr @mwan3_%s %s\n" "$family" "$MMX_MASK" "$family" "$set" "$(mwan3_nft_mark_expr "$MMX_DEFAULT")"
	done
	printf "add rule %s mwan3 mwan3_hook meta mark & %s == 0 jump mwan3_rules\n" "$family" "$MMX_MASK"
	printf "add rule %s mwan3 mwan3_hook jump mwan3_ct_save\n" "$family"
	for set in custom connected dynamic; do
		printf "add rule %s mwan3 mwan3_hook meta mark & %s != %s %s daddr @mwan3_%s %s\n" "$family" "$MMX_MASK" "$MMX_DEFAULT" "$family" "$set" "$(mwan3_nft_mark_expr "$MMX_DEFAULT")"
	done
}

# Render a family in memory; callers discard stdout on nonzero return.
mwan3_nft_emit_family()
{
	local family=$1 addrtype connected custom rules ifaces sticky line name type timeout set elements set_info set_status set_meta
	case "$family" in
		ip) addrtype=ipv4_addr; connected=$(mwan3_nft_connected_v4) || return 1; custom=$(mwan3_nft_custom_v4) || return 1;;
		ip6) addrtype=ipv6_addr; connected=$(mwan3_nft_connected_v6) || return 1; custom=$(mwan3_nft_custom_v6) || return 1;;
		*) return 1;;
	esac
	rules=$(mwan3_nft_emit_rules "$family") || return 1
	ifaces=$(mwan3_nft_emit_ifaces "$family") || return 1
	sticky=$(mwan3_nft_required_sticky_sets "$family") || return 1
	mwan3_nft_emit_base_chains "$family" || return 1
	for set in custom connected dynamic; do
		printf "add set %s mwan3 mwan3_%s { type %s; flags interval; auto-merge; }\n" "$family" "$set" "$addrtype"
	done
	for set in custom connected; do
		printf "flush set %s mwan3 mwan3_%s\n" "$family" "$set"
		case "$set" in custom) elements=$custom;; connected) elements=$connected;; esac
		[ -n "$elements" ] || continue
		elements=$(printf "%s\n" "$elements" | mwan3_nft_csv)
		printf "add element %s mwan3 mwan3_%s { %s }\n" "$family" "$set" "$elements"
	done
	while IFS="$(printf '\t')" read -r name type timeout; do
		[ -n "$name" ] || continue
		case "$name" in *[!a-zA-Z0-9_]*) return 1;; esac
		[ "$type" = "$addrtype" ] || return 1
		case "$timeout" in ""|*[!0-9]*) return 1;; esac
		if set_info=$(LC_ALL=C nft list set "$family" mwan3 "$name" 2>&1); then
			set_status=0
		else
			set_status=$?
		fi
		if [ "$set_status" -ne 0 ]; then
			[ "$set_status" -eq 1 ] || return 1
			[ "$(printf "%s\n" "$set_info" | sed -n '1p')" = "Error: No such file or directory" ] || return 1
			printf "add set %s mwan3 %s { type %s; flags dynamic,timeout; size 65536; }\n" "$family" "$name" "$type"
		else
			set_meta=$(printf "%s\n" "$set_info" | awk '
				$1 == "type" { t=$2; sub(/;$/, "", t); types++ }
				$1 == "flags" { f=$0; sub(/^[[:space:]]*flags[[:space:]]+/, "", f); sub(/;.*/, "", f); gsub(/[[:space:]]/, "", f); flags++ }
				END { if (types != 1 || flags != 1) exit 1; print t, f }
			') || return 1
			set -- $set_meta
			[ "$#" -eq 2 ] && [ "$1" = "$type" ] || return 1
			case ",$2," in *,dynamic,*) ;; *) return 1;; esac
			case ",$2," in *,timeout,*) ;; *) return 1;; esac
		fi
	done <<EOF
$sticky
EOF
	printf "%s\n" "$rules"
	printf "%s\n" "$ifaces"
	mwan3_nft_emit_hook_rules "$family"
}

mwan3_nft_config_digest()
{
	local raw sum
	command -v sha256sum >/dev/null 2>&1 || return 1
	raw=$(LC_ALL=C uci -q show mwan3) || return 1
	[ -n "$raw" ] || return 1
	sum=$(printf "%s\n" "$raw" | sha256sum) || return 1
	sum=${sum%% *}
	[ "${#sum}" -eq 64 ] || return 1
	case "$sum" in *[!0-9a-f]*) return 1;; esac
	printf "%s\n" "$sum"
}

# The output path is caller-owned and must not be an active batch.
mwan3_nft_compile_batch()
{
	local output=$1 batch4 batch6=
	[ -n "$output" ] || return 1
	mwan3_nft_validate_mask "$MMX_MASK" || return 1
	batch4=$(mwan3_nft_emit_family ip) || return 1
	if [ "${NO_IPV6:-0}" -eq 0 ]; then
		batch6=$(mwan3_nft_emit_family ip6) || return 1
	fi
	printf "%s\n%s\n" "$batch4" "$batch6" > "$output"
}

# Build the RPC view from the same policy member selection as the compiler.
mwan3_nft_snapshot_policy()
{
	local name=$1 family af members iface id weight total line
	case "$name" in ""|*[!a-zA-Z0-9_]*) nft_snapshot_error=1; return;; esac
	[ "${#name}" -le 15 ] || { nft_snapshot_error=1; return; }
	for family in ip ip6; do
		case "$family" in ip) af=4;; ip6) af=6;; esac
		members=$(mwan3_nft_policy_members "$name" "$family") || { nft_snapshot_error=1; return; }
		if [ -z "$members" ]; then
			nft_snapshot_buf="$nft_snapshot_buf
policy $af $name"
			continue
		fi
		while read -r iface id weight total; do
			[ -n "$iface" ] || continue
			nft_snapshot_buf="$nft_snapshot_buf
policy $af $name $iface $weight $total"
		done <<EOF
$members
EOF
	done
}

mwan3_nft_policy_snapshot()
{
	local nft_snapshot_buf= nft_snapshot_error=0
	config_foreach mwan3_nft_snapshot_policy policy
	[ "$nft_snapshot_error" -eq 0 ] || return 1
	[ -z "$nft_snapshot_buf" ] || printf "%s\n" "${nft_snapshot_buf#?}"
}

# Caller holds the single service lock and supplies a fresh private directory.
# This stage never submits an nft transaction or mutates kernel routes.
mwan3_nft_transaction_prepare()
{
	local stage=$1 fn
	[ -n "$stage" ] && [ -d "$stage" ] || return 1
	[ "${MWAN3_NFT_CANDIDATE_DIR:-}" = "$stage" ] &&
		[ -d "$stage/iface_state" ] && [ -d "$stage/iface_device" ] || return 1
	[ ! -e "$MWAN3_NFT_DIR/pending" ] || {
		echo "mwan3: incomplete transaction requires recovery" >&2
		return 1
	}
	for fn in mwan3_nft_route_plan mwan3_nft_route_preflight mwan3_nft_svc_protected_load; do
		type "$fn" >/dev/null 2>&1 || {
			echo "mwan3: missing route transaction component: $fn" >&2
			return 1
		}
	done
	[ ! -e "$stage/prepared" ] || return 1
	mwan3_nft_svc_protected_load "$stage" || return 1
	mwan3_nft_compile_batch "$stage/nft.batch" || return 1
	mwan3_nft_policy_snapshot > "$stage/policies" || return 1
	mwan3_nft_route_plan > "$stage/routes.plan" || return 1
	nft -c -f "$stage/nft.batch" || return 1
	mwan3_nft_route_preflight "$stage/routes.plan" "$MWAN3_NFT_DIR/current/routes" "$stage/protected" || return 1
	printf "%s\n" prepared > "$stage/prepared"
}

# Collect the lowest-metric online members for one address family.
# Output: interface id weight total_weight. No output means last_resort.
# A malformed configured metric or weight fails the whole selection.
mwan3_nft_collect_member()
{
	local iface family metric weight id state
	config_get iface "$1" interface
	config_get metric "$1" metric 1
	config_get weight "$1" weight 1
	case "$metric" in ""|*[!0-9]*) nft_member_error=1; return;; esac
	case "$weight" in ""|*[!0-9]*) nft_member_error=1; return;; esac
	while [ "${metric#0}" != "$metric" ] && [ "${#metric}" -gt 1 ]; do metric=${metric#0}; done
	while [ "${weight#0}" != "$weight" ] && [ "${#weight}" -gt 1 ]; do weight=${weight#0}; done
	[ "${#metric}" -le 3 ] && [ "${#weight}" -le 6 ] || { nft_member_error=1; return; }
	[ "$metric" -le 256 ] || { nft_member_error=1; return; }
	[ "$weight" -gt 0 ] && [ "$weight" -le 100000 ] || { nft_member_error=1; return; }
	[ -n "$iface" ] || return
	case "$iface" in *[!a-zA-Z0-9_.-]*) nft_member_error=1; return;; esac
	config_get family "$iface" family ipv4
	[ "$family" = "$nft_member_family" ] || return
	if [ -n "${MWAN3_NFT_CANDIDATE_DIR:-}" ]; then
		[ -r "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface" ] &&
			readfile state "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface" || { nft_member_error=1; return; }
		case "$state" in online|offline) ;; *) nft_member_error=1; return;; esac
	else
		state=$(mwan3_get_iface_hotplug_state "$iface")
	fi
	[ "$state" = online ] || return
	mwan3_get_iface_id id "$iface"
	case "$id" in ""|*[!0-9]*) nft_member_error=1; return;; esac
	[ "$id" -gt 0 ] && [ "$id" -le "$MWAN3_INTERFACE_MAX" ] || { nft_member_error=1; return; }
	if [ "$metric" -lt "$nft_member_metric" ]; then
		nft_member_metric=$metric
		nft_member_total=0
		nft_member_list=
	fi
	[ "$metric" -eq "$nft_member_metric" ] || return
	nft_member_total=$((nft_member_total + weight))
	[ "$nft_member_total" -le 1000000 ] || { nft_member_error=1; return; }
	nft_member_list="$nft_member_list $iface:$id:$weight"
}

mwan3_nft_policy_members()
{
	local nft_member_family nft_member_metric nft_member_total nft_member_list nft_member_error entry
	case "$2" in ip) nft_member_family=ipv4;; ip6) nft_member_family=ipv6;; *) return 1;; esac
	nft_member_metric=257
	nft_member_total=0
	nft_member_list=
	nft_member_error=0
	config_list_foreach "$1" use_member mwan3_nft_collect_member
	[ "$nft_member_error" -eq 0 ] || return 1
	for entry in $nft_member_list; do
		entry=$(printf "%s" "$entry" | tr : " ")
		printf "%s %s\n" "$entry" "$nft_member_total"
	done
}
