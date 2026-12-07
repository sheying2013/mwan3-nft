#!/bin/sh

# Collapse whitespace only at the route-text boundary. Token order and every
# field value (metric, proto, dev, pref, from, tos, expires/TTL) are preserved.
mwan3_nft_route_text_normalize()
{
	local text out rest
	if [ "$#" -gt 0 ]; then
		text=$1
	else
		IFS= read -r text || return 1
		if IFS= read -r rest; then return 1; fi
	fi
	[ -n "$text" ] || return 1
	out=$(printf "%s\n" "$text" | LC_ALL=C awk '
		NR > 1 { exit 1 }
		{
			if (index($0, sprintf("%c", 13))) exit 1
			gsub(/\t/, " ")
			if ($0 ~ /[[:cntrl:]]/) exit 1
			sub(/^ +/, ""); sub(/ +$/, "")
			if ($0 == "") exit 1
			gsub(/  +/, " ")
			print
		}') || return 1
	[ -n "$out" ] || return 1
	printf "%s\n" "$out"
}

# Route plans are assembled entirely in memory before stdout is published.
# The caller owns the lock and supplies an immutable candidate snapshot.
mwan3_nft_route_snapshot_iface()
{
	local iface=$1 enabled family af device state id entry
	case "$iface" in ""|*[!a-zA-Z0-9_.-]*) _rp_error=1; return;; esac
	[ -f "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface" ] &&
	[ -f "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" ] || { _rp_error=1; return; }
	IFS= read -r state < "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface" || { _rp_error=1; return; }
	IFS= read -r device < "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" || [ -z "$device" ] || { _rp_error=1; return; }
	case "$state" in online|offline) ;; *) _rp_error=1; return;; esac
	config_get_bool enabled "$iface" enabled 0
	[ "$enabled" = 1 ] || return 0
	config_get family "$iface" family ipv4
	case "$family" in ipv4) af=4;; ipv6) af=6;; *) _rp_error=1; return;; esac
	[ "$af" != 6 ] || [ "$NO_IPV6" = 0 ] || return 0
	[ -n "$device" ] || return 0
	case "$device" in *[!a-zA-Z0-9_.:-]*) _rp_error=1; return;; esac
	[ "${#device}" -le 15 ] || { _rp_error=1; return; }
	mwan3_get_iface_id id "$iface"
	case "$id" in ""|*[!0-9]*) _rp_error=1; return;; esac
	[ "$id" -gt 0 ] && [ "$id" -le "$MWAN3_INTERFACE_MAX" ] || { _rp_error=1; return; }
	for entry in $_rp_ifaces; do
		case "$entry" in "$af/$device/"*) _rp_error=1; return;; esac
	done
	_rp_ifaces="$_rp_ifaces $af/$device/$id"
	[ "$state" != "online" ] || _rp_live="$_rp_live $af/$id/$iface"
}

mwan3_nft_route_source_table()
{
	local table=$1 result
	case "$table" in ""|*[!a-zA-Z0-9_.-]*) _rp_error=1; return;; esac
	result=$($_rp_ip route list table "$table") || { _rp_error=1; return; }
	result=$(printf "%s\n" "$result" | while IFS= read -r line; do
		[ -n "$line" ] || continue
		mwan3_nft_route_text_normalize "$line" || exit 1
	done) || { _rp_error=1; return; }
	# Preserve lease markers through the upstream route modifier expression.
	case "$result" in *" mwan3lease "*) _rp_error=1; return;; esac
	result=$(printf "%s\n" "$result" | sed "s/ expires / mwan3lease /g") || { _rp_error=1; return; }
	_rp_sources="$_rp_sources
$result"
}

# A dialed PPPoE interface keeps its peer default out of the main table, so the
# plan rebuilds it from that interface's own runtime. Scope is deliberately
# narrow: a configured member, saved proto pppoe with defaultroute not turned
# off, no custom rt_table, and exactly one unambiguous default. An in-scope
# interface whose runtime cannot supply it fails instead of being left bare.
mwan3_nft_route_member_iface()
{
	local iface
	config_get iface "$1" interface
	[ -n "$iface" ] || return 0
	_rp_member="$_rp_member $iface"
}

mwan3_nft_route_pppoe_default()
{
	local id=$1 device=$2 iface=$3 status saved table proto up pending l3_device keys key
	local target mask source nexthop rdev via count=0 found=
	[ -n "$id" ] && [ -n "$device" ] && [ -n "$iface" ] || return 1
	case " $_rp_member " in *" $iface "*) ;; *) return 0;; esac
	config_get table "$iface" rt_table 0
	case "$table" in ""|0) ;; *) return 0;; esac
	saved=$(uci -q get "network.$iface.proto" 2>/dev/null) || saved=
	[ "$saved" = pppoe ] || return 0
	saved=$(uci -q get "network.$iface.defaultroute" 2>/dev/null) || saved=
	[ "$saved" != 0 ] || return 0
	status=$(ubus -S call "network.interface.$iface" status) || return 1
	[ -n "$status" ] || return 1
	json_load "$status" || return 1
	json_get_vars proto up pending l3_device
	[ "$proto" = pppoe ] && [ "$up" = 1 ] && [ "$pending" = 0 ] || return 1
	[ "$l3_device" = "$device" ] || return 1
	json_select route >/dev/null 2>&1 || return 1
	json_get_keys keys || return 1
	for key in $keys; do
		json_select "$key" >/dev/null 2>&1 || return 1
		json_get_vars target mask source nexthop
		json_get_var rdev device
		json_select .. || return 1
		[ "$target" = 0.0.0.0 ] && [ "$mask" = 0 ] || continue
		case "$source" in ""|0.0.0.0|0.0.0.0/0) ;; *) continue;; esac
		[ -z "$rdev" ] || [ "$rdev" = "$device" ] || continue
		via=$nexthop
		case "$via" in
			""|0.0.0.0) via=dev;;
			*[!0-9.]*) continue;;
			*) printf "%s\n" "$via" | awk -F. 'NF!=4 || /\.$/ || /^\./ {exit 1} {for (i=1;i<=4;i++) if ($i !~ /^[0-9]+$/ || $i+0 > 255) exit 1}' || continue;;
		esac
		# Two different defaults are ambiguity, never a first-match guess.
		[ "$count" = 0 ] || [ "$via" = "$found" ] || return 1
		count=1; found=$via
	done
	[ "$count" = 1 ] || return 1
	case "$found" in
		dev) printf "route|4|%s|default dev %s scope link\n" "$id" "$device";;
		*) printf "route|4|%s|default via %s dev %s\n" "$id" "$found" "$device";;
	esac
}

mwan3_nft_route_plan_build()
{
	local _rp_error=0 _rp_ifaces= _rp_sources= _rp_live= _rp_member= _rp_ip _rp_epoch af entry dev id mark line rdev target other lease now had_default iface
	[ -n "$MWAN3_NFT_CANDIDATE_DIR" ] && [ -d "$MWAN3_NFT_CANDIDATE_DIR/iface_state" ] &&
	[ -d "$MWAN3_NFT_CANDIDATE_DIR/iface_device" ] || return 1
	_rp_member=
	config_foreach mwan3_nft_route_member_iface member
	config_foreach mwan3_nft_route_snapshot_iface interface
	[ "$_rp_error" = 0 ] || return 1
	for af in 4 6; do
		[ "$af" != 6 ] || [ "$NO_IPV6" = 0 ] || continue
		case "$af" in 4) _rp_ip=$IP4;; 6) _rp_ip=$IP6;; esac
		[ -n "$_rp_ip" ] || return 1
		printf "rule|%s|%s|fwmark|%s|%s|blackhole\n" "$af" "$((MM_BLACKHOLE+2000))" "$MMX_BLACKHOLE" "$MMX_MASK"
		printf "rule|%s|%s|fwmark|%s|%s|unreachable\n" "$af" "$((MM_UNREACHABLE+2000))" "$MMX_UNREACHABLE" "$MMX_MASK"
		_rp_sources=
		_rp_epoch=$(mwan3_nft_route_monotonic 2>/dev/null) || _rp_epoch=
		mwan3_nft_route_source_table main
		config_list_foreach globals rt_table_lookup mwan3_nft_route_source_table
		[ "$_rp_error" = 0 ] || return 1
		_rp_sources=$(printf "%s\n" "$_rp_sources" | sed -ne "$MWAN3_ROUTE_LINE_EXP" | sed "s/ mwan3lease / expires /g" | sort -u) || return 1
		for entry in $_rp_ifaces; do
			[ "${entry%%/*}" = "$af" ] || continue
			dev=${entry#*/}; id=${dev##*/}; dev=${dev%/*}
			had_default=0
			mark=$(mwan3_id2mask id MMX_MASK) || return 1
			printf "rule|%s|%s|iif|%s|lookup|%s\n" "$af" "$((id+1000))" "$dev" "$id"
			printf "rule|%s|%s|fwmark|%s|%s|lookup|%s\n" "$af" "$((id+2000))" "$mark" "$MMX_MASK" "$id"
			printf "rule|%s|%s|fwmark|%s|%s|unreachable\n" "$af" "$((id+3000))" "$mark" "$MMX_MASK"
			while IFS= read -r line; do
				[ -n "$line" ] || continue
				case "$line" in *"|"*|*[!a-zA-Z0-9_.:/%+@\ -]*) return 1;; esac
				rdev=$(printf "%s\n" "$line" | awk '{for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); exit}}')
				target=
				for other in $_rp_ifaces; do
					case "$other" in "$af/$rdev/"*) target=${other##*/};; esac
				done
				case "$line" in default*|fe80:*) [ "$target" = "$id" ] || continue;; esac
				# Only a wide, live default closes the gap for this interface.
				case "$line" in
					default*) case " $line " in *" from "*|*" tos "*|*" linkdown "*) ;; *) had_default=1;; esac;;
				esac
				[ -z "$target" ] || [ "$target" = "$id" ] || continue
				case " $line " in
					*" expires "*)
						[ "$af" = 6 ] && [ -n "$_rp_epoch" ] || return 1
						lease=$(printf "%s\n" "$line" | awk '{for(i=1;i<NF;i++) if($i=="expires") {n++; v=$(i+1)}; if(n!=1 || v !~ /^-?[0-9]+sec$/) exit 1; sub(/sec$/, "", v); print v}') || return 1
						[ "$lease" -gt 1 ] || continue
						now=$_rp_epoch
						printf "route|%s|%s|%s|%s\n" "$af" "$id" "$line" "$((now+lease-1))";;
					*) printf "route|%s|%s|%s\n" "$af" "$id" "$line";;
				esac
			done <<EOF
$_rp_sources
EOF
			case "$af:$had_default" in
				4:0)
					iface=
					for other in $_rp_live; do
						case "$other" in "$af/$id/"*) iface=${other#*/}; iface=${iface#*/};; esac
					done
					[ -z "$iface" ] || mwan3_nft_route_pppoe_default "$id" "$dev" "$iface" || return 1
					;;
			esac
		done
	done
}

mwan3_nft_route_plan()
{
	local plan
	plan=$(mwan3_nft_route_plan_build) || return 1
	[ -z "$plan" ] || printf "%s\n" "$plan"
}

# /proc/uptime is boot-local; the caller keeps journals under /var/run.
mwan3_nft_route_monotonic()
{
	local uptime rest
	IFS=" " read -r uptime rest < /proc/uptime || return 1
	uptime=${uptime%%.*}
	case "$uptime" in ""|*[!0-9]*) return 1;; esac
	printf "%s\n" "$uptime"
}

# Validate every ledger record before interpreting it as command arguments.
mwan3_nft_route_validate()
{
	[ "$1" = "-" ] || { [ -f "$1" ] && [ -r "$1" ]; } || return 1
	awk -F "|" '
	function num(s) { return s ~ /^[0-9]+$/ }
	function number(s, i,v,c) { if(s !~ /^0[xX]/) return s+0; s=tolower(substr(s,3)); v=0; for(i=1;i<=length(s);i++) {c=index("0123456789abcdef",substr(s,i,1))-1; if(c<0) return -1; v=v*16+c} return v }
	function hex(s) { if (s ~ /^0[xX][0-9a-fA-F]+$/) return length(s) <= 10; return num(s) && length(s) <= 10 && s+0 <= 4294967295 }
	{
	  if ($2 != "4" && $2 != "6") exit 1
	  if ($1 == "rule") {
	    if (!num($3) || $3 < 1 || $3 > 32765 || seen[$2 ":" $3]++) exit 1
	    if ($4 == "iif") {
	      if (NF != 7 || $5 !~ /^[a-zA-Z0-9_.:-]+$/ || length($5)>15 || $6 != "lookup" || !num($7) || $7 < 1) exit 1
	    } else if ($4 == "fwmark") {
	      if (!hex($5) || !hex($6)) exit 1
	      if ($7 == "lookup") { if (NF != 8 || !num($8) || $8 < 1) exit 1 }
	      else if (NF != 7 || ($7 != "unreachable" && $7 != "blackhole")) exit 1
	    } else exit 1
	  } else if ($1 == "route") {
	    if ((NF != 4 && NF != 5) || !num($3) || $3 < 1 || $4 !~ /^[a-zA-Z0-9_.:\/%+@ -]+$/ || $4 ~ /^ / || $4 ~ / $/ || seenroute[$0]++) exit 1
	    n=split($4, routeparts, " "); pos=1; src="all"; metric=($2==6 ? 1024 : 0); tos="0"
	    if (routeparts[1] ~ /^(unicast|blackhole|unreachable|prohibit|throw|local|broadcast|multicast|nat|anycast)$/) pos=2
	    if (n < pos) exit 1
	    for (i=pos+1;i<=n;i++) {
	      if(routeparts[i]=="from" || routeparts[i]=="metric" || routeparts[i]=="tos") {
	        key=routeparts[i]; if (++i>n || optseen[key]++) exit 1
	        if(key=="from") src=routeparts[i]; else if(key=="metric") metric=routeparts[i]; else tos=routeparts[i]
	      }
	    }
	    delete optseen
	    if (metric !~ /^[0-9]+$/ || tos !~ /^(0|0x[0-9a-fA-F]+|[0-9]+)$/) exit 1
	    if (seen_destination[$2 ":" $3 ":" routeparts[pos] ":" src ":" (metric+0) ":" number(tos)]++) exit 1
	    if (NF == 5) {
	      if ($2 != "6" || !num($5) || length($5)>10 || $5+0>4294967295) exit 1
	      n=split($4, parts, " "); expiry=0
	      for(i=1;i<=n;i++) if(parts[i]=="expires") {
	        if (++expiry != 1 || i==n || parts[i+1] !~ /^[0-9]+sec$/) exit 1
	        value=parts[i+1]; sub(/sec$/, "", value)
	        if (length(value)>10 || value+0<1 || value+0>2147483647) exit 1
	      }
	      if (expiry != 1) exit 1
	    } else if ($4 ~ /(^| )expires( |$)/) exit 1
	  } else exit 1
	}' "$1"
}

# Protected route context: exact route records mwan3 coexists with but never owns.
# The context is boot-bound, digest-checked, and read-only to every caller.
# "-" means no protected context and is accepted only for legacy callers.
mwan3_nft_route_boot_id()
{
	local file=${MWAN3_NFT_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id} id
	[ -n "$file" ] && [ -f "$file" ] && [ -r "$file" ] || return 1
	IFS= read -r id < "$file" || return 1
	case "$id" in ""|*[!0-9a-fA-F-]*) return 1;; esac
	[ "${#id}" -eq 36 ] || return 1
	printf "%s\n" "$id"
}

# Structural validation only: header, mode, route records, duplicates, no leases.
mwan3_nft_route_protected_shape()
{
	local ctx=$1 line mode= boot= recs= count=0 normalized=
	_pr_mode= _pr_boot= _pr_records=
	[ -n "$ctx" ] && [ "$ctx" != "-" ] || return 1
	[ -f "$ctx" ] && [ ! -L "$ctx" ] && [ -r "$ctx" ] || return 1
	{
		IFS= read -r line || return 1
		[ "$line" = "MWAN3-NFT-PROTECTED 1" ] || return 1
		IFS= read -r line || return 1
		case "$line" in
			mode=exact|mode=none) mode=${line#mode=};;
			*) return 1;;
		esac
		IFS= read -r line || return 1
		case "$line" in boot-id=?*) boot=${line#boot-id=};; *) return 1;; esac
		IFS= read -r line || return 1
		[ "$line" = "--" ] || return 1
		while IFS= read -r line; do
			[ -n "$line" ] || return 1
			case "$line" in route\|*) ;; *) return 1;; esac
			if printf "%s\n" "$recs" | grep -F -x -q -- "$line"; then return 1; fi
			recs="$recs$line
"
			count=$((count+1))
		done
	} < "$ctx" || return 1
	case "$mode" in
		none) [ "$count" -eq 0 ] || return 1;;
		exact) [ "$count" -gt 0 ] || return 1;;
		*) return 1;;
	esac
	if [ "$count" -gt 0 ]; then
		printf "%s" "$recs" | mwan3_nft_route_validate - || return 1
		printf "%s" "$recs" | awk -F "|" '
			$1 == "route" && (NF != 4 || $4 ~ /(^| )expires( |$)/) { exit 1 }
		' || return 1
		normalized=$(printf "%s" "$recs" | while IFS= read -r line; do
			[ -n "$line" ] || continue
			mwan3_nft_route_text_normalize "$line" || exit 1
		done) || return 1
	fi
	_pr_mode=$mode
	_pr_boot=$boot
	_pr_records=$normalized
}

# Context and digest must agree with each other and with the running kernel.
mwan3_nft_route_protected_validate()
{
	local ctx=$1 digest=$2 dline= line mode= boot= sha= live=
	[ -n "$digest" ] || return 1
	[ "$ctx" = "-" ] && return 0
	mwan3_nft_route_protected_shape "$ctx" || return 1
	[ -f "$digest" ] && [ ! -L "$digest" ] && [ -r "$digest" ] || return 1
	{
		IFS= read -r dline || return 1
		if IFS= read -r line; then return 1; fi
	} < "$digest" || return 1
	set -- $dline
	[ $# -eq 3 ] || return 1
	case "$1" in mode=exact|mode=none) mode=${1#mode=};; *) return 1;; esac
	case "$2" in boot-id=?*) boot=${2#boot-id=};; *) return 1;; esac
	case "$3" in sha256=*) sha=${3#sha256=};; *) return 1;; esac
	[ "$mode" = "$_pr_mode" ] || return 1
	[ "$boot" = "$_pr_boot" ] || return 1
	live=$(mwan3_nft_route_boot_id) || return 1
	[ "$_pr_boot" = "$live" ] || return 1
	if [ "$_pr_mode" = none ]; then
		[ "$sha" = "-" ] || return 1
		return 0
	fi
	case "$sha" in ""|*[!0-9a-f]*) return 1;; esac
	[ "${#sha}" -eq 64 ] || return 1
	[ "$(sha256sum "$ctx" | awk '{print $1}')" = "$sha" ] || return 1
}

# A protected route may vanish naturally; only a same-destination rewrite fails.
mwan3_nft_route_protected_check_live()
{
	local ctx=$1 rec status
	[ "$ctx" = "-" ] && return 0
	mwan3_nft_route_protected_shape "$ctx" || return 1
	[ "$_pr_mode" = none ] && return 0
	while IFS= read -r rec; do
		[ -n "$rec" ] || continue
		mwan3_nft_route_presence "$rec"; status=$?
		case "$status" in 0|1) ;; *) return 1;; esac
	done <<EOF
$_pr_records
EOF
}

mwan3_nft_route_in_protected()
{
	local rec=$1 ctx=$2
	[ -n "$rec" ] && [ -n "$ctx" ] || return 1
	[ "$ctx" = "-" ] && return 1
	rec=$(mwan3_nft_route_text_normalize "$rec") || return 1
	mwan3_nft_route_protected_shape "$ctx" || return 1
	[ "$_pr_mode" = none ] && return 1
	printf "%s" "$_pr_records" | grep -F -x -q -- "$rec"
}

# Full coexistence key: family|table|destination|from|metric|tos.
# Peers are only exclusive inside one routing table; the same destination
# key in another table is a different route and may coexist.
mwan3_nft_route_conflict_key()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 key=
	mwan3_nft_route_parse "$rec" || return 1
	[ "$_rr_kind" = route ] || return 1
	case "$_rr_key" in ""|*[!0-9]*) return 1;; esac
	key=$(mwan3_nft_route_destination "$_rr_family" "$_rr_type") || return 1
	[ -n "$key" ] || return 1
	printf '%s|%s|%s\n' "$_rr_family" "$_rr_key" "$key"
}

# Any protected key also claimed by the plan or the owned ledger is a conflict.
mwan3_nft_route_protected_conflicts()
{
	local ctx=$1 ledger=$2 plan=$3 protkeys= prot rec key file
	[ "$ctx" = "-" ] && return 0
	mwan3_nft_route_protected_shape "$ctx" || return 1
	[ "$_pr_mode" = none ] && return 0
	while IFS= read -r prot; do
		[ -n "$prot" ] || continue
		key=$(mwan3_nft_route_conflict_key "$prot") || return 1
		protkeys="$protkeys$key
"
	done <<EOF
$_pr_records
EOF
	for file in "$plan" "$ledger"; do
		[ -n "$file" ] && [ -f "$file" ] || continue
		while IFS= read -r rec; do
			[ -n "$rec" ] || continue
			case "$rec" in route\|*) ;; *) continue;; esac
			key=$(mwan3_nft_route_conflict_key "$rec") || return 1
			if printf "%s" "$protkeys" | grep -F -x -q -- "$key"; then return 1; fi
		done < "$file"
	done
}

# Record arguments are parsed as data; no eval or shell metacharacters.
mwan3_nft_route_parse()
{
	local IFS="|"
	set -- $1
	case "$2" in 4) _rr_ip=$IP4;; 6) _rr_ip=$IP6;; *) return 1;; esac
	_rr_kind=$1; _rr_family=$2; _rr_key=$3; _rr_type=$4
	_rr_a=${5-}; _rr_b=${6-}; _rr_c=${7-}; _rr_d=${8-}; _rr_deadline=${5-}
	[ -n "$_rr_ip" ]
}

# Remove only the volatile expiry countdown; preserve every other route field.
mwan3_nft_route_shape()
{
	printf "%s\n" "$1" | awk '{ out=""; n=0; for(i=1;i<=NF;i++) { if($i=="expires") { if(++n>1 || i==NF || $(i+1) !~ /^-?[0-9]+sec$/) exit 1; i++; continue } out=out (out=="" ? "" : " ") $i } print out }'
}

mwan3_nft_route_remaining()
{
	local now
	now=$(mwan3_nft_route_monotonic) || return 1
	[ "$_rr_deadline" -gt "$now" ] || { printf "0\n"; return 0; }
	printf "%s\n" "$((_rr_deadline-now))"
}

# Accept missing FIBs; confirm ambiguous dumps against the complete numeric FIB.
mwan3_nft_route_list_table()
{
	local output status all
	output=$(LC_ALL=C $_rr_ip route list table "$_rr_key" 2>&1); status=$?
	if [ "$status" = 0 ]; then
		printf "%s\n" "$output"
		return 0
	fi
	case "$output" in
		"Error: ipv4: FIB table does not exist."*|"Error: ipv6: FIB table does not exist."*) return 0;;
		"Dump terminated")
			[ "$status" = 2 ] || return 1
			# Confirm with a complete numeric FIB dump; never assume this error means empty.
			all=$(LC_ALL=C $_rr_ip -N route list table all) || return 1
			printf "%s\n" "$all" | awk -v table="$_rr_key" '{
			  for(i=1;i<NF;i++) if($i=="table" && $(i+1)==table) {
			    out=""; for(j=1;j<=NF;j++) if(j!=i && j!=i+1) out=out (out?" ":"") $j
			    print out; break
			  }
			}'
			return $?;;
	esac
	return 1
}

# Normalize only the observed Linux IPv6 blackhole implicit defaults.
# Other devices, metrics, protocols and preferences remain significant.
mwan3_nft_route_canonical()
{
  case "$1:$2" in
    6:blackhole\ *) printf "%s\n" "$2" | awk '{
      out=""; for(i=1;i<=NF;i++) {
        if($i=="dev" && $(i+1)=="lo") {i++; continue}
        if($i=="metric" && $(i+1)=="1024") {i++; continue}
        if($i=="pref" && $(i+1)=="medium") {i++; continue}
        out=out (out=="" ? "" : " ") $i
      } print out
    }' ;;
    *) printf "%s\n" "$2" ;;
  esac
}

# Route key: destination, source, metric and TOS; complete shape is checked separately.
# Different shapes with the same key conflict; different keys can coexist.
mwan3_nft_route_destination()
{
  printf "%s\n" "$2" | awk -v family="$1" '
    function number(s, i,v,c) { if(s !~ /^0[xX]/) return s+0; s=tolower(substr(s,3)); v=0; for(i=1;i<=length(s);i++) {c=index("0123456789abcdef",substr(s,i,1))-1; if(c<0) return -1; v=v*16+c} return v }
    {
      i=1; if ($1 ~ /^(unicast|blackhole|unreachable|prohibit|throw|local|broadcast|multicast|nat|anycast)$/) i=2;
      if(NF<i) exit 1; dst=$i; src="all"; metric=(family==6 ? 1024 : 0); tos="0";
      for(j=i+1;j<=NF;j++) if($j=="from" || $j=="metric" || $j=="tos") {
        key=$j; if(++j>NF || seen[key]++) exit 1;
        if(key=="from") src=$j; else if(key=="metric") metric=$j; else tos=$j;
      }
      if(metric !~ /^[0-9]+$/ || tos !~ /^(0[xX][0-9a-fA-F]+|[0-9]+)$/) exit 1;
      print dst "|" src "|" (metric+0) "|" number(tos)
    }'
}

# Presence returns 0 for an exact match, 1 for absent, 2 for conflict/error.
mwan3_nft_route_presence()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 live expected mark mask count
	mwan3_nft_route_parse "$rec" || return 2
	if [ "$_rr_kind" = rule ]; then
		live=$($_rr_ip rule show) || return 2
		live=$(printf "%s\n" "$live" | awk -v p="$_rr_key" '$1 == p ":" { $1=""; sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); print }') || return 2
		[ -n "$live" ] || return 1
		count=$(printf "%s\n" "$live" | awk 'END {print NR}') || return 2
		[ "$count" = 1 ] || return 2
		if [ "$_rr_type" = iif ]; then
			expected="from all iif $_rr_a lookup $_rr_c"
		else
			mark=$(printf "0x%x" "$((_rr_a))") || return 2
			mask=$(printf "0x%x" "$((_rr_b))") || return 2
			if [ "$mask" = 0xffffffff ]; then expected="from all fwmark $mark"; else expected="from all fwmark $mark/$mask"; fi
			if [ "$_rr_c" = lookup ]; then expected="$expected lookup $_rr_d"; else expected="$expected $_rr_c"; fi
		fi
		[ "$live" = "$expected" ] && return 0
		return 2
	fi
	live=$(mwan3_nft_route_list_table) || return 2
	live=$(printf "%s\n" "$live" | while IFS= read -r candidate; do
		[ -n "$candidate" ] || continue
		mwan3_nft_route_text_normalize "$candidate" || exit 1
	done) || return 2
	local wanted candidate shape ttl now remaining found=0 destination live_destination same=0
	destination=$(mwan3_nft_route_destination "$_rr_family" "$_rr_type") || return 2
	wanted=$(mwan3_nft_route_shape "$_rr_type") || return 2
	wanted=$(mwan3_nft_route_canonical "$_rr_family" "$wanted") || return 2
	if [ -n "$_rr_deadline" ]; then
		remaining=$(mwan3_nft_route_remaining) || return 2
	fi
	while IFS= read -r candidate; do
		[ -n "$candidate" ] || continue
		live_destination=$(mwan3_nft_route_destination "$_rr_family" "$candidate") || return 2
		[ "$live_destination" = "$destination" ] || continue
		same=$((same+1))
		shape=$(mwan3_nft_route_shape "$candidate") || return 2
		shape=$(mwan3_nft_route_canonical "$_rr_family" "$shape") || return 2
		[ "$shape" = "$wanted" ] || return 2
		found=$((found+1))
		[ -n "$_rr_deadline" ] || { case " $candidate " in *" expires "*) return 2;; esac; continue; }
		ttl=$(printf "%s\n" "$candidate" | awk '{ for(i=1;i<NF;i++) if($i=="expires") {x=$(i+1); sub(/sec$/, "", x); print x; exit} }')
		case "$ttl" in
			-*) case "${ttl#-}" in ""|*[!0-9]*) return 2;; esac;;
			""|*[!0-9]*) return 2;;
		esac
		if [ "$remaining" = 0 ] && [ "$ttl" -le 0 ]; then :
		else [ "$ttl" -le "$((remaining+2))" ] && [ "$((ttl+2))" -ge "$remaining" ] || return 2; fi
	done <<EOF
$live
EOF
	[ "$same" = 0 ] && return 1
	[ "$same" = 1 ] && [ "$found" = 1 ] && return 0
	return 2
}

mwan3_nft_route_in_file()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 file=$2 entry family table deadline shape previous diff
	[ -f "$file" ] || return 1
	grep -F -x -- "$rec" "$file" >/dev/null && return 0
	mwan3_nft_route_parse "$rec" || return 1
	[ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ] || return 1
	family=$_rr_family; table=$_rr_key; deadline=$_rr_deadline
	shape=$(mwan3_nft_route_shape "$_rr_type") || return 1
	while IFS= read -r entry; do
		case "$entry" in "route|$family|$table|"*) ;; *) continue;; esac
		mwan3_nft_route_parse "$entry" || return 1
		[ -n "$_rr_deadline" ] || continue
		previous=$(mwan3_nft_route_shape "$_rr_type") || return 1
		[ "$previous" = "$shape" ] || continue
		diff=$((deadline-_rr_deadline))
		[ "$diff" -ge -2 ] && [ "$diff" -le 2 ] && return 0
	done < "$file"
	return 1
}

mwan3_nft_route_find_owned_shape()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 ledger=$2 family table shape entry candidate
	[ -f "$ledger" ] || return 1
	mwan3_nft_route_parse "$rec" || return 1
	[ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ] || return 1
	family=$_rr_family; table=$_rr_key
	shape=$(mwan3_nft_route_shape "$_rr_type") || return 1
	while IFS= read -r entry; do
		case "$entry" in "route|$family|$table|"*) ;; *) continue;; esac
		mwan3_nft_route_parse "$entry" || return 1
		[ -n "$_rr_deadline" ] || continue
		candidate=$(mwan3_nft_route_shape "$_rr_type") || return 1
		[ "$candidate" = "$shape" ] || continue
		printf "%s\n" "$entry"; return 0
	done < "$ledger"
	return 1
}

# Any foreign entry in an owned/desired routing table causes a conflict.
mwan3_nft_route_check_table()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 ledger=$2 ctx=$3 line live family table entry matched expected shape
	[ -n "$ctx" ] || return 1
	mwan3_nft_route_parse "$rec" || return 1
	family=$_rr_family; table=$_rr_key
	live=$(mwan3_nft_route_list_table) || return 1
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		line=$(mwan3_nft_route_text_normalize "$line") || return 1
		matched=0
		if mwan3_nft_route_in_file "route|$family|$table|$line" "$ledger"; then matched=1
		elif mwan3_nft_route_in_protected "route|$family|$table|$line" "$ctx"; then matched=1
		elif [ -f "$ledger" ]; then
			while IFS= read -r entry; do
				case "$entry" in "route|$family|$table|"*) ;; *) continue;; esac
				mwan3_nft_route_parse "$entry" || return 1
				expected=$(mwan3_nft_route_shape "$_rr_type") || return 1
				expected=$(mwan3_nft_route_canonical "$family" "$expected") || return 1
				shape=$(mwan3_nft_route_shape "$line") || return 1
				shape=$(mwan3_nft_route_canonical "$family" "$shape") || return 1
				[ "$shape" = "$expected" ] || continue
				mwan3_nft_route_presence "$entry" || return 1
				matched=1; break
			done < "$ledger"
		fi
		[ "$matched" = 1 ] || return 1
	done <<EOF
$live
EOF
}

mwan3_nft_route_preflight()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local plan=$1 ledger=$2 ctx=$3 rec status previous table
	[ -n "$ctx" ] || return 1
	if [ "$ctx" != "-" ]; then
		mwan3_nft_route_protected_validate "$ctx" "$ctx.digest" || return 1
		mwan3_nft_route_protected_check_live "$ctx" || return 1
	fi
	mwan3_nft_route_validate "$plan" || return 1
	if [ -e "$ledger" ]; then mwan3_nft_route_validate "$ledger" || return 1; fi
	mwan3_nft_route_protected_conflicts "$ctx" "$ledger" "$plan" || return 1
	if [ -f "$ledger" ]; then
		while IFS= read -r rec; do
			mwan3_nft_route_presence "$rec"; status=$?
			[ "$status" = 0 ] || [ "$status" = 1 ] || return 1
			case "$rec" in "route|"*) mwan3_nft_route_check_table "$rec" "$ledger" "$ctx" || return 1;; esac
		done < "$ledger"
	fi
	while IFS= read -r rec; do
		mwan3_nft_route_presence "$rec"; status=$?
		case "$rec" in
			"rule|"*)
				mwan3_nft_route_parse "$rec" || return 1
				table=
				if [ "$_rr_type" = iif ]; then table=$_rr_c
				elif [ "$_rr_c" = lookup ]; then table=$_rr_d; fi
				[ -z "$table" ] || mwan3_nft_route_check_table "route|$_rr_family|$table|placeholder" "$ledger" "$ctx" || return 1
				if mwan3_nft_route_in_file "$rec" "$ledger"; then [ "$status" = 0 ] || [ "$status" = 1 ] || return 1
				else
					if [ "$status" = 2 ] && [ -f "$ledger" ]; then
						mwan3_nft_route_parse "$rec" || return 1
						previous=$(awk -F "|" -v f="$_rr_family" -v p="$_rr_key" '$1 == "rule" && $2 == f && $3 == p {print}' "$ledger") || return 1
						[ -n "$previous" ] && mwan3_nft_route_presence "$previous" || return 1
					else [ "$status" = 1 ] || return 1; fi
				fi;;
			"route|"*)
				mwan3_nft_route_check_table "$rec" "$ledger" "$ctx" || return 1
				if mwan3_nft_route_in_file "$rec" "$ledger"; then [ "$status" = 0 ] || [ "$status" = 1 ] || return 1
				else
					if [ "$status" = 2 ]; then
						previous=$(mwan3_nft_route_find_owned_shape "$rec" "$ledger") || return 1
						mwan3_nft_route_presence "$previous" || return 1
					else [ "$status" = 1 ] || return 1; fi
				fi;;
		esac
	done < "$plan"
}

mwan3_nft_route_change()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local action=$1 rec=$2
	mwan3_nft_route_parse "$rec" || return 1
	if [ "$_rr_kind" = rule ]; then
		if [ "$_rr_type" = iif ]; then
			$_rr_ip rule "$action" pref "$_rr_key" iif "$_rr_a" lookup "$_rr_c"
		else
			if [ "$_rr_c" = lookup ]; then
				$_rr_ip rule "$action" pref "$_rr_key" fwmark "$_rr_a/$_rr_b" lookup "$_rr_d"
			else
				$_rr_ip rule "$action" pref "$_rr_key" fwmark "$_rr_a/$_rr_b" "$_rr_c"
			fi
		fi
	else
		# Use only the unexpired portion of a boot-local route lease.
		local route_args remaining
		route_args=$_rr_type
		if [ -n "$_rr_deadline" ]; then
			remaining=$(mwan3_nft_route_remaining) || return 1
			if [ "$action" = add ]; then
				[ "$remaining" -gt 0 ] || return 1
				route_args=$(mwan3_nft_route_shape "$route_args") || return 1
				route_args="$route_args expires $remaining"
			else
				route_args=$(mwan3_nft_route_shape "$route_args") || return 1
			fi
		fi
		# Validated route tokens intentionally undergo field splitting, not evaluation.
		( set -f; set -- $route_args; $_rr_ip route "$action" table "$_rr_key" "$@" )
	fi
}

mwan3_nft_route_step()
{
	local action=$1 rec=$2 journal=$3 inverse status
	mwan3_nft_route_presence "$rec"; status=$?
	case "$action:$status" in add:1) inverse=del;; del:0) inverse=add;; *) return 1;; esac
	printf "%s|%s\n" "$inverse" "$rec" >> "$journal" || return 1
	mwan3_nft_route_change "$action" "$rec" || return 1
	mwan3_nft_route_presence "$rec"; status=$?
	case "$action:$status" in add:0|del:1) return 0;; *) return 1;; esac
}

mwan3_nft_route_apply()
{
	local plan=$1 ledger=$2 pending=$3 ctx=$4 journal rec kind status
	[ -d "$pending" ] || return 1
	[ -n "$ctx" ] || return 1
	journal=$pending/route-journal
	[ ! -e "$journal" ] || return 1
	mwan3_nft_route_preflight "$plan" "$ledger" "$ctx" || return 1
	( set -C; : > "$journal" ) 2>/dev/null || return 1
	for kind in rule route; do
		[ -f "$ledger" ] || break
		while IFS= read -r rec; do
			case "$rec" in "$kind|"*) ;; *) continue;; esac
			mwan3_nft_route_in_file "$rec" "$plan" && continue
			mwan3_nft_route_presence "$rec"; status=$?
			[ "$status" = 1 ] && continue
			[ "$status" = 0 ] || { mwan3_nft_route_rollback "$pending" "$ctx"; return 1; }
			mwan3_nft_route_step del "$rec" "$journal" || { mwan3_nft_route_rollback "$pending" "$ctx"; return 1; }
		done < "$ledger"
	done
	for kind in route rule; do
		while IFS= read -r rec; do
			case "$rec" in "$kind|"*) ;; *) continue;; esac
			if mwan3_nft_route_in_file "$rec" "$ledger"; then
				mwan3_nft_route_presence "$rec"; status=$?
				[ "$status" = 0 ] && continue
				[ "$status" = 1 ] || { mwan3_nft_route_rollback "$pending" "$ctx"; return 1; }
			fi
			mwan3_nft_route_step add "$rec" "$journal" || { mwan3_nft_route_rollback "$pending" "$ctx"; return 1; }
		done < "$plan"
	done
}

mwan3_nft_route_prior_restored()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local rec=$1 journal=$2 family table shape line prior candidate
	mwan3_nft_route_parse "$rec" || return 1
	[ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ] || return 1
	family=$_rr_family; table=$_rr_key
	shape=$(mwan3_nft_route_shape "$_rr_type") || return 1
	while IFS= read -r line; do
		case "$line" in "add|route|$family|$table|"*) prior=${line#*|};; *) continue;; esac
		mwan3_nft_route_parse "$prior" || return 1
		[ -n "$_rr_deadline" ] || continue
		candidate=$(mwan3_nft_route_shape "$_rr_type") || return 1
		[ "$candidate" = "$shape" ] || continue
		mwan3_nft_route_presence "$prior" && return 0
	done < "$journal"
	return 1
}

mwan3_nft_route_rollback()
{
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	local journal=$1/route-journal ctx=$2 lines entry action rec status prior remaining
	[ -n "$ctx" ] || return 1
	[ "$ctx" = "-" ] || mwan3_nft_route_protected_shape "$ctx" || return 1
	[ -e "$journal" ] || return 0
	[ -f "$journal" ] && [ -r "$journal" ] || return 1
	if [ -s "$journal" ]; then
		[ "$(tail -c 1 "$journal" | od -An -tu1 | tr -d " \n")" = 10 ] || return 1
	fi
	lines=$(awk '{ a[NR]=$0 } END { for (i=NR;i>0;i--) print a[i] }' "$journal") || return 1
	while IFS= read -r entry; do
		[ -n "$entry" ] || continue
		action=${entry%%|*}; rec=${entry#*|}
		case "$action" in add|del) ;; *) return 1;; esac
		# A malformed journal is never used as command input.
		printf "%s\n" "$rec" | mwan3_nft_route_validate - || return 1
		mwan3_nft_route_presence "$rec"; status=$?
		case "$action:$status" in
			add:0|del:1) continue;;
			add:1)
				mwan3_nft_route_parse "$rec" || return 1
				if [ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ]; then
					remaining=$(mwan3_nft_route_remaining) || return 1
					[ "$remaining" != 0 ] || continue
				fi
				mwan3_nft_route_change "$action" "$rec" || return 1;;
			del:0) mwan3_nft_route_change "$action" "$rec" || return 1;;
			del:2)
				# A prior rollback may already have restored the old rule at this pref.
				mwan3_nft_route_parse "$rec" || return 1
				if [ "$_rr_kind" = route ]; then
					mwan3_nft_route_prior_restored "$rec" "$journal" || return 1
					continue
				fi
				[ "$_rr_kind" = rule ] || return 1
				prior=$(awk -F "|" -v f="$_rr_family" -v p="$_rr_key" '$1 == "add" && $2 == "rule" && $3 == f && $4 == p {sub(/^[^|]*\|/, ""); print}' "$journal") || return 1
				[ -n "$prior" ] && mwan3_nft_route_presence "$prior" || return 1
				continue;;
			*) return 1;;
		esac
		mwan3_nft_route_presence "$rec"; status=$?
		case "$action:$status" in add:0|del:1) ;; *) return 1;; esac
	done <<EOF
$lines
EOF
}

