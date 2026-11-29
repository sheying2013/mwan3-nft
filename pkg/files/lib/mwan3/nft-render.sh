#!/bin/sh
#
# mwan3: UCI to nftables batch renderer
#
# Renders the mwan3 UCI configuration of one address family into nft batch
# statements.  Nothing here touches netlink and nothing is written to disk:
# the caller owns the transaction, the table, the base chains and the sets,
# captures stdout and is expected to run `nft -c` before applying it.
#
# Chains owned by this renderer, declared and flushed by every render
#   mwan3_rules            user rules; an unmarked packet picks a policy
#   mwan3_policy_<policy>  lowest metric members, their weights, last_resort
#   mwan3_rule_<rule>      sticky source binding of one rule
# A chain this render no longer produces is left behind on purpose: it is
# unreachable once mwan3_rules is regenerated, and removing it would need a
# netlink query.  The caller can diff the `add chain` lines against the live
# table and delete what disappeared.
#
# Objects owned by the caller
#   table ip|ip6 mwan3, mwan3_hook, mwan3_ifaces_in, mwan3_iface_in_<iface>,
#   mwan3_custom/mwan3_connected/mwan3_dynamic, the base chains, the ct mark
#   save/restore, ip rules and routing tables, creation of the sticky sets
#   reported by mwan3_nft_required_sticky_sets, and flushing a set when its
#   interface goes away.
#
# Sets referenced here, owned by the caller, never created or flushed here
#   mwan3_sticky_<rule>_<id>  ipv4_addr or ipv6_addr, flags timeout,dynamic
#   <ipset>                   external set named by a rule's `ipset` option
# A missing or wrongly typed set cannot be detected without netlink access:
# it makes `nft -c` fail, which aborts the whole transaction instead of
# turning the rule into a wider match.
#
# Failure model
#   Every option is validated before a single line is printed.  On an
#   invalid or unsupported value the diagnostics go to stderr, stdout stays
#   empty and the function returns non-zero, so the caller keeps its current
#   ruleset.
#
# Statistics
#   Member selection keeps one rule per member so the status RPC can still
#   read `comment "<iface> <weight> <total>"` from the policy chain.  Each
#   rule samples once with `numgen random mod (total - weight of the previous
#   members) < <own weight>`; that is the conditional form of w_i / total:
#   P(i) = prod_{j<i} (1 - p_j) * p_i with p_i = w_i / (total - S_{i-1}),
#   which telescopes to w_i / total for every member, and the last member
#   matches unconditionally because total - S_{n-1} == w_n.
#
# Required from common.sh / mwan3.sh / nft.sh
#   MMX_MASK MMX_DEFAULT MMX_BLACKHOLE MMX_UNREACHABLE
#   mwan3_nft_validate_mask() mwan3_nft_notmask() mwan3_nft_mark_expr()
#   mwan3_nft_policy_members() mwan3_id2mask() mwan3_get_iface_hotplug_state()
#   IPv6_REGEX   (IPv4_REGEX falls back to the expression mwan3.sh uses)
#

MWAN3_NFT_TABLE="mwan3"

_mwan3_nft_family=""
_mwan3_nft_mask=""
_mwan3_nft_mask_dec=0
_mwan3_nft_notmask=""
_mwan3_nft_buf=""
_mwan3_nft_err=0
_mwan3_nft_policies=""
_mwan3_nft_policy_ctx=""

_mwan3_nft_die()
{
	_mwan3_nft_err=1
	printf '%s\n' "mwan3-nft-render: $*" >&2
}

_mwan3_nft_emit()
{
	_mwan3_nft_buf="${_mwan3_nft_buf}$1
"
}

# canonical decimal bounded by $2; rejects signs, spaces, empty strings and
# treats leading zeros as decimal instead of octal
_mwan3_nft_num()
{
	local value=$1 limit=$2
	case "$value" in ''|*[!0-9]*) return 1;; esac
	while [ "${#value}" -gt 1 ] && [ "${value#0}" != "$value" ]; do
		value=${value#0}
	done
	[ "${#value}" -le 10 ] || return 1
	[ "$value" -le "$limit" ] || return 1
	printf '%s' "$value"
}

# rule and policy names become chain names, comments and log prefixes
_mwan3_nft_name()
{
	local name=$1 what=$2
	[ -n "$name" ] || { _mwan3_nft_die "$what: empty name"; return 1; }
	[ "${#name}" -le 15 ] || {
		_mwan3_nft_die "$what '$name': longer than 15 characters"
		return 1
	}
	case "$name" in
		*[!A-Za-z0-9_]*)
			_mwan3_nft_die "$what '$name': only letters, digits and _ are supported"
			return 1
			;;
	esac
	return 0
}

# protocol name or number to the number nft matches; `all` matches nothing
_mwan3_nft_proto()
{
	case "$1" in
		''|all) printf 'all';;
		tcp) printf 6;; udp) printf 17;; icmp) printf 1;;
		ipv6-icmp|icmpv6|icmp6) printf 58;;
		sctp) printf 132;; gre) printf 47;; esp) printf 50;; ah) printf 51;;
		igmp) printf 2;; dccp) printf 33;; udplite) printf 136;;
		ipip) printf 4;; ipcomp) printf 108;;
		*) _mwan3_nft_num "$1" 255;;
	esac
}

# default IPv4 expression of mwan3.sh, kept in its own variable so the braces
# inside the default value cannot truncate an expansion of IPv4_REGEX
_MWAN3_NFT_V4_DEFAULT='((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)[.]){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'

_mwan3_nft_is4()
{
	local re=$IPv4_REGEX
	[ -n "$re" ] || re=$_MWAN3_NFT_V4_DEFAULT
	printf '%s' "$1" | grep -Eq "^($re)$"
}

_mwan3_nft_is6()
{
	printf '%s' "$1" | grep -Eq "^($IPv6_REGEX)$"
}

# address or CIDR: 0 valid for the family, 2 valid but belongs to the other
# family (upstream skips such a rule for this family), 1 malformed
_mwan3_nft_addr_class()
{
	local token=$1 family=$2 addr prefix limit
	case "$token" in
		*/*) addr=${token%%/*}; prefix=${token#*/} ;;
		*) addr=$token; prefix= ;;
	esac
	[ -n "$addr" ] || return 1
	case "$prefix" in
		'') ;;
		*[!0-9]*) return 1 ;;
	esac
	if _mwan3_nft_is4 "$addr"; then
		[ "$family" = ip ] || return 2
		limit=32
	else
		_mwan3_nft_is6 "$addr" || return 1
		[ "$family" = ip6 ] || return 2
		limit=128
	fi
	[ -z "$prefix" ] || _mwan3_nft_num "$prefix" "$limit" >/dev/null || return 1
	return 0
}

# address list to an nft literal: `1.2.3.4` or `{ 1.2.3.4, 5.6.7.0/24 }`.
# Returns 0 with the literal, 2 when an address belongs to the other family
# so the caller skips the rule for this family, and 1 after reporting a
# malformed address, which aborts the whole batch.
_mwan3_nft_addrs()
{
	local value=$1 what=$2 family=$3 tokens token out="" count=0 other=0 class
	set -f
	tokens=$(printf '%s' "$value" | tr ',' ' ')
	for token in $tokens; do
		_mwan3_nft_addr_class "$token" "$family"
		class=$?
		case "$class" in
			0)
				if [ -z "$out" ]; then out=$token; else out="$out, $token"; fi
				count=$((count + 1))
				;;
			2) other=1 ;;
			*)
				set +f
				_mwan3_nft_die "$what: '$token' is not a valid address"
				return 1
				;;
		esac
	done
	set +f
	if [ "$other" -ne 0 ]; then return 2; fi
	[ "$count" -gt 0 ] || { _mwan3_nft_die "$what: no address given"; return 1; }
	if [ "$count" -eq 1 ]; then
		printf '%s' "$out"
	else
		printf '{ %s }' "$out"
	fi
}

# one port or port range: 80, 80:90 or 80-90
_mwan3_nft_port()
{
	local token=$1 from to
	case "$token" in
		*:*) from=${token%%:*}; to=${token#*:} ;;
		*-*) from=${token%%-*}; to=${token#*-} ;;
		*) from=$token; to= ;;
	esac
	from=$(_mwan3_nft_num "${from:-x}" 65535) || return 1
	if [ -n "$to" ]; then
		to=$(_mwan3_nft_num "$to" 65535) || return 1
		[ "$from" -le "$to" ] || return 1
		printf '%s-%s' "$from" "$to"
	else
		printf '%s' "$from"
	fi
}

# port list to an nft set literal body: `80, 1024-65535`
_mwan3_nft_ports()
{
	local value=$1 what=$2 tokens token entry out="" failed=0
	set -f
	tokens=$(printf '%s' "$value" | tr ',' ' ')
	for token in $tokens; do
		if ! entry=$(_mwan3_nft_port "$token"); then
			_mwan3_nft_die "$what: invalid port '$token'"
			failed=1
			break
		fi
		if [ -z "$out" ]; then out=$entry; else out="$out, $entry"; fi
	done
	set +f
	[ "$failed" -eq 0 ] || return 1
	[ -n "$out" ] || { _mwan3_nft_die "$what: empty port list"; return 1; }
	printf '%s' "$out"
}

# mark value of an interface id, restricted to the mwan3 bits
_mwan3_nft_idmark()
{
	printf '0x%08x' $(( $(mwan3_id2mask "$1" "$MMX_MASK") & _mwan3_nft_mask_dec ))
}

_mwan3_nft_sticky_set()
{
	printf 'mwan3_sticky_%s_%s' "$1" "$2"
}

# declare and flush one chain owned by this renderer
_mwan3_nft_declare()
{
	_mwan3_nft_emit "add chain $_mwan3_nft_family $MWAN3_NFT_TABLE $1"
	_mwan3_nft_emit "flush chain $_mwan3_nft_family $MWAN3_NFT_TABLE $1"
}

# validate the mark geometry shared with common.sh and reset the render state
_mwan3_nft_prepare()
{
	local family=$1 helper mark
	case "$family" in
		ip|ip6) ;;
		*) _mwan3_nft_die "unsupported address family '$family'"; return 1 ;;
	esac
	_mwan3_nft_family=$family
	[ -n "$MMX_MASK" ] || {
		_mwan3_nft_die "MMX_MASK is empty: source common.sh and call mwan3_init first"
		return 1
	}
	for helper in mwan3_nft_validate_mask mwan3_nft_notmask mwan3_nft_mark_expr \
		mwan3_nft_policy_members mwan3_id2mask mwan3_get_iface_hotplug_state; do
		command -v "$helper" >/dev/null 2>&1 || {
			_mwan3_nft_die "helper $helper is missing"
			return 1
		}
	done
	mwan3_nft_validate_mask "$MMX_MASK" || {
		_mwan3_nft_die "invalid mmx_mask '$MMX_MASK'"
		return 1
	}
	_mwan3_nft_mask_dec=$((MMX_MASK))
	_mwan3_nft_mask=$(printf '0x%08x' "$_mwan3_nft_mask_dec")
	_mwan3_nft_notmask=$(mwan3_nft_notmask "$_mwan3_nft_mask")
	for mark in MMX_DEFAULT MMX_BLACKHOLE MMX_UNREACHABLE; do
		eval "_mark=\$$mark"
		[ -n "$_mark" ] || {
			_mwan3_nft_die "$mark is empty: source common.sh and call mwan3_init first"
			return 1
		}
		[ $(( _mark & ~_mwan3_nft_mask_dec & 0xffffffff )) -eq 0 ] || {
			_mwan3_nft_die "$mark $_mark uses bits outside mmx_mask $_mwan3_nft_mask"
			return 1
		}
	done
	[ -n "$IPv6_REGEX" ] || {
		_mwan3_nft_die "IPv6_REGEX is empty: source mwan3.sh first"
		return 1
	}
	return 0
}

# policy declaration; the collected name set rejects rules pointing at a
# policy that does not exist
_mwan3_nft_policy_decl()
{
	local policy=$1 type=$2 last_resort
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	_mwan3_nft_name "$policy" "policy" || return 0
	config_get last_resort "$policy" last_resort unreachable
	case "$last_resort" in
		blackhole|default|unreachable) ;;
		*)
			_mwan3_nft_die "policy '$policy': unsupported last_resort '$last_resort'"
			return 0
			;;
	esac
	_mwan3_nft_policies="$_mwan3_nft_policies $policy"
	_mwan3_nft_declare "mwan3_policy_$policy"
}

# collect the declared policy names only, for callers that do not render
_mwan3_nft_policy_name()
{
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	_mwan3_nft_name "$1" policy || return 0
	_mwan3_nft_policies="$_mwan3_nft_policies $1"
}

# A prepared transaction renders from its own snapshot: live interface state can
# move after the caller took the lock, so a batch must never mix the two.
# Returns 0 with the value, 2 when no snapshot is in use, 1 when it is unusable.
_mwan3_nft_snapshot_read()
{
	[ -n "${MWAN3_NFT_CANDIDATE_DIR:-}" ] || return 2
	readfile "$1" "$2" || return 1
	return 0
}

# upstream keeps a member whose interface is offline out of the load balancing
# and, when its device is known, sends traffic that leaves through that device
# back to the default mark instead of balancing it (mwan3.sh:654-660)
_mwan3_nft_policy_offline()
{
	local member=${1:-} type=${2:-} iface= family= device= state=
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	config_get iface "$member" interface
	[ -n "$iface" ] || return 0
	config_get family "$iface" family ipv4
	if [ "$_mwan3_nft_family" = ip ]; then
		[ "$family" = ipv4 ] || return 0
	else
		[ "$family" = ipv6 ] || return 0
	fi
	device=""
	_mwan3_nft_snapshot_read state "$MWAN3_NFT_CANDIDATE_DIR/iface_state/$iface"
	case $? in
		0)
			case "$state" in
				online|offline) ;;
				*)
					_mwan3_nft_die "policy '$_mwan3_nft_policy_ctx': interface '$iface' has no usable state"
					return 0
					;;
			esac
			[ "$state" = online ] && return 0
			_mwan3_nft_snapshot_read device "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$iface" || {
				_mwan3_nft_die "policy '$_mwan3_nft_policy_ctx': interface '$iface' has no usable device"
				return 0
			}
			;;
		2)
			[ "$(mwan3_get_iface_hotplug_state "$iface")" = online ] && return 0
			network_get_device device "$iface"
			;;
		*)
			_mwan3_nft_die "policy '$_mwan3_nft_policy_ctx': cannot read state of interface '$iface'"
			return 0
			;;
	esac
	[ -n "$device" ] || return 0
	case "$device" in
		*[!A-Za-z0-9_.:@-]*)
			_mwan3_nft_die "policy '$_mwan3_nft_policy_ctx': unsupported device '$device'"
			return 0
			;;
	esac
	_mwan3_nft_emit "add rule $_mwan3_nft_family $MWAN3_NFT_TABLE mwan3_policy_$_mwan3_nft_policy_ctx meta mark & $_mwan3_nft_mask == 0x0 oifname \"$device\" $(mwan3_nft_mark_expr "$MMX_DEFAULT") comment \"out $iface $device\""
}

# policy body: offline device fallbacks, then the online members of the lowest
# metric with their weights, or the last_resort decision when none qualifies
_mwan3_nft_policy_body()
{
	local policy=$1 type=$2 members iface id weight total prefix=0 remaining condition target
	local last_resort mark comment
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	_mwan3_nft_policy_ctx=$policy
	config_list_foreach "$policy" use_member _mwan3_nft_policy_offline
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	config_get last_resort "$policy" last_resort unreachable
	case "$last_resort" in
		blackhole) mark=$MMX_BLACKHOLE; comment=blackhole ;;
		default) mark=$MMX_DEFAULT; comment=default ;;
		*) mark=$MMX_UNREACHABLE; comment=unreachable ;;
	esac
	if ! members=$(mwan3_nft_policy_members "$policy" "$_mwan3_nft_family"); then
		_mwan3_nft_die "policy '$policy': invalid member configuration"
		return 0
	fi
	if [ -z "$members" ]; then
		target=$(mwan3_nft_mark_expr "$mark")
		_mwan3_nft_emit "add rule $_mwan3_nft_family $MWAN3_NFT_TABLE mwan3_policy_$policy meta mark & $_mwan3_nft_mask == 0x0 $target comment \"$comment\""
		return 0
	fi
	set -- $members
	while [ $# -ge 4 ]; do
		iface=$1; id=$2; weight=$3; total=$4
		shift 4
		[ "$weight" -gt 0 ] && [ "$weight" -le "$total" ] || {
			_mwan3_nft_die "policy '$policy': inconsistent weight for '$iface'"
			return 0
		}
		remaining=$((total - prefix))
		[ "$weight" -le "$remaining" ] || {
			_mwan3_nft_die "policy '$policy': member weights exceed the reported total"
			return 0
		}
		if [ "$weight" -lt "$remaining" ]; then
			condition="numgen random mod $remaining < $weight "
		else
			condition=""
		fi
		target=$(mwan3_nft_mark_expr "$(_mwan3_nft_idmark "$id")")
		_mwan3_nft_emit "add rule $_mwan3_nft_family $MWAN3_NFT_TABLE mwan3_policy_$policy meta mark & $_mwan3_nft_mask == 0x0 ${condition}$target comment \"$iface $weight $total\""
		prefix=$((prefix + weight))
	done
	[ "$prefix" -eq "$total" ] || {
		_mwan3_nft_die "policy '$policy': member weights do not add up to $total"
		return 0
	}
}

# validate every option of one rule into the _r_* variables.
# Returns 0 when the rule belongs to this family, 2 when it does not, 1 after
# reporting an invalid or unsupported option.
_mwan3_nft_rule_plan()
{
	local rule=$1 family sticky timeout ipset proto src_ip dest_ip
	local src_iface src_dev src_port dest_port use_policy logging global_logging
	local loglevel level

	_r_proto= _r_src= _r_dst= _r_srcdev= _r_ipset= _r_sport= _r_dport=
	_r_target= _r_policy= _r_mark= _r_level= _r_sticky=0 _r_timeout=0 _r_log=0

	_mwan3_nft_name "$rule" "rule" || return 1

	config_get family "$rule" family any
	case "$family" in
		any) ;;
		ipv4) [ "$_mwan3_nft_family" = ip ] || return 2 ;;
		ipv6) [ "$_mwan3_nft_family" = ip6 ] || return 2 ;;
		*)
			_mwan3_nft_die "rule '$rule': unsupported family '$family'"
			return 1
			;;
	esac

	config_get src_ip "$rule" src_ip
	if [ -n "$src_ip" ]; then
		_r_src=$(_mwan3_nft_addrs "$src_ip" "rule '$rule': src_ip" "$_mwan3_nft_family")
		case $? in
			0) ;;
			2) return 2 ;;
			*) return 1 ;;
		esac
	fi

	config_get dest_ip "$rule" dest_ip
	if [ -n "$dest_ip" ]; then
		_r_dst=$(_mwan3_nft_addrs "$dest_ip" "rule '$rule': dest_ip" "$_mwan3_nft_family")
		case $? in
			0) ;;
			2) return 2 ;;
			*) return 1 ;;
		esac
	fi

	config_get use_policy "$rule" use_policy
	[ -n "$use_policy" ] || { _mwan3_nft_die "rule '$rule': use_policy is required"; return 1; }
	case "$use_policy" in
		default) _r_target=mark; _r_mark=$MMX_DEFAULT ;;
		unreachable) _r_target=mark; _r_mark=$MMX_UNREACHABLE ;;
		blackhole) _r_target=mark; _r_mark=$MMX_BLACKHOLE ;;
		*)
			_mwan3_nft_name "$use_policy" "rule '$rule': policy" || return 1
			case " $_mwan3_nft_policies " in
				*" $use_policy "*) ;;
				*)
					_mwan3_nft_die "rule '$rule': unknown policy '$use_policy'"
					return 1
					;;
			esac
			_r_target=policy
			_r_policy=$use_policy
			;;
	esac

	config_get proto "$rule" proto all
	_r_proto=$(_mwan3_nft_proto "$proto") || {
		_mwan3_nft_die "rule '$rule': unsupported proto '$proto'"
		return 1
	}

	config_get ipset "$rule" ipset
	if [ -n "$ipset" ]; then
		case "$ipset" in
			*[!A-Za-z0-9_.-]*)
				_mwan3_nft_die "rule '$rule': unsupported ipset name '$ipset'"
				return 1
				;;
		esac
		_r_ipset=$ipset
	fi

	config_get src_iface "$rule" src_iface
	if [ -n "$src_iface" ]; then
		case "$src_iface" in
			*[!A-Za-z0-9_.-]*)
				_mwan3_nft_die "rule '$rule': unsupported src_iface '$src_iface'"
				return 1
				;;
		esac
		src_dev=""
		_mwan3_nft_snapshot_read src_dev "$MWAN3_NFT_CANDIDATE_DIR/iface_device/$src_iface"
		case $? in
			0) ;;
			2) network_get_device src_dev "$src_iface" ;;
			*)
				_mwan3_nft_die "rule '$rule': src_iface '$src_iface' has no usable device"
				return 1
				;;
		esac
		[ -n "$src_dev" ] || {
			_mwan3_nft_die "rule '$rule': src_iface '$src_iface' has no device"
			return 1
		}
		case "$src_dev" in
			*[!A-Za-z0-9_.:@-]*)
				_mwan3_nft_die "rule '$rule': unsupported device name '$src_dev'"
				return 1
				;;
		esac
		_r_srcdev=$src_dev
	fi

	config_get src_port "$rule" src_port
	config_get dest_port "$rule" dest_port
	if [ "$_r_proto" != 6 ] && [ "$_r_proto" != 17 ]; then
		# dropping the ports would turn the rule into a much wider match, so an
		# unsupported protocol is refused instead of silently ignored
		if [ -n "$src_port" ] || [ -n "$dest_port" ]; then
			_mwan3_nft_die "rule '$rule': ports need proto tcp or udp, not '$proto'"
			return 1
		fi
	else
		if [ -n "$src_port" ]; then
			_r_sport=$(_mwan3_nft_ports "$src_port" "rule '$rule': src_port") || return 1
		fi
		if [ -n "$dest_port" ]; then
			_r_dport=$(_mwan3_nft_ports "$dest_port" "rule '$rule': dest_port") || return 1
		fi
	fi

	config_get_bool sticky "$rule" sticky 0
	if [ "$sticky" = 1 ] && [ "$_r_target" = policy ]; then
		config_get timeout "$rule" timeout 600
		_r_timeout=$(_mwan3_nft_num "$timeout" 4294967295) || {
			_mwan3_nft_die "rule '$rule': invalid timeout '$timeout'"
			return 1
		}
		_r_sticky=1
	elif [ "$sticky" = 1 ]; then
		_mwan3_nft_die "rule '$rule': sticky needs a policy, not '$use_policy'"
		return 1
	fi

	config_get_bool logging "$rule" logging 0
	config_get_bool global_logging globals logging 0
	if [ "$logging" = 1 ] && [ "$global_logging" = 1 ]; then
		config_get loglevel globals loglevel notice
		case "$loglevel" in
			emerg|panic) level=emerg ;;
			alert) level=alert ;;
			crit) level=crit ;;
			err|error) level=err ;;
			warn|warning) level=warn ;;
			notice) level=notice ;;
			info) level=info ;;
			debug) level=debug ;;
			*)
				_mwan3_nft_die "rule '$rule': unsupported loglevel '$loglevel'"
				return 1
				;;
		esac
		_r_log=1
		_r_level=$level
	fi

	return 0
}

# sticky chain body.  The chain is only entered with `mark & MMX == 0` (the
# mwan3_rules rule that jumps here requires it), so the upstream propose and
# revoke pair reduces to: adopt the interface this source is already bound to,
# otherwise let the policy decide, then refresh the binding of the winner.
# A plain address set per interface lets the caller drop the bindings of an
# interface that went away with a single flush.
_mwan3_nft_sticky_body()
{
	local rule=$1 policy=$2 family=$_mwan3_nft_family members iface id weight total set ipp mark
	if [ "$family" = ip ]; then ipp=ip; else ipp=ip6; fi
	if ! members=$(mwan3_nft_policy_members "$policy" "$family"); then
		_mwan3_nft_die "rule '$rule': invalid member configuration of policy '$policy'"
		return 0
	fi
	set -- $members
	while [ $# -ge 4 ]; do
		id=$2
		shift 4
		mark=$(_mwan3_nft_idmark "$id")
		set=$(_mwan3_nft_sticky_set "$rule" "$id")
		_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rule_$rule meta mark & $_mwan3_nft_mask == 0x0 $ipp saddr @$set $(mwan3_nft_mark_expr "$mark")"
	done
	_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rule_$rule meta mark & $_mwan3_nft_mask == 0x0 jump mwan3_policy_$policy"
	# Every sticky set is created with the timeout flag, so one `update` both
	# inserts a new binding and refreshes an existing one.  The timeout is always
	# explicit, including 0s for the upstream `timeout 0` (never expire) case.
	# A permanent element cannot gain an expiry through `update`, so an existing
	# binding of this source is deleted first.  The delete rule only matches when
	# the source is a member, so a first packet skips it and reaches `update`.
	set -- $members
	while [ $# -ge 4 ]; do
		id=$2
		shift 4
		mark=$(_mwan3_nft_idmark "$id")
		set=$(_mwan3_nft_sticky_set "$rule" "$id")
		_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rule_$rule meta mark & $_mwan3_nft_mask == $mark $ipp saddr @$set delete @$set { $ipp saddr }"
		_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rule_$rule meta mark & $_mwan3_nft_mask == $mark update @$set { $ipp saddr timeout ${_r_timeout}s }"
	done
}

# mwan3_rules entry of one rule and the body of the sticky chain it needs.
# The plan is evaluated once here; a failure inside one of its command
# substitutions raises the flag in this shell, because only the exit status
# crosses a subshell boundary.
_mwan3_nft_rule_body()
{
	local rule=$1 type=$2 family=$_mwan3_nft_family match="" target ipp l4 status
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	_mwan3_nft_rule_plan "$rule"
	status=$?
	if [ "$status" -eq 1 ]; then
		_mwan3_nft_err=1
		return 0
	fi
	[ "$status" -eq 0 ] || return 0
	if [ "$family" = ip ]; then ipp=ip; else ipp=ip6; fi

	if [ "$_r_sticky" = 1 ]; then
		_mwan3_nft_declare "mwan3_rule_$rule"
	fi

	[ "$_r_proto" != all ] && match="$match meta l4proto $_r_proto"
	if [ -n "$_r_srcdev" ]; then match="$match iifname \"$_r_srcdev\""; fi
	if [ -n "$_r_src" ]; then match="$match $ipp saddr $_r_src"; fi
	if [ -n "$_r_dst" ]; then match="$match $ipp daddr $_r_dst"; fi
	if [ -n "$_r_ipset" ]; then match="$match $ipp daddr @$_r_ipset"; fi
	if [ -n "$_r_sport" ] || [ -n "$_r_dport" ]; then
		if [ "$_r_proto" = 6 ]; then l4=tcp; else l4=udp; fi
		if [ -n "$_r_sport" ]; then match="$match $l4 sport { $_r_sport }"; fi
		if [ -n "$_r_dport" ]; then match="$match $l4 dport { $_r_dport }"; fi
	fi

	if [ "$_r_log" = 1 ]; then
		_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rules$match meta mark & $_mwan3_nft_mask == 0x0 log prefix \"MWAN3($rule) \" level $_r_level comment \"$rule\""
	fi

	case "$_r_target" in
		mark) target=$(mwan3_nft_mark_expr "$_r_mark") ;;
		*) target="jump mwan3_policy_$_r_policy" ;;
	esac
	if [ "$_r_sticky" = 1 ]; then target="jump mwan3_rule_$rule"; fi
	_mwan3_nft_emit "add rule $family $MWAN3_NFT_TABLE mwan3_rules$match meta mark & $_mwan3_nft_mask == 0x0 $target comment \"$rule\""

	if [ "$_r_sticky" = 1 ]; then
		_mwan3_nft_sticky_body "$rule" "$_r_policy"
	fi
}

# sticky sets the batch needs before it is applied
_mwan3_nft_sticky_sets()
{
	local rule=$1 type=$2 members id timeout setname status
	[ "$_mwan3_nft_err" -eq 0 ] || return 0
	_mwan3_nft_rule_plan "$rule"
	status=$?
	if [ "$status" -eq 1 ]; then
		_mwan3_nft_err=1
		return 0
	fi
	[ "$status" -eq 0 ] || return 0
	[ "$_r_sticky" = 1 ] || return 0
	if [ "$_mwan3_nft_family" = ip ]; then
		setname=ipv4_addr
	else
		setname=ipv6_addr
	fi
	timeout=$_r_timeout
	if ! members=$(mwan3_nft_policy_members "$_r_policy" "$_mwan3_nft_family"); then
		_mwan3_nft_die "rule '$rule': invalid member configuration of policy '$_r_policy'"
		return 0
	fi
	set -- $members
	while [ $# -ge 4 ]; do
		id=$2
		shift 4
		printf '%s\t%s\t%s\n' "$(_mwan3_nft_sticky_set "$rule" "$id")" "$setname" "$timeout"
	done
}

# mwan3_nft_emit_rules FAMILY
#
# Prints the nft batch for one address family: every chain this renderer owns
# (`add chain` is idempotent, `flush chain` resets it) and then the rules.
# Chains are declared before the rules that jump to them because a jump can
# only resolve to a chain that already exists in the same transaction.
mwan3_nft_emit_rules()
{
	local family=$1
	_mwan3_nft_buf=""
	_mwan3_nft_err=0
	_mwan3_nft_policies=""
	_mwan3_nft_prepare "$family" || return 1

	_mwan3_nft_declare mwan3_rules
	config_foreach _mwan3_nft_policy_decl policy
	if [ "$_mwan3_nft_err" -ne 0 ]; then
		_mwan3_nft_buf=""
		return 1
	fi

	config_foreach _mwan3_nft_policy_body policy
	config_foreach _mwan3_nft_rule_body rule
	if [ "$_mwan3_nft_err" -ne 0 ]; then
		_mwan3_nft_buf=""
		return 1
	fi

	printf '%s' "$_mwan3_nft_buf"
}

# mwan3_nft_required_sticky_sets FAMILY
#
# Prints one line per sticky set the next render needs, three tab separated
# fields: name, nft type (ipv4_addr or ipv6_addr) and timeout in seconds where
# 0 means no expiry, exactly like the upstream ipset `timeout 0`, and is passed
# to elements as an explicit `timeout 0s`.  The caller creates whatever is
# missing (flags timeout,dynamic plus a size) and never flushes or deletes an
# existing set, so a reload does not extend the lifetime of an entry.  An
# interface going away is handled by flushing its sets.
mwan3_nft_required_sticky_sets()
{
	local family=$1
	_mwan3_nft_buf=""
	_mwan3_nft_err=0
	_mwan3_nft_policies=""
	_mwan3_nft_prepare "$family" || return 1
	config_foreach _mwan3_nft_policy_name policy
	[ "$_mwan3_nft_err" -eq 0 ] || return 1
	config_foreach _mwan3_nft_sticky_sets rule
	_mwan3_nft_buf=""
	[ "$_mwan3_nft_err" -eq 0 ] || return 1
	return 0
}
