#!/bin/sh
#
# mwan3 native nftables service transaction coordinator.
#
# Public entry points (replacements for the removed nft.sh shells):
#   mwan3_nft_service_start / reload / event / refresh_connected / stop
#
# Dependencies (nft.sh, nft-route.sh): mwan3_nft_init, validate/canonical mask,
# ready, state_snapshot, transaction_prepare, route plan/preflight/apply/
# rollback/presence, route validate/change/step.
#
# On-disk protocol under /var/run/mwan3/nft:
#   current -> generation.N            relative symlink, replaced by rename(2)
#   generation.N/                      immutable once published
#     applied                          gen=N status=ok ts=<epoch>
#     body.batch                       compiler output, no marker
#     nft.batch                        body.batch + mwan3_meta generation marker
#     policies                         first line 'gen N', then policy records
#     mmx_mask                         canonical 0x%08x
#     routes                           committed route/rule ledger
#     iface_state/ iface_device/       per-interface snapshot
#   pending/                           only while a transaction is in flight
#     meta                             gen=N old=N phase=... (atomic replace)
#     routes.plan, body.batch, nft.batch immutable copies for recovery
#     route-journal                    inverse journal from nft-route.sh
#
# Commit order: preflight -> persist complete candidate -> route_apply ->
# nft -f (single batch) -> generation rename -> symlink publish. Recovery
# rolls routes back only when the old marker is confirmed, publishes the
# candidate when its marker is confirmed, and retains pending if unknown.
# Routes and nft are separate kernel transactions, not a cross-system atomic commit.
#
# Stop removes only objects defined by current/body.batch (chains/sets/maps
# named by mwan3); the table and third-party sets created in the same table
# are preserved. It does not delete tables or flush a ruleset.

MWAN3_NFT_DIR=${MWAN3_NFT_DIR:-/var/run/mwan3/nft}

mwan3_nft_svc_log() { echo "mwan3: $*" >&2; }

mwan3_nft_svc_meta_get() {
	sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1
}

mwan3_nft_svc_meta_write() {
	local dir=$1 phase=$2 gen=$3 old=$4 op=${5:-} tmp
	tmp=$dir/.meta.$$
	{
		printf 'gen=%s\n' "$gen"
		printf 'old=%s\n' "$old"
		printf 'phase=%s\n' "$phase"
		[ -z "$op" ] || printf 'op=%s\n' "$op"
	} > "$tmp" || return 1
	mv -f "$tmp" "$dir/meta"
}

mwan3_nft_svc_current_gen() {
	local target
	target=$(readlink "$MWAN3_NFT_DIR/current" 2>/dev/null) || return 1
	case "$target" in generation.*) ;; *) return 1;; esac
	target=${target#generation.}
	case "$target" in ''|0|0*|*[!0-9]*) return 1;; esac
	printf '%s\n' "$target"
}

mwan3_nft_svc_next_gen() {
	local cur max n d base
	cur=$(mwan3_nft_svc_current_gen) || cur=0
	max=$cur
	for d in "$MWAN3_NFT_DIR"/generation.*; do
		[ -d "$d" ] || continue
		base=${d##*/}
		n=${base#generation.}
		case "$n" in ''|*[!0-9]*) continue;; esac
		[ "$n" -gt "$max" ] && max=$n
	done
	printf '%s\n' "$((max + 1))"
}

# Protected selectors are immutable, boot-bound exact records. The service
# copies the chosen pair into every generation and pending journal; it never
# derives them from the current UCI or edits the source file.
mwan3_nft_svc_boot_id()
{
	local file=${MWAN3_NFT_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id} id
	[ -f "$file" ] && [ -r "$file" ] && [ ! -L "$file" ] || return 1
	IFS= read -r id < "$file" || return 1
	[ -n "$id" ] || return 1
	case "$id" in *[!0-9a-fA-F-]*) return 1;; esac
	[ "${#id}" -eq 36 ] || return 1
	printf '%s\n' "$id"
}

mwan3_nft_svc_sha256()
{
	local sum
	command -v sha256sum >/dev/null 2>&1 || return 1
	sum=$(sha256sum "$1" 2>/dev/null) || return 1
	sum=${sum%% *}
	[ "${#sum}" -eq 64 ] || return 1
	case "$sum" in *[!0-9a-f]*) return 1;; esac
	printf '%s\n' "$sum"
}

mwan3_nft_svc_protected_validate_pair()
{
	type mwan3_nft_route_protected_validate >/dev/null 2>&1 || return 1
	mwan3_nft_route_protected_validate "$1" "$2"
}

mwan3_nft_svc_protected_copy()
{
	local src=$1 digest=$2 stage=$3
	[ -f "$src" ] && [ ! -L "$src" ] && [ -f "$digest" ] && [ ! -L "$digest" ] || return 1
	cp "$src" "$stage/protected" || return 1
	cp "$digest" "$stage/protected.digest" || return 1
	[ -f "$stage/protected" ] && [ ! -L "$stage/protected" ] &&
		[ -f "$stage/protected.digest" ] && [ ! -L "$stage/protected.digest" ]
}

mwan3_nft_svc_protected_load()
{
	local stage=$1
	[ -n "$stage" ] && [ -d "$stage" ] && [ ! -L "$stage" ] || return 1
	[ -f "$stage/protected" ] && [ ! -L "$stage/protected" ] &&
		[ -f "$stage/protected.digest" ] && [ ! -L "$stage/protected.digest" ] || return 1
	mwan3_nft_svc_protected_validate_pair "$stage/protected" "$stage/protected.digest"
}

mwan3_nft_svc_protected_applied()
{
	local dir=$1 gen=$2
	[ -f "$dir/applied" ] && [ ! -L "$dir/applied" ] || return 1
	grep -q "^gen=$gen status=ok ts=[0-9][0-9]*$" "$dir/applied"
}

mwan3_nft_svc_protected_source()
{
	[ -e "$1/protected" ] || [ -L "$1/protected" ] ||
		[ -e "$1/protected.digest" ] || [ -L "$1/protected.digest" ]
}

# Select the protected context of a real generation.
#   target given: that exact generation, never a directory-order substitute.
#   target empty: the kernel generation is the only authority; only a boot with
#   no dataplane (none/markerless) may use the descending applied history.
# Unknown or mixed kernel state, a missing pair, or invalid bytes fail closed (2).
mwan3_nft_svc_protected_generation()
{
	local target=$1 allow_none=$2 names d base n state rc
	if [ -n "$target" ]; then
		case "$target" in ''|0|0*|*[!0-9]*) return 1;; esac
		d=$MWAN3_NFT_DIR/generation.$target
		[ -d "$d" ] && [ ! -L "$d" ] || return 1
		mwan3_nft_svc_protected_applied "$d" "$target" || return 1
		mwan3_nft_svc_protected_source "$d" || return 1
		mwan3_nft_svc_protected_validate_pair "$d/protected" "$d/protected.digest" || return 2
		printf '%s\n' "$target"
		return 0
	fi
	state=$(mwan3_nft_svc_kernel_state) || return 2
	case "$state" in
		gen:*)
			target=${state#gen:}
			case "$target" in ''|0|0*|*[!0-9]*) return 2;; esac
			mwan3_nft_svc_protected_generation "$target" 0
			rc=$?
			[ "$rc" = 0 ] || return 2
			return 0
			;;
		none|markerless)
			[ "$allow_none" = 1 ] || return 1
			;;
		*) return 2;;
	esac
	names=
	for d in "$MWAN3_NFT_DIR"/generation.*; do
		[ -d "$d" ] && [ ! -L "$d" ] || continue
		base=${d##*/}
		n=${base#generation.}
		case "$n" in ''|0|0*|*[!0-9]*) continue;; esac
		names="$names $n"
	done
	[ -n "$names" ] || return 1
	for n in $(printf '%s\n' $names | sort -rn); do
		mwan3_nft_svc_protected_applied "$MWAN3_NFT_DIR/generation.$n" "$n" || continue
		mwan3_nft_svc_protected_source "$MWAN3_NFT_DIR/generation.$n" || continue
		mwan3_nft_svc_protected_validate_pair \
			"$MWAN3_NFT_DIR/generation.$n/protected" \
			"$MWAN3_NFT_DIR/generation.$n/protected.digest" || return 2
		printf '%s\n' "$n"
		return 0
	done
	return 1
}

mwan3_nft_svc_protected_resolve()
{
	local which=$1 expected=${2:-} cur gen dir
	case "$which" in
		current)
			cur=$MWAN3_NFT_DIR/current
			mwan3_nft_svc_protected_validate_pair "$cur/protected" "$cur/protected.digest" || return 1
			printf '%s\n%s\n' "$cur/protected" "$cur/protected.digest"
			;;
		lastgood)
			# The kernel generation is the only authority. An explicit expected
			# value must name that same generation, never another applied one.
			gen=$(mwan3_nft_svc_protected_generation "$expected" 0) || return 1
			[ "$(mwan3_nft_svc_kernel_state)" = "gen:$gen" ] || return 1
			dir=$MWAN3_NFT_DIR/generation.$gen
			printf '%s\n%s\n' "$dir/protected" "$dir/protected.digest"
			;;
		*) return 1;;
	esac
}

mwan3_nft_svc_protected_equal()
{
	local stage=$1 cur=$2
	[ -f "$stage/protected" ] && [ ! -L "$stage/protected" ] &&
		[ -f "$stage/protected.digest" ] && [ ! -L "$stage/protected.digest" ] &&
		[ -f "$cur/protected" ] && [ ! -L "$cur/protected" ] &&
		[ -f "$cur/protected.digest" ] && [ ! -L "$cur/protected.digest" ] || return 1
	cmp -s "$stage/protected" "$cur/protected" &&
		cmp -s "$stage/protected.digest" "$cur/protected.digest"
}

mwan3_nft_svc_protected_bootstrap()
{
	local stage=$1 file=${MWAN3_NFT_PROTECTED_BOOTSTRAP:-$MWAN3_NFT_DIR/protection.bootstrap}
	local parent perm audit sha
	[ -f "$file" ] && [ ! -L "$file" ] || return 1
	[ -f "$file.digest" ] && [ ! -L "$file.digest" ] || return 1
	parent=${file%/*}
	[ -n "$parent" ] && [ -d "$parent" ] && [ ! -L "$parent" ] || return 1
	[ "$(stat -c '%u' "$file" 2>/dev/null)" = 0 ] || return 1
	[ "$(stat -c '%u' "$file.digest" 2>/dev/null)" = 0 ] || return 1
	[ "$(stat -c '%u' "$parent" 2>/dev/null)" = 0 ] || return 1
	perm=$(stat -c '%a' "$file" 2>/dev/null) || return 1
	[ "$perm" = 600 ] || return 1
	perm=$(stat -c '%a' "$file.digest" 2>/dev/null) || return 1
	[ "$perm" = 600 ] || return 1
	perm=$(stat -c '%a' "$parent" 2>/dev/null) || return 1
	[ $((0$perm & 022)) -eq 0 ] || return 1
	sha=$(mwan3_nft_svc_sha256 "$file") || return 1
	audit=${MWAN3_NFT_PROTECTED_BOOTSTRAP_SHA:-}
	[ -z "$audit" ] || [ "$audit" = "$sha" ] ||
		mwan3_nft_svc_log 'bootstrap protected SHA audit mismatch; trust is file bytes, boot id and ownership'
	mwan3_nft_svc_protected_copy "$file" "$file.digest" "$stage" || return 1
	mwan3_nft_svc_protected_load "$stage"
}

mwan3_nft_svc_protected_prepare()
{
	local stage=$1 cur=$MWAN3_NFT_DIR/current bootstrap required dir n src= dig=
	[ -d "$stage" ] && [ ! -L "$stage" ] || return 1
	if mwan3_nft_svc_protected_source "$cur"; then
		mwan3_nft_svc_protected_validate_pair "$cur/protected" "$cur/protected.digest" || {
			mwan3_nft_svc_log 'current protected context is invalid; not downgrading to mode=none'
			return 1
		}
		mwan3_nft_svc_protected_copy "$cur/protected" "$cur/protected.digest" "$stage" || return 1
		mwan3_nft_svc_protected_load "$stage"
		return
	fi
	n=$(mwan3_nft_svc_protected_generation '' 1 2>/dev/null)
	case $? in
		0) ;;
		1) n=;;
		*) mwan3_nft_svc_log 'committed protected context is invalid; not downgrading to mode=none'; return 1;;
	esac
	if [ -n "$n" ]; then
		dir=$MWAN3_NFT_DIR/generation.$n
		mwan3_nft_svc_protected_copy "$dir/protected" "$dir/protected.digest" "$stage" || return 1
		mwan3_nft_svc_protected_load "$stage"
		return
	fi
	bootstrap=${MWAN3_NFT_PROTECTED_BOOTSTRAP:-$MWAN3_NFT_DIR/protection.bootstrap}
	required=$bootstrap.required
	if [ -e "$required" ] || [ -L "$required" ]; then
		[ -f "$required" ] && [ ! -L "$required" ] &&
			[ "$(stat -c '%u' "$required" 2>/dev/null)" = 0 ] &&
			[ "$(stat -c '%a' "$required" 2>/dev/null)" = 600 ] || {
			mwan3_nft_svc_log 'protected required marker is not root-owned mode 600'
			return 1
		}
	fi
	if [ -e "$bootstrap" ] || [ -L "$bootstrap" ] || [ -e "$bootstrap.digest" ] || [ -L "$bootstrap.digest" ]; then
		mwan3_nft_svc_protected_bootstrap "$stage" || {
			mwan3_nft_svc_log 'boot-local bootstrap protected selectors are invalid'
			return 1
		}
		return 0
	fi
	if [ -e "$required" ] || [ -L "$required" ]; then
		mwan3_nft_svc_log 'protected selectors are required but the boot-local bootstrap is missing'
		return 1
	fi
	local boot
	boot=$(mwan3_nft_svc_boot_id) || return 1
	{
		printf 'MWAN3-NFT-PROTECTED 1\n'
		printf 'mode=none\n'
		printf 'boot-id=%s\n' "$boot"
		printf -- '--\n'
	} > "$stage/protected" || return 1
	printf 'mode=none boot-id=%s sha256=-\n' "$boot" > "$stage/protected.digest" || return 1
	mwan3_nft_svc_protected_load "$stage"
}

# Only the target nft 1.1.6 explicit ENOENT diagnostic means absent.
mwan3_nft_svc_absent_error() {
	local status=$1 output=$2 first
	[ "$status" = 1 ] || return 1
	first=$(printf "%s\n" "$output" | sed -n "1p") || return 1
	[ "$first" = "Error: No such file or directory" ]
}

# 0 = marker read, 1 = marker chain absent, 2 = cannot read (do not guess).
mwan3_nft_svc_marker_read() {
	local out gen status
	command -v nft >/dev/null 2>&1 || return 2
	out=$(LC_ALL=C nft list chain "$1" mwan3 mwan3_meta 2>&1); status=$?
	if [ "$status" != 0 ]; then
		mwan3_nft_svc_absent_error "$status" "$out" && return 1
		return 2
	fi
	gen=$(printf '%s\n' "$out" |
		sed -n 's/.*comment "mwan3-gen=\([0-9][0-9]*\)".*/\1/p' | head -n 1)
	[ -n "$gen" ] || return 2
	printf '%s\n' "$gen"
}

# The table may legitimately be absent. Any other nft failure (permission,
# netlink, missing binary) is unknown: callers must not roll back routes on it.
mwan3_nft_svc_table_state() {
	local fam=$1 out status
	command -v nft >/dev/null 2>&1 || { printf "unknown\n"; return 0; }
	out=$(LC_ALL=C nft list table "$fam" mwan3 2>&1); status=$?
	[ "$status" = 0 ] && { printf "present\n"; return 0; }
	if mwan3_nft_svc_absent_error "$status" "$out"; then printf "absent\n"; else printf "unknown\n"; fi
}

# none = both families absent; markerless = both tables exist and both marker
# chains are absent (a stopped or third-party table); gen:N = both families
# carry the same marker; anything mixed or unreadable is unknown, never guessed.
mwan3_nft_svc_kernel_state() {
	local t4 t6 m4 m6 rc4 rc6
	t4=$(mwan3_nft_svc_table_state ip)
	[ "$t4" = unknown ] && { printf 'unknown\n'; return 0; }
	if [ "${NO_IPV6:-0}" = 1 ]; then
		[ "$t4" = absent ] && { printf 'none\n'; return 0; }
		m4=$(mwan3_nft_svc_marker_read ip); rc4=$?
		[ "$rc4" = 0 ] && { printf 'gen:%s\n' "$m4"; return 0; }
		[ "$rc4" = 1 ] && printf 'markerless\n' || printf 'unknown\n'
		return 0
	fi
	t6=$(mwan3_nft_svc_table_state ip6)
	[ "$t6" = unknown ] && { printf 'unknown\n'; return 0; }
	case "$t4:$t6" in
		absent:absent) printf 'none\n'; return 0;;
		present:present) ;;
		*) printf 'unknown\n'; return 0;;
	esac
	m4=$(mwan3_nft_svc_marker_read ip); rc4=$?
	m6=$(mwan3_nft_svc_marker_read ip6); rc6=$?
	if [ "$rc4" = 2 ] || [ "$rc6" = 2 ]; then
		printf 'unknown\n'
	elif [ "$rc4" = 1 ] && [ "$rc6" = 1 ]; then
		printf 'markerless\n'
	elif [ "$rc4" = 0 ] && [ "$rc6" = 0 ]; then
		[ "$m4" = "$m6" ] && printf 'gen:%s\n' "$m4" || printf 'unknown\n'
	else
		printf 'unknown\n'
	fi
}

mwan3_nft_svc_marker_batch() {
	local gen=$1 fam
	for fam in ip ip6; do
		[ "$fam" != ip6 ] || [ "${NO_IPV6:-0}" -eq 0 ] || continue
		printf 'add chain %s mwan3 mwan3_meta\n' "$fam"
		printf 'flush chain %s mwan3 mwan3_meta\n' "$fam"
		printf 'add rule %s mwan3 mwan3_meta counter comment "mwan3-gen=%s"\n' "$fam" "$gen"
	done
}

# Retired state is bounded to 16 entries and 2048 KiB. Only recycle/ is pruned;
# active current/previous generations and pending recovery are never touched.
mwan3_nft_svc_recycle_prune() {
	local dir="$MWAN3_NFT_DIR/recycle" name path size used=0 count=0
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 1
	for name in $(LC_ALL=C ls -1At "$dir"); do
		case "$name" in candidate.*|generation.*|pending.*|.pending.*|.generation.*|.current.*|stop.*|current.*) ;; *) continue;; esac
		path=$dir/$name
		if [ -L "$path" ]; then size=0
		else
			size=$(du -sk "$path") || return 1
			size=$(printf '%s\n' "$size" | awk '{print $1}')
		fi
		case "$size" in ""|*[!0-9]*) return 1;; esac
		if [ "$count" -lt 16 ] && [ $((used+size)) -le 2048 ]; then
			count=$((count+1)); used=$((used+size))
		else
			rm -rf -- "$path" || return 1
		fi
	done
}
mwan3_nft_svc_recycle() {
	local path=$1 dir dest base n
	[ -e "$path" ] || [ -L "$path" ] || return 0
	dir=$MWAN3_NFT_DIR/recycle
	[ ! -L "$dir" ] || return 1
	mkdir -p "$dir" || return 1
	base=$(basename "$path").$(date +%s).$$
	dest=$dir/$base
	n=1
	while [ -e "$dest" ] || [ -L "$dest" ]; do
		dest=$dir/$base.$n
		n=$((n + 1))
	done
	[ -L "$path" ] || chmod -R u+w "$path" 2>/dev/null
	mv "$path" "$dest" || return 1
	mwan3_nft_svc_recycle_prune
}

mwan3_nft_svc_cleanup() {
	local path=$1
	case "$path" in
		"$MWAN3_NFT_DIR"/candidate.*|"$MWAN3_NFT_DIR"/.pending.*|"$MWAN3_NFT_DIR"/.generation.*|"$MWAN3_NFT_DIR"/.current.*|"$MWAN3_NFT_DIR"/generation.*|"$MWAN3_NFT_DIR"/stop.*|"$MWAN3_NFT_DIR"/pending)
			mwan3_nft_svc_recycle "$path"
			;;
	esac
}

# Emit 'family kind name' for every chain/set/map this batch creates in mwan3.
mwan3_nft_svc_scratch_done() {
	local stage=$1 token=$2 p name
	case "$stage" in "$MWAN3_NFT_DIR"/candidate.*) ;; *) return 1;; esac
	[ ! -L "$MWAN3_NFT_DIR" ] && [ -d "$stage" ] && [ ! -L "$stage" ] || return 1
	[ -f "$stage/.owner" ] && [ ! -L "$stage/.owner" ] || return 1
	[ "$(cat "$stage/.owner")" = "$token" ] && [ "${stage##*/}" = "$token" ] || return 1
	for p in "$stage"/* "$stage"/.[!.]* "$stage"/..?*; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		[ ! -L "$p" ] || return 1
		name=${p##*/}
		case "$name" in
			iface_state|iface_device) [ -d "$p" ] || return 1;;
			.owner|nft.batch|policies|routes.plan|prepared|.policies.cmp|config.digest|protected|protected.digest) [ -f "$p" ] || return 1;;
			*) return 1;;
		esac
	done
	for p in "$stage"/iface_state/* "$stage"/iface_state/.[!.]* "$stage"/iface_state/..?* "$stage"/iface_device/* "$stage"/iface_device/.[!.]* "$stage"/iface_device/..?*; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		case "${p##*/}" in .*) return 1;; esac
		[ -f "$p" ] && [ ! -L "$p" ] || return 1
	done
	for p in "$stage"/iface_state/* "$stage"/iface_device/*; do
		[ -e "$p" ] || continue
		rm -f -- "$p" || return 1
	done
	rmdir "$stage/iface_state" "$stage/iface_device" || return 1
	for name in nft.batch policies routes.plan prepared .policies.cmp config.digest protected protected.digest .owner; do
		[ ! -e "$stage/$name" ] || rm -f -- "$stage/$name" || return 1
	done
	rmdir "$stage"
}

mwan3_nft_svc_names() {
	awk '
		$1 == "add" && $2 == "chain" && $4 == "mwan3" { print $3, "chain", $5 }
		$1 == "add" && ($2 == "set" || $2 == "map") && $4 == "mwan3" { print $3, $2, $5 }
	' "$1"
}

# 0 = present, 1 = exact absent, 2 = query error (never treat as absent).
mwan3_nft_svc_object_state() {
	local fam=$1 kind=$2 name=$3 out status
	command -v nft >/dev/null 2>&1 || return 2
	out=$(LC_ALL=C nft list "$kind" "$fam" mwan3 "$name" 2>&1); status=$?
	[ "$status" = 0 ] && return 0
	mwan3_nft_svc_absent_error "$status" "$out" && return 1
	return 2
}

# Delete the listed objects in dependency-safe passes. A missing object is fine;
# a query error or a still-present object after the passes is a hard failure.
mwan3_nft_svc_delete_names() {
	local names=$1 pass=0 progress fam kind name st
	while [ "$pass" -lt 8 ]; do
		progress=0
		while read -r fam kind name; do
			[ -n "$name" ] || continue
			mwan3_nft_svc_object_state "$fam" "$kind" "$name"; st=$?
			[ "$st" = 1 ] && continue
			if [ "$st" = 2 ]; then
				mwan3_nft_svc_log "cannot query owned $kind $fam $name"
				return 1
			fi
			if nft delete "$kind" "$fam" mwan3 "$name"; then
				progress=1
			fi
		done < "$names"
		[ "$progress" -eq 1 ] || break
		pass=$((pass + 1))
	done
	while read -r fam kind name; do
		[ -n "$name" ] || continue
		mwan3_nft_svc_object_state "$fam" "$kind" "$name"; st=$?
		if [ "$st" = 0 ]; then
			mwan3_nft_svc_log "cannot remove owned $kind $fam $name"
			return 1
		elif [ "$st" = 2 ]; then
			mwan3_nft_svc_log "cannot verify removal of $kind $fam $name"
			return 1
		fi
	done < "$names"
	return 0
}

# Remove a cumulative owner list (family kind name per line).
mwan3_nft_svc_remove_names() {
	mwan3_nft_svc_delete_names "$1"
}

# Remove candidate additions that the last committed owner list does not hold.
mwan3_nft_svc_remove_extra() {
	local added=$1 current=$2 scratch=$3 filtered fam kind name
	filtered=$scratch/extra.names
	[ -f "$added" ] || return 0
	: > "$filtered"
	while read -r fam kind name; do
		[ -n "$name" ] || continue
		[ -f "$current" ] && grep -F -x "$fam $kind $name" "$current" >/dev/null 2>&1 && continue
		printf '%s %s %s\n' "$fam" "$kind" "$name" >> "$filtered"
	done < "$added"
	mwan3_nft_svc_delete_names "$filtered"
}

# Build the cumulative owner catalog for this candidate. It is not rebuilt from
# just this batch: sticky sets created by an older generation stay owned.
mwan3_nft_svc_build_owned() {
	local stage=$1 current=$MWAN3_NFT_DIR/current cur new fam
	cur=$stage/.owned.current
	new=$stage/.owned.new
	: > "$cur"
	if [ -f "$current/owned" ]; then
		cp "$current/owned" "$cur" || return 1
	elif [ -f "$current/nft.batch" ]; then
		mwan3_nft_svc_names "$current/nft.batch" > "$cur" || return 1
	fi
	mwan3_nft_svc_names "$stage/nft.batch" > "$new" || return 1
	for fam in ip ip6; do
		[ "$fam" != ip6 ] || [ "${NO_IPV6:-0}" -eq 0 ] || continue
		printf '%s chain mwan3_meta\n' "$fam" >> "$new"
	done
	{ cat "$cur"; cat "$new"; } | sort -u > "$stage/owned" || return 1
	awk 'FILENAME == ARGV[1] { seen[$0] = 1; next } !($0 in seen)' "$cur" "$stage/owned" > "$stage/owned.added" || return 1
}

# Build a replay batch that never deletes or flushes a sticky set. Existing
# chains and sets drop their `add` line and are updated by the batch's own
# flush/rule lines, so sticky elements and their remaining TTL survive. The
# transformed batch is checked before it is applied; any query error aborts.
mwan3_nft_svc_restore_batch() {
	local src=$1 out=$2 line fam tbl name msg
	: > "$out" || return 1
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in
			"add table "*) continue;;
			add\ chain\ *)
				set -- $line
				fam=$3 tbl=$4 name=$5
				if msg=$(nft list chain "$fam" "$tbl" "$name" 2>&1); then
					continue
				fi
				case "$msg" in
					*"No such file or directory"*|*"does not exist"*) ;;
					*) return 1;;
				esac
				;;
			add\ set\ *)
				set -- $line
				fam=$3 tbl=$4 name=$5
				if msg=$(nft list set "$fam" "$tbl" "$name" 2>&1); then
					continue
				fi
				case "$msg" in
					*"No such file or directory"*|*"does not exist"*) ;;
					*) return 1;;
				esac
				;;
		esac
		printf '%s\n' "$line" >> "$out" || return 1
	done < "$src"
}
# Recreate the committed dataplane without deleting the table or any set:
# external sets may live in the table and sticky sets carry live elements.
mwan3_nft_svc_restore_current() {
	local cur=$MWAN3_NFT_DIR/current batch
	[ -f "$cur/nft.batch" ] || return 1
	batch=$MWAN3_NFT_DIR/.restore.batch.$$
	if ! mwan3_nft_svc_restore_batch "$cur/nft.batch" "$batch"; then
		rm -f "$batch"
		return 1
	fi
	if ! nft -c -f "$batch"; then
		rm -f "$batch"
		return 1
	fi
	if ! nft -f "$batch"; then
		rm -f "$batch"
		return 1
	fi
	rm -f "$batch"
}

mwan3_nft_svc_same_tree() {
	local left=$1 right=$2 p name
	[ -d "$left" ] && [ ! -L "$left" ] && [ -d "$right" ] && [ ! -L "$right" ] || return 1
	for p in "$left"/* "$left"/.[!.]* "$left"/..?*; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		name=${p##*/}
		[ -f "$p" ] && [ ! -L "$p" ] && [ -f "$right/$name" ] && [ ! -L "$right/$name" ] || return 1
		cmp -s "$p" "$right/$name" || return 1
	done
	for p in "$right"/* "$right"/.[!.]* "$right"/..?*; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		name=${p##*/}
		[ -f "$p" ] && [ ! -L "$p" ] && [ -f "$left/$name" ] && [ ! -L "$left/$name" ] || return 1
	done
	return 0
}

mwan3_nft_svc_routes_equal() (
	local first=$1 second=$2 a b family key deadline shape diff
	local _rr_ip _rr_kind _rr_family _rr_key _rr_type _rr_a _rr_b _rr_c _rr_d _rr_deadline
	mwan3_nft_route_validate "$first" && mwan3_nft_route_validate "$second" || return 1
	exec 8<"$second" || return 1
	while IFS= read -r a; do
		IFS= read -r b <&8 || return 1
		[ "$a" = "$b" ] && continue
		mwan3_nft_route_parse "$a" || return 1
		[ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ] || return 1
		family=$_rr_family; key=$_rr_key; deadline=$_rr_deadline
		shape=$(mwan3_nft_route_shape "$_rr_type") || return 1
		mwan3_nft_route_parse "$b" || return 1
		[ "$_rr_kind" = route ] && [ -n "$_rr_deadline" ] && [ "$_rr_family" = "$family" ] && [ "$_rr_key" = "$key" ] || return 1
		[ "$(mwan3_nft_route_shape "$_rr_type")" = "$shape" ] || return 1
		diff=$((deadline - _rr_deadline))
		[ "$diff" -ge -2 ] && [ "$diff" -le 2 ] || return 1
	done < "$first"
	if IFS= read -r b <&8; then return 1; fi
	return 0
)

mwan3_nft_service_committed_digest() {
	local gen again line value file
	gen=$(mwan3_nft_svc_current_gen) || return 1
	file="$MWAN3_NFT_DIR/generation.$gen/config.digest"
	[ -f "$file" ] && [ ! -L "$file" ] || return 1
	[ "$(wc -l < "$file")" -eq 1 ] || return 1
	IFS= read -r line < "$file" || return 1
	case "$line" in digest=*) value=${line#digest=};; *) return 1;; esac
	[ "${#value}" -eq 64 ] || return 1
	case "$value" in *[!0-9a-f]*) return 1;; esac
	again=$(mwan3_nft_svc_current_gen) || return 1
	[ "$gen" = "$again" ] || return 1
	printf "%s\n" "$value"
}

mwan3_nft_svc_no_diff() {
	local stage=$1 cur=$MWAN3_NFT_DIR/current mask
	[ -L "$cur" ] || return 1
	[ -f "$cur/body.batch" ] && [ -f "$cur/routes" ] && [ -f "$cur/policies" ] || return 1
	[ -f "$cur/config.digest" ] && cmp -s "$stage/config.digest" "$cur/config.digest" || return 1
	mwan3_nft_svc_protected_equal "$stage" "$cur" || return 1
	mwan3_nft_ready || return 1
	cmp -s "$stage/nft.batch" "$cur/body.batch" || return 1
	mwan3_nft_svc_routes_equal "$stage/routes.plan" "$cur/routes" || return 1
	sed '1d' "$cur/policies" > "$stage/.policies.cmp" || return 1
	cmp -s "$stage/.policies.cmp" "$stage/policies" || return 1
	mask=$(mwan3_nft_mask_canonical "$MMX_MASK") || return 1
	[ "$mask" = "$(cat "$cur/mmx_mask" 2>/dev/null)" ] || return 1
	mwan3_nft_svc_same_tree "$stage/iface_state" "$cur/iface_state" || return 1
	mwan3_nft_svc_same_tree "$stage/iface_device" "$cur/iface_device" || return 1
	return 0
}

mwan3_nft_svc_build_generation() {
	local stage=$1 g=$2 gen=$3
	mkdir -p "$g/iface_state" "$g/iface_device" || return 1
	cp "$stage/nft.batch" "$g/body.batch" || return 1
	{ cat "$stage/nft.batch"; mwan3_nft_svc_marker_batch "$gen"; } > "$g/nft.batch" || return 1
	{ printf 'gen %s\n' "$gen"; cat "$stage/policies"; } > "$g/policies" || return 1
	cp "$stage/routes.plan" "$g/routes" || return 1
	cp "$stage/owned" "$g/owned" || return 1
	cp "$stage/config.digest" "$g/config.digest" || return 1
	cp "$stage/protected" "$g/protected" || return 1
	cp "$stage/protected.digest" "$g/protected.digest" || return 1
	mwan3_nft_mask_canonical "$MMX_MASK" > "$g/mmx_mask" || return 1
	cp -a "$stage/iface_state/." "$g/iface_state/" || return 1
	cp -a "$stage/iface_device/." "$g/iface_device/" || return 1
}

mwan3_nft_svc_finalize_generation() {
	local g=$1 gen=$2
	printf 'gen=%s status=ok ts=%s\n' "$gen" "$(date +%s)" > "$g/applied" || return 1
	chmod -R a-w "$g"
}

mwan3_nft_svc_publish() {
	local gen=$1 link tmp
	link=$MWAN3_NFT_DIR/current
	[ -L "$link" ] || [ ! -e "$link" ] || return 1
	tmp=$MWAN3_NFT_DIR/.current.$$
	ln -s "generation.$gen" "$tmp" || return 1
	# rename(2) replaces the symlink itself; plain mv would move the new link
	# into the generation directory the old symlink points at.
	if ! mv -fT "$tmp" "$link"; then
		mwan3_nft_svc_log 'atomic current rename failed, pending kept for recovery'
		rm -f "$tmp"
		return 1
	fi
	rm -f "$tmp"
	[ "$(readlink "$link" 2>/dev/null)" = "generation.$gen" ] || return 1
}

mwan3_nft_svc_prune() {
	local cur total i n d names
	cur=$(mwan3_nft_svc_current_gen) || cur=
	names=
	for d in "$MWAN3_NFT_DIR"/generation.*; do
		[ -d "$d" ] || continue
		n=${d##*/}
		n=${n#generation.}
		case "$n" in ''|*[!0-9]*) continue;; esac
		names="$names $n"
	done
	[ -n "$names" ] || return 0
	total=$(printf '%s\n' $names | sort -n | wc -l)
	i=0
	for n in $(printf '%s\n' $names | sort -n); do
		i=$((i + 1))
		[ "$i" -le $((total - 2)) ] || continue
		[ "$n" = "$cur" ] && continue
		d=$MWAN3_NFT_DIR/generation.$n
		mwan3_nft_svc_recycle "$d" || return 1
	done
}

mwan3_nft_svc_cleanup_orphans() {
	local d
	for d in "$MWAN3_NFT_DIR"/candidate.* "$MWAN3_NFT_DIR"/.generation.* "$MWAN3_NFT_DIR"/.current.*; do
		[ -e "$d" ] || [ -L "$d" ] || continue
		mwan3_nft_svc_cleanup "$d"
	done
}

# Resolve the kernel dataplane before touching routes: an unknown marker must
# leave both the pending journal and the route journal untouched.
mwan3_nft_svc_abort() {
	local pending=$1 gen=$2 curgen=$3 stage=$4 gtmp=$5 gdir=$6 state
	state=$(mwan3_nft_svc_kernel_state)
	case "$state" in
		"gen:$gen")
			# nft has committed. Its complete candidate must be published, never
			# dismantled: sticky sets may contain live entries.
			return 1
			;;
		"gen:$curgen") ;;
		none)
			if [ -n "$curgen" ]; then
				mwan3_nft_svc_log "committed generation $curgen has no kernel table"
				return 1
			fi
			;;
		markerless)
			# A table without our marker is not a committed generation. It is
			# safe only when there is no previous generation to protect.
			if [ -n "$curgen" ]; then
				mwan3_nft_svc_log "committed generation $curgen has no kernel marker"
				return 1
			fi
			;;
		*)
			mwan3_nft_svc_log "cannot reconcile kernel generation '$state' for pending gen $gen"
			return 1
			;;
	esac
	if [ -f "$pending/route-journal" ]; then
		mwan3_nft_route_rollback "$pending" "$pending/protected" || {
			mwan3_nft_svc_meta_write "$pending" rollback "$gen" "$curgen"
			return 1
		}
	fi
	mwan3_nft_svc_cleanup "$pending"
	[ -n "$stage" ] && mwan3_nft_svc_cleanup "$stage"
	[ -n "$gtmp" ] && mwan3_nft_svc_cleanup "$gtmp"
	[ -n "$gdir" ] && mwan3_nft_svc_cleanup "$gdir"
	return 0
}

mwan3_nft_svc_discard() {
	local pending=$1 stage=$2 gtmp=$3
	[ -n "$pending" ] && mwan3_nft_svc_cleanup "$pending"
	[ -n "$stage" ] && mwan3_nft_svc_cleanup "$stage"
	[ -n "$gtmp" ] && mwan3_nft_svc_cleanup "$gtmp"
}

# Reconcile a pending transaction from a crash in this boot, under the lock.
mwan3_nft_svc_recover() {
	local pending=$MWAN3_NFT_DIR/pending gen phase op old curgen state gdir
	[ -d "$pending" ] || return 0
	mwan3_nft_svc_protected_load "$pending" || {
		mwan3_nft_svc_log 'pending journal has no valid protected context'
		return 1
	}
	gen=$(mwan3_nft_svc_meta_get "$pending/meta" gen)
	phase=$(mwan3_nft_svc_meta_get "$pending/meta" phase)
	op=$(mwan3_nft_svc_meta_get "$pending/meta" op)
	old=$(mwan3_nft_svc_meta_get "$pending/meta" old)
	case "$gen" in ''|*[!0-9]*) mwan3_nft_svc_log 'pending journal has no valid generation'; return 1;; esac
	curgen=$(mwan3_nft_svc_current_gen) || curgen=
	gdir=$MWAN3_NFT_DIR/generation.$gen
	state=$(mwan3_nft_svc_kernel_state)

	# A fully recorded stop intent is irrevocable and resumes idempotently.
	if [ "$op" = stop ]; then
		case "$phase" in
			prepared)
				# No route operation precedes stop-intent. A journal here is
				# inconsistent evidence, not a reason to mutate kernel state.
				[ ! -e "$pending/route-journal" ] || return 1
				mwan3_nft_svc_cleanup "$pending"
				return 0;;
			stop-intent|stop-done) mwan3_nft_svc_stop_finish "$pending";;
			*) mwan3_nft_svc_log "unknown stop phase $phase"; return 1;;
		esac
		return $?
	fi
	case "$op:$phase" in :prepared|:routes|:published) ;; *) return 1;; esac
	[ "$curgen" = "$old" ] || [ "$curgen" = "$gen" ] || return 1
	case "$state" in
		"gen:$gen")
			# The entire immutable generation was written before any route change.
			if [ ! -d "$gdir" ]; then
				[ -f "$pending/generation/applied" ] && [ -f "$pending/generation/nft.batch" ] || return 1
				mv "$pending/generation" "$gdir" || return 1
			fi
			[ -f "$gdir/applied" ] && [ -f "$gdir/nft.batch" ] || return 1
			mwan3_nft_svc_publish "$gen" || return 1
			;;
		"gen:$curgen")
			[ -n "$curgen" ] || return 1
			[ ! -f "$pending/route-journal" ] || mwan3_nft_route_rollback "$pending" "$pending/protected" || return 1
			;;
		none|markerless)
			[ -z "$curgen" ] || return 1
			[ ! -f "$pending/route-journal" ] || mwan3_nft_route_rollback "$pending" "$pending/protected" || return 1
			;;
		*) mwan3_nft_svc_log "cannot reconcile pending generation $gen with $state"; return 1;;
	esac
	mwan3_nft_svc_cleanup "$pending"
	mwan3_nft_svc_cleanup_orphans
	return 0
}

# Target BusyBox 1.37 provides flock as an applet (/usr/bin/flock, verified on
# the VM). The fd lock is released by the kernel when this subshell dies, so
# no pid-file cleanup or Makefile dependency is needed.
mwan3_nft_svc_lock() {
	mwan3_nft_init || return 1
	command -v flock >/dev/null 2>&1 || { mwan3_nft_svc_log 'flock applet not available'; return 1; }
	exec 9>"$MWAN3_NFT_DIR/service.lock" || return 1
	flock -x 9 || return 1
}

mwan3_nft_svc_admission() {
	local gate=${1:-/var/run/mwan3-migration/admission.block} dir line nonce
	[ -e "$gate" ] || [ -L "$gate" ] || return 0
	[ "$2" = active ] && return 2
	dir=${gate%/*}
	[ ! -L "$dir" ] && [ -d "$dir" ] && [ "$(stat -c "%u:%a" "$dir")" = 0:700 ] || return 1
	[ ! -L "$gate" ] && [ -f "$gate" ] && [ "$(stat -c "%u:%a" "$gate")" = 0:600 ] || return 1
	[ "$(wc -l < "$gate")" -eq 1 ] || return 1
	awk 'NR > 1 { exit 1 } END { if (NR != 1) exit 1 }' "$gate" || return 1
	IFS= read -r line < "$gate" || return 1
	case "$line" in nonce=*) nonce=${line#nonce=};; *) return 1;; esac
	case "$nonce" in ""|*[!0-9a-fA-F]*) return 1;; esac
	[ "$nonce" = "${MWAN3_MIGRATION_NONCE:-}" ]
}

mwan3_nft_service_run()
(
	local action=$1 iface=$2 device=$3 mode=${4:-cold} stage gtmp gen cur curgen gdir pending admission digest_before digest_after
	mwan3_nft_svc_lock || return 1
	admission=0
	mwan3_nft_svc_admission /var/run/mwan3-migration/admission.block "$mode" || admission=$?
	[ "$admission" = 2 ] && return 0
	[ "$admission" = 0 ] || return 1
	mwan3_nft_svc_recover || return 1
	# A queued event must not recreate a generation after stop retired it.
	if [ "$mode" = active ]; then
		[ -e "$MWAN3_NFT_DIR/current" ] || [ -L "$MWAN3_NFT_DIR/current" ] || return 0
	fi
	# Re-read UCI and the mask under the transaction lock: callers initialized
	# before blocking, and an older shell snapshot must not overwrite a newer
	# generation that committed while it waited.
	digest_before=$(mwan3_nft_config_digest) || return 1
	mwan3_init || return 1
	digest_after=$(mwan3_nft_config_digest) || return 1
	[ "$digest_before" = "$digest_after" ] || return 1
	if [ "$mode" = active ]; then
		cur=$MWAN3_NFT_DIR/current
		curgen=$(mwan3_nft_svc_current_gen) || return 1
		[ -d "$cur" ] && [ -f "$cur/routes" ] && [ -f "$cur/policies" ] &&
			[ -f "$cur/applied" ] && [ -f "$cur/nft.batch" ] &&
			grep -q "^gen=$curgen status=ok ts=[0-9][0-9]*$" "$cur/applied" &&
			[ "$(sed -n '1p' "$cur/policies")" = "gen $curgen" ] &&
			mwan3_nft_ready || { mwan3_nft_svc_log "active generation is not ready"; return 1; }
	fi

	stage=$(mktemp -d "$MWAN3_NFT_DIR/candidate.XXXXXXXX") || return 1
	printf "%s\n" "${stage##*/}" > "$stage/.owner" || { mwan3_nft_svc_cleanup "$stage"; return 1; }
	MWAN3_NFT_CANDIDATE_DIR=$stage
	printf "digest=%s\n" "$digest_after" > "$stage/config.digest" || { mwan3_nft_svc_cleanup "$stage"; return 1; }
	if ! mwan3_update_iface_to_table; then
		mwan3_nft_svc_log 'failed to map interfaces to routing tables'
		mwan3_nft_svc_cleanup "$stage"
		return 1
	fi
	if ! mwan3_nft_state_snapshot "$stage" "$action" "$iface" "$device"; then
		mwan3_nft_svc_log 'interface state snapshot failed'
		mwan3_nft_svc_cleanup "$stage"
		return 1
	fi
	if ! mwan3_nft_svc_protected_prepare "$stage"; then
		mwan3_nft_svc_log 'protected context preparation failed, previous generation kept'
		mwan3_nft_svc_cleanup "$stage"
		return 1
	fi
	if ! mwan3_nft_transaction_prepare "$stage"; then
		mwan3_nft_svc_log 'transaction preflight failed, previous generation kept'
		mwan3_nft_svc_cleanup "$stage"
		return 1
	fi

	[ "$(mwan3_nft_config_digest)" = "$digest_after" ] || { mwan3_nft_svc_cleanup "$stage"; return 1; }
	cur=$MWAN3_NFT_DIR/current
	if mwan3_nft_svc_no_diff "$stage" "$cur"; then
		mwan3_nft_svc_scratch_done "$stage" "${stage##*/}" || {
			mwan3_nft_svc_log "scratch cleanup failed; preserving evidence"
			mwan3_nft_svc_cleanup "$stage"
		}
		return 0
	fi

	if ! mwan3_nft_svc_build_owned "$stage"; then
		mwan3_nft_svc_log 'failed to build owner catalog'
		mwan3_nft_svc_cleanup "$stage"
		return 1
	fi
	gen=$(mwan3_nft_svc_next_gen) || { mwan3_nft_svc_cleanup "$stage"; return 1; }
	curgen=$(mwan3_nft_svc_current_gen) || curgen=
	gdir=$MWAN3_NFT_DIR/generation.$gen
	gtmp=$(mktemp -d "$MWAN3_NFT_DIR/.generation.$gen.XXXXXXXX") || { mwan3_nft_svc_cleanup "$stage"; return 1; }
	if ! mwan3_nft_svc_build_generation "$stage" "$gtmp" "$gen"; then
		mwan3_nft_svc_log 'failed to build generation'
		mwan3_nft_svc_cleanup "$stage"
		mwan3_nft_svc_cleanup "$gtmp"
		return 1
	fi
	if ! nft -c -f "$gtmp/nft.batch"; then
		mwan3_nft_svc_log 'generation batch check failed'
		mwan3_nft_svc_cleanup "$stage"
		mwan3_nft_svc_cleanup "$gtmp"
		return 1
	fi

	pending=$(mktemp -d "$MWAN3_NFT_DIR/.pending.XXXXXXXX") || { mwan3_nft_svc_cleanup "$stage"; mwan3_nft_svc_cleanup "$gtmp"; return 1; }
	mwan3_nft_svc_meta_write "$pending" prepared "$gen" "$curgen" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1;
	}
	cp "$stage/protected" "$pending/protected" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1;
	}
	cp "$stage/protected.digest" "$pending/protected.digest" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1;
	}
	mv "$pending" "$MWAN3_NFT_DIR/pending" || { mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1; }
	pending=$MWAN3_NFT_DIR/pending
	cp "$gtmp/nft.batch" "$pending/nft.batch" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1
	}
	cp "$stage/owned" "$pending/owned" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1
	}
	cp "$stage/owned.added" "$pending/owned.added" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1
	}
	cp "$stage/routes.plan" "$pending/routes.plan" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1;
	}
	cp "$gtmp/body.batch" "$pending/body.batch" || {
		mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1;
	}

	# Persist and finalize the complete generation before any kernel mutation.
	mv "$gtmp" "$pending/generation" || { mwan3_nft_svc_discard "$pending" "$stage" "$gtmp"; return 1; }
	gtmp=
	mwan3_nft_svc_finalize_generation "$pending/generation" "$gen" || {
		mwan3_nft_svc_discard "$pending" "$stage" ""; return 1
	}

	[ "$(mwan3_nft_config_digest)" = "$digest_after" ] || {
		mwan3_nft_svc_discard "$pending" "$stage" ""; return 1
	}
	# The write-ahead route journal can be replayed after interruption.
	if ! mwan3_nft_route_apply "$pending/routes.plan" "$cur/routes" "$pending" "$pending/protected"; then
		mwan3_nft_svc_log "route apply failed; reconciling"
		mwan3_nft_svc_recover || mwan3_nft_svc_log "recovery incomplete; pending retained"
		return 1
	fi
	mwan3_nft_svc_meta_write "$pending" routes "$gen" "$curgen" || {
		mwan3_nft_svc_recover; return 1
	}
	if ! nft -f "$pending/generation/nft.batch"; then
		mwan3_nft_svc_log "nft submit failed; reconciling kernel marker"
		mwan3_nft_svc_recover || return 1
		[ "$(mwan3_nft_svc_current_gen)" = "$gen" ] || return 1
	else
		# Reconciliation also handles a crash before rename or publish.
		mwan3_nft_svc_recover || return 1
	fi
	# Recovery published the generation and retired pending.
	mwan3_nft_svc_cleanup "$stage"
	mwan3_nft_svc_prune
	return 0
)

mwan3_nft_service_start() { mwan3_nft_service_run '' '' ''; }
mwan3_nft_service_reload() { mwan3_nft_service_run '' '' ''; }
mwan3_nft_service_event() { mwan3_nft_service_run "$1" "$2" "$3" active; }

# Skip only routing-table events this service owns. main, unknown tables and
# RA renewals always replan; lease fields are left untouched for nft-route.sh.
mwan3_nft_svc_rtmon_owned() {
	local line=$1 tbl cur ledger
	case "$line" in *" expires "*) return 1;; esac
	tbl=$(printf '%s\n' "$line" | sed -n 's/.* table \([0-9][0-9]*\).*/\1/p' | head -n 1)
	[ -n "$tbl" ] || return 1
	cur=$MWAN3_NFT_DIR/current
	ledger=$cur/routes
	[ -f "$ledger" ] || return 1
	awk -F '|' -v t="$tbl" '
		$1 == "rule" && $7 == "lookup" && $8 == t { found = 1 }
		$1 == "rule" && $4 == "iif" && $6 == "lookup" && $7 == t { found = 1 }
		$1 == "route" && $4 ~ ("(^| )table " t "( |$)") { found = 1 }
		END { exit !found }
	' "$ledger"
}

mwan3_nft_service_refresh_connected() {
	local family=$1 line=$2
	case "$family" in ipv4|ipv6) ;; *) return 1;; esac
	if [ -n "$line" ] && mwan3_nft_svc_rtmon_owned "$line"; then
		return 0
	fi
	mwan3_nft_service_run '' '' '' active
}

mwan3_nft_svc_owned_file() {
	local cur=$1 out=$2 fam
	if [ -f "$cur/owned" ]; then
		cp "$cur/owned" "$out" || return 1
		return 0
	fi
	mwan3_nft_svc_names "$cur/nft.batch" > "$out" || return 1
	for fam in ip ip6; do
		[ "$fam" != ip6 ] || [ "${NO_IPV6:-0}" -eq 0 ] || continue
		printf '%s chain mwan3_meta\n' "$fam" >> "$out"
	done
}

mwan3_nft_svc_stop_batch() {
	local names=$1 batch=$2 fam kind name status
	: > "$batch" || return 1
	# Flush every owned chain before deleting any, then remove sets/maps.
	while read -r fam kind name; do
		[ -n "$name" ] || continue
		case "$fam:$kind:$name" in
			ip:chain:*|ip6:chain:*|ip:set:*|ip6:set:*|ip:map:*|ip6:map:*) ;;
			*) return 1;;
		esac
		mwan3_nft_svc_object_state "$fam" "$kind" "$name"; status=$?
		[ "$status" = 0 ] || return 1
		[ "$kind" != chain ] || printf "flush chain %s mwan3 %s\n" "$fam" "$name" >> "$batch" || return 1
	done < "$names"
	for kind in chain set map; do
		while read -r fam rec_kind name; do
			[ "$rec_kind" = "$kind" ] || continue
			printf "delete %s %s mwan3 %s\n" "$kind" "$fam" "$name" >> "$batch" || return 1
		done < "$names"
	done
	nft -c -f "$batch"
}

mwan3_nft_svc_stop_finish() {
	local pending=$1 gen state rec status
	gen=$(mwan3_nft_svc_meta_get "$pending/meta" gen)
	[ -f "$pending/stop.routes" ] && [ -f "$pending/stop.owned" ] && [ -f "$pending/stop.batch" ] || return 1
	mwan3_nft_svc_protected_load "$pending" || return 1
	state=$(mwan3_nft_svc_kernel_state)
	case "$state" in "gen:$gen"|none|markerless) ;;
		*) mwan3_nft_svc_log "stop: unknown kernel state $state"; return 1;; esac
	while IFS= read -r rec; do
		[ -n "$rec" ] || continue
		mwan3_nft_route_presence "$rec"; status=$?
		[ "$status" = 1 ] && continue
		[ "$status" = 0 ] || return 1
		mwan3_nft_route_step del "$rec" "$pending/route-journal" || return 1
	done < "$pending/stop.routes"
	# One nft transaction deletes both families or neither. A markerless state
	# means that transaction already committed before interruption.
	if [ "$state" = "gen:$gen" ]; then
		if ! nft -f "$pending/stop.batch"; then
			state=$(mwan3_nft_svc_kernel_state)
			case "$state" in
				"gen:$gen")
					[ ! -f "$pending/route-journal" ] || mwan3_nft_route_rollback "$pending" "$pending/protected" || return 1
					mwan3_nft_svc_cleanup "$pending"
					return 1;;
				none|markerless) ;; # committed despite reported failure
				*) return 1;;
			esac
		fi
	fi
	mwan3_nft_route_protected_check_live "$pending/protected" || {
		mwan3_nft_svc_log 'stop: protected route context still conflicts with the live table'
		return 1
	}
	mwan3_nft_svc_recycle "$MWAN3_NFT_DIR/current" || return 1
	mwan3_nft_svc_cleanup "$pending"
	mwan3_nft_svc_prune
}

# Stop writes the full intent before changing either routes or nft objects.
mwan3_nft_service_stop()
(
	local curgen cur src gen pending state
	mwan3_nft_svc_lock || return 1
	mwan3_nft_svc_recover || return 1
	curgen=$(mwan3_nft_svc_current_gen) || curgen=
	cur=$MWAN3_NFT_DIR/current
	state=$(mwan3_nft_svc_kernel_state)
	if [ -z "$curgen" ]; then
		case "$state" in none|markerless) return 0;; *) return 1;; esac
	fi
	[ "$state" = "gen:$curgen" ] || return 1
	# Bad UCI never recompiles during stop: reuse the current protected context,
	# or the last good generation only when it is the generation in the kernel.
	src=$cur
	if ! mwan3_nft_svc_protected_load "$cur" 2>/dev/null ||
		[ ! -f "$cur/routes" ] || [ ! -f "$cur/nft.batch" ]; then
		gen=$(mwan3_nft_svc_protected_generation) || return 1
		[ "$gen" = "$curgen" ] || return 1
		src=$MWAN3_NFT_DIR/generation.$gen
	fi
	[ -f "$src/routes" ] && mwan3_nft_route_validate "$src/routes" || return 1
	[ -f "$src/nft.batch" ] || return 1
	pending=$(mktemp -d "$MWAN3_NFT_DIR/.pending.XXXXXXXX") || return 1
	cp "$src/protected" "$pending/protected" || { mwan3_nft_svc_cleanup "$pending"; return 1; }
	cp "$src/protected.digest" "$pending/protected.digest" || { mwan3_nft_svc_cleanup "$pending"; return 1; }
	mwan3_nft_svc_meta_write "$pending" prepared "$curgen" "$curgen" stop || { mwan3_nft_svc_cleanup "$pending"; return 1; }
	mv "$pending" "$MWAN3_NFT_DIR/pending" || { mwan3_nft_svc_cleanup "$pending"; return 1; }
	pending=$MWAN3_NFT_DIR/pending
	cp "$src/routes" "$pending/stop.routes" || return 1
	mwan3_nft_svc_owned_file "$src" "$pending/stop.owned" || return 1
	mwan3_nft_svc_stop_batch "$pending/stop.owned" "$pending/stop.batch" || {
		mwan3_nft_svc_log "stop preflight failed, existing rules and routes kept"
		mwan3_nft_svc_cleanup "$pending"; return 1
	}
	mwan3_nft_svc_meta_write "$pending" stop-intent "$curgen" "$curgen" stop || return 1
	mwan3_nft_svc_stop_finish "$pending"
)

