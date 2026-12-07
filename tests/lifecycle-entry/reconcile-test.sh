#!/bin/sh
# Entry-level reconcile harness for pkg/files/etc/init.d/mwan3 (stubbed procd).
# Host-only: no kernel, no real procd, no nft. See README.md.
# Every run gets a fresh run/reconcile.XXXXXX directory; existing data is never
# overwritten or deleted.
ROOT=$(cd "$(dirname "$0")" && pwd)
PKG=$ROOT/../../pkg
RUNBASE=$ROOT/run
mkdir -p "$RUNBASE" || exit 1
RUN=$(mktemp -d "$RUNBASE/reconcile.XXXXXX") || { echo "cannot create run dir under $RUNBASE"; exit 1; }
LOGFILE=$RUN/log; : > "$LOGFILE"
UBUS=$RUN/ubus-list; : > "$UBUS"
echo "run dir: $RUN"
initscript=/etc/init.d/mwan3
tail -n +2 "$PKG/files/etc/init.d/mwan3" | grep -v "^\. " > "$RUN/initd.body"
# The init script fingerprints the files it ships with, so point IPKG_INSTROOT
# at the package tree the way a real install does.
IPKG_INSTROOT=$PKG/files
export IPKG_INSTROOT
LOG(){ printf "LOG %s\n" "$*" >> "$LOGFILE"; }
config_get_bool(){ local out=$1 i=$2 d=$3; eval "$out=\${TEST_ENABLED_$i:-$d}"; }
config_get(){ local out=$1 i=$2 opt=$3; eval "$out=\${TEST_${opt}_$i:-}"; }
config_foreach(){ local f=$1; shift; local i; for i in ${TEST_IFACES:-}; do "$f" "$i" "$@"; done; }
config_load(){ printf "CALL config_load %s\n" "$1" >> "$LOGFILE"; return ${TEST_CONFIG_LOAD_RC:-0}; }
uci(){ [ -z "${TEST_UCI_RC:-}" ] || return $TEST_UCI_RC; case "$*" in *show*) printf "mwan3.%s=interface\nmwan3.%s.enabled=1\nmwan3.%s.track_ip=%s\n" "${*##*mwan3.}" "${*##*mwan3.}" "${*##*mwan3.}" "${TEST_CFG:-1.1.1.1}" ;; esac; }
md5sum(){ if command -v md5 >/dev/null 2>&1; then md5 -q; else command md5sum; fi; }
mwan3_init(){ printf "CALL mwan3_init rc=%s\n" "${TEST_INIT_RC:-0}" >> "$LOGFILE"; return ${TEST_INIT_RC:-0}; }
mwan3_nft_service_reload(){ printf "CALL service_reload\n" >> "$LOGFILE"; return ${TEST_RELOAD_RC:-0}; }
mwan3_nft_service_start(){ printf "CALL service_start\n" >> "$LOGFILE"; return ${TEST_START_RC:-0}; }
mwan3_nft_service_stop(){ printf "CALL service_stop\n" >> "$LOGFILE"; return ${TEST_STOP_RC:-0}; }
mwan3_nft_service_event(){ :; }
mwan3_nft_service_refresh_connected(){ :; }
mwan3_nft_ready(){ printf 'CALL ready\n' >> "$LOGFILE"; return ${TEST_READY:-0}; }
mwan3_nft_service_committed_digest(){ printf "CALL committed_digest\n" >> "$LOGFILE"; [ "${TEST_COMMITTED_DIGEST-x}" != x ] || return 1; printf "%s\n" "$TEST_COMMITTED_DIGEST"; }
mwan3_nft_config_digest(){ printf "CALL config_digest\n" >> "$LOGFILE"; if [ "${TEST_CONFIG_DIGEST_FAIL:-0}" = 1 ]; then return 1; fi; printf "%s\n" "${TEST_CONFIG_DIGEST:-d0}"; }
procd_running(){ case " ${TEST_RUNNING:-} " in *" $2 "*) return 0;; esac; return 1; }
procd_send_signal(){ printf "signal %s %s\n" "$2" "$3" >> "$LOGFILE"; }
procd_open_instance(){ PROCD_CURRENT=$1; printf "open_instance %s\n" "$1" >> "$LOGFILE"; }
procd_set_param(){ printf "  param %s\n" "$*" >> "$LOGFILE"; }
procd_close_instance(){ printf "close_instance %s\n" "$PROCD_CURRENT" >> "$LOGFILE"; [ "${TEST_CLOSE_FAIL_INSTANCE:-}" = "$PROCD_CURRENT" ] && return 1; return ${TEST_CLOSE_RC:-0}; }
procd_open_service(){ printf "open_service %s %s\n" "$1" "$2" >> "$LOGFILE"; }
procd_close_service(){ printf "close_service %s\n" "${1:-set}" >> "$LOGFILE"; return ${TEST_ADD_RC:-0}; }
procd_kill(){
	printf "kill %s %s\n" "$1" "$2" >> "$LOGFILE"
	rc=${TEST_KILL_RC:-0}
	# A successful whole-service kill removes the service from procd.
	[ "$rc" -eq 0 ] && [ "$1" = mwan3 ] && [ -z "$2" ] && echo '{}' > "$UBUS"
	return "$rc"
}
procd_lock(){ :; }
jsonfilter(){ printf '%s\n' "${TEST_JSONFILTER_RUNNING:-true}"; }
procd_add_reload_trigger(){ :; }
ubus(){ [ "${TEST_UBUS_RC:-0}" -eq 0 ] || return 1; cat "$UBUS" 2>/dev/null; }
. "$RUN/initd.body"

FAILED=0
# A logged line matches when it equals the pattern or continues with a space:
# this catches "open_instance track_wan" without accepting "track_wan3".
has_prefix(){ awk -v p="$1" 'index($0,p)==1 && (length($0)==length(p) || substr($0,length(p)+1,1)==" "){e=1} END{if(e) exit 0; exit 1}' "$LOGFILE"; }
check(){ label=$1; rc=$2; want=$3; shift 3; if [ "$rc" -eq "$want" ]; then printf "== %s rc=%s PASS\n" "$label" "$rc"; else printf "== %s rc=%s FAIL (want %s)\n" "$label" "$rc" "$want"; FAILED=1; fi; for p in "$@"; do has_prefix "$p" && printf "  PASS  %s\n" "$p" || { printf "  FAIL  missing: %s\n" "$p"; FAILED=1; }; done; }
forbid(){ label=$1; shift; for p in "$@"; do has_prefix "$p" && { printf "  FAIL  unexpected in %s: %s\n" "$label" "$p"; FAILED=1; } || printf "  PASS  absent: %s\n" "$p"; done; }

TEST_IFACES="wan wan2 wan3"
TEST_COMMITTED_DIGEST=${TEST_COMMITTED_DIGEST-d0}
TEST_CONFIG_DIGEST=${TEST_CONFIG_DIGEST-d0}
TEST_ENABLED_wan=1; TEST_ENABLED_wan2=1; TEST_ENABLED_wan3=0
TEST_track_ip_wan="1.1.1.1"; TEST_track_ip_wan2="8.8.8.8"; TEST_track_ip_wan3="9.9.9.9"
TEST_RUNNING="track_wan track_wan3 rtmon_ipv4"
printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true},"track_wan3":{"running":true},"rtmon_ipv4":{"running":true}}}}' > "$UBUS"
TEST_RELOAD_RC=0; : > "$LOGFILE"; reload_service; RC=$?
check S1 "$RC" 0 "CALL service_reload" "open_instance track_wan" "open_instance track_wan2" "open_instance rtmon_ipv4" "close_service add" "kill mwan3 track_wan3"
forbid S1 "signal track_wan USR2" "signal track_wan3 USR2" "kill mwan3 rtmon_ipv4"

TEST_RELOAD_RC=1; : > "$LOGFILE"; reload_service; RC=$?
check S2 "$RC" 1 "CALL service_reload"
forbid S2 "open_instance" "close_service" "kill " "signal "

TEST_ENABLED_wan=0; TEST_ENABLED_wan2=0; TEST_ENABLED_wan3=0
TEST_RELOAD_RC=0; : > "$LOGFILE"; reload_service; RC=$?
check S3 "$RC" 0 "open_instance rtmon_ipv4" "close_service add" "kill mwan3 track_wan" "kill mwan3 track_wan3"
forbid S3 "kill mwan3 rtmon_ipv4"

TEST_ENABLED_wan=1; TEST_ENABLED_wan2=1; TEST_ENABLED_wan3=0; TEST_IFACES="wan wan2"
: > "$UBUS"; : > "$LOGFILE"; reload_service; RC=$?
check S4 "$RC" 0 "open_instance track_wan" "open_instance track_wan2" "close_service add"
forbid S4 "kill "

TEST_INIT_RC=1; TEST_IFACES="wan"; : > "$LOGFILE"; reload_service; RC=$?
check S5 "$RC" 1 "CALL mwan3_init rc=1"
forbid S5 "CALL service_reload" "open_instance"

TEST_INIT_RC=0; TEST_RUNNING="track_wan rtmon_ipv4"; : > "$UBUS"; : > "$LOGFILE"
TEST_UBUS_RC=1; reload_service; RC=$?; TEST_UBUS_RC=0
check S6 "$RC" 1 "LOG err failed to query mwan3 instances from procd"
forbid S6 "kill "

TEST_IFACES="wan"; : > "$LOGFILE"; reload_service; RC=$?
T1=$(grep "MWAN3_TRACK_HASH=" "$LOGFILE" | cut -d= -f2)
TEST_CFG="2.2.2.2"; : > "$LOGFILE"; reload_service; RC=$?
T2=$(grep "MWAN3_TRACK_HASH=" "$LOGFILE" | cut -d= -f2)
check S7 "$RC" 0 "close_service add"
if [ -n "$T1" ] && [ -n "$T2" ] && [ "$T1" != "$T2" ]; then printf "  PASS  tracker config token %s -> %s\n" "$T1" "$T2"; else printf "  FAIL  tracker config token (%s / %s)\n" "$T1" "$T2"; FAILED=1; fi

# Failed start_service exits the dedicated init process by design, so a
# failing case must run in a subshell; a same-shell call would end this suite.
TEST_CFG="1.1.1.1"; : > "$LOGFILE"; ( TEST_UCI_RC=1 start_service ); RC=$?; unset TEST_UCI_RC
check S8 "$RC" 1 "CALL service_start" "CALL mwan3_init rc=0" "LOG err mwan3 nftables rules are committed, but tracker instances failed to start"

# A failed instance preparation must abort before close(add) and before stale
# deletion, so no partial instance set is committed.
TEST_CLOSE_FAIL_INSTANCE=rtmon_ipv4; : > "$LOGFILE"; reload_service; RC=$?; unset TEST_CLOSE_FAIL_INSTANCE
check S23 "$RC" 1 "LOG err failed to prepare mwan3 procd instance set; not committing a partial set"
forbid S23 "close_service" "kill "

TEST_CLOSE_FAIL_INSTANCE=track_wan; : > "$LOGFILE"; reload_service; RC=$?; unset TEST_CLOSE_FAIL_INSTANCE
check S25 "$RC" 1 "LOG err failed to prepare mwan3 procd instance set; not committing a partial set"
forbid S25 "close_service" "kill "
if [ -f /proc/net/if_inet6 ]; then
  TEST_CLOSE_FAIL_INSTANCE=rtmon_ipv6; : > "$LOGFILE"; reload_service; RC=$?; unset TEST_CLOSE_FAIL_INSTANCE
  check S24 "$RC" 1 "LOG err failed to prepare mwan3 procd instance set; not committing a partial set"
  forbid S24 "close_service" "kill "
else
  echo "== S24 rc=0 SKIP (no /proc/net/if_inet6)"
fi

# rc.common's rc_procd() returns procd_close_service's status, not
# start_service's. The counterexample must stay 0 even though start fails;
# the real start path is rescued only by the service_started hook.
rc_procd() { local method=set; [ -n "$2" ] && method=add; procd_open_service "$(basename "$initscript")" "$initscript"; "$@"; procd_close_service "$method"; }
# Historical wrapper: no exit guard, so a failed _mwan3_start_service still
# reaches procd_close_service(set). Must not call the new start_service, which
# exits by design.
legacy_start() { procd_open_service "$(basename "$initscript")" "$initscript"; _mwan3_start_service "$@"; procd_close_service set; }
rc_start() { rc_procd start_service "$@"; if eval "type service_started" 2>/dev/null >/dev/null; then service_started; fi; }
MWAN3_NFT_DIR=$RUN/nft-live; mkdir -p "$MWAN3_NFT_DIR/current"; : > "$MWAN3_NFT_DIR/current/routes"
printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true},"rtmon_ipv4":{"running":true}}}}' > "$UBUS"
TEST_INIT_RC=1; TEST_ADD_RC=0; : > "$LOGFILE"; legacy_start; RC=$?
check S15 "$RC" 0 "CALL mwan3_init rc=1"
TEST_INIT_RC=0; TEST_START_RC=1; : > "$LOGFILE"; ( rc_start ); RC=$?
check S16 "$RC" 1 "CALL service_start"
TEST_START_RC=0; TEST_READY=0; : > "$LOGFILE"; rc_start; RC=$?
check S17 "$RC" 0 "CALL service_start" "CALL ready"
TEST_READY=1; : > "$LOGFILE"; rc_start; RC=$?
check S18 "$RC" 1 "CALL service_start" "CALL ready"

# rc.common's stop() also returns procd_kill's status, not stop_service's.
legacy_stop() { procd_lock; stop_service "$@"; procd_kill mwan3 "$1"; }
rc_stop() { procd_lock; stop_service "$@"; procd_kill mwan3 "$1"; if eval "type service_stopped" 2>/dev/null >/dev/null; then service_stopped; fi; }
TEST_STOP_RC=1; TEST_KILL_RC=0; : > "$LOGFILE"; legacy_stop; RC=$?
check S19 "$RC" 0 "kill mwan3" "CALL service_stop"
TEST_STOP_RC=1; : > "$LOGFILE"; rc_stop; RC=$?
check S20 "$RC" 1 "kill mwan3" "CALL service_stop"
TEST_STOP_RC=0; TEST_READY=1; : > "$LOGFILE"; rc_stop; RC=$?
check S21 "$RC" 0 "CALL service_stop"
TEST_READY=0; : > "$LOGFILE"; rc_stop; RC=$?
check S22 "$RC" 1 "CALL service_stop"
TEST_STOP_RC=0; TEST_KILL_RC=0; TEST_READY=0

TEST_RELOAD_RC=2; : > "$LOGFILE"; reload_service; RC=$?; TEST_RELOAD_RC=0
check S9 "$RC" 2 "CALL service_reload"

MWAN3_NFT_DIR=$RUN/nft-live; mkdir -p "$MWAN3_NFT_DIR/current"; : > "$MWAN3_NFT_DIR/current/routes"
printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true},"rtmon_ipv4":{"running":true}}}}' > "$UBUS"
TEST_READY=0; service_running; RC=$?
check S10a "$RC" 0
TEST_READY=1; service_running; RC=$?
check S10b "$RC" 1
MWAN3_NFT_DIR=$RUN/nft-empty; mkdir -p "$MWAN3_NFT_DIR/current"
TEST_READY=0; service_running; RC=$?
check S10c "$RC" 1
MWAN3_NFT_DIR=$RUN/nft-live; : > "$UBUS"; service_running; RC=$?
check S10d "$RC" 1
TEST_UBUS_RC=1; service_running; RC=$?; TEST_UBUS_RC=0
check S10e "$RC" 1
TEST_JSONFILTER_RUNNING=false; service_running; RC=$?
check S10f "$RC" 1
unset TEST_JSONFILTER_RUNNING
printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true},"rtmon_ipv4":{"running":true}}}}' > "$UBUS"

TEST_COMMITTED_DIGEST=d0; TEST_CONFIG_DIGEST=d1; : > "$LOGFILE"; reload_service; RC=$?
check S11 "$RC" 1 "CALL service_reload" "CALL committed_digest" "CALL config_digest" "LOG err loaded mwan3 config digest d1 differs from committed d0; keeping committed dataplane; reload required"
forbid S11 "open_instance" "close_service" "kill "
TEST_CONFIG_DIGEST=d0

unset TEST_COMMITTED_DIGEST; : > "$LOGFILE"; reload_service; RC=$?
check S12 "$RC" 1 "CALL service_reload" "CALL committed_digest" "LOG err cannot read committed mwan3 config digest"
forbid S12 "CALL config_digest" "open_instance" "close_service" "kill "
TEST_COMMITTED_DIGEST=d0

TEST_ENABLED_wan=1; TEST_IFACES="wan"; TEST_RUNNING="track_wan track_wan.2 track_wan-v6 rtmon_ipv4"
printf '%s\n' '{"mwan3":{"instances":{"track_wan":{"running":true},"track_wan.2":{"running":true},"track_wan-v6":{"running":true},"rtmon_ipv4":{"running":true}}}}' > "$UBUS"
: > "$LOGFILE"; reload_service; RC=$?
check S14 "$RC" 0 "open_instance track_wan" "close_service add" "kill mwan3 track_wan.2" "kill mwan3 track_wan-v6"
forbid S14 "kill mwan3 track_wan" "kill mwan3 rtmon_ipv4"

TEST_CONFIG_DIGEST_FAIL=1; : > "$LOGFILE"; reload_service; RC=$?; TEST_CONFIG_DIGEST_FAIL=0
check S13 "$RC" 1 "CALL committed_digest" "CALL config_digest" "LOG err cannot read mwan3 config digest before reload"
forbid S13 "open_instance" "close_service" "kill "

# The rtmon instance carries a token of the code it sources: stable while the
# code is unchanged (a plain reload must not restart a live rtmon), different
# as soon as a sourced rule generator changes (an upgrade must restart it),
# and no instance at all when the fingerprint cannot be computed.
TEST_IFACES="wan"; : > "$LOGFILE"; reload_service; RC=$?
C1=$(grep "MWAN3_CODE_HASH=" "$LOGFILE" | cut -d= -f2)
: > "$LOGFILE"; reload_service; RC=$?
C2=$(grep "MWAN3_CODE_HASH=" "$LOGFILE" | cut -d= -f2)
check S26 "$RC" 0 "open_instance rtmon_ipv4" "close_service add"
if [ -n "$C1" ] && [ "$C1" = "$C2" ]; then printf "  PASS  rtmon code token stable %s\n" "$C1"; else printf "  FAIL  rtmon code token (%s / %s)\n" "$C1" "$C2"; FAILED=1; fi
mkdir -p "$RUN/code/lib" "$RUN/code/usr/sbin"
cp -R "$PKG/files/lib/mwan3" "$RUN/code/lib/mwan3" && cp "$PKG/files/usr/sbin/mwan3rtmon" "$RUN/code/usr/sbin/mwan3rtmon"
C3=$(IPKG_INSTROOT=$RUN/code rtmon_code_hash)
printf '\n' >> "$RUN/code/lib/mwan3/nft.sh"
C4=$(IPKG_INSTROOT=$RUN/code rtmon_code_hash)
if [ -n "$C3" ] && [ -n "$C4" ] && [ "$C4" != "$C3" ]; then printf "  PASS  rtmon code token follows code %s -> %s\n" "$C3" "$C4"; else printf "  FAIL  rtmon code token did not follow a code change (%s / %s)\n" "$C3" "$C4"; FAILED=1; fi
mkdir -p "$RUN/code-empty"; : > "$LOGFILE"; ( IPKG_INSTROOT=$RUN/code-empty start_rtmon rtmon_ipv4 ); RC=$?
check S27 "$RC" 1 "LOG err cannot fingerprint mwan3 code; rtmon not (re)started"
forbid S27 "open_instance"

[ "$FAILED" -eq 0 ] && echo "== all reconcile assertions passed" || echo "== reconcile assertions failed"
exit $FAILED
