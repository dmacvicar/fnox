#!/usr/bin/env bats

# The `syd` sandbox backend: the installed Syd instead of bwrap's namespaces.

load 'test_helper/common_setup'

setup() {
	_common_setup
	if [[ "$(uname)" != "Linux" ]]; then
		skip "the syd backend is Linux-only"
	fi
	command -v syd >/dev/null 2>&1 || skip "syd is not installed"
	# Skip only for what the host lacks, found out here rather than from
	# fnox's error, so a broken backend fails instead of skipping. Syd can't
	# start inside another sandbox that holds the seccomp listener.
	syd -poff -- true >/dev/null 2>&1 || skip "syd does not start on this machine"
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret" }

[proxy]
sandbox_deny_read = ["decoy.txt"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
TOML
	echo "decoy-contents" >decoy.txt
	echo "readme-contents" >readme.txt
	local output
	if ! output="$("$FNOX_BIN" proxy run --sandbox-backend syd -- true 2>&1)"; then
		echo "$output" >&2
		return 1
	fi
}

teardown() {
	# A test that fails early must not leave its helper running.
	if [[ -n "${HELPER_PID:-}" ]]; then
		kill "$HELPER_PID" 2>/dev/null || true
	fi
	_common_teardown
}

wait_for() {
	for _ in $(seq 1 100); do
		[[ -s "$1" ]] && return
		sleep 0.1
	done
	fail "$1 did not appear"
}

@test "syd sandbox hides the config and denied paths" {
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		cat readme.txt
		cat fnox.toml >/dev/null 2>&1 && echo config-readable || echo config-hidden
		cat decoy.txt >/dev/null 2>&1 && echo decoy-readable || echo decoy-hidden
		ln decoy.txt linked 2>/dev/null && echo decoy-linked || echo decoy-not-linked
	'
	assert_success
	assert_line "readme-contents"
	assert_line "config-hidden"
	assert_line "decoy-hidden"
	assert_line "decoy-not-linked"
}

@test "syd sandbox lets the command write the working directory but not the config" {
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		mkdir -p a/b && echo x >a/b/file && mv a c && rm c/b/file && echo cwd-written
		touch "$TMPDIR/scratch" && echo tmp-written
		touch /tmp/fnox-syd-escape 2>/dev/null && echo real-tmp-written || echo real-tmp-closed
		(echo "[proxy]" >fnox.local.toml) 2>/dev/null && echo local-created || echo local-blocked
		mv fnox.toml moved 2>/dev/null && echo config-moved || echo config-stays
		mv "$PWD" "$PWD-moved" 2>/dev/null && echo cwd-moved || echo cwd-stays
	'
	assert_success
	assert_line "cwd-written"
	assert_line "tmp-written"
	assert_line "real-tmp-closed"
	assert_line "local-blocked"
	assert_line "config-stays"
	assert_line "cwd-stays"
	assert_file_not_exists fnox.local.toml
}

@test "syd sandbox lets the command commit but not change git hooks or config" {
	git init -q .
	git config user.email test@example.com
	git config user.name test
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		git add readme.txt && git commit -qm first && echo committed
		(echo x >.git/hooks/pre-commit) 2>/dev/null && echo hook-written || echo hook-blocked
		(echo x >>.git/config) 2>/dev/null && echo config-written || echo config-blocked
		mv .git moved 2>/dev/null && echo git-moved || echo git-stays
		git init -q nested 2>/dev/null && echo nested-made || echo nested-blocked
		mkdir other link
		ln -s ../other link/.git 2>/dev/null && echo git-linked || echo git-not-linked
	'
	assert_success
	assert_line "committed"
	assert_line "hook-blocked"
	assert_line "config-blocked"
	assert_line "git-stays"
	assert_line "nested-blocked"
	assert_line "git-not-linked"
	run git log --format=%s
	assert_output "first"
}

@test "syd sandbox reaches only the proxy and listed ports" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a local port"
	python3 -c 'import socket, time
socks = [socket.socket(), socket.socket()]
for s in socks:
    s.bind(("127.0.0.1", 0))
    s.listen(8)
print(*[s.getsockname()[1] for s in socks], flush=True)
time.sleep(60)' >ports 3>&- &
	HELPER_PID=$!
	wait_for ports
	local listed unlisted
	read -r listed unlisted <ports
	(exec 3<>/dev/tcp/127.0.0.1/"$unlisted") || fail "the listener is not reachable"
	awk -v port="$listed" '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback_ports = [" port "]"}' \
		fnox.toml >new.toml && mv new.toml fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- bash -c '
		(exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null && echo listed-open || echo listed-blocked
		(exec 3<>/dev/tcp/127.0.0.1/"$2") 2>/dev/null && echo unlisted-open || echo unlisted-blocked
		port="${HTTPS_PROXY##*:}"
		(exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null && echo proxy-reached || echo proxy-unreachable
		python3 -c "
import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"x\", (\"127.0.0.1\", 53))
    print(\"udp-open\")
except OSError:
    print(\"udp-blocked\")
try:
    socket.create_server((\"127.0.0.1\", 0))
    print(\"listen-open\")
except OSError:
    print(\"listen-blocked\")
"
		test -r "$SSL_CERT_FILE" && echo ca-readable
		(echo x >>"$SSL_CERT_FILE") 2>/dev/null && echo ca-written || echo ca-readonly
	' bash "$listed" "$unlisted"
	assert_success
	assert_line "listed-open"
	assert_line "unlisted-blocked"
	assert_line "proxy-reached"
	assert_line "udp-blocked"
	assert_line "listen-blocked"
	assert_line "ca-readable"
	assert_line "ca-readonly"
}

@test "syd sandbox with sandbox_allow_loopback reaches only its own servers" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a local port"
	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback = true"}' fnox.toml >new.toml && mv new.toml fnox.toml
	python3 -c 'import socket, time
s = socket.create_server(("127.0.0.1", 0))
print(s.getsockname()[1], flush=True)
time.sleep(60)' >port 3>&- &
	HELPER_PID=$!
	wait_for port
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- python3 -c '
import socket, sys
server = socket.create_server(("127.0.0.1", 0))
socket.create_connection(server.getsockname())
print("own-reached")
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    print("other-reached")
except OSError:
    print("other-blocked")
' "$(cat port)"
	assert_success
	assert_line "own-reached"
	assert_line "other-blocked"
}

@test "syd sandbox keeps unix sockets outside it out of reach" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a socket"
	local dir
	dir="$(mktemp -d /tmp/fnox-syd-socket.XXXXXX)"
	python3 -c 'import socket, sys, time
a = socket.socket(socket.AF_UNIX); a.bind(sys.argv[1] + "/s"); a.listen()
b = socket.socket(socket.AF_UNIX); b.bind("\0" + sys.argv[1]); b.listen()
print("ready", flush=True)
time.sleep(60)' "$dir" >ready 3>&- &
	HELPER_PID=$!
	wait_for ready
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- python3 -c '
import socket, sys
for name, address in ("path", sys.argv[1] + "/s"), ("abstract", "\0" + sys.argv[1]):
    try:
        socket.socket(socket.AF_UNIX).connect(address)
        print(name + "-open")
    except OSError:
        print(name + "-blocked")
' "$dir"
	rm -r "$dir"
	assert_success
	assert_line "path-blocked"
	assert_line "abstract-blocked"
}

@test "syd sandbox keeps other processes' environment private" {
	OUTSIDE=outside-secret sleep 60 3>&- &
	HELPER_PID=$!
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		cat "/proc/$1/environ" 2>/dev/null | grep -a outside-secret && echo environ-readable || echo environ-private
		kill -0 "$1" 2>/dev/null && echo can-signal || echo cannot-signal
	' sh "$HELPER_PID"
	assert_success
	assert_line "environ-private"
	assert_line "cannot-signal"
}

@test "syd sandbox ignores SYD_ variables" {
	SYD_FORCE_NO_SYMLINKS=1 SYD_LOG=debug run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c 'env | grep ^SYD_ || echo none'
	assert_success
	assert_output --partial "none"
	refute_output --partial "SYD_LOG"
}

@test "sandbox_backend = syd in [proxy] selects it and keeps the exit status" {
	awk '{print} /^\[proxy\]$/ {print "sandbox = true\nsandbox_backend = \"syd\""}' fnox.toml >new.toml && mv new.toml fnox.toml
	run "$FNOX_BIN" proxy run -- sh -c '
		cat decoy.txt 2>/dev/null || echo decoy-hidden
		test -n "$API_TOKEN" && test "$API_TOKEN" != real-secret && exit 7
	'
	assert_failure 7
	assert_line "decoy-hidden"
}

@test "syd sandbox passes on only standard descriptors" {
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		(: <&7) 2>/dev/null && echo fd-inherited || echo fd-closed
	' 7<decoy.txt
	assert_success
	assert_line "fd-closed"
}

@test "syd sandbox stops processes the command leaves behind" {
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c 'sleep 331 </dev/null >/dev/null 2>&1 & setsid sleep 331 </dev/null >/dev/null 2>&1 & echo started'
	assert_success
	sleep 0.2
	run pgrep -x -f "sleep 331"
	assert_failure
}

@test "interrupting the syd sandbox exits with the signal and stops everything" {
	"$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c 'sleep 337 & echo started >ready; exec sleep 337' 3>&- &
	local pid=$!
	wait_for ready
	kill -INT "$pid"
	local status=0
	for _ in $(seq 1 100); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	if kill -0 "$pid" 2>/dev/null; then
		kill -KILL "$pid"
		fail "fnox did not exit after SIGINT"
	fi
	wait "$pid" || status=$?
	assert_equal "$status" 130
	run pgrep -x -f "sleep 337"
	assert_failure
}

@test "syd sandbox with sandbox_readable hides everything outside the listed paths" {
	local outside listed
	outside="$(pwd -P)-outside" listed="$(pwd -P)-listed"
	mkdir -p "$outside" "$listed"
	echo "outside-contents" >"$outside/secret.txt"
	echo "listed-contents" >"$listed/notes.txt"
	awk -v listed="$listed" '{print} /^\[proxy\]$/ {print "sandbox_allow_write = [\"" listed "\"]\nsandbox_readable = []"}' \
		fnox.toml >new.toml && mv new.toml fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		cat "$1/secret.txt" 2>/dev/null || echo outside-hidden
		ls "$1" >/dev/null 2>&1 && echo outside-listable || echo outside-unlistable
		cat "$2/notes.txt"
		cat readme.txt
		cat decoy.txt 2>/dev/null || echo decoy-hidden
	' sh "$outside" "$listed"
	rm -rf "$outside" "$listed"
	assert_success
	assert_line "outside-hidden"
	assert_line "outside-unlistable"
	assert_line "listed-contents"
	assert_line "readme-contents"
	assert_line "decoy-hidden"
}

@test "syd sandbox hides files that are created or replaced meanwhile" {
	mkdir -p home project
	mv fnox.toml decoy.txt project/
	cd project
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox-backend syd -- sh -c '
		echo started >ready
		while [ ! -e created ]; do sleep 0.1; done
		cat ../home/notes.txt
		cat ../home/.netrc ../home/.aws/credentials decoy.txt 2>/dev/null
		echo finished
	' >log 2>&1 3>&- &
	local pid=$!
	wait_for ready
	echo notes-contents >../home/notes.txt
	echo created-netrc >../home/.netrc
	mkdir ../home/.aws
	echo created-aws >../home/.aws/credentials
	echo replaced-decoy >new && mv new decoy.txt
	touch created
	wait "$pid" || fail "the command failed: $(cat log)"
	run cat log
	assert_line "notes-contents"
	assert_line "finished"
	refute_output --partial "created-"
	refute_output --partial "replaced-"
}

@test "syd sandbox opens only the devices in sandbox_allow_devices" {
	[[ -c /dev/fuse ]] && (: <>/dev/fuse) 2>/dev/null || skip "/dev/fuse is needed as a test device"
	local probe='(: <>/dev/fuse) 2>/dev/null && echo device-open || echo device-denied'
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- bash -c "$probe"
	assert_success
	assert_line "device-denied"
	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_devices = [\"/dev/fuse\"]"}' fnox.toml >new.toml && mv new.toml fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend syd -- bash -c "$probe"
	assert_success
	assert_line "device-open"
}

@test "syd sandbox explains a missing syd before resolving secrets" {
	local bin="$TEST_TEMP_DIR/empty-bin"
	mkdir "$bin"
	PATH="$bin" run "$FNOX_BIN" proxy run --sandbox-backend syd -- true
	assert_failure
	assert_output --partial 'needs `syd` on PATH'
}
