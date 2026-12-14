#!/usr/bin/env bash
# Runs installer/adsiem against a stub docker on PATH that records its argv.
# Run: bash tests/installer/test_adsiem_cli.sh   (also driven by tests/installer/test_adsiem_cli_sh.py)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
ADSIEM="$ROOT/installer/adsiem"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin" "$T/work"
cat > "$T/bin/docker" <<STUB
#!/usr/bin/env bash
echo "\$*" >> "$T/calls"
exit \${STUB_RC:-0}
STUB
chmod +x "$T/bin/docker"
export PATH="$T/bin:$PATH"
export HOME="$T/nohome"; mkdir -p "$HOME"; unset SSH_AUTH_SOCK ADSIEM_ASK_BECOME
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1"; echo "  want: $2"; echo "  got:  $3"; fail=1; fi
}
run() { : > "$T/calls"; (cd "$T/work" && "$@" >"$T/out" 2>"$T/err" </dev/null); echo $?; }
W="$T/work"
PRE="run --rm -v $W:/work -v /var/run/docker.sock:/var/run/docker.sock -w /work adsiem-installer:1.2.3"
export ADSIEM_VERSION=1.2.3

for sub in preflight status; do
  rc=$(run "$ADSIEM" $sub); check "$sub rc" 0 "$rc"
  check "$sub argv" "$PRE $sub" "$(cat "$T/calls")"
done
rc=$(run "$ADSIEM" install); check "install without bundle" 2 "$rc"
mkdir -p "$W/b0"
rc=$(run "$ADSIEM" install --bundle b0); check "install bundle rc" 0 "$rc"
check "install bundle argv" "$PRE install --bundle b0" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21); check "add-node rc" 0 "$rc"
check "add-node argv" "$PRE add-node node2 192.0.2.21" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node node2); check "add-node missing arg" 2 "$rc"
mkdir "$W/b1"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --bundle b1); check "add-node bundle rc" 0 "$rc"
check "add-node bundle argv" "$PRE add-node node2 192.0.2.21 --bundle b1" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --bundle /elsewhere/b); check "add-node bundle outside PWD" 2 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --bundle); check "add-node bundle no value" 2 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --ssh-port 2203); check "add-node ssh-port rc" 0 "$rc"
check "add-node ssh-port argv" "$PRE add-node node2 192.0.2.21 --ssh-port 2203" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --ssh-port 2203 --bundle b1); check "add-node ssh-port+bundle rc" 0 "$rc"
check "add-node ssh-port+bundle argv" "$PRE add-node node2 192.0.2.21 --ssh-port 2203 --bundle b1" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --bundle b1 --ssh-port 2203); check "add-node bundle+ssh-port rc" 0 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --ssh-port /elsewhere --bundle /elsewhere/b); check "add-node ssh-port+bundle outside PWD" 2 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --ssh-port); check "add-node ssh-port no value" 2 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --ssh-port abc); check "add-node ssh-port not a number" 2 "$rc"
rc=$(run "$ADSIEM" add-node node2 192.0.2.21 --bogus x); check "add-node unknown option" 2 "$rc"
rc=$(run "$ADSIEM" upgrade bundle); check "upgrade rc" 0 "$rc"
check "upgrade argv" "$PRE upgrade bundle" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" upgrade bundle --restart-data); check "upgrade restart-data rc" 0 "$rc"
check "upgrade restart-data argv" "$PRE upgrade bundle --restart-data" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" upgrade); check "upgrade missing arg" 2 "$rc"
rc=$(run "$ADSIEM" bogus); check "unknown rc" 2 "$rc"
check "unknown no docker" "" "$(cat "$T/calls")"
rc=$(run "$ADSIEM"); check "no subcommand rc" 2 "$rc"
STUB_RC=3; export STUB_RC
rc=$(run "$ADSIEM" status); check "docker rc propagates" 3 "$rc"
unset STUB_RC

# version rules: env, then VERSION next to the script, else exit 2
unset ADSIEM_VERSION
rc=$(run "$ADSIEM" status); check "no version rc" 2 "$rc"
check "no version message" 1 "$(grep -c ADSIEM_VERSION "$T/err")"
mkdir "$T/bundle"; cp "$ADSIEM" "$T/bundle/adsiem"; echo 9.9.9 > "$T/bundle/VERSION"
rc=$(run "$T/bundle/adsiem" status); check "VERSION file rc" 0 "$rc"
check "VERSION file argv" "${PRE/1.2.3/9.9.9} status" "$(cat "$T/calls")"
ADSIEM_VERSION=4.0.0 rc=$(run env ADSIEM_VERSION=4.0.0 "$T/bundle/adsiem" status)
check "env beats VERSION" "${PRE/1.2.3/4.0.0} status" "$(cat "$T/calls")"

# init: prompts on host, writes inventory.yml, then init-vault in the container
export ADSIEM_VERSION=1.2.3
: > "$T/calls"
printf 'single\n\nnode1\n192.0.2.10\n' | (cd "$W" && "$ADSIEM" init >"$T/out" 2>&1); rc=$?
check "init rc" 0 "$rc"
check "init inventory" "topology: single" "$(head -1 "$W/inventory.yml" 2>/dev/null)"
grep -q "name: 'node1'" "$W/inventory.yml" && grep -q "address: '192.0.2.10'" "$W/inventory.yml"; check "init node" 0 $?
grep -q "ssh_user: 'adsiem'" "$W/inventory.yml"; check "init default ssh_user" 0 $?
check "init argv" "$PRE init-vault" "$(tail -1 "$T/calls")"
rm -f "$W/inventory.yml"
printf 'ha\n' | (cd "$W" && "$ADSIEM" init >"$T/out" 2>&1); rc=$?
check "init ha rc" 2 "$rc"
grep -q "not available in this release" "$T/out"; check "init ha message" 0 $?
[ ! -e "$W/inventory.yml" ]; check "init ha writes nothing" 0 $?
# ssh identity: ~/.ssh and agent forwarded only when present
mkdir -p "$T/home/.ssh"
rc=$(run env HOME="$T/home" SSH_AUTH_SOCK=/tmp/agent.sock "$ADSIEM" status)
check "ssh argv" "run --rm -v $W:/work -v /var/run/docker.sock:/var/run/docker.sock -v $T/home/.ssh:/root/.ssh:ro -v /tmp/agent.sock:/ssh-agent -e SSH_AUTH_SOCK=/ssh-agent -w /work adsiem-installer:1.2.3 status" "$(cat "$T/calls")"
rc=$(run env ADSIEM_ASK_BECOME=1 "$ADSIEM" status)
check "ask become argv" "run --rm -v $W:/work -v /var/run/docker.sock:/var/run/docker.sock -w /work -it -e ADSIEM_ASK_BECOME=1 adsiem-installer:1.2.3 status" "$(cat "$T/calls")"
printf 'single\n\n007\n192.0.2.10\n' | (cd "$W" && "$ADSIEM" init >/dev/null 2>&1)
grep -q "name: '007'" "$W/inventory.yml"; check "numeric name quoted" 0 $?

# runtime native: no docker at all. scale -> installer CLI from ADSIEM_PYTHON; single -> sudo install.sh
cat > "$T/bin/sudo" <<STUB
#!/usr/bin/env bash
echo "sudo \$*" >> "$T/calls"
STUB
cat > "$T/py" <<STUB
#!/usr/bin/env bash
echo "py \$*" >> "$T/calls"
STUB
chmod +x "$T/bin/sudo" "$T/py"
export ADSIEM_PYTHON="$T/py"
unset ADSIEM_VERSION
CLI="py -m adsiem_installer.cli"
INV="--inventory $W/inventory.yml --vault $W/vault"
printf "topology: scale\nruntime: native\nnodes: []\n" > "$W/inventory.yml"
rc=$(run "$ADSIEM" install); check "native scale install rc" 0 "$rc"
check "native scale install argv" "$CLI install $INV" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" install --with-9router --workers 3); check "native install flags rc" 0 "$rc"
check "native install flags argv" "$CLI install $INV --with-9router --workers 3" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" install --bundle b0); check "native refuses bundle" 2 "$rc"
check "native refuses bundle no call" "" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" install --workers x); check "native bad workers" 2 "$rc"
rc=$(run "$ADSIEM" upgrade); check "native upgrade rc" 0 "$rc"
check "native upgrade argv" "$CLI upgrade $INV" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" upgrade bundle); check "native upgrade refuses bundle" 2 "$rc"
rc=$(run "$ADSIEM" status); check "native status argv" "$CLI status $INV" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node app3 192.0.2.30 --ssh-port 2222); check "native add-node rc" 0 "$rc"
check "native add-node argv" "$CLI add-node $INV app3 192.0.2.30 --ssh-port 2222" "$(cat "$T/calls")"
rc=$(run "$ADSIEM" add-node app3 192.0.2.30 --bundle b1); check "native add-node refuses bundle" 2 "$rc"
printf "topology: single\nruntime: native\nnodes:\n  - name: 'n1'\n    address: '192.0.2.10'\n" > "$W/inventory.yml"
rc=$(run "$ADSIEM" install --with-9router); check "native single rc" 0 "$rc"
check "native single argv" "sudo bash $ROOT/installer/native/install.sh --roles data,app --server-name 192.0.2.10 --with-9router" "$(cat "$T/calls")"
printf "topology: single\nruntime: podman\nnodes: []\n" > "$W/inventory.yml"
rc=$(run "$ADSIEM" status); check "unknown runtime" 2 "$rc"
rm -f "$W/inventory.yml"
printf 'scale\n\ndb1\n192.0.2.10\ndata\ny\napp1\n192.0.2.11\napp\nn\nnative\n' | (cd "$W" && "$ADSIEM" init >"$T/out" 2>&1); rc=$?
check "native init rc" 0 "$rc"
grep -qx "runtime: native" "$W/inventory.yml"; check "native init runtime" 0 $?
check "native init argv" "$CLI init-vault $INV" "$(tail -1 "$T/calls")"
rm -f "$W/inventory.yml"
printf 'single\n\nn1\n192.0.2.10\nnative\n' | (cd "$W" && "$ADSIEM" init >"$T/out" 2>&1); rc=$?
check "native single init rc" 0 "$rc"
grep -q "./adsiem install" "$T/out"; check "native single init hint" 0 $?
exit $fail
