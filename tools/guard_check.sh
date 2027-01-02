#!/usr/bin/env bash
# The security check against a real SSH server: starts one on this computer (its own port,
# keys and settings) and has Rattib check it as root, as a user whose sudo asks for
# nothing, as one whose sudo wants a password, and as one without sudo. Each time it also
# stops a check halfway and breaks the connection under another. Nothing of it may be left
# on the server afterwards, in any folder or still running.
#
# Linux; needs sudo and openssh-server. It adds three users and a sudoers file for the time
# it runs, so use it on a CI runner or a machine that is not yours to keep.
#
#   bash tools/guard_check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

port=2299
pass="a pass word 1"
etc=/etc/rattib-guard-check
for u in rattib-free rattib-asks rattib-none; do
  ! id "$u" >/dev/null 2>&1 || { echo "there is a user $u already, and this would remove it" >&2; exit 1; }
done
work=$(mktemp -d)
cleanup() {
  [ ! -f "$work/pid" ] || sudo kill "$(sudo cat "$work/pid")" || true
  for u in rattib-free rattib-asks rattib-none; do sudo userdel -r "$u" 2>/dev/null || true; done
  sudo rm -rf /etc/sudoers.d/rattib-guard-check "$etc"
  rm -rf "$work"
}
trap cleanup EXIT

# (built once: cargo would build everything again for each check)
tests=$(cargo test --release --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("executable") and m["target"]["name"] == "rattib" and m["profile"]["test"]:
        print(m["executable"])')
[ -x "$tests" ]

ssh-keygen -q -t ed25519 -N '' -f "$work/key"
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
sudo mkdir -p "$etc" /run/sshd
sudo cp "$work/key.pub" "$etc/keys"
# (two different shells, since each command goes through the one of the user)
sudo useradd -m -s /bin/sh rattib-free
sudo useradd -m -s /bin/bash rattib-asks
sudo useradd -m -s /bin/bash rattib-none
for u in rattib-free rattib-asks rattib-none; do echo "$u:$pass" | sudo chpasswd; done
printf 'rattib-free ALL=(ALL) NOPASSWD: ALL\nrattib-asks ALL=(ALL) ALL\n' | sudo tee /etc/sudoers.d/rattib-guard-check >/dev/null
sudo chmod 440 /etc/sudoers.d/rattib-guard-check
cat >"$work/conf" <<CONF
Port $port
ListenAddress 127.0.0.1
HostKey $work/host
PidFile $work/pid
AuthorizedKeysFile $etc/keys
PermitRootLogin yes
UsePAM yes
StrictModes no
Subsystem sftp internal-sftp
CONF
sudo "$(command -v sshd || echo /usr/sbin/sshd)" -f "$work/conf" -E "$work/log"

# user, whether it should end up with root's rights (1) or not (0), and the files too (1)
check() {
  echo "::group::as $1"
  RATTIB_GUARD_SSH=$1@127.0.0.1:$port RATTIB_GUARD_KEY=$work/key RATTIB_GUARD_PASSWORD=$pass RATTIB_GUARD_ROOT=$2 RATTIB_GUARD_DEEP=$3 \
    "$tests" guard_live --ignored --nocapture --test-threads=1 | tee /dev/stderr | grep "3 passed" >/dev/null
  echo "::endgroup::"
}
check root 1 1
check rattib-free 1 0
check rattib-asks 1 0
check rattib-none 0 0
echo "The security check works, and leaves nothing behind."
