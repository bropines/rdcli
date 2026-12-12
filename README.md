# rdcli

A console RustDesk client in Go: a remote shell, port forwarding and file
copy over the RustDesk protocol, through your own RustDesk server (hbbs/hbbr,
RD Panel). One static binary for Linux, macOS and Windows; no GUI, no
RustDesk install needed on your side.

```sh
rdcli shell 123456789                     # a shell on the device (~. disconnects)
rdcli forward 123456789 -L 2222:22        # localhost:2222 -> port 22 of the device
ssh -o ProxyCommand="rdcli pipe 123456789 %h:%p" user@localhost
rdcli cp -r ./site 123456789:/srv/        # copy files both ways
```

The device runs the ordinary RustDesk client (1.4.1+ for the terminal, 1.5+
for multiplexed forwarding). Nothing is installed or changed on it; it decides
who gets in with its password, 2FA, or a click on "Accept", exactly as for the
desktop client.

## Install

Download a binary from the [releases](https://github.com/bropines/rdcli/releases)
(the `nightly` pre-release is the latest build of `main`; every CI run also
keeps its archives as an artifact), or build it (Go 1.27+):

```sh
go install github.com/bropines/rdcli/cmd/rdcli@latest
```

## Set up a server

If a RustDesk client on this machine is already configured for your server,
take its settings:

```sh
rdcli server import            # reads RustDesk2.toml: ID server, relay, key, API server
```

Or from the config string RustDesk exports (Settings > Network > ID/Relay
server, the copy button):

```sh
rdcli server import home --config '0nI9cnQtF3Vz...'
```

Otherwise:

```sh
rdcli server add home --id-server rd.example.com --key 'OeVuKk5...=' --api https://panel.example.com
```

- `--id-server`: hbbs as `host[:21116]` (TCP), or `wss://host/ws/id` behind a
  reverse proxy.
- `--relay`: hbbr as `host[:21117]` or a `wss://` URL. Default: the relay hbbs
  announces (TCP), or `/ws/relay` next to a WebSocket ID server.
- `--key`: the server's public key (`id_ed25519.pub`). **Required**: rdcli
  verifies the device's identity with it and refuses to connect without it.
- `--api`: the API server (RD Panel), for `rdcli login` and the address book.

Profiles live in `~/.config/rdcli/config.json` (Windows:
`%APPDATA%\rdcli\config.json`; `RDCLI_CONFIG` overrides), mode 0600. Every
connection flag can also be given per command (`--server`, `--id-server`,
`--relay`, `--key`, `--token`) or by environment (`RDCLI_ID_SERVER`,
`RDCLI_RELAY`, `RDCLI_KEY`, `RDCLI_TOKEN`).

## Sign in to the API server

Servers that run hbbs with `MUST_LOGIN=Y` let only signed-in clients connect.
Signing in also gives rdcli your address book:

```sh
rdcli login                    # asks for user, password and, if enabled, the 2FA code
rdcli peers                    # devices in your address books
rdcli peers office             # filter
rdcli logout
```

## Remote shell

```sh
rdcli shell 123456789
rdcli shell office-pc          # an alias from the config
rdcli shell 123456789 -c 'uptime'          # run one command, then exit
rdcli shell 123456789 --script deploy.sh   # the same with a script file
echo 'df -h; exit' | rdcli shell 123456789 # non-interactive
```

- `-c` prints only the command's output and exits with its status (macOS,
  Linux and other POSIX shells: the command travels base64-encoded, so plugins
  of the remote line editor cannot rewrite it). On Windows devices, or with
  `--raw`, the command is typed as is and the output includes prompts and echo.

- The device runs the user's shell (PowerShell/cmd on Windows). The terminal
  size follows yours; Ctrl+C and full-screen programs work.
- Escapes at the start of a line, as in ssh: `~.` disconnects, `~~` types a
  `~`, `~?` lists them (`-e none` turns them off).
- `--persistent` keeps the shell running when you disconnect; reattach with
  `rdcli shell <id> --service <id printed on exit>`.
- `--os-user Administrator` (Windows devices): run the shell under the
  device's own account by proving an administrator account of that device.
- The exit code of the remote shell is rdcli's exit code. Windows devices
  report 0 whatever the shell exited with: RustDesk runs the shell under a
  helper process and reports the helper's code.

The device needs the terminal permission (RustDesk: Settings > Security >
Permissions > "Enable terminal").

## Port forwarding

```sh
rdcli forward 123456789 -L 2222:22                       # localhost:2222 -> device:22
rdcli forward 123456789 -L 8080:10.0.0.5:80 -L 13389:localhost:3389
rdcli forward 123456789 -L 0.0.0.0:8080:intranet:80      # listen on all interfaces
```

`-L [bind_address:]port:host:hostport`, where `host` is resolved **on the
device** (`localhost` is the device itself). Each `-L` is one mapping; a
mapping only reaches the one target it was logged in for.

`rdcli pipe` connects stdin/stdout to one target, for tools that take a proxy
command:

```sh
ssh -o ProxyCommand="rdcli pipe 123456789 %h:%p" user@localhost
# ~/.ssh/config
Host office
    HostName localhost
    User me
    ProxyCommand rdcli pipe 123456789 %h:%p
```

RustDesk's protocol has no half-close: when stdin ends, the target is not
told. `rdcli pipe` keeps printing what comes back until the target closes the
connection (`printf 'GET / HTTP/1.0\r\n\r\n' | rdcli pipe ...` works), so a
target that waits for end of input keeps it running until Ctrl+C. Forwarded
sockets give up after 10 seconds of silence instead.

Two modes, picked automatically:

- **Multiplexed** (RustDesk 1.5+ devices): one login, one encrypted link; every
  local connection is a channel on it, with per-channel flow control.
- **Legacy** (older devices): one login per local connection, and — this is how
  RustDesk itself forwards for such devices — **the data is not encrypted after
  the login** between you and the device (the relay sees it in the clear).
  rdcli warns when a mapping runs in this mode. Tunnel only protocols that
  encrypt themselves (SSH, RDP with TLS, HTTPS) through such devices, or use
  `--mux` to refuse it. This mode needs a TCP relay (hbbr pipes raw bytes only
  between TCP legs); through a WebSocket relay rdcli refuses it.

The device needs the tunnel permission ("Enable TCP tunneling").

## Files

```sh
rdcli ls 123456789:              # the remote home directory
rdcli ls 123456789:/var/log
rdcli cp report.pdf 123456789:Desktop/
rdcli cp 123456789:/etc/hosts .
rdcli cp -r 123456789:projects/site ./backup
```

Remote paths use the device's own syntax (`C:\Users\me` on Windows); a
relative path starts at the remote user's home. The device needs the file
transfer permission.

## Screenshots

```sh
rdcli screenshot 123456789                 # 123456789-<time>.png
rdcli screenshot office-pc -o screen.png --display 1
rdcli screenshot -t 'tag:kiosk' -o shots        # shots/<device>.png for each
```

The device takes the picture itself and sends a lossless PNG (RustDesk
1.5.3 was tried; older versions may not answer, and rdcli gives up after 15
seconds). rdcli opens a remote desktop session for about a second, with no
audio, clipboard or input. **The person at the device sees that connection**
(RustDesk shows that a remote session is connected), so tell people before
taking screenshots of their screens. With
`-t` the pictures go into a folder as `<device>.png`, with the usual report
of the devices below.

## Many devices at once

`shell -c`, `ls`, `cp`, `screenshot` and `inventory` run on several devices when `-t` (a selector) or
`-T` (a file of IDs and aliases) picks them; `rdcli online` shows which are
up.

```sh
rdcli online                                    # every known device: online or not
rdcli inventory                                 # OS, hostname, uptime, CPU, memory, disk free
rdcli inventory -t 'tag:office' --skip-offline --json > inventory.ndjson
rdcli shell -t office-pc -t 987654321 -c 'uptime'
rdcli shell -t 'tag:office os:windows' -c 'ipconfig' --skip-offline
rdcli shell -T kiosks.txt -c 'df -h /' --parallel 20 --group-output
rdcli shell -t 'tag:kiosk' -c 'apt-get -y upgrade' --canary 2 --stop-on-fail 10%
rdcli shell -t 'tag:office' --windows 'Get-HotFix | Select -Last 3' --posix 'uptime'
rdcli shell -t all --script-windows check.ps1 --script-posix check.sh --out-dir ./report
rdcli ls -t 'tag:office' :Desktop
rdcli cp -t 'tag:kiosk' ./config.toml :/etc/kiosk/    # to each device
rdcli cp -t 'tag:kiosk' :/var/log/kiosk.log ./logs    # into ./logs/<device>/
rdcli shell -t 'tag:office' -c 'gpupdate /force' --json --retry 3 > run.ndjson
rdcli shell --rerun run.ndjson -c 'gpupdate /force'   # only those left undone
```

- Selectors: IDs and aliases, `alias:kassa-*`, `os:windows`, `tag:a,b`
  (comma: any), `host:` `user:` `book:` `q:`, `online`/`offline`, `all`, a
  leading `-` to negate; space-separated terms must all match. Tags, host
  names and platforms come from the address books (after `rdcli login`).
  `rdcli help select` has the details.
- Each line is prefixed with `[device]`, and a summary table goes to stderr.
  `--json` prints one JSON object per device instead (`device`, `alias`,
  `status`, `exit_code`, `output`, `error`, `duration_s`, and `attempts`
  after a retry); `--group-output`
  prints identical output once, with the devices that gave it.
- `--parallel 8` devices at a time; `--timeout` per device (default 60s for
  commands); `--connect-timeout 15s` to reach and log in to one device.
- `--canary N` runs on the first N devices first and goes on only if they all
  succeeded; `--stop-on-fail 20%` starts no more devices once that share has
  failed.
- A mixed fleet: `--windows CMD` runs on Windows devices (in PowerShell) and
  `--posix CMD` on Linux and macOS, each instead of `-c`; `--script FILE`,
  `--script-windows FILE` and `--script-posix FILE` read the command from a
  file (several lines; Windows line ends are fine). A device without a
  command for its system is reported `unsupported`; pick devices with
  `-t os:windows` to leave the others out.
- `--out-dir DIR` writes each device's whole output to `DIR/<device>.txt` and
  the report to `DIR/summary.ndjson` (which `--rerun` takes); only the summary
  is printed. `--max-output` bounds what is kept per device (256K, or 16M
  with `--out-dir`).
- `--retry N` tries devices that were not reached (offline, a timeout or a
  network failure while connecting) again, up to N times, in rounds after
  the others, `--retry-delay 10s` apart; a command that ran is never
  repeated. `--rerun run.ndjson` takes an earlier `--json` report and runs
  only on the devices it left undone (`not_started`, `offline`, `timeout`,
  `connect_error`, `cancelled`).
- Statuses: `ok`, `exit_nonzero`, `offline`, `auth_failed`, `denied`,
  `declined` (the person at the device refused), `approval_required` (the
  device has no permanent password: rdcli does not wait for a person here),
  `timeout`, `connect_error`, `unsupported` (an Android device has no
  terminal, or the permission is off: a status, not a crash), `cancelled`,
  `not_started`, `error`.
- The password is `RDCLI_PASSWORD`, a remembered hash or the address book, per
  device; rdcli never asks for one interactively here. On the remote side of
  `cp` and `ls`, `:path` is on every device; a relative path starts at the
  remote home.

## MCP server for AI agents

`rdcli mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdio: an AI agent (Claude Code, Claude Desktop, any MCP client)
lists devices, reads files, and, where you allow it, runs commands, writes
files and forwards ports. Nothing is allowed until you name the devices:

```sh
rdcli mcp --allow office                        # office: read only
rdcli mcp --allow office=exec,write --allow 123456789
rdcli mcp --allow kiosk=screen                  # may also take screenshots
rdcli mcp --allow '*'                           # every device, read only
```

`--allow DEVICE[=CAP,...]` takes an ID, an alias from the config, or `*`;
several devices fit in one option separated by `;`. Every allowed device may
**read** (list folders, read files, device info). On top of that:

| capability | tools |
|---|---|
| `exec` | `shell_open`, `shell_exec`, `shell_read`, `shell_send`, `shell_list`, `shell_close`: shell sessions; `exec`: one command in a fresh shell |
| `write` | `write_file`, `mkdir` (and `upload`, see `--local-root`) |
| `forward` | `forward_open`, `forward_list`, `forward_close` |
| `screen` | `screenshot`: a PNG of the device's screen (the person at the device sees a connection for about a second) |
| `all` | all of them |

Always there: `servers`, `devices`, `device_info`, `list_dir`, `read_file`.
Tools of a capability that no device has are not offered at all; a call on a
device without the capability is refused with the `--allow` that would permit
it.

### Shell sessions

`shell_open` starts a shell on the device and keeps it, as an ssh session
would: each `shell_exec` runs in that same shell and gets its output and exit
code, and the working folder, variables and activated environments carry over
to the next command. The shell is the device's own: zsh, bash or sh on macOS
and Linux, PowerShell on Windows.

- A command that runs past its time limit is not killed: the call returns
  with `running: true` and the output so far; `shell_read` waits for the rest
  and the exit code, `shell_send` with `"\u0003"` (Ctrl+C) interrupts it.
  While it runs, the shell takes no other command.
- On macOS and Linux a command's stdin is empty. An interactive program (a
  REPL, a prompt) is started with `shell_send` (the keys as typed, `"\n"`
  for Enter) and answered the same way; `shell_send` and `shell_read` then
  return what the terminal shows.
- `shell_list` shows the open sessions, `shell_close` ends one. At most
  `--max-shells 8` are open on one device; one unused for `--shell-idle 30m` is
  closed.
- `exec` is for a single command: it opens a shell, runs the command, and
  closes the shell (on Windows also in PowerShell, with the exit code).

Sessions with a device are kept between calls (one terminal session for all
its shells and `exec` calls, one file session; each closed after `--idle 5m`
unused, the terminal one only once no shell is open), so later calls on a
device do not log in again. Relative paths in the file tools are taken from
the home folder of the device's user.

### Claude Code

```sh
claude mcp add rdcli -- rdcli mcp --allow office=exec --allow 123456789
claude mcp add --scope user rdcli -- rdcli mcp --allow office   # for all your projects
```

Arguments after `--` go to rdcli. Check with `claude mcp list`, or `/mcp`
inside Claude Code.

### Claude Desktop

Settings > Developer > Edit Config opens `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "rdcli": {
      "command": "C:\\Tools\\rdcli.exe",
      "args": ["mcp", "--allow", "office=exec", "--allow", "123456789"]
    }
  }
}
```

Use the full path of the binary (`/usr/local/bin/rdcli` on macOS/Linux) and
restart Claude Desktop. rdcli's log (every tool call: tool, device, path or
command) goes to stderr, which Claude Desktop keeps in its MCP logs.

### Passwords and safety

- **The agent never sees or sends a password.** No tool takes one and none
  returns one; rdcli asks for nothing (it has no terminal). It logs in with a
  password remembered earlier (`rdcli ls office: --remember` once, by you),
  the address book, or `RDCLI_PASSWORD` in the server's environment
  (`claude mcp add --env RDCLI_PASSWORD=... rdcli -- ...`; it then serves every device, and
  the client's config file holds it in the clear). `--approval` makes every
  login wait for a click at the device.
- **Everything read from a device is data**: command output, file contents
  and names come from the device and may try to instruct the agent. Escape
  sequences and control characters are removed before the agent sees them.
- **Limits** (flags): `--max-output 256K` per command (the start and the end
  are kept), `--exec-timeout 60s` (a call may ask for up to
  `--max-exec-timeout 10m`), `--max-read 1M` per `read_file`, `--max-write 10M`
  per `write_file`, `--max-forwards 8` per device.
- `write_file` refuses to replace an existing file unless the call sets
  `overwrite`.
- **Forwards** listen on 127.0.0.1 only and need multiplexed forwarding
  (RustDesk 1.5+); the unencrypted legacy mode is refused unless
  `--allow-legacy-forward`.
- **Local files**: `download` and `upload` exist only with
  `--local-root DIR`, and only reach files inside that folder (links out of it
  are refused); `--max-transfer 1G` bounds one copy.

## Passwords

rdcli looks for the device password in this order:

1. `--password-stdin` (first line of stdin; not for `shell` and `pipe`) or
   `RDCLI_PASSWORD`;
2. a password remembered with `--remember` (stored as the device's salted hash,
   `SHA256(password + salt)`, like the RustDesk client: it is not the password,
   but it logs in to that device, so treat the config file as a secret;
   `rdcli forget <id>` drops it);
3. the address book entry, when you are signed in (its saved password hash or
   shared password);
4. otherwise it asks on the terminal (also when stdin is a pipe).

`--approval` sends no password at all and waits up to two minutes for the
person at the device to click "Accept". Devices set to accept by click only
always work this way.

## Security notes

- The device's identity is verified end to end: hbbs signs the device's
  long-term key with the server key you configured, and the device signs its
  session key with that long-term key. A relay or a fake hbbs cannot read or
  change a session (except legacy forwarding, above).
- Key exchange version 1 (separate keys per direction, bound to the handshake)
  is used when the device and hbbs offer it; version 0 otherwise.
- The access token goes only to the server of the profile it came from (not to
  an ID server named with `--id-server`, unless `--token` is given), never to
  the relay, and never over an unencrypted `ws://` link.
- With TCP to hbbs, rdcli runs hbbs' key exchange and never sends the access
  token over an unencrypted connection.
- The access token from `rdcli login` and remembered hashes are stored in the
  config file (0600).

## Exit codes

`0` success; the remote shell's exit code for `shell`; `1` error; `2` bad
command line; `130` interrupted. Over several devices (`-t`, `-T`): `0` all
succeeded, `1` a command failed somewhere, `3` a device could not be reached
or could not do it.

## As a Go library

The packages under `pkg/` are rdcli's own building blocks and can be used by
other programs (rdmcp uses them to manage a fleet):

- `pkg/rdclient`: connecting to devices. `Client.Resolve` turns an ID or
  alias into a target; `Client.Dial`, `Terminals`, `Files` connect with a
  chain of secret sources (a fixed password, hashes remembered in the
  config, the address book); `Client.Online` asks the ID servers which
  devices are up (in batches of 5000); `Classify` maps errors to statuses;
  `NewTarget` builds a target from a server profile without a config.
  `Client.HTTP` sets the `*http.Client` for the API server (by default
  the proxy comes from the environment).
  `Screenshot` returns a PNG taken by the device.
  `Unreached` tells a failure before the device was reached (safe to
  retry) from one after.
  `Pool` keeps one terminal and one file session per device between
  operations (rdcli mcp runs on it); `MaxSessions` bounds the sessions kept
  open (the least recently used idle ones are closed first), `Stats`
  reports them per device (open, busy, logins, last error) and `Evict`
  drops a device's sessions.
- `pkg/fleet`: runs a job on many devices: parallel, canaries, stop after
  a share failed, a process-wide limit, retries of devices that were not
  reached (`Options.Retry`), results in order (rdcli -t runs on it).
- `pkg/caps`: what a device can do (terminal, files, forwarding, screen,
  screenshots),
  from what it announced at login or guessed from inventory data, with a
  reason code for each "no" (`android`, `ios`, `permission-off`,
  `conpty-unsupported`, `wayland-login`, `headless-linux`, ...).
- `pkg/selector`: the `-t` selector language, with room for a program's own
  keys.
- `pkg/config`: the config file, safe to update from several processes;
  `pkg/api`: the RustDesk API server and an address book cache.
- `pkg/term`, `pkg/files`, `pkg/forward`: terminals and commands, file
  transfer, port forwarding over a connection.
- `pkg/testpeer`: a fake hbbs, hbbr and device in one process, for tests.

Versions are tagged (`go get github.com/bropines/rdcli@v0.1.1`); while they
are 0.x the API may still change between minor versions, and
[CHANGELOG.md](CHANGELOG.md) says what changed.

## Development

```sh
go test ./...                       # unit tests and end-to-end tests against an in-process
                                    # fake hbbs/hbbr/device (pkg/testpeer)
go build ./cmd/rdcli
```

The protocol definitions in `proto/` are shared with rdweb (written for these
projects, byte-compatible with RustDesk); regenerate with
`go run github.com/bufbuild/buf/cmd/buf@v1.59.0 generate`.

## License

AGPL-3.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

For commercial, proprietary, or closed-source SaaS licensing, please contact
bropines@gmail.com.

RustDesk is a trademark of its respective owners (Purslane Ltd.). rdcli is an
independent client that speaks the RustDesk network protocol; it is not
affiliated with or endorsed by RustDesk or Purslane Ltd. No RustDesk source
code is included.
