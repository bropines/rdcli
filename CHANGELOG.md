# Changelog

All notable changes to rdcli. Versions follow [semantic versioning]; while
they are 0.x, a minor version may change the Go API of `pkg/`.

[semantic versioning]: https://semver.org

## 0.1.1 - 2026-12-04

### Command line

- Mixed fleets: `rdcli shell -t ... --windows CMD --posix CMD` runs a
  different command on Windows and on Linux/macOS devices, each instead of
  `-c`. `--script FILE` (also for one device), `--script-windows FILE` and
  `--script-posix FILE` read the command from a file.
- `--out-dir DIR`: each device's whole output in `DIR/<device>.txt`, the
  report in `DIR/summary.ndjson`; only the summary is printed.
  `--max-output` sets the output kept per device.

### Fixed

- Windows devices: a command with `exit` (`exit 5`, a script ending in
  `exit`) ended rdcli's PowerShell, so the command seemed to hang until the
  time limit. It now ends only the command, with its exit code; variables
  set before it stay in a shell session (rdcli mcp `shell_exec`).

## 0.1.0 - 2026-12-04

The first tagged release.

### Command line

- `rdcli shell`: an interactive remote shell, or one command with `-c`
  (with its exit code, Windows devices included, through PowerShell).
- `rdcli forward`: port forwarding, multiplexed on RustDesk 1.5+; works as an
  ssh `ProxyCommand`.
- `rdcli ls` and `rdcli cp`: file listing and transfer, recursive, resumable.
- `rdcli screenshot`: a PNG taken by the device (RustDesk 1.5.3 tried).
- Many devices at once: `shell -c`, `ls`, `cp` and `screenshot` take `-t`
  selectors (`tag:office os:windows`, `alias:kassa-*`, `online`, ...) or
  `-T` files, with `--parallel`, `--canary`, `--stop-on-fail`,
  `--skip-offline`, `--json` (NDJSON), `--group-output` and exit codes that
  say whether a command failed (1) or a device was not reached (3).
  `rdcli online` shows which devices are up.
- `--retry N` tries devices that were not reached (offline, a timeout or a
  network failure while connecting) again in rounds, `--retry-delay` apart;
  a command that ran is never repeated. `--rerun report.ndjson` runs only
  on the devices an earlier `--json` report left undone.
- `screenshot -t SEL -o DIR` saves `DIR/<device>.png` for each device.
- Servers: `rdcli server import` (from an installed RustDesk or a config
  string), `server add`; `rdcli login` for the API server and its address
  books. Passwords come from `RDCLI_PASSWORD`, `--password-stdin`, a
  remembered hash or the address book.

### MCP server

- `rdcli mcp`: a Model Context Protocol server on stdio for AI agents. Nothing
  is allowed until `--allow DEVICE[=exec,write,forward,screen]` names it;
  devices may read by default.
- Tools: `devices`, `device_info`, `list_dir`, `read_file`; with `exec`
  persistent shell sessions (`shell_open`, `shell_exec`, `shell_read`,
  `shell_send`, `shell_list`, `shell_close`) and `exec`; with `write`
  `write_file`, `mkdir`, `upload`; `download` with `--local-root`; with
  `forward` `forward_open`, `forward_list`, `forward_close`.
- New capability `screen` and tool `screenshot`, which returns the PNG as
  image content. It is not part of plain read access: the person at the
  device sees the connection.

### Go library (`pkg/`)

- `rdclient`: `Client` (resolve, dial, terminals, files, online queries,
  screenshots), `NewTarget`, `Classify` and the statuses, `SessionCapabilities`.
- `rdclient.Unreached(err)`: the device was never reached (offline, timeout,
  network), so nothing ran and a retry is safe.
- `rdclient.Client.HTTP` and `BookSet.HTTP`: the `*http.Client` for the API
  server (address books and their passwords), for a panel that the
  environment's proxy cannot reach (a VPN or Tailscale address).
- `rdclient.Pool`: one terminal and one file session per device, kept between
  operations and renewed when they end.
  - `Pool.MaxSessions` bounds the sessions kept open; the least recently
    used idle ones of other devices are closed first, busy ones never.
  - `Pool.Stats()` reports per device: sessions open, busy count, last use,
    logins, last error.
  - `Pool.Evict(target)` closes a device's sessions so that the next
    operation logs in afresh.
- `fleet`: runs a job on many devices (parallel, canaries, stop on a share
  of failures, a process-wide `Limiter`); `Options.Retry` and `RetryDelay`
  retry unreached devices, `Result.Retry` and `Result.Attempts` report it.
- `caps`: what a device can do, with reason codes for each "no".
- `selector`: the `-t` selector language.
- `config` (a config store safe across processes), `api` (API server and
  address book cache), `term`, `files`, `forward`, and `testpeer` (a fake
  hbbs, hbbr and device for tests).
