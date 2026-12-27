# Userspace transport for the CLI client

For a trusted process in the same container as userspace tailscaled, add this optional object to a trusted client configuration with `ca` and `brokers`.

```json
{"userspace":{"cli":"/usr/bin/tailscale","socket":"/run/tailscale/tailscaled.sock","tag":"tag:example-worker"}}
```

The supervisor verifies the executable, socket, source node ID, approved destination pairs, policy and CA before launch. Keep the private LocalAPI socket and state out of other containers. Do not run arbitrary workloads in the network container. For each connection the client checks Running, online, exactly the configured tag, no active exit node, exit advertisement or primary routes. This snapshot cannot exclude concurrent identity changes, other node identities, other OS routes, or concurrent dispatch. Keep a separate admission barrier in effect and verify policy on both ends.

A fresh [Tailscale nc](https://tailscale.com/docs/reference/tailscale-cli) child uses a private socket pair. The client validates TLS 1.3 against the original IP, probes the group primary with the selected App and mapping and never retries a dispatched operation. No shared listener, host proxy, or direct fallback. A Unix client socket cannot be combined with userspace mode. Supply the CLI and absolute LocalAPI socket in administrator-managed configuration. Do not grant users control over the config or executable. A failed identity check or an unavailable primary prevents sending the operation.

Run `python3 -IBS tests/userspace.py /absolute/path/to/gh-broker /absolute/scratch` on Linux using the release build with Python 3, git and OpenSSL. The test substitutes a local CLI and performs TLS over a socket pair. It never contacts a real network.

## Whole-group transport check

After a locked lab build, run the focused integration scenario from the repository root.

```sh
cargo build --locked --features lab --target-dir target/lab
python3 -IBS tests/rust_lab.py target/lab/debug/gh-broker "$scratch" --group-only
```

Use a private short scratch path for Unix sockets. This runs the stdin launcher and worker wrapper with mock SDK, GitHub and Lease endpoints and a loopback-only CLI double. It tests both aliases on one group before and after failover, fencing on Lease errors, and refusing to return output without proof of revocation. Only cleanup may retry. It does not exercise a live identity, route or relay. The Broker checks membership of the configured tag. Enforce exclusivity at node enrollment, account review and the client, and verify the sole node on both peers before any operation.

## Per-task split-container transport

The deployment may run the regular client next to the Git checkout with a private
Unix socket, and the userspace client in a separate trusted network container.
The controller must own both exec streams, pin both binaries, verify the job
identity and lifetime, and relay only a single bounded Broker frame per invocation.
Never expose the Tailscale control socket to the checkout or start a shared TCP
listener. The controller can see repository data and must not persist frames.

Run `gh-broker forward` in the network container with its own trusted
`GH_BROKER_CONFIG` (userspace + TLS), `GH_BROKER_APP` and comma-separated
`GH_BROKER_COMMANDS` set by the controller. Supply one request on stdin and
close the writer. The forwarder checks the exact alias, mapping, operation
and input shape. It uses the regular group probes and sends one operation,
returning one framed reply. No checkout command runs in the network container.
Never retry an unknown result. The Broker independently enforces the installation,
command policy and verification mode, including any write restrictions.

Ensure each task uses its own protected directory and socket. Same-UID workers
must be mutually trusted. An assigned alias does not make a same-UID process a
separate security principal. Use separate identities for different trust domains.
