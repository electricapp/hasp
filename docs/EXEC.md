# `hasp exec`

Runs any command in a sandboxed environment where secrets are capabilities —
mediated by per-secret localhost proxies with declarative domain allowlists.
The child process gets zero direct network access and zero secrets in its
environment.

```bash
# Publish with a proxy-mediated NPM_TOKEN
export NPM_TOKEN=npm_abc123
hasp exec --manifest .hasp/publish.yml -- ./scripts/publish.sh

# No manifest: zero secrets, zero network, read-only filesystem
hasp exec -- make check
```

The sandbox needs Linux and root, either directly or through passwordless
`sudo` (as on GitHub-hosted runners). `--allow-unsandboxed` lets the command run
without the parts that are missing; use it only for development.

## Step manifest

A step manifest (YAML) declares per-step secret grants, network allowlist,
and writable directories:

```yaml
# .hasp/publish.yml
secrets:
  NPM_TOKEN:
    domains: [registry.npmjs.org]
    inject: header              # header | basic | none
    header_prefix: "Bearer "    # default

network:
  allow: [nodejs.org]           # reachable without a credential

filesystem:
  writable: [./dist, /tmp]      # must exist before the step starts
```

`inject` says how the secret goes into the `Authorization` header:

- `header` sends `header_prefix` followed by the secret.
- `basic` sends the secret base64-encoded, so it has to be a `user:password`
  pair.
- `none` adds nothing. The secret is only removed from the environment.

With `header` and `basic`, the proxy replaces any `Authorization` header the
command sends. Without a credential to add, the command's own is passed on.

## Reaching the network

The command can only connect to the proxies. Each allowed domain has its own
`http://127.0.0.1:<port>` address, announced in environment variables:

| Variable                         | Points to                                        |
| -------------------------------- | ------------------------------------------------ |
| `HASP_PROXY_<SECRET>`            | the first domain of that secret                  |
| `HASP_PROXY_<SECRET>_<DOMAIN>`   | each domain of that secret                       |
| `HASP_PROXY_<DOMAIN>`            | a `network.allow` domain that no secret covers   |

`<DOMAIN>` is in upper case with `.` and `-` turned into `_`. For the manifest
above: `HASP_PROXY_NPM_TOKEN`, `HASP_PROXY_NPM_TOKEN_REGISTRY_NPMJS_ORG` and
`HASP_PROXY_NODEJS_ORG`.

Give the address to the tool as its **base URL**, in place of
`https://<domain>`. The proxy knows the domain from the port, adds the
credential and forwards the request over HTTPS:

```sh
curl "$HASP_PROXY_NPM_TOKEN/some-package"
```

Many tools insist on a login of their own, or on a place to write. This is
`scripts/publish.sh` for npm; the token it passes is a placeholder that the proxy
replaces:

```sh
#!/bin/sh
npm publish --cache /tmp/npm-cache \
  --registry "$HASP_PROXY_NPM_TOKEN" \
  "--${HASP_PROXY_NPM_TOKEN#http:}/:_authToken=placeholder"
```

What does not work:

- `http_proxy` / `https_proxy`. The proxies are not general HTTP proxies, and an
  HTTPS tunnel would leave no way to add the credential.
- Chunked uploads (`Transfer-Encoding`), answered with 411; request bodies over
  64 MiB, answered with 413; responses over 512 MiB, which are cut off.
- Following a redirect or a link to `https://…`, even to an allowed domain.
- Unix sockets, such as Docker's (blocked on kernel 6.7 and later; hasp prints a
  warning on older ones), and `ping`.

## Files

The filesystem is read-only except for the writable directories and `/dev/null`,
`/dev/zero`, `/dev/full` and `/dev/tty`. That includes the home directory and
`/tmp`, so tools that need a cache or temporary files need a writable directory
and an option that points to it. Python's `multiprocessing` needs `/dev/shm`.

On kernels before 6.2, Landlock can't stop a file outside the writable
directories from being emptied (truncated). hasp prints a warning there.

## Exit status and signals

hasp exits with the command's exit code, or 128 plus the signal number if a
signal killed it. hasp itself uses 2 when it can't start the command.

SIGINT, SIGTERM and SIGHUP sent to hasp are passed on to the command, and hasp
waits for it to finish. Whatever the command leaves running in the background is
killed when it ends. If hasp itself is killed, the command and the proxies are
killed with it.

## How it works

1. The manifest is parsed and validated.
2. All allowed domains are resolved. DNS is not used again after this.
3. Secrets are taken out of the environment.
4. One forward proxy is started per secret, plus one without a credential for the
   remaining `network.allow` domains. Each is in a cgroup whose BPF filter only
   lets it reach its own domains' addresses. The secret is handed over through a
   pipe.
5. A cgroup is prepared for the step that only lets it reach the proxies' ports.
6. hasp starts itself again as a shim, moves it into that cgroup and then lets it
   go. The shim's environment is already the step's: `PATH`, `HOME`, `USER`,
   `LANG` and the proxy addresses.
7. The shim drops capabilities, applies Landlock (no writes outside the writable
   directories) and seccomp, and then becomes the command.
8. When the command ends, hasp stops the proxies, removes the cgroups and exits.

A step running as root keeps the capabilities that concern file ownership and
switching users, so that a build in a container can work with files it doesn't
own. All others are dropped.

Seccomp fails these calls with `EPERM`: `ptrace` and other access to foreign
processes, kernel keyrings, `bpf`, `io_uring`, and any socket other than Unix,
TCP and UDP. The one exception is route netlink, which programs use to list
network interfaces; changing them takes a capability the step doesn't have.

The proxies only serve the user that runs hasp; other users on the machine get a
403. Processes of the same user are not turned away, even outside the sandbox:
they can already read the secret where hasp got it from.

## Architecture

```
  hasp exec --manifest .hasp/publish.yml -- ./scripts/publish.sh
       │
       ├─ parse manifest, pre-resolve DNS, capture secrets
       │
       ├─ [sudo hasp --internal-bpf-helper]     (root; one per cgroup)
       │     ├─ create cgroup + load BPF
       │     ├─ move the process hasp names into it
       │     └─ when hasp is done or gone: empty and remove the cgroup
       │
       ├─ spawn FORWARD PROXY per secret         (each in own BPF cgroup)
       │   ┌───────────────────────────────────┐
       │   │  FORWARD PROXY (NPM_TOKEN)        │
       │   │  BPF: only registry.npmjs.org IPs │
       │   │  Loopback, one port per domain    │
       │   │  Serves hasp's own user only      │
       │   │  Injects Bearer token             │
       │   │  Plain HTTP in → HTTPS out        │
       │   └───────────────────────────────────┘
       │
       ├─ spawn STEP in BPF cgroup (only proxy ports allowed)
       │   ┌─────────────────────────────┐
       │   │  shim → ./scripts/publish.sh│
       │   │  env: scrubbed (no secrets) │
       │   │  HASP_PROXY_NPM_TOKEN=      │
       │   │    http://127.0.0.1:{port}  │
       │   │  Capabilities: files only   │
       │   │  Landlock: read-only fs     │
       │   │    (except ./dist, /tmp)    │
       │   │  Seccomp: deny ptrace, bpf, │
       │   │    io_uring, odd sockets    │
       │   │  BPF: only 127.0.0.1:{port} │
       │   └─────────────────────────────┘
       │
       └─ wait for step, pass on signals → clean up → exit with its code
```
