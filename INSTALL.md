# Install Crew

This installer targets a clean **Ubuntu 24.04 x86-64** systemd host (or VM) with unified cgroup v2, Linux 6.5 or later, and kernel cgroup-BPF networking support. The offline installer simulation does not qualify a real VM; a successful install TEST on the target is required. This is not an installer for an existing private Crew deployment.

Prerequisites: Python 3.11+, Bash, Git, GNU tar/coreutils, `util-linux`, POSIX ACLs on `/var/lib`, `bpftool` for the running kernel, and CA certificates. On stock Ubuntu 24.04:

```sh
sudo apt install acl bash ca-certificates curl git linux-tools-common "linux-tools-$(uname -r)" python3
```

Allow space for the 322 MB Oh My Pi binary and temporary duplicate during install, plus working copies of the repositories you run. Each active worker can have its own full checkout. Run install and management commands in a terminal on the Crew host. Choose a single existing local login as the Crew caller; do not run `crew build` as root.

## 1. Provision the required egress proxy

Provide a dedicated IPv4 endpoint for an **HTTP CONNECT forward proxy**, without credentials in its URL. Restrict the endpoint to this Crew host. On the proxy IP, expose only the configured proxy TCP port to the Crew host; Crew's cgroup filter restricts addresses, not ports. The proxy must accept only CONNECT to TCP 443 at **`auth.openai.com`** (device login and OAuth refresh) and **`chatgpt.com`** (Codex inference), and deny everything else. Resolve names on the proxy. Keep TLS end-to-end; do not intercept it. Do not place an open proxy, unrelated services, or a fallback route on the allowed IP.

For example, on a dedicated, operator-managed [Squid](https://www.squid-cache.org/) proxy, use policy of this shape (documentation IPs; replace both addresses with yours). Do not append these below broader allow rules:

```squid
http_port 192.0.2.20:3128
acl crew_host src 192.0.2.10/32
acl crew_connect method CONNECT
acl crew_tls port 443
acl crew_provider dstdomain -n auth.openai.com chatgpt.com
http_access allow crew_host crew_connect crew_tls crew_provider
http_access deny all
```

Validate the proxy configuration with its package tooling. From the Crew host, a clean HTTPS request through the proxy to either allowed hostname should establish a TLS tunnel; a request to `https://example.com/` should be refused by the proxy. No login or secret is needed to check that policy. The host installer does not provision or certify the remote proxy's allowlist. The gateway uses only the proxy IP, with the device login and inference service in the same default-deny cgroup network boundary. The model socket refuses to start unless the kernel has attached both network filters to that cgroup. Workers have no route to the proxy, no provider credentials, and no network except private loopback and the mediated inference socket during the model phase.

Sources: [Squid access rules](https://www.squid-cache.org/Doc/config/http_access/), [Squid ACLs](https://www.squid-cache.org/Doc/config/acl/), [pinned device OAuth](https://github.com/can1357/oh-my-pi/blob/v19.4.10/packages/ai/src/registry/oauth/openai-codex.ts), [pinned Codex provider](https://github.com/can1357/oh-my-pi/blob/v19.4.10/packages/catalog/src/compat/rules/providers/openai-codex.kdl).

## 2. Verify the source and the binary before using sudo

Obtain the Crew source archive and its SHA-256 from a trusted reviewed release. Set `CREW_SOURCE_ARCHIVE` to its path and `CREW_SOURCE_SHA256` to that digest. These commands expect a flat source archive whose top level contains `install-crew.py` and `runtime/`; do not run an unreviewed checkout as root. If preparing the archive from source rather than a release, use `git archive --format=tar` on the exact reviewed commit and get the archive digest from the approving reviewer.

Download the pinned [Oh My Pi 19.4.10 Linux x64 asset](https://github.com/can1357/oh-my-pi/releases/download/v19.4.10/omp-linux-x64) separately; Crew does not bundle it. The expected SHA-256 is `1c96e9e542a88e4aa71af4b4c2c74066956b96b348a951199bbb437f94c41c18`, matching the [upstream release asset digest](https://api.github.com/repos/can1357/oh-my-pi/releases/tags/v19.4.10). Oh My Pi is distributed under its [own license](https://github.com/can1357/oh-my-pi/blob/v19.4.10/LICENSE).

Run this block in Bash as your ordinary user. A failed check stops the block. OMP is not executed by the installer.

```sh
(
  set -eu
  : "${CREW_SOURCE_ARCHIVE:?Set path to the reviewed flat Crew source archive}"
  : "${CREW_SOURCE_SHA256:?Set the trusted Crew source SHA-256}"
  review=$(mktemp -d)
  printf '%s  %s\n' "$CREW_SOURCE_SHA256" "$CREW_SOURCE_ARCHIVE" | sha256sum --check --strict
  mkdir "$review/src"
  tar -xf "$CREW_SOURCE_ARCHIVE" -C "$review/src"
  curl -fL https://github.com/can1357/oh-my-pi/releases/download/v19.4.10/omp-linux-x64 -o "$review/omp-linux-x64"
  /usr/bin/python3 -IB "$review/src/install-crew.py" verify --omp "$review/omp-linux-x64"
  printf 'Verified OMP at %s\n' "$review/omp-linux-x64"
)
```

## 3. Stage and install

Set `CREW_OMP` to the verified binary path, `CREW_CALLER` to your local login name, and `CREW_PROXY` to the dedicated IPv4 address and port (for example, `192.0.2.20:3128`). For a fresh install, set `CREW_MODEL_ID` to the exact `provider/id` you authorize as the default for all Crew roles. This block copies inputs into a private root-owned directory and rechecks the source digest before root extracts or executes anything. The installer verifies the binary again before writing host files. It prints its plan and asks for a `y` before changes.

```sh
(
  set -eu
  : "${CREW_SOURCE_ARCHIVE:?}" "${CREW_SOURCE_SHA256:?}" "${CREW_OMP:?}" "${CREW_CALLER:?}" "${CREW_PROXY:?}" "${CREW_MODEL_ID:?Choose an admitted provider/id}"
  stage=$(sudo mktemp -d /root/crew-stage.XXXXXX)
  sudo install -m 0600 -- "$CREW_SOURCE_ARCHIVE" "$stage/crew.tar"
  sudo install -m 0600 -- "$CREW_OMP" "$stage/omp-linux-x64"
  printf '%s  %s\n' "$CREW_SOURCE_SHA256" "$stage/crew.tar" | sudo sha256sum --check --strict
  sudo mkdir -m 0700 "$stage/src"
  sudo tar --no-same-owner --no-same-permissions -xf "$stage/crew.tar" -C "$stage/src"
  sudo /usr/bin/python3 -IB "$stage/src/install-crew.py" install --omp "$stage/omp-linux-x64" \
    --caller "$CREW_CALLER" --proxy "$CREW_PROXY" --builders 2 --reviewers 2 --model-id "$CREW_MODEL_ID"
)
```

`install --model-id PROVIDER/ID` sets the trusted default for this Crew caller. Optional `--build-model`, `--review-model`, `--security-model` and `--judge-model` set independent role choices. Omit them to inherit the default. For example, `--model-id openai-codex/gpt-6.2-astra --build-model openai-codex/gpt-6.1-sol` selects Astra for both reviewers and the judge, and Sol for the builder. Before asking for confirmation, installation checks the resulting choices against the unchanged per-role allowlists and prints them. It does not log in or make a provider call. A fresh install has no built-in model choice. Either supply `--model-id` as above or replace it with all four role flags. A missing or partial choice without a default stops the install before any changes.

Reinstalling this version for the same caller retains the default and explicit role choices in the root-only installer journal. When migrating from an older installer that did not journal these choices, record any customized role IDs **before** uninstalling and specify all four role flags on reinstall. The installer recognizes the previous stock config; it pauses rather than guessing the choices from an unknown legacy digest. Existing `build_model`, `codex_model` (general review), `security_model`, and `judge_model` entries take precedence over `default_model`; setting a new default does not erase them.

Each reviewer slot supports one general worker and one security worker. Set both counts to positive integers with `builders + 2 × reviewers + 1 <= 32`; the extra slot is for the judge. The installer creates the accounts, locks and pool settings together. Do not edit the active pool file or move the caller UID by hand. Remove and reinstall to change slot counts or the proxy, using the same caller UID for retained data.

If install fails after confirmation, the installer attempts rollback using the journal it wrote before mutating host configuration. It stops the sockets and removes installed runtime/config, leaving persistent state and service identities. Its automatic TEST does not authenticate, submit a prompt, or call a model. It checks the filter, the sockets and their permissions, caller access, ledger permissions and the isolated worker's refusal by the model gateway when it has no job lease.

## 4. Enroll the gateway and check readiness

In a root-authorized terminal on the Crew host:

```sh
sudo /usr/local/lib/crew-separated/install-crew.py login
sudo /usr/local/lib/crew-separated/install-crew.py ready
```

Use the URL and one-time device code shown by login in your own browser. Login runs Oh My Pi as **`crew-model`** inside the same restricted gateway as model traffic; it never copies your personal authentication files or loads your shell environment. Do not paste the device code into shared logs. The configured Codex account must permit device authentication and the models listed in the installed policy. `ready` checks that the enrolled gateway can resolve the required model catalog without submitting an inference request. To re-enroll, repeat `login` and `ready`.

The shipped transport only supports the dedicated `openai-codex` enrollment through the two allowed CONNECT hosts. An ID alone cannot add an account, destination, API, or role grant. Each inference connection checks the exact provider-qualified ID against the pinned OMP gateway's native catalog before forwarding the prompt. The worker uses a credentialless loopback chat-completions adapter with medium reasoning; there is no alternate login, direct provider endpoint, or per-run effort setting. Supporting a different provider in production requires a separately reviewed transport, client capabilities, enrollment and egress policy. Catalog availability does not guarantee current quota or a successful inference.

As the configured caller, run `crew doctor` for the installed socket and isolation diagnostics. `crew doctor --live` makes a real isolated synthetic model request and can use provider quota. The offline checks, login, and readiness are not substitutes for a successful live probe when diagnosing the provider path.

## Uninstall and recovery

Wait for running Crew work to finish. On the Crew host, run:

```sh
sudo /usr/local/lib/crew-separated/install-crew.py uninstall
```

The command shows the plan, asks for confirmation and refuses to delete installed files that no longer match its journal. If installation was interrupted and the installed helper is missing, use the same verified staged `install-crew.py uninstall`. If removal refuses modified managed files, review the differences and restore the managed files from the exact installed source and prior config before trying again; do not blindly replace foreign files or delete the journal.

Uninstall does not remove the gateway home (`/var/lib/crew-model`), review ledger (`/var/lib/crew-ledger/rounds.tsv`), job storage (`/var/lib/crew-separated/jobs`), caller-owned builds/receipts, service accounts, or root-only journal (`/var/lib/crew-installer/state.json`). Reinstall keeps state for the same caller UID. To upgrade, first verify the replacement release, then uninstall and reinstall. The verified old source can be reinstalled if the replacement fails. To deliberately purge, first back up the ledger/output, revoke the provider enrollment, and verify that no Crew services or other uses of its accounts remain. An administrator can then delete the retained directories and service identities separately; there is no recursive purge command.

Tracker history and the private Boss inbox are caller-owned data under `~/builds` and are retained too. Boss runs only when the caller invokes it; it adds no system service, timer, or gateway access.
