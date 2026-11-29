# Where each host takes its authority at startup (ledger #2950)

Every input that can widen or redirect a host's authority before its first request, for the
Operations Book. Audited at commit b0e87cc: `ikigai` 0.4.2 and `ikigai-layers` 0.9.4. "Driven"
rows were observed against the real binary; the others were read from source. One account was
available, so behavior that crosses a real second account was not driven. Windows and macOS were
not covered.

**Updated 2026-11-29 for `ikigai` 0.6.3 and `ikigai-layers` 0.12.1.** The audit's findings were
fixed after it. A row whose behavior changed since b0e87cc states the current behavior, and its
Basis names the pull request that changed it (an `ikigai-cli` PR unless it says otherwise). Those
rows were checked against that PR and its tests, not driven again. Every other row is as the audit
found it.

"Peer" means a client admitted to a door. No input below can be changed by a peer unless its row
says so. Inputs that only the process starter controls name no writer.

## `ikigai` (the binary, embedded host, and ipc, quic and web doors)

### Environment (set by whoever starts the process)

| Input | Protection checked | Missing or malformed | Basis |
| --- | --- | --- | --- |
| `HOME`, `USERPROFILE` | Value trusted when absolute | An empty or relative value counts as unset. `USERPROFILE` is used when `HOME` is unset. With no usable config home the host stops (exit 2, `no config home`); with a config home but no usable home and no file root named any other way, it stops naming `--files` | PR 683 |
| `XDG_CONFIG_HOME` | Value trusted when absolute | An empty or relative value counts as unset. `--config-home` wins | PR 683 |
| `XDG_RUNTIME_DIR`, `TMPDIR` | Socket directory set to 0700 | Used only when absolute: `$XDG_RUNTIME_DIR`, else `$TMPDIR`, else `/tmp`, the last two with the uid | PR 683 |
| `IKIGAI_GRANTS` | Refused whenever set | Exits 2 naming `--grants` | Driven |
| `IKIGAI_CLIENTS` | Refused whenever set, even empty | Exits 2 naming `--clients <file>` | PR 682 |
| `IKIGAI_FILES` | Not checked | Empty ignored; otherwise used, created if missing | Source |
| `IKIGAI_CALENDAR_CONFIG`, `IKIGAI_LLM_ANNOTATIONS` | Not checked | Missing skipped; malformed warns and falls back | Driven (calendar) |
| `IKIGAI_LLM_CONFIG` | A set value must name a readable regular file | Not readable: exits 2 naming the variable and the path. Readable but malformed: warns and falls back to the built-in default | PR 700 |
| `IKIGAI_SECRETS` | Relative value refused; refused with no `HOME` | Refused rather than guessed | Source |
| `IKIGAI_SCHEDULER`, `IKIGAI_REPO_ROOT`, `IKIGAI_DRAIN_EVERY`, `IKIGAI_SMTP_*`, `IKIGAI_MAIL_FROM`, `IKIGAI_DECIDE_BASE`, `IKIGAI_CONTACTBLOCK_BASE`, `IKIGAI_CONTACTLABEL_BASE`, `IKIGAI_BOOKING_URL`, `STEEL_HOME` | Not checked | Unset uses the default | Source |
| `CARGO_*`, `OUT_DIR` | Build time only | Build fails | Source |

### Command-line flags and unit arguments (set by whoever starts the process)

No unit file ships in this repository; flags in a systemd or launchd unit have the protection of
that unit file, which the binary does not check.

| Input | Protection checked | Missing or malformed | Basis |
| --- | --- | --- | --- |
| `--config-home` | Owner and mode not checked | Must resolve to an absolute path; two different values refused | Driven |
| `--grants` | With `--principal` (`check_protected`: file, folders above it, symlinks); on the QUIC door, the owner and mode check below | A named file must exist: a missing one stops startup. With `--principal`: unprotected refused | PR 690, PR 684 |
| `--clients <file>` | On the QUIC door, the owner and mode check below | Must exist: a missing file stops the door at start, and while serving, every client is refused until it is back | PR 682 |
| `--files` | Passkey HTTP door refuses a group- or world-writable workspace | Created at 0700. Peers stay in their own workspace segment | Driven |
| `--cert-dir`, `--server-cert`, `--server-key` | On the QUIC door, before it reads them: the server key, the certificates, the certificate directory, its `clients/` and each `clients/*.crt`, and every directory above each. An entry owned by another non-root account, writable by its group or everyone (a sticky directory is fine), or a private key readable by its group or everyone stops the door, naming the path and the `chmod` or `chown` that fixes it | Missing stops with the path named | PR 684, PR 696, PR 703, PR 705 |
| `--client-cert`, `--client-key` (`--connect`) | Owner and mode not checked | Missing stops with the path named | Driven |
| `serve <target>`, `--http` | A bare port binds loopback | Parse or bind failure exits | Driven |
| `--cap` | Operator ceiling | A bare flag is refused (exit 2) | Driven |
| `--require-enrollment`, `--allow-unenrolled` | Enrollment is required by default on the QUIC door | No `clients.json`: the door stops, naming the file and `--allow-unenrolled`. With `--allow-unenrolled` it starts the shared posture and prints a warning. Both flags together, or either on a non-QUIC door, are refused | PR 685 |
| `--name` | Must be a plain file name where it picks the default layer state directory | A name with `/`, `\`, `:` or `..`, a trailing dot or space, or a Windows device name such as `nul` stops the layer door and creates nothing | PR 694 |
| `--mount`, `--override`, `--prefer`, `--no-config-mounts`, `--pending` | Operator topology | An undialable peer stops the start unless `--prefer` or `--pending` | Driven |
| `--code-signer`, `--code-signers-dir`, `--arrangement`, `--names` | Owner and mode not checked | Missing key answers NotFound; a bad arrangement stops the start | Source |
| `--layers-state`, `--layers-key`, `--layers-reseal` | State directory set to 0700; key owner and mode not checked | Missing or wrong key refused | Driven |
| `--trust-proxy`, `--passkey-*`, `--cors-origin`, `--routes`, `--max-body` and other serving flags | Validated at startup | A bad value stops the door | Source |

### The config home (writable by its owner)

| Input | Protection checked | Missing or malformed | Peer | Basis |
| --- | --- | --- | --- | --- |
| `config.toml` | Owner and mode not checked; every line parsed strictly | Absent: defaults. Unreadable or not UTF-8 stops every mode. A malformed line, or an unknown key in a family the cli owns, stops the host naming the file and line. Other programs' keys are theirs | No, unless `files` is pointed at the config home | PR 688 |
| `grants.json` | Checked for `--principal` and for socket accounts; on the QUIC door, the owner and mode check | MCP and the socket door refuse on a parse error. The QUIC door stops at start on an unreadable or malformed file, and checks every enrolled grant name before it opens | No | PR 690, PR 684 |
| `clients.json` | On the QUIC door, the owner and mode check; re-read per connection | Missing: the QUIC door stops unless `--allow-unenrolled`, and the layer door refuses. Malformed stops the door | No | PR 685, PR 684 |
| `quic/server.*`, `quic/client.*` | Generated 0700 and 0600; the door's own files pass the owner and mode check before it opens | Missing stops the door | No | PR 684 |
| `quic/clients/*.crt` | Owner and mode checked at start; re-read at every handshake | Malformed at start exits 1 after the banner; added while serving is tolerated | Only through a controller-signed layer entitlement | PR 684 (the rest driven; source for the entitlement) |
| `quic-<name>/` | The name must be one path segment; contents not checked | `peer:` mounts need a pinned certificate | No | Source |
| `layer-tokens.json` | Saved 0600; not checked at load | Malformed refuses every token | No | Source |
| `calendar.json`, `llm.json`, `code-signers/`, `names`, `store.toml`, `a11y.toml` | Not checked | Calendar and LLM warn and ignore; a bad store stops the process | No | Driven (calendar, LLM config) |
| `layers/` | Not checked; its presence selects the layer door | Absent: no layer door, and layer flags are refused | No | Driven |
| Passkey credentials | Mode and directory checked at start | Unsafe mode refused with a `chmod` hint | Written by ceremonies through the HTTP door, by design | Driven |

### Fixed defaults

| Input | Behavior | Basis |
| --- | --- | --- |
| Socket door | 0600 socket; the owner uid holds root authority; other uids need an entry in `principals` | Driven |
| HTTP door | Public capability when `--cap` is absent | Driven |

## `ikigai-layers` (audited at 0.9.4; the cited row checked at 0.12.1)

| Input | Written by | Protection checked | Missing or malformed | Peer | Basis |
| --- | --- | --- | --- | --- | --- |
| `ikigai-layers grants <dir>`, `onboard setup` | Operator | `grants.json` and `clients.json` are written 0600 whatever the umask | A path that does not exist, is not a directory, or holds no `collabs/*.toml` is refused (exit 1) and nothing is written | No | ikigai-layers PR 64 |
| `layers/*.toml`, `collabs/*.toml`, shapes, `layers.toml` | Config home owner | Owner and mode not checked | Malformed stops the host | No | Source |
| `participants.ttl`, `enrollment.toml`, `entitlements.toml` | Config home owner; `Onboard::apply` | Owner and mode not checked | Missing is empty; malformed errors | Through controller-signed entitlements | Source |
| `deny.txt` | Config home owner | Owner and mode not checked | Absent is empty; an unreadable file refuses at connect | No | Source |
| State directory | Host process | Set to 0700 | Wrong key refused; plaintext refused without `--layers-reseal` | Writes through the layer model only | Driven |
| Age identity | Operator | Owner and mode not checked | Missing or malformed refused | No | Driven |
| `trust_dir` | `Onboard::apply`, operator | Private directory | Created if missing | A controller-signed entitlement adds a certificate; revocation removes it | Source |

## `ikigai-gonk` (read from source only, nothing driven)

| Input | Written by | Notes from source |
| --- | --- | --- |
| `HOME`, `XDG_CONFIG_HOME` | Process starter | The only environment read for configuration; refuses when neither home is known |
| `--config-home`, `--data-home`, `--store`, `--config` | Process starter | Made absolute |
| `config.toml`, `store.toml`, `gonk.store.toml` | Config home owner | Absent reads empty |
| `gonk/clients.json`, `gonk/grants.json`, `gonk/quic/` | Config home owner | Written 0600; server identity generated on first use |
| Invite and session files | gonk process | Written 0600 |
| Unit arguments | Operator | The README and `docs/fresh-machine.md` show a systemd user unit; nothing enforces it |
