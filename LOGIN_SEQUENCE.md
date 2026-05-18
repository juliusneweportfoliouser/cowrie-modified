# Cowrie Sequence Diagrams (post-`openShell`)

*This file is AI generated*

Sequence diagrams for the four flows requested. All four begin at the
point Cowrie has already authenticated the attacker and the
SSH session has reached `openShell()` (or, for SFTP, the equivalent
subsystem entry point). Transport, key exchange, authentication, and
realm/avatar dispatch are out of scope here.

1. Attacker logging in (shell backend) — `openShell` onward
2. Attacker logging in (LLM backend) — `openShell` onward
3. Attacker uploading a file (LLM backend) — SFTP subsystem entry onward
4. Attacker downloading a file (LLM backend) — `openShell` / SFTP entry onward

---

## 1. Shell backend — after `openShell`

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant Session as HoneyPotSSHSession<br/>(shell/session.py)
    participant FS as HoneyPotFilesystem<br/>(shell/fs.py)
    participant Tokens as TokenHandler<br/>(canarytoken/tokenhandler.py)
    participant Shell as HoneyPotInteractiveProtocol<br/>(shell/protocol.py)

    note over Session: openShell(processprotocol) just called

    Session->>Shell: LoggingServerProtocol(HoneyPotInteractiveProtocol, session)

    rect rgb(255,250,230)
    note over Session,Tokens: Per-attacker FS + canarytokens
    Session->>Session: initFS(processprotocol, "openShell")
    Session->>FS: server.initFileSystem(home, transportId, ip)
    Session->>FS: mkdir(home) + mkdir(home/.ssh) if first_time
    Session->>Session: protocol.fs = server.fs
    alt canarytoken.enabled is true
        Session->>Session: generate_canarytokens_and_put_them_in_attacker_filesystem(transport_id)
        Session->>Session: create_neccessary_subdirectories_in_attacker_filesystem()
        Session->>Tokens: get_or_generate_tokens(real_ip, transport_id, home)
        Tokens-->>Session: token_dict (AWS, Word, DNS, Kubeconfig, Wireguard)
        loop for each token
            Session->>FS: mkfile(path, uid, gid, file_size, 33188)
            Session->>FS: set A_REALFILE = path_on_server
        end
    else canarytoken.enabled is false
        note over Session: skip token generation
    end
    end

    Shell->>Shell: connectionMade(): MOTD, prompt
    Shell-->>Attacker: user@host:~#

    loop Command loop
        Attacker->>Shell: typed command + \n
        Shell->>Shell: HoneyPotShell.lineReceived()
        Shell->>FS: resolve path / read file / dispatch command class
        Shell-->>Attacker: command output + new prompt
    end
```

### Notes

- `initFS()` builds the per-attacker virtual filesystem (in-memory
  pickle copy with overlay).
- The canarytoken step writes unique tokens into that FS and points
  each `A_REALFILE` at a real artifact on disk so triggered tokens
  identify the session.
- Command handling goes through emulated command classes in
  `commands/*.py` using the virtual filesystem. The canarytoken setup
  may call the generator API on a cache miss, and commands such as
  `wget`, `curl`, `ftpget`, or `tftp` can still make their own
  download attempts.

---

## 2. LLM backend — after `openShell`

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant Session as SSHSessionForCowrieUser<br/>(llm/session.py)
    participant Avatar as CowrieUser (LLM)<br/>(llm/avatar.py)
    participant Tokens as TokenHandler<br/>(canarytoken/tokenhandler.py)
    participant LLMProto as HoneyPotInteractiveProtocol<br/>(llm/protocol.py)
    participant LLM as LLMClient<br/>(llm/llm.py)
    participant API as OpenAI-compatible API<br/>(remote)

    note over Session: openShell(processprotocol) just called

    Session->>LLMProto: LoggingServerProtocol(HoneyPotInteractiveProtocol, session)

    rect rgb(255,250,230)
    note over Session,Avatar: Canarytoken context (no virtual FS)
    alt canarytoken.enabled is true
        Session->>Session: generate_context_w_canarytokens(processprotocol)
        Session->>Tokens: get_or_generate_tokens(ip, transport_id, home, skip_types=["Word"])
        Tokens-->>Session: token_dict (AWS, DNS, Kubeconfig, Wireguard)
        Session->>Session: format multi-line system-prompt string
        Session->>Avatar: avatar.canarytoken_context = formatted string
    else canarytoken.enabled is false
        note over Avatar: avatar.canarytoken_context remains empty
    end
    end

    LLMProto->>LLMProto: connectionMade — pull canarytoken_context from avatar
    LLMProto->>LLM: new LLMClient (once)
    LLMProto-->>Attacker: Welcome to host, then user@host:~#

    loop Command loop
        Attacker->>LLMProto: typed command + newline
        LLMProto->>LLMProto: log cowrie.command.input
        alt exit / logout / quit
            LLMProto->>LLMProto: terminal.loseConnection()
        else clear
            LLMProto->>LLMProto: eraseDisplay + show prompt
        else any other input
            LLMProto->>LLMProto: append User command line to command_history (last 10)
            LLMProto->>LLMProto: build system_context (host, user, cwd) + canarytoken_context
            LLMProto->>LLM: get_response (system + history messages)
            LLM->>API: POST /v1/chat/completions
            LLMProto->>LLMProto: _handle_cd(command) post-processes cwd if command contains cd
            API-->>LLM: completion text
            LLM-->>LLMProto: response (Deferred)
            LLMProto->>LLMProto: strip_markdown, append System response line
            LLMProto-->>Attacker: response + new prompt
        end
    end
```

### Notes

- `initFS()` is **not** called in the LLM path — there is no virtual
  filesystem. Canarytokens are formatted into a system-prompt string
  and stored on the avatar so each LLM turn gets them as context.
- `_handle_cd()` is local post-processing: the LLM request is started
  with the command, then Cowrie updates `self.cwd` itself if the input
  contained a `cd` command.
- Every non-`exit`/`clear` command causes one HTTP request to the
  configured OpenAI-compatible endpoint. Latency and cost scale with
  session length.

---

## 3. File upload in LLM mode

In LLM mode there is no virtual filesystem and no real shell command
dispatcher, so:

- `scp` typed at the interactive prompt is just text sent to the LLM —
  the LLM hallucinates a response, no bytes are stored.
- Modern OpenSSH `scp file user@host:` uses the SFTP subsystem by
  default, so it follows the SFTP upload path below. Legacy SCP mode
  (`scp -O file user@host:`) opens an SSH `exec` channel running
  `scp -t <dest>`. In LLM mode that exec is handled by
  `HoneyPotExecProtocol`, which sends the literal exec string to the
  LLM. The reply is not valid SCP protocol, so the client errors out
  client-side.
- The only path that speaks a real transfer protocol is the SFTP
  subsystem. Uploads through SFTP are explicitly logged and rejected.

The diagram starts at the SFTP subsystem entry point (the avatar's
`subsystemLookup[b"sftp"]` has just been resolved to
`FileTransferServer`).

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant FTServer as FileTransferServer<br/>(twisted.conch.ssh.filetransfer)
    participant SFTP as SFTPServerForCowrieUser<br/>(llm/filetransfer.py)
    participant Tokens as TokenHandler<br/>(canarytoken/tokenhandler.py)
    participant Log as cowrie log<br/>(JSON event)

    note over FTServer: SFTP subsystem accepted, ISFTPServer adapter being constructed

    FTServer->>SFTP: SFTPServerForCowrieUser(avatar)
    SFTP->>SFTP: home_directory = get_home_directory(username)
    SFTP->>SFTP: extract transport_id from avatar.conn.transport
    alt canarytoken.enabled is true
        SFTP->>Tokens: get_or_generate_tokens(real_ip, transport_id, home, skip_types=["Word"])
        Tokens-->>SFTP: {AWS: {...}, DNS: {...}, Kubeconfig: {...}, Wireguard: {...}}
        SFTP->>SFTP: build file_location_mapping[abs_path] = bytes
    else canarytoken.enabled is false
        note over SFTP: file_location_mapping remains empty
    end

    rect rgb(255,235,235)
    note over Attacker,Log: Upload attempt (sftp> put localfile /remote/path)
    Attacker->>FTServer: SSH_FXP_OPEN(filename, flags=FXF_WRITE, attrs)
    FTServer->>SFTP: openFile(filename, flags, attrs)
    SFTP->>SFTP: file_path = _absPath(filename)
    SFTP->>SFTP: flags & FXF_WRITE is true
    SFTP->>Log: eventid="cowrie.session.file_upload"<br/>session_id, filepath, filename
    SFTP->>SFTP: error_read_only()
    SFTP-->>FTServer: SFTPError(FX_PERMISSION_DENIED, "Read-only")
    FTServer-->>Attacker: SSH_FXP_STATUS: Permission denied
    end

    note over Attacker: Client (sftp / scp) reports "Permission denied".<br/>No bytes are written, but the attempt is logged with<br/>filename and full path for analysis.
```

### Notes

- `LLMSFTPFile.writeChunk()` also calls `error_read_only()`, so even
  if a client somehow obtained a write handle, individual chunks would
  still be rejected. The `openFile` block above is the first line of
  defense.
- `FXF_WRITE` is the only branch that emits `cowrie.session.file_upload`.
  Upload metadata (filename, full path, transport id) is captured even
  though the bytes never land — that is the analytic value.
- SFTP is gated by `ssh.sftp_enabled`. With it disabled the channel is
  refused at the transport layer and this flow never starts.

---

## 4. File download in LLM mode

Two real download paths exist in LLM mode and they behave very
differently, so they are split into two diagrams below:

- **4a. Interactive shell read** (`cat`, `head`, `less`, …): the line
  is sent to the LLM with `canarytoken_context` appended to the system
  prompt. The LLM is *instructed* to reproduce the canarytoken contents
  byte-for-byte. Whether it actually does so depends on the model.
- **4b. SFTP `get`**: the SFTP adapter only serves files whose absolute
  path is in `file_location_mapping` (built when the SFTP adapter is
  constructed). Anything else returns `FX_NO_SUCH_FILE` and is logged
  as `cowrie.file.download_attempt`.

---

### 4a. Reading a canarytoken file via the interactive shell

Starts at `openShell` (the interactive LLM protocol is already running
and `avatar.canarytoken_context` is already populated — see section 5
for how it gets there).

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant LLMProto as HoneyPotInteractiveProtocol<br/>(llm/protocol.py)
    participant LLM as LLMClient<br/>(llm/llm.py)
    participant API as OpenAI-compatible API
    participant Log as cowrie log

    note over LLMProto: openShell already done — self.canarytoken_context populated from avatar

    Attacker->>LLMProto: cat /etc/wireguard/wg0.conf + newline
    LLMProto->>Log: eventid=cowrie.command.input, input=cat /etc/wireguard/wg0.conf
    LLMProto->>LLMProto: lineReceived calls _process_command_with_llm
    LLMProto->>LLMProto: append User line to command_history (last 10)
    LLMProto->>LLMProto: build system_context (host, user, cwd) + self.canarytoken_context
    LLMProto->>LLM: get_response (system + history messages)
    LLM->>API: POST /v1/chat/completions
    API-->>LLM: completion (best-effort token bytes)
    LLM-->>LLMProto: response text (Deferred)
    LLMProto->>LLMProto: strip_markdown(response)
    LLMProto->>LLMProto: append System response line to command_history
    LLMProto-->>Attacker: file contents + new prompt

    note right of LLMProto: No cowrie.file.download event on this path.<br/>Only cowrie.command.input and the raw LLM response<br/>are logged.
```

#### Notes

- This path produces no `cowrie.file.download` event. The LLM has no
  notion of "a file was served"; only `cowrie.command.input` and the
  raw LLM response debug line are recorded.
- The reproduced bytes match the canarytoken only as faithfully as the
  model complies with the system-prompt instructions assembled in
  [session.py](src/cowrie/llm/session.py). A weaker
  model can paraphrase, abbreviate, or omit lines — the byte-exact
  guarantee only exists in the SFTP path (4b).
- The same flow covers `head`, `tail`, `less`, `more`, `strings`,
  `xxd`, etc. — the LLM is told to honor any read-like command.

---

### 4b. Downloading via SFTP — canarytoken hit and non-existent path

Starts at the SFTP subsystem entry (the avatar's
`subsystemLookup[b"sftp"]` has been resolved to `FileTransferServer`
and `SFTPServerForCowrieUser` has been built — see section 3 for that
init step). The two `rect` blocks show the canarytoken-hit path
(green) and the catch-all "file does not exist" path (red).

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant FTServer as FileTransferServer<br/>(twisted.conch.ssh.filetransfer)
    participant SFTP as SFTPServerForCowrieUser<br/>(llm/filetransfer.py)
    participant SFTPFile as LLMSFTPFile<br/>(llm/filetransfer.py)
    participant Log as cowrie log

    note over SFTP: file_location_mapping already built<br/>(canarytoken paths → bytes)

    rect rgb(255,250,230)
    note over Attacker,Log: Canarytoken hit — sftp> get /etc/wireguard/wg0.conf
    Attacker->>FTServer: SSH_FXP_OPEN("/etc/wireguard/wg0.conf", flags=READ)
    FTServer->>SFTP: openFile(filename, flags, attrs)
    SFTP->>SFTP: file_path = _absPath(filename)
    SFTP->>SFTP: file_path in file_location_mapping ✓
    SFTP->>Log: eventid="cowrie.file.download"<br/>session_id, filepath
    SFTP->>SFTPFile: new LLMSFTPFile(content_bytes)
    SFTP-->>FTServer: handle
    FTServer-->>Attacker: SSH_FXP_HANDLE
    loop chunked read
        Attacker->>FTServer: SSH_FXP_READ(handle, offset, length)
        FTServer->>SFTPFile: readChunk(offset, length)
        SFTPFile-->>FTServer: content[offset:offset+length]
        FTServer-->>Attacker: SSH_FXP_DATA
    end
    Attacker->>FTServer: SSH_FXP_CLOSE(handle)
    FTServer->>SFTPFile: close()
    end

    rect rgb(255,235,235)
    note over Attacker,Log: Non-canarytoken / non-existent — sftp> get /root/secrets.txt
    Attacker->>FTServer: SSH_FXP_OPEN("/root/secrets.txt", flags=READ)
    FTServer->>SFTP: openFile(filename, flags, attrs)
    SFTP->>SFTP: file_path = _absPath(filename)
    SFTP->>SFTP: file_path NOT in file_location_mapping
    SFTP->>Log: eventid="cowrie.file.download_attempt"<br/>session_id, filepath
    SFTP->>SFTP: error_no_such_file(file_path)
    SFTP-->>FTServer: SFTPError(FX_NO_SUCH_FILE)
    FTServer-->>Attacker: SSH_FXP_STATUS: No such file
    end
```

#### Notes

- The canarytoken-hit path is the only path in the whole honeypot
  where canarytoken bytes are guaranteed byte-exact (served straight
  from `file_location_mapping`). This is also where
  `cowrie.file.download` fires.
- The non-existent-file path is the catch-all: any SFTP read of a file
  that was not pre-generated as a canarytoken returns
  `FX_NO_SUCH_FILE`. The attempt is logged with the requested path so
  SFTP-based reconnaissance is still observable.
- If `canarytoken.enabled` is false, `file_location_mapping` stays
  empty and every SFTP read follows the `download_attempt` branch.
- `getAttrs` ([filetransfer.py](src/cowrie/llm/filetransfer.py))
  mirrors this split: canarytoken files return file attributes,
  ancestor directories of canarytoken files return directory
  attributes, and everything else logs `cowrie.file.download_attempt`
  before raising `FX_NO_SUCH_FILE`. So an `sftp> ls /root` against a
  directory that is not an ancestor of a canarytoken surfaces as a
  download_attempt event too.

---

## 5. Canarytoken generation (LLM backend) — `openShell` → avatar context

Zoomed-in view of just the canarytoken pipeline in the LLM backend.
Starts at `openShell()` (omitting the command loop and protocol
handoff) and ends when `avatar.canarytoken_context` is populated.
Shows the cache-hit vs cache-miss branches inside
`get_or_generate_tokens` and the parallel HTTP fan-out to the
Canarytokens generator service.

```mermaid
sequenceDiagram
    autonumber
    participant Session as SSHSessionForCowrieUser<br/>(llm/session.py)
    participant Avatar as CowrieUser LLM<br/>(llm/avatar.py)
    participant Tokens as get_or_generate_tokens<br/>(canarytoken/tokenhandler.py)
    participant Disk as Token cache on disk<br/>(canarytoken.token_dir)
    participant Pool as ThreadPoolExecutor<br/>(max_workers=5)
    participant Client as generate_canarytoken<br/>(canarytoken/canarytokenclient.py)
    participant API as Canarytokens generator API<br/>(generator_api_url)
    participant Map as token_session_map.json

    note over Session: openShell(processprotocol) just called

    alt canarytoken.enabled is false
        note over Session: skip — avatar.canarytoken_context stays empty
    else canarytoken.enabled is true
        Session->>Session: generate_context_w_canarytokens(processprotocol)
        Session->>Session: transport_id = processprotocol.session.conn.transport.transportId
        Session->>Session: ip = self.avatar.real_ip, home = get_home_directory(username)
        Session->>Tokens: get_or_generate_tokens(ip, transport_id, home, skip_types=["Word"])

        Tokens->>Tokens: complete_mapping = get_location_token_mapping(home)
        Tokens->>Tokens: filter skip_types — keep AWS, DNS, Kubeconfig, Wireguard
        Tokens->>Tokens: resolve session_directory (everytime vs per_ip)

        alt mode is everytime OR cache miss in per_ip
            note over Tokens,Disk: cache miss — generate fresh tokens
            Tokens->>Disk: os.makedirs(session_directory, exist_ok=True)
            Tokens->>Pool: executor.map(generate_canarytoken, token_types)
            par AWS
                Pool->>Client: generate_canarytoken AWS
                Client->>Client: build URL and HTTPBasicAuth credentials
                Client->>API: POST /AWS?memo=Generated token with BasicAuth
                API-->>Client: generated_response with token_id, auth_token, token
                Client->>Client: parse nested generated_response object
                Client-->>Pool: tuple of bytes
            and DNS
                Pool->>Client: generate_canarytoken DNS
                Client->>Client: build URL and HTTPBasicAuth credentials
                Client->>API: POST /DNS?memo=Generated token with BasicAuth
                API-->>Client: generated_response with token_id, auth_token, token
                Client->>Client: parse nested generated_response object
                Client-->>Pool: tuple of bytes
            and Kubeconfig
                Pool->>Client: generate_canarytoken Kubeconfig
                Client->>Client: build URL and HTTPBasicAuth credentials
                Client->>API: POST /Kubeconfig?memo=Generated token with BasicAuth
                API-->>Client: generated_response with token_id, auth_token, base64 token
                Client->>Client: parse generated_response and base64-decode token
                Client-->>Pool: tuple of bytes (decoded)
            and Wireguard
                Pool->>Client: generate_canarytoken Wireguard
                Client->>Client: build URL and HTTPBasicAuth credentials
                Client->>API: POST /Wireguard?memo=Generated token with BasicAuth
                API-->>Client: generated_response with token_id, auth_token, token
                Client->>Client: parse nested generated_response object
                Client-->>Pool: tuple of bytes
            end
            Pool-->>Tokens: list of token tuples
            loop for each token type
                Tokens->>Disk: write bytes to session_directory/basename
                Tokens->>Map: append JSON line — token_id, token_auth, type, session_id, time
            end
            Tokens->>Tokens: log_cache_miss(ip, mode, mapping, elapsed_ms)
        else cache hit (per_ip with all files present)
            note over Tokens,Disk: cache hit — reuse existing tokens
            loop for each token type
                Tokens->>Disk: read session_directory/basename
                Disk-->>Tokens: bytes
            end
            Tokens->>Tokens: log_cache_hit(ip, mode, mapping, elapsed_ms)
        end

        Tokens-->>Session: token_dict — per type — path, content, path_on_server, file_size

        alt token_dict empty or None
            Session->>Session: log "Token dict is none" and return — context stays empty
        else token_dict populated
            Session->>Session: build canarytoken_context — header + per-token File / Exact content / ---
            Session->>Avatar: avatar.canarytoken_context = joined string
            Session->>Session: log_canarytoken_context_performance(...)
        end
    end

    note over Avatar: canarytoken_context is now ready.<br/>HoneyPotInteractiveProtocol.connectionMade()<br/>will pull it via self.user.avatar.canarytoken_context.
```

### Notes

- `skip_types=["Word"]` is what differentiates the LLM path from the
  shell path. `.docx` content is binary and cannot be reproduced
  faithfully by the LLM, so it is omitted from the system prompt.
- Shell mode uses the same generator client without `skip_types`, so
  it also generates the `Word` token and base64-decodes its file
  content before writing it to the attacker filesystem.
- Mode selection lives in `[canarytoken] token_generation_mode`:
  - `everytime`: a fresh `session_directory = token_dir/<transport_id>`
    is created per session; `all_relevant_tokens_created()` always
    returns False, so the cache-miss branch always runs.
  - `per_ip`: `session_directory = token_dir/<ip_underscored>`; if
    every expected token file exists on disk the cache-hit branch
    reads bytes back instead of re-calling the generator API.
- The HTTP fan-out is bounded by `ThreadPoolExecutor(max_workers=5)`,
  so for the four LLM-mode token types all calls run concurrently.
  The current generator API returns token fields under
  `generated_response`, and `canarytokenclient.py` extracts
  `token_id`, `auth_token`, and `token` from that nested object.
  `generate_canarytoken` makes up to three HTTP attempts on HTTP 501,
  sleeping 1 s between attempts before giving up.
- Each new token writes one line to `token_session_map.json`, which
  is what later correlates a triggered Canarytoken alert back to the
  Cowrie session that served it.
- The final string format applied in
  [session.py](src/cowrie/llm/session.py) is what the LLM actually
  sees as part of its system prompt — including the hard instruction
  to reproduce the contents byte-for-byte.
