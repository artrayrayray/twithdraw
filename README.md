# `twithdraw` — Withdraw-Only Tornado Cash Classic Client

`twithdraw` is a Rust CLI for withdrawing from Tornado Cash Classic pools on **Ethereum Mainnet**, **Optimism**, **BNB Smart Chain**, **Polygon**, and **Arbitrum One** (35 canonical pools). It stores notes in an encrypted Vault, synchronizes pool history over Tor, creates native Groth16 proofs, and supports self-signed withdrawals and calldata export.

- **Withdraw-only:** no deposit workflow.
- **Tor-mandatory network transport:** embedded Arti by default or an external `socks5h://` Tor daemon with `--tor-socks`. Network commands fail instead of silently falling back to a direct connection.
- **Native proving:** bundled compressed circuit and proving key are verified on load. No JavaScript prover or remote proving service is used.
- **Bundled Mainnet snapshots:** compressed pool history under `state/` reduces initial synchronization. Withdrawal still refreshes the selected pool and validates its state against the contract.
- **Encrypted Vault:** notes are stored in `vault.enc` using Argon2id key derivation and XChaCha20-Poly1305 authenticated encryption.

## Motivation

Since the standard client github.com/tornadocash/tornado-cli contains client-identification vulnerabilities related to gas, and the web interface contains IP-leak vulnerabilities toward relayers, it was decided to write a fully anonymous Tornado Cash client. Initially, the idea was to make it a full-featured client for interacting with Tornado Cash, but after the Ethereum Foundation's announcement recommending withdrawal, I kept only withdraw-only functionality.

## Supported networks and pools

| Network | Chain ID | Native pools | ERC-20 pools |
|---|---:|---|---|
| **Ethereum Mainnet** | `1` | `0.1, 1, 10, 100 ETH` | `DAI` (`100..100k`), `cDAI` (`5k..5M`), `USDC` (`100, 1k`), `USDT` (`100, 1k`), `WBTC` (`0.1, 1, 10`) |
| **Optimism** | `10` | `0.1, 1, 10, 100 ETH` | — |
| **BNB Smart Chain** | `56` | `0.1, 1, 10, 100 BNB` | — |
| **Polygon** | `137` | `100, 1000, 10000, 100000 MATIC` | — |
| **Arbitrum One** | `42161` | `0.1, 1, 10, 100 ETH` | — |

The CLI marks USDC pools with a warning because the issuer can freeze addresses. `pools --all-chains` displays the complete built-in registry.

## Download binaries

Download the executable for your platform from [Release v0.1.0](https://github.com/artrayrayray/twithdraw/releases/tag/v0.1.0):

- [Linux x86_64](https://github.com/artrayrayray/twithdraw/releases/download/v0.1.0/twithdraw-linux-x86_64)
- [Windows x86_64](https://github.com/artrayrayray/twithdraw/releases/download/v0.1.0/twithdraw-windows-x86_64.exe)
- [macOS Apple Silicon (ARM64)](https://github.com/artrayrayray/twithdraw/releases/download/v0.1.0/twithdraw-macos-arm64)
- [macOS Intel (x86_64)](https://github.com/artrayrayray/twithdraw/releases/download/v0.1.0/twithdraw-macos-x86_64)
- [SHA256SUMS](https://github.com/artrayrayray/twithdraw/releases/download/v0.1.0/SHA256SUMS)

Download `SHA256SUMS` into the same directory and verify the executable before running it:

```bash
# Linux or macOS
sha256sum -c SHA256SUMS --ignore-missing
```

Windows PowerShell example:

```powershell
Get-FileHash .\twithdraw-windows-x86_64.exe -Algorithm SHA256
```

Compare the result with the Windows entry in `SHA256SUMS`.

The release executables require `artifacts/` and `state/` beside them for proof generation and withdrawals. Obtain these directories from the [source distribution](https://github.com/artrayrayray/twithdraw/archive/refs/tags/v0.1.0.tar.gz) and keep them beside the downloaded executable:

```text
twithdraw
artifacts/
state/
```

On Linux or macOS, make the downloaded file executable once:

```bash
chmod +x ./twithdraw
```

Run `./twithdraw --help` from that directory. On Windows, run `.\twithdraw-windows-x86_64.exe --help`.

macOS executables use an ad-hoc signature. If Gatekeeper blocks the download, verify its hash and explicitly allow it to open. Windows and macOS executables have not undergone native runtime validation; test with synthetic notes before using real funds.

### Running

Run the executable from the repository root so it can locate the bundled `artifacts/` and `state/` directories:

```bash
# Linux or macOS
./target/release/twithdraw --help

# Windows PowerShell
.\target\release\twithdraw.exe --help
```

Keep `artifacts/` and `state/` next to the executable when copying it to another directory. Alternatively, pass `--artifacts-dir` for the proving artifacts; withdrawal locates bundled snapshots beside the executable or in `state/` under the working directory.

Use `--data-dir` to isolate the encrypted Vault, Tor state and synchronized cache in a dedicated directory:

```bash
# Linux or macOS
./twithdraw --data-dir /secure/twithdraw-data --help

# Windows PowerShell
.\twithdraw-windows-x86_64.exe --data-dir D:\secure\twithdraw-data --help
```

Choose a directory accessible only to your user. Do not store it in a shared folder, repository, cloud-synchronized directory or other location that may expose the Vault or cached data. Each isolated environment should use its own data directory.

Verify the circuit and proving key without network access:

```bash
twithdraw --offline artifacts verify
```

## Quick start

The examples below use `twithdraw` as the executable name. Replace it with the full path to your built or downloaded binary when it is not on `PATH`.

### 1. Check Tor and RPC connectivity

The default transport is embedded Arti. Its first bootstrap can take time.

```bash
twithdraw doctor
twithdraw --chain mainnet rpc probe
```

To use an already-running Tor SOCKS daemon instead:

```bash
twithdraw --tor-socks socks5h://127.0.0.1:9050 doctor
```

Use `socks5h://`, not `socks5://`, so DNS resolution is performed through the proxy. Before a self-signed broadcast, the client checks the Tor exit through the Tor Project and a second IP-echo service. It does not broadcast if those checks fail.

### 2. Import notes into an encrypted Vault

Interactive import hides the note from terminal echo and command-line arguments:

```bash
twithdraw import
```

For unattended or prepared input:

```bash
twithdraw import --stdin < notes.txt
twithdraw import --from-file /path/to/notes.txt
```

The first import creates `vault.enc` in the platform's application-data directory and prompts for a new password. Use a dedicated data directory when isolating environments:

```bash
twithdraw --data-dir /secure/twithdraw-data import
```

List note metadata without revealing raw secrets:

```bash
twithdraw list
```

Reveal notes only in a protected terminal, or write them to a protected file:

```bash
twithdraw reveal --id n_01
twithdraw export --output /secure/decrypted-notes.txt
```

Exported notes and `--include-raw-secrets` output are **plaintext secrets**. Protect the destination and clear shell/terminal logs that may contain them. Change the Vault password with:

```bash
twithdraw passwd
```

For scripting, `--password-file /secure/password.txt` reads the Vault password from a file. Protect that file with restrictive operating-system permissions and do not commit it to a repository.

### 3. Synchronize pools and inspect status

Synchronize all pools represented in the Vault:

```bash
twithdraw sync --vault-pools
```

Or select one pool slug shown by `pools`:

```bash
twithdraw --chain mainnet pools
twithdraw --chain mainnet sync --pool eth-0.1
```

`sync` downloads pool events through Tor, resumes from local snapshots where available, checks pool data against the contract, and stores updated state in the application cache.

Inspect the locally computed leaf index, subsequent-deposit count, and spend state without making RPC queries:

```bash
twithdraw --offline status
twithdraw --offline status --id n_01
```

An `UNSYNCED` result is not proof that a note is unspent. Synchronize the corresponding pool before making a withdrawal decision.

### 4. Withdraw a note

Use an address you control as `--to`. A fresh recipient is generally preferable for privacy. The recipient must be nonzero; mixed-case Ethereum addresses are checked against EIP-55.

#### Self-signed EIP-1559 transaction

```bash
twithdraw withdraw \
  --id n_01 \
  --to 0xYourRecipientAddress \
  --via self-sign
```

The command:

1. opens the Vault and refreshes the note's pool;
2. builds the Merkle proof and verifies that the pool exposes a nonzero verifier;
3. generates a native Groth16 proof;
4. prompts for the sender's private key and requests confirmation;
5. checks Tor, signs locally, broadcasts, and waits for the expected withdrawal event;
6. records the withdrawal state in the Vault.

The sender account needs enough native currency for gas and any applicable refund value. **The gas payer and recipient become publicly linked on-chain.** For automation only, the key can be read from a protected file:

```bash
twithdraw withdraw \
  --id n_01 \
  --to 0xYourRecipientAddress \
  --via self-sign \
  --key-file /secure/sender-key.txt \
  --yes
```

`--yes` bypasses the final confirmation; it does not bypass proof generation, Tor checks, or on-chain verification. Never use a key file or password file that other users or untrusted processes can read.

#### Calldata bundle

```bash
twithdraw withdraw \
  --id n_01 \
  --to 0xYourRecipientAddress \
  --via calldata \
  --calldata-out /secure/withdrawal-tx.json
```

This generates the proof and writes a JSON bundle containing the router destination, calldata, value, root, nullifier hash, recipient, and chain ID. It does not sign or broadcast the transaction. Review every field in an external wallet before signing; the calldata is sensitive withdrawal material.

## RPC configuration

```bash
twithdraw --chain mainnet rpc list
twithdraw --chain mainnet rpc probe
twithdraw rpc refresh
```

The client includes keyless HTTPS RPC candidates and can refresh its cache from Chainlist over Tor. It filters endpoints that require embedded API keys, probes chain ID and basic pool responses, and rotates among candidates after failures. A custom archive-capable HTTPS endpoint can be supplied with:

```bash
twithdraw --rpc https://your-rpc.example --chain mainnet rpc probe
```

RPC availability and log-range limits vary. Synchronization can take substantial time for pools without a local snapshot. Use an RPC service you trust for critical operations; Tor alone does not validate that a provider is honest or available.

## Global options

| Option | Purpose |
|---|---|
| `--data-dir <DIR>` | Store Vault, Tor state, and cache in an isolated directory. |
| `--artifacts-dir <DIR>` | Override the circuit/proving-key location. |
| `--chain <CHAIN>` | Select `mainnet`, `optimism`, `bsc`, `polygon`, or `arbitrum`; default is `mainnet`. |
| `--tor-socks <URL>` | Use an external `socks5h://` proxy instead of embedded Arti. |
| `--rpc <URL>` | Add a custom RPC endpoint. |
| `--password-file <FILE>` | Read the Vault password from a protected file. |
| `--offline` | Disable network access for supported local commands such as `status` and `artifacts verify`. |
| `--quiet-banner` | Suppress the startup advisory banner. |

Use `twithdraw <command> --help` for the complete arguments of a command.

## Implemented scope and limitations

Implemented in this source tree:

- canonical pool registry for five networks;
- note parsing, commitments, nullifiers, Merkle proofs, and encrypted Vault;
- Tor transport, RPC discovery/probing/failover, and pre-broadcast exit checks;
- Mainnet bundled snapshots, delta synchronization, reorg handling, and local status;
- native Groth16 proof generation and calldata encoding;
- self-signed EIP-1559 withdrawal with receipt/event validation.

Only Mainnet snapshots are bundled; other networks synchronize from their configured deployment blocks.

## Workspace layout

- `crates/core` — notes, cryptography, Vault format, registry, snapshots, prover, transaction encoding.
- `crates/net` — Tor HTTP, RPC pool, leak checks, and pool synchronization.
- `crates/cli` — command-line interface and withdrawal execution.
- `crates/state-builder` — maintainer tool for building state snapshots; separate RPC configuration is required.
- `crates/test-kit` — integration tests and local test infrastructure.
- `artifacts/` — compressed, hash-checked circuit and proving key.
- `state/` — compressed bundled Mainnet state.

## Build from source

Install a current stable Rust toolchain. Then, from the repository root:

```bash
cargo build --release --locked -p twithdraw
```

The resulting executable is `target/release/twithdraw` on Linux/macOS or `target\release\twithdraw.exe` on Windows. Keep `artifacts/` and `state/` beside it or run it from the repository root.
