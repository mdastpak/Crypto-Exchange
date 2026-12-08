# Custody

The custody of crypto currencies on chain, TRON first ([#68](https://github.com/mdastpak/Crypto-Exchange/issues/68)).

| Part | Status |
| --- | --- |
| [Deposit addresses](api.md#deposit-addresses), derived from an xpub | Done |
| [The deposit watcher](api.md#deposits): confirmations, reorgs, holds | Done |
| The signer, `cmd/tron-signer` | Done |
| [Withdrawals paid by the signer](api.md#withdrawals) | Done |
| [Sweeps](#sweeps) by the signer, to the hot wallet or the cold storage | Done |
| [Sweeps started by the server](#the-servers-sweeps) for the credited deposits | Done |

## Keys

One BIP32 seed holds every key of the custody, and only the signer holds it:

| Path | Key | Who derives it |
| --- | --- | --- |
| `m/44'/195'/0'/0/i` | Deposit address `i` | The server, from the xpub of `m/44'/195'/0'`, without the private keys; the signer, with them, for the sweeps |
| `m/44'/195'/1'/0/0` | The hot wallet, which pays the withdrawals | The signer only: the server's xpub cannot derive it |

The server is given only the xpub of the deposit account (`custody.providers[].xpub`); an extended private key stops it. The cold storage is not derived from this seed.

## The signer

`cmd/tron-signer` is a service of its own, on its own host, which the server calls over mutual TLS to pay the withdrawals on TRON: `custody.providers[].signer` names its `url` (`https://` only), the server's client certificate and key, and the CA of the signer's certificate. It holds the seed, and signs the hot wallet's payments: it builds each transaction itself, in the protobuf of the protocol, so that a node that lies cannot make it sign another transfer than the one it was asked for, signs it, and broadcasts it.

```bash
go build -o tron-signer ./cmd/tron-signer
VAULT_TOKEN=... TRONGRID_API_KEY=... ./tron-signer -config /etc/tron-signer/config.yaml
```

Its configuration is a file of its own; `config/tron-signer.example.yaml` documents it. A field it does not know stops it.

### The seed

The seed is never in a file: it is encrypted by a key of Vault's Transit engine, which decrypts it once at the start with `VAULT_TOKEN`. The signer derives the keys it needs and clears the seed. To set it up, on an offline machine:

```bash
head -c 32 /dev/urandom > seed.bin
vault write -field=ciphertext transit/encrypt/tron-seed plaintext="$(base64 < seed.bin)" > seed.enc
```

Keep a copy of `seed.bin` offline, as the recovery of the custody, and remove it from the machine. Then print what the server is configured with:

```bash
VAULT_TOKEN=... ./tron-signer -config config.yaml -xpub
```

It prints the xpub of the deposit account, for `custody.providers[].xpub`, and the hot wallet's address, for `hot_wallet_address`. Fund the hot wallet with TRX for the fees of the token payments.

### Mutual TLS

The signer serves TLS 1.3 only, and requires a client certificate signed by `tls.client_ca_file`, whose common name is one of `tls.allowed_clients`. Any other client is refused at the handshake, or with `403`.

### The API

| Route | |
| --- | --- |
| `GET /v1/hot-wallet` | `{"address"}`: the address that pays |
| `POST /v1/payments` | `{"key", "to", "asset", "amount"}`: pays `amount`, in the smallest unit, of `asset` to `to`, once by `key`. It answers the payment: `key`, `tx_id`, `status`, `expires_at` |
| `GET /v1/payments/{key}` | Where a payment is |
| `POST /v1/sweeps` | `{"key", "index", "asset"}`: takes the [sweep](#sweeps) of `asset` from deposit address `index` a step further, once by `key`, and answers where it is |
| `GET /v1/sweeps/{key}` | Where a sweep is, without taking it further |

A payment is `pending` until a solidified block holds its transaction, which no reorg can undo, and is then `completed`. It is `failed` when its transaction failed on chain in a solidified block, such as a token transfer that ran out of energy. It is `not_received` when its transaction expired untaken.

`POST` with the key of a payment answers that payment, and broadcasts its transaction again while the network may still take it. If the transaction expired and was never taken, the same key signs a new one. A key of another payment answers `409 key_reused`.

**Expiry is the chain's, not the clock's** ([#550](https://github.com/mdastpak/Crypto-Exchange/issues/550)). A transaction expires 10 minutes after it is signed. A node that lags behind the network answers "not found" for a transaction the network already took, so the signer decides from the chain alone:

- A payment is `not_received` only when the solidified head's own time is a minute past the expiration and no block holds any transaction ever signed for its key. The signer's clock plays no part in it.
- While the node's head is older than `stale_after_seconds` (60) by the signer's clock, nothing is decided: the payment stays `pending`, and the signer logs that the node is stale.
- A payment signed again keeps every transaction signed before for its key (`previous_tx_ids`). If one of them is taken after all, it completes the payment, and nothing more is signed.

The sweeps follow the same rules for their top-ups and transfers.

The signer refuses, with `422 refused`:

- an asset that is not in `assets`;
- an address that is not a TRON address, its own hot wallet, or the token's contract;
- an amount that is not a positive integer;
- an amount above `max_per_transfer`;
- an amount that would take the day's payments of the asset, in UTC, above `max_per_day`.

A node that does not answer is `502`. A payment that was recorded is then answered with its transaction, which the next call sends again.

### Its state

`state_path` keeps every payment by its key, with its signed transaction, and what each day used of the caps. A payment is recorded before it is broadcast, and the file is replaced whole, written to a new file that is synced and renamed, so that a crash leaves either state.

**One signer.** Two signers would each pay a key once, so twice, and each count a cap of its own. The signer takes an exclusive lock on `state_path.lock` before it reads the state, holds it while it runs, and refuses to start while another process holds it ([#551](https://github.com/mdastpak/Crypto-Exchange/issues/551)). A second signer on another host, with a state of its own, is not a supported way to run it: there is no fail-over between signers.

**Moving the signer to another host** is an operator's step:

1. Stop the signer, and check that it stopped: a payment in flight is in its state.
2. Copy `state_path` to the new host, to the same path of its configuration.
3. Start the signer there, with the same seed and configuration. It resumes every payment and sweep of the state.
4. Point the server's `custody.providers[].signer.url` at the new host.

Never start the new one while the old one may still run.

### Its connections

`seed.vault_addr` and `node_url` must be `https://`; plain `http://` is accepted to the loopback only, such as a Vault agent or a node on the same host. The first carries the Vault token and the seed, and the second the TronGrid key and every signed transaction ([#551](https://github.com/mdastpak/Crypto-Exchange/issues/551)). With `seed.vault_ca_file`, Vault's certificate must be signed by that CA alone.

## Sweeps

A sweep moves the whole balance of an asset from a deposit address to the hot wallet. The signer signs it with the address's own key, `m/44'/195'/0'/0/<index>`, and each call of `POST /v1/sweeps` with its key takes it a step further:

1. **Top-up.** A token sweep needs TRX for its fee. When the address holds less than `sweeps.top_up_sun` (the fee limit by default), the hot wallet first sends it the difference, and the sweep waits until that transaction is final.
2. **The sweep.** The address sends its whole balance of the token, or of TRX less `sweeps.reserve_sun`, and the sweep waits until that transaction is final. It is then `completed`, with the `amount` and where it went (`to`).

Sweep one asset of an address at a time, its tokens before its TRX: a TRX sweep would take the TRX that a token sweep was topped up with, and the token sweep would then fail. An address that holds nothing of the asset completes at once, with `amount` 0. A transaction that expired untaken is signed again from the balance. One that failed on chain fails the sweep, and a new key sweeps again. The payments' caps do not apply, because a sweep only pays the custody's own addresses.

**Hot and cold.** An asset with a `hot_cap` is swept to `sweeps.cold_address` when the hot wallet would hold more than its cap. The cold storage is not derived from the signer's seed, so the signer can send to it but never from it. An asset without a cap always goes to the hot wallet, and `hot_cap` requires `cold_address`.

The hot wallet's top-ups are no deposits: set the server's `hot_wallet_address` to the address that `-xpub` prints, which the [deposit watcher](api.md#deposits) ignores.

### The server's sweeps

With the signer configured, every instance asks it to sweep every `custody.providers[].sweep_interval_seconds` (300), paused with the scheduler and with the deposits lockdown:

1. **Pending sweeps.** Each pending sweep is taken a step further. The signer is asked between transactions, and its answer is recorded on the sweep: the top-up and the sweep's transactions, and at the end the amount and where it went. The signer must name the address that the server derived for the index. One that names another holds a different seed: the sweep fails, logged as `SECURITY`.
2. **New sweeps.** An address with deposits credited since its last completed sweep of the asset gets a sweep, one at a time per address, which the database holds, and its tokens before its TRX. An asset whose sweep failed waits an hour, so that a sweep that keeps failing does not burn its fees at every pass. A sweep with nothing to move completes at once.

The sweeps are sealed: one marked completed in SQL is refused with its finding. `GET /admin/sweeps` lists the 200 newest, filtered by `status` (`pending`, `completed`, `failed`).

The TRX that the top-ups and the sweeps burn is a cost of the custody, which the ledger does not book yet: the reconciliation of custody with the books comes with the settlement ([#67](https://github.com/mdastpak/Crypto-Exchange/issues/67)).
